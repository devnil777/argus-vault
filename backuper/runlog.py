"""Per-run log file engine used by ``backuper verify``.

A run log is a UTF-8 text file next to the verified epoch that records
everything the run prints. :func:`open_run_log` creates it collision-safely,
:func:`tee` mirrors ``sys.stdout``/``sys.stderr`` into it for the duration of
the run (the live ``\\r`` progress repaints are deliberately not recorded).

Logging is strictly best-effort: a failed write must never break verification,
so every I/O error is swallowed and a missing/unwritable epoch directory falls
back to the job directory, then to no log at all.
"""

from __future__ import annotations

import contextlib
import sys
import threading
from collections.abc import Generator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import IO

from backuper.progress import fmt_duration

LOG_SUFFIX = "_verify.log"

_TS_FORMAT = "%Y-%m-%d_%H%M%S"
_MAX_COLLISION_BUMPS = 600


@dataclass
class RunLog:
    """One open run log file; all writes fail soft."""

    path: Path
    _fh: IO[str] | None = field(default=None, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _finished: bool = field(default=False, repr=False)

    def write(self, text: str) -> None:
        """Append text and flush; a no-op once the log is closed."""
        if not text:
            return
        with self._lock:
            if self._fh is None:
                return
            try:
                self._fh.write(text)
                self._fh.flush()
            except (OSError, ValueError):
                pass

    def raw_archive(self, title: str, result) -> None:
        """Record one archiver invocation, including its full output.

        The result object is duck-typed (``exit_code``, ``exit_description``,
        ``stdout()``, ``stderr()``) to avoid backend-specific imports.
        """
        try:
            exit_code = getattr(result, "exit_code", "unknown")
            description = getattr(result, "exit_description", "")
            text = (
                f"=== {title} ===\n"
                f"exit code: {exit_code} ({description})\n"
                f"--- stdout ---\n{_result_text(result, 'stdout')}\n"
                f"--- stderr ---\n{_result_text(result, 'stderr')}\n"
            )
        except Exception:  # noqa: BLE001 — logging must never break the run
            return
        self.write(text)

    raw_rar = raw_archive

    def finish(self, *, exit_code: int | None, elapsed_s: float) -> None:
        """Write the footer once; later calls are ignored."""
        with self._lock:
            if self._finished:
                return
            self._finished = True
        code = "unknown" if exit_code is None else str(exit_code)
        self.write(f"---\nfinished: exit code {code} after {fmt_duration(elapsed_s)}\n")

    def close(self) -> None:
        """Flush and close the file; idempotent and fail-soft."""
        with self._lock:
            fh, self._fh = self._fh, None
            if fh is None:
                return
            try:
                fh.flush()
                fh.close()
            except (OSError, ValueError):
                pass


def _result_text(result, name: str) -> str:
    """Best-effort ``stdout()``/``stderr()`` text of a duck-typed result."""
    getter = getattr(result, name, None)
    if getter is None:
        return ""
    try:
        return getter() if callable(getter) else str(getter)
    except Exception:  # noqa: BLE001 — a broken result must not stop the log
        return "<unavailable>"


def open_run_log(epoch_dir: Path, job_dir: Path, header: str, *, ts: str | None = None) -> RunLog | None:
    """Create ``<epoch_dir>/<ts>_verify.log`` and write ``header`` into it.

    ``ts`` (``%Y-%m-%d_%H%M%S``) is injectable for tests. Existing files are
    never overwritten: the timestamp is bumped one second at a time until a
    free name is found. If the epoch directory is unusable, the log goes to
    ``job_dir``; if that fails too, one warning is printed and ``None`` is
    returned.
    """
    stamp = ts if ts is not None else datetime.now().strftime(_TS_FORMAT)
    for base in (epoch_dir, job_dir):
        runlog = _try_open(base, header, stamp)
        if runlog is not None:
            return runlog
    print(f"backuper: warning: cannot create the run log in {epoch_dir} or {job_dir}", file=sys.stderr)
    return None


def _try_open(base: Path, header: str, stamp: str) -> RunLog | None:
    """Try to create a new log file under ``base``; ``None`` on any failure."""
    for _ in range(_MAX_COLLISION_BUMPS):
        candidate = base / f"{stamp}{LOG_SUFFIX}"
        try:
            fh = open(candidate, "x", encoding="utf-8", newline="")
        except FileExistsError:
            try:
                stamp = _bump_ts(stamp)
            except ValueError:
                return None
            continue
        except OSError:
            return None
        runlog = RunLog(path=candidate, _fh=fh)
        runlog.write(header)
        return runlog
    return None


def _bump_ts(stamp: str) -> str:
    """Shift a ``%Y-%m-%d_%H%M%S`` stamp forward by one second."""
    parsed = datetime.strptime(stamp, _TS_FORMAT)
    return (parsed + timedelta(seconds=1)).strftime(_TS_FORMAT)


class _Tee:
    """Stream proxy that forwards to the real stream and mirrors into a log.

    ``\\r``-prefixed chunks are live progress repaints: they go to the real
    stream only, so the log keeps just the permanent lines. ``isatty`` is
    delegated, otherwise the progress code would go silent on a tty.
    """

    def __init__(self, stream, runlog: RunLog) -> None:
        self._stream = stream
        self._runlog = runlog

    def write(self, text: str) -> int:
        written = self._stream.write(text)
        if not text.startswith("\r"):
            self._runlog.write(text)
        return written

    def flush(self) -> None:
        try:
            self._stream.flush()
        except (OSError, ValueError):
            pass

    def isatty(self) -> bool:
        try:
            return bool(self._stream.isatty())
        except (AttributeError, ValueError):
            return False

    @property
    def encoding(self) -> str | None:
        return getattr(self._stream, "encoding", None)

    @property
    def errors(self) -> str | None:
        return getattr(self._stream, "errors", None)


@contextlib.contextmanager
def tee(runlog: RunLog | None) -> Generator[None, None, None]:
    """Mirror ``sys.stdout``/``sys.stderr`` into ``runlog`` while active.

    The original streams are restored in ``finally``, so exceptions and nested
    use are safe. With ``runlog is None`` this is a no-op.
    """
    if runlog is None:
        yield
        return
    old_stdout, old_stderr = sys.stdout, sys.stderr
    sys.stdout = _Tee(old_stdout, runlog)
    sys.stderr = _Tee(old_stderr, runlog)
    try:
        yield
    finally:
        sys.stdout = old_stdout
        sys.stderr = old_stderr
