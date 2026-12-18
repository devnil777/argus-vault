"""Live phase progress indicator.

A tiny in-place counter for long-running phases: repaints
``\\r<label> 123[/total]`` at most ``interval`` times per second. Tty-only —
under redirection/CI (and in the run logs) it stays completely silent, the
phase-start lines and the final summaries carry the information there.

The byte/percent trackers (:class:`ByteProgress`, :class:`PercentProgress`)
keep the same tty-only live line but always print one permanent summary line,
also when redirected, so the run log records duration and throughput.
"""

from __future__ import annotations

import sys
import time

from backuper.archive_backend import ChunkCounter


class CounterProgress:
    """Monotonic counter with throttled, in-place terminal repaint.

    ``step(n)``/``report(done)`` are cheap (a monotonic-time check per call
    when the throttle hides the repaint) and safe to call from a hot loop.
    """

    def __init__(self, label: str, *, total: int | None = None,
                 interval: float = 0.2, stream=None) -> None:
        self.label = label
        self.total = total
        self.interval = interval
        self.stream = stream if stream is not None else sys.stdout
        self.count = 0
        self._last_paint = 0.0
        self._painted = False
        self._width = 0

    @property
    def _active(self) -> bool:
        try:
            return self.stream.isatty()
        except (AttributeError, ValueError):
            return False

    def step(self, n: int = 1) -> None:
        self.report(self.count + n)

    def report(self, done: int) -> None:
        self.count = done
        if not self._active:
            return
        now = time.monotonic()
        if self._painted and now - self._last_paint < self.interval:
            return
        self._last_paint = now
        self._painted = True
        total = f"/{self.total}" if self.total is not None else ""
        line = f"{self.label} {self.count}{total}"
        self._width = _paint(self.stream, line, self._width)

    def finish(self, suffix: str = "") -> None:
        """Repaint the final value once and terminate the line.

        No-op unless something was painted (tty and at least one call).
        """
        if not self._active or not self._painted:
            return
        self._last_paint = 0.0
        total = f"/{self.total}" if self.total is not None else ""
        tail = f" {suffix}" if suffix else ""
        text = f"{self.label} {self.count}{total}{tail}"
        pad = max(0, self._width - len(text))
        print(f"\r{text}{' ' * pad}", file=self.stream, flush=True)


def _fmt_bytes(num: int) -> str:
    size = float(num)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024.0 or unit == "TiB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} TiB"  # unreachable


def fmt_duration(seconds: float) -> str:
    """Compact human duration: ``1h 05m`` / ``3m 07s`` / ``12.4s``."""
    if seconds >= 3600.0:
        return f"{int(seconds // 3600)}h {int(seconds % 3600 // 60):02d}m"
    if seconds >= 60.0:
        return f"{int(seconds // 60)}m {int(seconds % 60):02d}s"
    return f"{seconds:.1f}s"


def _fmt_rate(bytes_done: int, seconds: float) -> str:
    """Throughput like ``12.3 MiB/s``; empty when no time has elapsed yet."""
    if seconds > 0:
        return f"{_fmt_bytes(int(bytes_done / seconds))}/s"
    return ""


def _paint(stream, line: str, width: int) -> int:
    """Repaint an in-place line; blanks the leftover tail of the previous one."""
    pad = max(0, width - len(line))
    print(f"\r{line}{' ' * pad}", end="", file=stream, flush=True)
    return max(width, len(line))


def _erase(stream, width: int) -> None:
    """Blank a previously painted in-place line and return the cursor."""
    print(f"\r{' ' * width}\r", end="", file=stream, flush=True)


class ScanProgress:
    """Live scan counter: repaints the whole ScanStats line in place.

    Fed by scanner.scan_source after every visited entry; the throttle (and
    the tty check) live here, so the callback itself stays cheap. Silent
    under redirection — the final `scan: ...` block carries the numbers.
    """

    def __init__(self, stats, *, interval: float = 0.2, stream=None) -> None:
        self.stats = stats
        self.interval = interval
        self.stream = stream if stream is not None else sys.stdout
        self._last_paint = 0.0
        self._painted = False
        self._width = 0

    @property
    def _active(self) -> bool:
        try:
            return self.stream.isatty()
        except (AttributeError, ValueError):
            return False

    def _line(self) -> str:
        s = self.stats
        return (f"  files {s.files} ({_fmt_bytes(s.bytes)}) | dirs {s.dirs} | "
                f"excluded {s.files_excluded}f/{s.dirs_excluded}d | "
                f"skipped {s.files_skipped}f + {s.links_skipped} links")

    def report(self) -> None:
        if not self._active:
            return
        now = time.monotonic()
        if self._painted and now - self._last_paint < self.interval:
            return
        self._last_paint = now
        self._painted = True
        self._width = _paint(self.stream, self._line(), self._width)

    def finish(self) -> None:
        """Terminate the in-place line; no-op when nothing was painted."""
        if not self._active or not self._painted:
            return
        _erase(self.stream, self._width)


class ArchiveProgress:
    """Live progress from entry counts or an overall percentage."""

    _testing = False

    def __init__(self, total_files: int, *, cum_bytes: list[int] | None = None,
                 total_bytes: int = 0, label: str = "archive",
                 counter: ChunkCounter | None = None, interval: float = 0.2,
                 stream=None) -> None:
        self.label = label
        self._counter = counter
        self.total_files = total_files
        self.cum_bytes = cum_bytes
        self.total_bytes = total_bytes
        self.interval = interval
        self.stream = stream if stream is not None else sys.stdout
        self.percent = 0
        self.files_done = 0
        self._percent_only = False
        self._started: float | None = None
        self._last_paint = 0.0
        self._painted = False
        self._last_line = ""
        self._finished = False
        self._width = 0

    @property
    def files_percent(self) -> int:
        return min(100, self.files_done * 100 // self.total_files) if self.total_files else 0

    @property
    def _active(self) -> bool:
        try:
            return self.stream.isatty()
        except (AttributeError, ValueError):
            return False

    def _elapsed(self) -> float:
        if self._started is None:
            return 0.0
        return max(0.0, time.monotonic() - self._started)

    def _line(self) -> str:
        if self._percent_only:
            return f"  {self.label}: {self.percent}%"
        if self._testing and self.files_done == 0:
            return f"  {self.label}: working ..."
        parts = []
        elapsed = self._elapsed()
        has_volume = bool(self.cum_bytes) and self.total_bytes > 0
        if has_volume:
            i = min(self.files_done, len(self.cum_bytes) - 1)
            done = self.cum_bytes[i]
            parts.append(f"{self.label}: {self.percent}% "
                         f"({_fmt_bytes(done)}/{_fmt_bytes(self.total_bytes)})")
        if self.total_files:
            parts.append(f"{self.files_percent}% "
                         f"({self.files_done}/{self.total_files} files)")
            if elapsed > 0.5 and self.files_done > 0:
                per_sec = self.files_done / elapsed
                parts.append(f"{per_sec:.1f} files/s")
                remaining_files = self.total_files - self.files_done
                if remaining_files > 0:
                    parts.append(f"ETA {fmt_duration(remaining_files / per_sec)}")
        return "  " + " | ".join(parts) if parts else f"  {self.label}: working ..."

    def update_percent(self, percent: int) -> None:
        """Report overall progress without inferring file counts from percentages."""
        self._percent_only = True
        self.percent = max(self.percent, min(100, percent))
        try:
            self.report()
        except Exception:  # noqa: BLE001 — display errors must not fail the operation
            pass

    def __call__(self, chunk: bytes) -> None:
        try:
            self._feed(chunk)
        except Exception:  # noqa: BLE001 — progress must never kill an archive run
            pass

    def _feed(self, chunk: bytes) -> None:
        if not chunk or (not self._testing and not self._active):
            return
        if self._started is None:
            self._started = time.monotonic()
        if self._counter is None:
            return
        self.files_done = self._counter.feed(chunk)
        if self.cum_bytes and self.total_bytes > 0:
            i = min(self.files_done, len(self.cum_bytes) - 1)
            self.percent = max(self.percent, self.cum_bytes[i] * 100 // self.total_bytes)
        self.report()

    def report(self) -> None:
        if self._started is None:
            self._started = time.monotonic()
        if not self._active:
            return
        now = time.monotonic()
        if self._painted and now - self._last_paint < self.interval:
            return
        self._last_paint = now
        self._painted = True
        self._last_line = self._line()
        self._width = _paint(self.stream, self._last_line, self._width)

    def finish(self) -> None:
        """Erase the in-place line; no-op when nothing was painted."""
        if self._finished:
            return
        self._finished = True
        if not self._active or not self._painted:
            return
        _erase(self.stream, self._width)


class ByteProgress:
    """Live byte counter for long single-file I/O (sha256 hashing).

    ``report(done)`` is called from the hashing loop with the bytes consumed
    so far; the line shows percent, bytes, throughput and ETA, throttled and
    tty-only. ``finish()`` always prints one permanent summary line — also
    under redirection — so the run log keeps duration and throughput.
    """

    def __init__(self, label: str, total: int, *, interval: float = 0.2,
                 stream=None) -> None:
        self.label = label
        self.total = total
        self.interval = interval
        self.stream = stream if stream is not None else sys.stdout
        self.done = 0
        self.started = time.monotonic()
        self._last_paint = 0.0
        self._painted = False
        self._last_line = ""
        self._finished = False
        self._width = 0

    @property
    def _active(self) -> bool:
        try:
            return self.stream.isatty()
        except (AttributeError, ValueError):
            return False

    def _elapsed(self) -> float:
        return max(0.0, time.monotonic() - self.started)

    def _line(self) -> str:
        elapsed = self._elapsed()
        if self.total > 0:
            pct = min(100, self.done * 100 // self.total)
            line = (f"  {self.label}: {pct}% "
                    f"({_fmt_bytes(self.done)}/{_fmt_bytes(self.total)})")
        else:
            line = f"  {self.label}: {_fmt_bytes(self.done)}"
        rate = _fmt_rate(self.done, elapsed)
        if rate:
            line += f" | {rate}"
            speed = self.done / elapsed if elapsed > 0 else 0.0
            if speed > 0 and self.done < self.total:
                line += f" | ETA {fmt_duration((self.total - self.done) / speed)}"
        return line

    def report(self, done: int) -> None:
        self.done = done
        if not self._active:
            return
        now = time.monotonic()
        if self._painted and now - self._last_paint < self.interval:
            return
        self._last_paint = now
        self._painted = True
        self._last_line = self._line()
        self._width = _paint(self.stream, self._last_line, self._width)

    def finish(self) -> None:
        """Erase the live line and print the permanent summary (always)."""
        if self._finished:
            return
        self._finished = True
        elapsed = self._elapsed()
        if self._active and self._painted:
            _erase(self.stream, self._width)
        rate = _fmt_rate(self.done, elapsed)
        tail = f" ({rate})" if rate else ""
        print(f"  {self.label}: {_fmt_bytes(self.done)} in {fmt_duration(elapsed)}{tail}",
              file=self.stream, flush=True)


class PercentProgress(ArchiveProgress):
    """Test progress with a permanent summary even under redirection."""

    _testing = True

    def __init__(
        self,
        label: str = "test",
        total_files: int = 0,
        *,
        cum_bytes: list[int] | None = None,
        total_bytes: int = 0,
        counter: ChunkCounter | None = None,
        interval: float = 0.2,
        stream=None,
    ) -> None:
        super().__init__(total_files, cum_bytes=cum_bytes, total_bytes=total_bytes,
                         label=label, counter=counter, interval=interval, stream=stream)
        self.started = time.monotonic()
        self._started = self.started

    def _elapsed(self) -> float:
        return max(0.0, time.monotonic() - self.started)

    def finish(self) -> None:
        """Erase the live line and print the permanent summary (always)."""
        if self._finished:
            return
        self._finished = True
        if self._active and self._painted:
            _erase(self.stream, self._width)
        print(f"  {self.label}: done in {fmt_duration(self._elapsed())}",
              file=self.stream, flush=True)
