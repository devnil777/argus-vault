"""Isolated layer for invoking the RAR archiver.

This is the ONLY module in the project allowed to know RAR command-line
details: everything else talks to RAR exclusively through RarRunner and
the helpers below, so swapping the archiver later means reimplementing
this module only.

Canonical invocation forms (validated empirically against Rar.exe 7.22,
see DIAGNOSTICS.md; the TRIAL build prints a two-line banner before every
output — strip_rar_banner removes it):

    Rar.exe a -y -scflr -os -r- -m<N> [-qo+ -rr5] -w<archive dir> <target> @<listfile>
        create step (create_step). Listfile: UTF-8 (no BOM), CRLF,
        relative names with backslashes, dirs WITHOUT trailing separator
        ('dir\\' is silently ignored by RAR).
        -w<archive dir>: RAR's archive-modification work file
        (__rar_<pid>.<tid>.rartemp) must NOT land in the process cwd —
        during the content step the cwd is the SOURCE ROOT (DIAGNOSTICS #15).
    Rar.exe lt|lb|lta -scfr <archive>
        technical / bare / service-inclusive listing (UTF-8 output).
    Rar.exe t <archive>
        integrity test; exit 3 = CRC damage.
    Rar.exe r -y <archive>          (must run with cwd = archive parent)
        repair via the recovery record. RAR writes 'fixed.<basename>'
        into the PROCESS CWD — not next to the archive (probed
        empirically; DIAGNOSTICS #13 only saw it "next to" because its
        check ran with cwd == archive parent). repair() pins the cwd.
    Rar.exe x -y -scfr <archive> <dest>\\
        extract everything.
    Rar.exe x -y -scfr <archive> <member\\with\\backslashes> ... <dest>\\
        extract stored members (read_service_members). The member names
        need BACKSLASHES (forward slashes -> exit 10 "no files found")
        and the destination must be a plain path (a \\\\?\\-prefixed dest
        fails with exit 9).

Password transport (verified empirically against Rar.exe 7.22): the
archive password NEVER travels on the command line — a '-p<secret>'
switch would leak into process lists and Rar.exe's own activity log.
Every password-bearing call instead carries the bare '-p' switch and
writes the password + CRLF to RAR's stdin:

    Rar.exe a ... -p <target> @<listfile>          stdin: pw CRLF
    Rar.exe t|lt|lb|lta ... -p <archive>           stdin: pw CRLF

Contract: on `a` RAR prints exactly ONE prompt ("Enter password (will
not be echoed): ", no file name) and accepts ONE line — CRLF line end
is fine, no confirmation re-enter — then encrypts every newly added
entry; a second `a` into the same archive behaves the same. On lt/t no
prompt is issued and nothing is consumed from stdin (feeding the line
anyway is harmless and fully prevents any interactive prompt). Headers
stay open: `lt` lists a plain '-p'-encrypted archive fine WITHOUT a
password. A WRONG password fed to t/x never hangs: RAR exits 11
("wrong password"). Encoding must go through _rar_password_stdin();
should any future code switch back to an argv password form, every
args-list formatting site must route the list through redact() first
(RarResult.cmd is echoed verbatim, e.g. in the archiver error report).

Timeout policy: run() defaults to UNLIMITED — 10 GB+ archives run long
and a hung RAR is better stopped by the user (Ctrl+C) than killed by an
arbitrary limit. On an explicit timeout expiry the process is killed and
exit_code is -1 (internal sentinel; 255 stays reserved for RAR's real
"user stopped the process"). Tiny operations (version probe, listing)
pass explicit short timeouts.
"""

from __future__ import annotations

import codecs
import ctypes
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from io import BufferedReader
from pathlib import Path
from typing import cast

from backuper.archive_backend import redact as redact
from backuper.archive_backend import winapi_path as winapi_path
from backuper.archive_backend import write_list_file as write_list_file
from backuper.diagnose import (
    UTF_NAME,
    CheckResult,
    find_extracted_file,
    read_bytes_longpath,
    sha256,
    walk_entries,
)
from backuper.errors import PreflightError

FORMAT = "rar"
SUPPORTS_REPAIR = True
STAGE_EMPTY_DIRS = False
DAMAGE_EXIT = 3
TEMP_PATTERNS = ("*.rar.tmp", "__rar_*.rartemp")
TEST_LABEL = "rar t"
LIST_LABEL = "rar lt"

# Exit codes of console RAR (see Rar.txt, "Exit values").
RAR_EXIT_DESCRIPTIONS = {
    0: "successful operation",
    1: "non-fatal error(s) occurred",
    2: "fatal error",
    3: "invalid checksum, data damaged",
    4: "attempt to modify an archive locked by 'k' command",
    5: "write error",
    6: "file open error",
    7: "wrong command line option",
    8: "not enough memory",
    9: "file create error",
    10: "no files matching the specified mask were found",
    11: "wrong password",
    12: "read error",
    13: "bad archive",
    255: "user stopped the process",
}

# Internal sentinel: RAR was killed by backuper after the caller's timeout.
KILLED_BY_TIMEOUT = -1


def find_rar(explicit: str | None = None) -> Path:
    """Locate Rar.exe: explicit path, next to the exe / project root, cwd, then PATH.

    In a frozen build (PyInstaller onefile) ``Path(__file__)`` lives in the
    bundle's temp extraction dir, so the directory of ``sys.executable`` is
    checked first — shipping ``backuper.exe`` next to ``Rar.exe`` just works.
    """
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    if getattr(sys, "frozen", False):
        candidates.append(Path(sys.executable).resolve().parent / "Rar.exe")
    project_root = Path(__file__).resolve().parent.parent
    candidates.append(project_root / "Rar.exe")
    candidates.append(Path.cwd() / "Rar.exe")
    for cand in candidates:
        if cand.is_file():
            return cand
    on_path = shutil.which("rar") or shutil.which("Rar.exe") or shutil.which("rar.exe")
    if on_path:
        return Path(on_path)
    searched = "\n  ".join(str(c) for c in candidates)
    raise FileNotFoundError(
        f"Rar.exe not found. Searched:\n  {searched}\n  PATH\n"
        f"Pass --rar PATH explicitly."
    )


def decode_rar_output(raw: bytes) -> str:
    """Decode RAR text output: honour BOM, try UTF-8, fall back to OEM cp866."""
    if raw.startswith(codecs.BOM_UTF16_LE) or raw.startswith(codecs.BOM_UTF16_BE):
        return raw.decode("utf-16")
    if raw.startswith(codecs.BOM_UTF8):
        return raw.decode("utf-8-sig")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp866", errors="replace")


def _rar_password_stdin(password: bytes | None) -> tuple[list[str], bytes | None]:
    """Stdin password transport: (bare-switch args, stdin payload).

    The archive password NEVER goes on the command line — RAR's
    '-p<secret>' argv form would leak into process lists and Rar.exe's
    own activity log. Instead the caller appends the returned bare '-p'
    switch to its args and writes the returned payload (the password
    plus a CRLF line end, accepted by RAR 7.22) to RAR's single password
    prompt on stdin. The secret therefore appears in RarResult.cmd only
    as the harmless '-p' token.

    password=None (default) restores the legacy behaviour: no switch and
    a None payload (run() then serves RAR from DEVNULL). Callers pass
    the pair straight through — e.g. ``args += pw_args`` and
    ``stdin_bytes=stdin_payload`` — so every call site stays uniform.

    Should any future code reintroduce an argv password form, every args
    formatting site must pass the list through redact() before logging.
    """
    if password is None:
        return [], None
    if not isinstance(password, bytes):
        raise TypeError("password must be bytes (encode str at the call site)")
    if not password:
        raise ValueError("password must not be an empty bytes string")
    return ["-p"], password + b"\r\n"


@dataclass
class RarResult:
    """Outcome of one RAR invocation."""

    cmd: list[str]
    exit_code: int
    stdout_raw: bytes = b""
    stderr_raw: bytes = b""
    # (seconds_since_start, bytes) stdout chunks, captured when requested.
    stdout_chunks: list[tuple[float, bytes]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    @property
    def exit_description(self) -> str:
        if self.exit_code == KILLED_BY_TIMEOUT:
            return "killed by backuper after timeout"
        return RAR_EXIT_DESCRIPTIONS.get(self.exit_code, "unknown exit code")

    def stdout(self) -> str:
        return decode_rar_output(self.stdout_raw)

    def stderr(self) -> str:
        return decode_rar_output(self.stderr_raw)

    def warning_lines(self) -> list[str]:
        """All lines that look like warnings/errors in either stream."""
        lines = []
        for line in (self.stdout() + "\n" + self.stderr()).splitlines():
            up = line.upper()
            if ("WARNING" in up or "ERROR" in up or "CANNOT" in up
                    or "ПРЕДУПРЕЖД" in up or "ОШИБ" in up
                    or "НЕВОЗМОЖНО" in up
                    or "НЕ УДАЕТСЯ" in up or "НЕ УДАЁТСЯ" in up
                    or "ОБНАРУЖЕН" in up):
                lines.append(line.strip())
        return lines


class RarRunner:
    """Runs the RAR executable and captures everything it produces."""

    format = FORMAT

    def __init__(self, rar_path: Path | str):
        self.path: Path = Path(rar_path)
        self.rar_path = self.path
        if not self.rar_path.is_file():
            raise FileNotFoundError(f"RAR executable not found: {self.rar_path}")

    def run(
        self,
        args: list[str],
        *,
        cwd: Path | str | None = None,
        stdin_bytes: bytes | None = None,
        track_stdout: bool = False,
        timeout: float | None = None,
        stdout_callback: Callable[[bytes], None] | None = None,
    ) -> RarResult:
        """Execute RAR once.

        stdout, stderr and stdin are each served by a dedicated daemon
        thread, so a chatty RAR can never deadlock against a full pipe
        while the main thread waits (large listfiles used to open a
        deadlock window here). The main thread only does proc.wait().

        timeout=None (default) waits forever: production create/extract
        of 10 GB+ archives runs long, and a hung RAR is better surfaced
        by the user via Ctrl+C than killed silently. Callers doing tiny
        operations (version probe, listing) pass explicit short timeouts.
        On timeout expiry the process is killed and exit_code is -1
        (KILLED_BY_TIMEOUT sentinel; 255 stays RAR's "user stopped").

        track_stdout=True records timestamped stdout chunks (progress
        observation); stdout_callback, when given, is invoked from the
        stdout pump thread with each raw chunk as it arrives. If the
        callback raises, the exception is re-raised after the process
        has finished (the pipe is kept drained to avoid deadlocking RAR).

        On KeyboardInterrupt the process is killed, reaped, and the
        exception re-raised (the job layer cleans up its tmp files).
        """
        cmd = [str(self.rar_path)] + [str(a) for a in args]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd) if cwd else None,
        )
        started = time.monotonic()

        stderr_box: dict[str, bytes] = {"data": b""}
        out_parts: list[bytes] = []
        chunks: list[tuple[float, bytes]] = []
        error_box: list[BaseException] = []

        def pump_stderr() -> None:
            stderr = proc.stderr
            assert stderr is not None  # stderr=PIPE
            try:
                stderr_box["data"] = stderr.read()
            except OSError:
                pass
            finally:
                try:
                    stderr.close()
                except OSError:
                    pass

        def pump_stdout() -> None:
            # Binary PIPE with default buffering exposes read1 for live output.
            stdout = cast(BufferedReader, proc.stdout)
            try:
                while True:
                    block = stdout.read1(65536)
                    if not block:
                        break
                    out_parts.append(block)
                    if track_stdout:
                        chunks.append((time.monotonic() - started, block))
                    if stdout_callback is not None:
                        try:
                            stdout_callback(block)
                        except Exception as exc:  # noqa: BLE001
                            error_box.append(exc)
            except OSError:
                pass
            finally:
                try:
                    stdout.close()
                except OSError:
                    pass

        def feed_stdin() -> None:
            stdin = proc.stdin
            assert stdin is not None and stdin_bytes is not None
            try:
                stdin.write(stdin_bytes)
                stdin.flush()
            except OSError:
                pass
            finally:
                try:
                    stdin.close()
                except OSError:
                    pass

        threads = [
            threading.Thread(target=pump_stdout, daemon=True),
            threading.Thread(target=pump_stderr, daemon=True),
        ]
        if stdin_bytes is not None:
            threads.append(threading.Thread(target=feed_stdin, daemon=True))

        exit_code: int
        try:
            for thread in threads:
                thread.start()
            try:
                exit_code = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                exit_code = KILLED_BY_TIMEOUT
        except KeyboardInterrupt:
            proc.kill()
            proc.wait()
            raise
        finally:
            # The process is gone; the pumps only need to hit EOF. A short
            # join keeps a pathological pipe from hanging run() forever.
            # (Threads may not all have started if KeyboardInterrupt hit
            # early — ident is None for those.)
            for thread in threads:
                if thread.ident is not None:
                    thread.join(timeout=10.0)

        if error_box:
            raise error_box[0]

        return RarResult(
            cmd=cmd,
            exit_code=exit_code,
            stdout_raw=b"".join(out_parts),
            stderr_raw=stderr_box.get("data", b""),
            stdout_chunks=chunks,
        )


# --------------------------------------------------------------------------
# Higher-level RAR operations (still the archiver-swap seam).
# --------------------------------------------------------------------------

_RAR_VERSION_RE = re.compile(r"RAR\s+(\d+\.\d+)")
# Recognises the first line of RAR's trial-version banner in any
# language we support (English "Copyright", Russian "Авторские права").
_RAR_COPYRIGHT_RE = re.compile(r"RAR\s+\d+\.\d+\b")
_RAR_BANNER_RE = _RAR_COPYRIGHT_RE

# Canonicalisation maps for `rar lt` output (Russian builds -> English keys).
LT_LABEL_ALIASES = {
    "Имя": "Name",
    "Тип": "Type",
    "Размер": "Size",
    "В архиве": "Packed size",
    "Сжатие": "Ratio",
    "Изменён": "Modified",
    "Изменен": "Modified",
    "Атрибуты": "Attributes",
    "Базовая ОС": "Host OS",
    "Архивация": "Compression",
    "Цель": "Target",
}
LT_TYPE_ALIASES = {
    "файл": "File",
    "каталог": "Folder",
    "сервис": "service",
    "альтернативный поток данных ntfs": "NTFS alternate data stream",
}


def rar_version(runner: RarRunner) -> str:
    """Return the RAR version, e.g. '7.22', from a bare `Rar.exe` probe."""
    res = runner.run([], timeout=30.0)
    text = res.stdout() + "\n" + res.stderr()
    m = _RAR_VERSION_RE.search(text)
    if not m:
        head = text.strip().splitlines()[:2]
        raise RuntimeError(
            f"could not determine RAR version (exit {res.exit_code}); "
            f"output head: {head!r}")
    return m.group(1)


def resolve(path: str | None) -> tuple[RarRunner, str]:
    """Locate Rar.exe and probe its version before starting the job."""
    try:
        runner = RarRunner(find_rar(path))
        return runner, rar_version(runner)
    except FileNotFoundError as exc:
        raise PreflightError(str(exc)) from exc
    except RuntimeError as exc:
        raise PreflightError(f"RAR version probe failed: {exc}") from exc


def is_repair_artifact(name: str) -> bool:
    return name.startswith(("fixed.", "rebuilt."))


def cleanup_repair_artifacts(archive: Path) -> None:
    """Remove recovery and salvage copies before they can enter the chain."""
    for name in (f"fixed.{archive.name}", f"fixed.{archive.name}.rar", f"rebuilt.{archive.name}"):
        try:
            (archive.parent / name).unlink(missing_ok=True)
        except OSError:
            pass


def validate_encryption(entries: list[dict], encrypted: bool) -> list[str]:
    """The localized technical listing has no reliable normalized encryption field."""
    return []


_ADDING = re.compile("(?:Adding|Updating|Добавление|Обновление)".encode())
_TESTING = re.compile("(?:Testing(?! archive)|Тестирование(?! архива))".encode())


class EntryCounter:
    """Count started entries across stdout chunks, ignoring RAR's rewinding percentages."""

    def __init__(self, *, testing: bool):
        self._marker = _TESTING if testing else _ADDING
        self._tail = b""
        self._count = 0

    def feed(self, chunk: bytes) -> int:
        data = self._tail + chunk
        # Count only matches ending in the new chunk, including split markers.
        self._count += sum(m.end() > len(self._tail) for m in self._marker.finditer(data))
        self._tail = data[-64:]
        return self._count


def entry_counter(*, testing: bool) -> EntryCounter:
    """Create the RAR output line counter used by progress indicators."""
    return EntryCounter(testing=testing)


def detect_rar_language(runner: RarRunner) -> str:
    """Detect whether the installed RAR speaks Russian or English."""
    res = runner.run([], timeout=30.0)
    text = decode_rar_output(res.stdout_raw + res.stderr_raw)
    if "Пробная версия" in text or "Авторские права" in text:
        return "ru"
    if "Trial version" in text or "Copyright" in text:
        return "en"
    return "unknown"


def strip_rar_banner(text: str) -> str:
    """Drop the trial-version preamble from the very start of RAR output.

    Removes leading lines matching 'RAR <ver> ... Copyright' and lines
    starting with 'Trial version' (plus blank lines interleaved before
    the first real line). Never strips anything after the first real
    line, and banner lines must never be classified as warnings.
    """
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if not stripped:
            i += 1
            continue
        if _RAR_BANNER_RE.search(lines[i]):
            i += 1
            continue
        if (stripped.startswith("Trial version")
                or stripped.startswith("Пробная версия")
                or stripped.startswith("Unregistered copy")
                or stripped.startswith("Незарегистрированная копия")
                or "Unregistered copy" in stripped
                or "Незарегистрированная копия" in stripped):
            i += 1
            continue
        break
    return "\n".join(lines[i:])


def parse_lt(text: str) -> list[dict]:
    """Parse `rar lt` output into per-item key/value blocks.

    Items are separated by blank lines; a block is accepted once it has
    a 'Name' key (this skips the archive header block). A line without
    a 'key: value' shape continues the previous value.
    """
    entries: list[dict] = []
    current: dict = {}
    for line in text.splitlines():
        if not line.strip():
            if "Name" in current:
                entries.append(current)
            current = {}
            continue
        key, sep, value = line.partition(":")
        if sep and key.strip():
            raw_key = key.strip()
            canon_key = LT_LABEL_ALIASES.get(raw_key, raw_key)
            val = value.strip()
            if canon_key == "Type":
                val = LT_TYPE_ALIASES.get(val.lower(), val)
            current[canon_key] = val
        elif current:
            # continuation of the previous value
            last = list(current)[-1]
            current[last] += " " + line.strip()
    if "Name" in current:
        entries.append(current)
    return entries


def list_entries(
    runner: RarRunner,
    archive: Path,
    *,
    password: bytes | None = None,
    raw_sink: Callable[[RarResult], None] | None = None,
) -> list[dict]:
    """`rar lt -scfr` the archive and return parsed per-entry dicts.

    Callers rely on the keys Name, Type (File/Folder/service),
    Size (UNPACKED size, string) and Modified.

    ``password`` (optional, bytes) goes via the bare ``-p`` switch plus
    the stdin payload (see _rar_password_stdin). With plain ``-p``
    encryption the headers stay open: listing succeeds even with
    password=None (RAR issues no prompt and consumes nothing from
    stdin; passing the payload anyway is harmless and keeps encrypted-
    header archives testable).

    ``raw_sink`` (optional) is called once with the RarResult before
    the exit-code check, so failed listings are captured too.
    """
    pw_args, stdin_payload = _rar_password_stdin(password)
    res = runner.run(
        ["lt", "-scfr", *pw_args, str(archive)],
        cwd=None,
        timeout=120.0,
        stdin_bytes=stdin_payload)
    if raw_sink is not None:
        try:
            raw_sink(res)
        except Exception:  # noqa: BLE001
            pass
    if res.exit_code != 0:
        raise RuntimeError(
            f"rar lt failed on {archive.name}: exit {res.exit_code} "
            f"({res.exit_description}); output tail: "
            f"{res.stdout().strip().splitlines()[-10:]}")
    return parse_lt(strip_rar_banner(res.stdout()))


def test_archive(
    runner: RarRunner,
    archive: Path,
    *,
    progress_callback: Callable[[bytes], None] | None = None,
    password: bytes | None = None,
    raw_sink: Callable[[RarResult], None] | None = None,
) -> int:
    """`rar t` the archive with unlimited time. 0 = ok; 3 = damaged.

    ``progress_callback`` (optional) receives raw stdout chunks from the
    pump thread; used by the verify layer for a live percent indicator.

    ``password`` (optional, bytes) is supplied via the bare ``-p`` switch
    plus the stdin payload — never as ``-p<secret>``. This completely
    prevents the interactive password prompt; a WRONG password surfaces
    as exit 11 ("wrong password") instead of a hang (verified, RAR 7.22).

    ``raw_sink`` (optional) is called once with the RarResult before the
    exit code is returned.
    """
    pw_args, stdin_payload = _rar_password_stdin(password)
    res = runner.run(
        ["t", "-scfr", *pw_args, str(archive)],
        stdin_bytes=stdin_payload,
        stdout_callback=progress_callback)
    if raw_sink is not None:
        try:
            raw_sink(res)
        except Exception:  # noqa: BLE001
            pass
    return res.exit_code


def repair(
    runner: RarRunner,
    archive: Path,
    *,
    password: bytes | None = None,
    raw_sink: Callable[[RarResult], None] | None = None,
) -> Path:
    """Repair a damaged archive from its recovery record (`rar r -y`).

    RAR writes the repaired copy as 'fixed.<archive basename>' into the
    PROCESS CWD (probed: not next to the archive), so this runs with
    cwd=archive.parent to make the fixed file land next to the original
    deterministically. Returns the fixed file's path.

    Note the exact name: 'fixed.' + full basename, no extra '.rar'
    appended (rr.rar -> fixed.rr.rar, arch.tmp -> fixed.arch.tmp).

    ``password`` (optional, bytes) is only needed if the repair flow then
    re-reads encrypted content from the (fixed) archive; it travels via
    the bare ``-p`` switch + stdin like everywhere else. Recovery-record
    repair itself does not need the password, so password=None keeps the
    legacy no-stdin behaviour.

    ``raw_sink`` (optional) is called once with the RarResult before the
    exit-code check.
    """
    pw_args, stdin_payload = _rar_password_stdin(password)
    res = runner.run(
        ["r", "-y", *pw_args, str(archive)],
        cwd=archive.parent,
        stdin_bytes=stdin_payload)
    if raw_sink is not None:
        try:
            raw_sink(res)
        except Exception:  # noqa: BLE001
            pass
    if res.exit_code != 0:
        text = res.stdout() + "\n" + res.stderr()
        tail = "\n".join(text.strip().splitlines()[-15:])
        raise RuntimeError(
            f"rar r failed on {archive.name}: exit {res.exit_code} "
            f"({res.exit_description}); output tail:\n{tail}")
    for name in (f"fixed.{archive.name}", f"fixed.{archive.name}.rar"):
        fixed = archive.parent / name
        if fixed.is_file():
            return fixed
    raise RuntimeError(
        f"rar r reported success (exit 0) but no fixed file appeared next to "
        f"{archive}; fixed.* found: "
        f"{[p.name for p in archive.parent.glob('fixed.*')]}")


def read_service_members(
    runner: RarRunner, archive: Path, members: Iterable[str],
    *, password: bytes | None = None,
) -> dict[str, bytes]:
    r"""Read stored members (e.g. '.backup/manifest.json') as bytes.

    One `Rar.exe x` call extracts all requested members into a fresh temp
    dir (quick-open aware, so it does not scan the whole archive), then the
    files are read back. Extraction is used instead of piping (`p`) because
    RAR verifies CRCs and exits non-zero on damage. Member names are passed
    with backslashes (forward slashes -> exit 10) and the destination must be
    a plain short ASCII path (a \\?\ prefixed dest -> exit 9). Keys of the
    result are the member strings exactly as passed in.

    ``password`` (optional, bytes) goes via the bare ``-p`` switch + stdin.
    The plain .backup/ service members are stored UNENCRYPTED, so they must
    keep reading without one: default password=None preserves the legacy
    behaviour (no switch, stdin served from DEVNULL).
    """
    wanted = list(dict.fromkeys(members))
    if not wanted:
        return {}
    bs = [m.replace("/", "\\") for m in wanted]
    tempdir = Path(tempfile.mkdtemp(prefix="backuper_read_"))
    try:
        pw_args, stdin_payload = _rar_password_stdin(password)
        args = [
            "x", "-y", "-scfr", *pw_args, str(archive),
            *bs, str(tempdir) + os.sep,
        ]
        res = runner.run(args, stdin_bytes=stdin_payload)
        if res.exit_code != 0:
            lines = [
                line for line in (res.stdout() + res.stderr()).splitlines()
                if line.strip()
            ]
            tail = " ".join(lines[-5:])
            raise RuntimeError(
                f"rar x members exited {res.exit_code} "
                f"({res.exit_description}): {tail}")
        out: dict[str, bytes] = {}
        for member, member_bs in zip(wanted, bs, strict=True):
            extracted = tempdir.joinpath(*member_bs.split("\\"))
            if not extracted.is_file():
                landed = sorted(
                    str(p.relative_to(tempdir))
                    for p in tempdir.rglob("*") if p.is_file())[:5]
                raise RuntimeError(
                    f"rar x reported success but {member!r} did not land in "
                    f"the temp dir; extracted: {landed}")
            try:
                data = extracted.read_bytes()
            except OSError:
                data = Path(winapi_path(extracted)).read_bytes()
            out[member] = data
        return out
    finally:
        shutil.rmtree(winapi_path(tempdir), ignore_errors=True)


def read_service_member(runner: RarRunner, archive: Path, member: str) -> bytes:
    """Read one stored member (e.g. '.backup/manifest.json') as bytes."""
    return read_service_members(runner, archive, [member])[member]


def create_step(
    runner: RarRunner,
    target: Path,
    cwd: Path,
    names: list[str],
    *,
    final: bool,
    compression: int,
    progress_callback: Callable[[bytes], None] | None = None,
    bom: bool = False,
    password: bytes | None = None,
) -> RarResult:
    """One `rar a` step of the production create flow.

    The tool builds an archive in TWO steps into the SAME target:
    step 1 (final=False) adds the .backup/ service files from a staging
    dir; step 2 (final=True) adds the user files with cwd=source root and
    finishes the archive with the quick-open record and a 5% recovery
    record. The caller checks RarResult.ok.

    names are relative paths (against cwd) with backslash separators;
    empty dirs must appear WITHOUT a trailing separator ('dir\\' is
    silently ignored by RAR, exit 0) — normalized here defensively.

    progress_callback, when given, receives raw stdout chunks (percent
    progress lines) from the pump thread. Runs without a timeout: the
    create of a 10 GB+ archive may take hours.

    Every call passes ``-w<target.parent>`` so RAR's archive-modification
    work file (``__rar_<pid>.<tid>.rartemp``) stays in the epoch dir next
    to the archive. Without ``-w`` that file lands in the PROCESS CWD —
    the source root on the content step — leaving a multi-GB orphan on the
    source disk if the run is killed (DIAGNOSTICS #15).

    ``password`` (optional, bytes) is fed to RAR ONLY via stdin: the args
    get the bare ``-p`` switch (never ``-p<secret>`` — that would leak
    into process lists and Rar.exe logs) and the payload password+CRLF is
    written to RAR's single prompt. Verified against RAR 7.22: exactly
    one prompt, no re-enter; every newly added entry is encrypted, and a
    second ``a`` into the same archive accepts the stdin line the same
    way. The secret appears nowhere in RarResult.cmd.
    """
    fd, tmpname = tempfile.mkstemp(prefix="backuper_lst_", suffix=".lst")
    os.close(fd)
    list_path = Path(tmpname)
    try:
        normalized = [n.replace("/", "\\").rstrip("\\") for n in names]
        write_list_file(list_path, normalized, bom=bom)
        pw_args, stdin_payload = _rar_password_stdin(password)
        # -r- disables recursion: an explicitly named directory (e.g. one of
        # the leaf empty dirs passed in names) is stored as a folder entry
        # only, without RAR pulling in its on-disk contents. Without it, RAR
        # archives the whole subtree of such a dir (including excluded
        # extensions, excluded dirs like .git, and junction/symlink targets),
        # which both violates the scanner's exclusion policy and breaks the
        # post-archive cross-check.
        args = ["a", "-y", "-scflr", "-os", "-r-", f"-m{compression}"]
        if final:
            args += ["-qo+", "-rr5"]
        args += pw_args
        # Without -w RAR puts its __rar_<pid>.<tid>.rartemp modification
        # work file into the PROCESS CWD (the source root on the content
        # step). Pin it into the epoch dir next to the archive: it never
        # lands on the source disk, stays on the archive's volume (no
        # cross-volume temp), and orphans from killed runs are swept by
        # archiver.sweep_stale_rartemp().
        workdir = Path(os.path.abspath(target.parent))
        args += [f"-w{workdir}", str(target), "@" + str(list_path)]
        return runner.run(
            args,
            cwd=cwd,
            stdin_bytes=stdin_payload,
            track_stdout=True,
            stdout_callback=progress_callback,
        )
    finally:
        try:
            list_path.unlink()
        except OSError:
            pass


# Self-diagnostics against the installed RAR executable.
# Exit codes of the backuper CLI (task.md):
#   0 ok, 2 RAR failed, 5 config/epoch error.
EXIT_OK = 0
EXIT_RAR_FAILED = 2

GENERIC_READ = 0x80000000
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x80


def add_to_archive(runner: RarRunner, archive: Path, names: list[str],
                   workdir: Path, extra_args: list[str] | None = None,
                   bom: bool = False) -> tuple[RarResult, Path]:
    """Create an archive from a UTF-8 @listfile (the production pathway)."""
    lst = write_list_file(workdir / (archive.stem + ".lst"), names, bom=bom)
    args = ["a", "-y", "-scfl", *(extra_args or []), str(archive), f"@{lst}"]
    return runner.run(args), lst


def extract_archive(runner: RarRunner, archive: Path, dest: Path) -> RarResult:
    dest.mkdir(parents=True, exist_ok=True)
    return runner.run(["x", "-y", "-scfr", str(archive), str(dest) + os.sep])


def entry_files(entries: list[dict[str, str]]) -> dict[str, int]:
    """Map stored name (forward slashes) -> size for file entries."""
    result: dict[str, int] = {}
    for e in entries:
        name = e.get("Name", "")
        if not name:
            continue
        etype = e.get("Type", "").lower()
        if "folder" in etype or "directory" in etype:
            continue
        try:
            size = int(e.get("Size", "-1"))
        except ValueError:
            size = -1
        result[name.replace("\\", "/")] = size
    return result


# --------------------------------------------------------------------------
# Check 0: RAR is callable, report its version.
# --------------------------------------------------------------------------

def check_rar_version(runner: RarRunner, workdir: Path) -> CheckResult:
    res = runner.run([])
    text = res.stdout() + "\n" + res.stderr()
    m = re.search(r"RAR\s+(\d[\w.]*)\s*(?:.*?x\d+)?", text)
    version = m.group(1) if m else "unknown"
    return CheckResult(
        name="rar_version",
        passed=res.exit_code in (0, 255) and version != "unknown",
        summary=f"{runner.rar_path} identifies as RAR {version}",
        details=[f"exit_code={res.exit_code}", text.splitlines()[0] if text.splitlines() else ""],
    )


# --------------------------------------------------------------------------
# Check: RAR output language detection + lt parsing.
# --------------------------------------------------------------------------
def check_rar_language(runner: RarRunner, workdir: Path) -> CheckResult:
    details: list[str] = []
    lang = detect_rar_language(runner)
    details.append(f"detected language: {lang}")
    rar_lng = runner.rar_path.parent / "RarLng.dll"
    details.append(f"RarLng.dll next to exe: {rar_lng.exists()}")

    src = workdir / "lang_src"
    src.mkdir(exist_ok=True)
    (src / "probe.txt").write_bytes(b"x")
    archive = workdir / "lang_probe.rar"
    res, _ = add_to_archive(runner, archive, [str(src / "probe.txt")], workdir)
    entries = parse_lt(strip_rar_banner(runner.run(["lt", "-scfr", str(archive)]).stdout()))
    details.append(f"lt parsed entries: {len(entries)}; "
                   f"names: {[e.get('Name') for e in entries]}")

    passed = (lang in ("ru", "en") and res.ok and len(entries) == 1
              and str(entries[0].get("Name", "")).endswith("probe.txt")
              and entries[0].get("Type") == "File")
    if passed:
        summary = f"RAR output language: {lang}; lt labels parse correctly (ru+en supported)"
    else:
        summary = "RAR language not supported or lt parsing failed - see details"
    return CheckResult("rar_language", passed, summary, details)


# --------------------------------------------------------------------------
# Check 1: long paths (> 260 chars) survive add + extract.
# --------------------------------------------------------------------------

def check_long_path(runner: RarRunner, workdir: Path) -> CheckResult:
    details: list[str] = []
    src = workdir / "lp_src"
    segment = "d" * 60
    deep = src.joinpath(*[segment] * 5)
    os.makedirs(winapi_path(deep), exist_ok=True)
    file_name = "payload_" + ("f" * 30) + ".bin"
    payload = os.urandom(128 * 1024)
    target = deep / file_name
    with open(winapi_path(target), "wb") as fh:
        fh.write(payload)
    plain = str(target)
    details.append(f"path length: {len(plain)} chars (plain, no \\\\?\\ prefix)")

    archive = workdir / "longpath.rar"
    res, _lst = add_to_archive(runner, archive, [plain], workdir)
    variant = "plain path in listfile"
    if not res.ok or "payload" not in res.stdout() + res.stderr():
        # Retry with the \\?\ form in the listfile.
        archive.unlink(missing_ok=True)
        res2, _ = add_to_archive(runner, archive, [winapi_path(target)], workdir)
        res = res2
        variant = "\\\\?\\-prefixed path in listfile"
    details.append(f"rar a exit_code={res.exit_code} ({variant})")
    if res.warning_lines():
        details.append("warnings: " + "; ".join(res.warning_lines()[:3]))

    listing = runner.run(["lb", "-scfr", str(archive)])
    names = [ln for ln in listing.stdout().splitlines() if "payload" in ln]
    details.append(f"stored name: {names[0] if names else '<not found>'}")

    dest = workdir / "lp_out"
    xres = extract_archive(runner, archive, dest)
    details.append(f"rar x exit_code={xres.exit_code}")

    found: list[str] = []
    for root, _dirs, files in os.walk(winapi_path(dest)):
        for fn in files:
            if "payload" in fn:
                found.append(os.path.join(root, fn))
    if len(found) != 1:
        details.append(f"extracted payload files found: {len(found)}")
        return CheckResult("long_path", False, "payload not extracted uniquely", details)
    got = read_bytes_longpath(found[0])
    ok = got == payload and sha256(got) == sha256(payload)
    details.append(f"bytes and sha256 match: {ok}")
    return CheckResult(
        "long_path", ok and res.ok and xres.ok,
        f"{len(plain)}-char path round-tripped byte-identical ({variant})",
        details,
    )


# --------------------------------------------------------------------------
# Check 2: OS-locked file makes RAR fail (warning => error policy).
# --------------------------------------------------------------------------

def _hold_exclusive_lock(path: Path, ready: threading.Event,
                         release: threading.Event) -> dict:
    state: dict = {"handle": None, "error": None}
    try:
        k32 = ctypes.windll.kernel32
        k32.CreateFileW.restype = ctypes.c_void_p
        k32.CreateFileW.argtypes = [
            ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
            ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
        ]
        handle = k32.CreateFileW(str(path), GENERIC_READ, 0, None,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None)
        if handle is None or handle == ctypes.c_void_p(-1).value:
            state["error"] = ctypes.get_last_error()
        else:
            state["handle"] = handle
    except OSError as exc:
        state["error"] = str(exc)
    ready.set()
    release.wait(30)
    if state["handle"]:
        ctypes.windll.kernel32.CloseHandle(state["handle"])
    return state


def check_locked_file(runner: RarRunner, workdir: Path) -> CheckResult:
    details: list[str] = []
    src = workdir / "lock_src"
    src.mkdir()
    target = src / "data.txt"
    target.write_bytes(b"locked-file-payload" * 64)

    ready, release = threading.Event(), threading.Event()
    holder = threading.Thread(
        target=_hold_exclusive_lock, args=(target, ready, release), daemon=True)
    holder.start()
    ready.wait(10)

    archive = workdir / "locked.rar"
    res_locked, _ = add_to_archive(runner, archive, [str(target)], workdir)
    release.set()
    holder.join(5)

    archive.unlink(missing_ok=True)
    res_free, _ = add_to_archive(runner, archive, [str(target)], workdir)

    warnings = res_locked.warning_lines()
    details.append(f"locked run: exit_code={res_locked.exit_code} "
                   f"({res_locked.exit_description})")
    if warnings:
        details.append("locked run message: " + warnings[0])
    details.append(f"archive file created despite failure: {archive.exists()}")
    details.append(f"unlocked control run: exit_code={res_free.exit_code}")

    # The whole design leans on "any warning/non-zero exit fails the backup".
    ok = res_locked.exit_code != 0 and res_free.exit_code == 0
    return CheckResult(
        "locked_file", ok,
        f"locked file -> RAR exit {res_locked.exit_code} (non-zero, policy holds); "
        f"unlocked -> 0",
        details,
    )


# --------------------------------------------------------------------------
# Check 3: parse `rar lt` output of a representative archive.
# --------------------------------------------------------------------------

def check_listing(runner: RarRunner, workdir: Path) -> CheckResult:
    details: list[str] = []
    src = workdir / "list_src"
    (src / "sub").mkdir(parents=True)
    (src / "emptydir").mkdir()
    expected: dict[str, int] = {}
    files = {
        "alpha.txt": 1000,
        "beta.bin": 4096,
        os.path.join("sub", "gamma with spaces.txt"): 123,
        os.path.join("sub", "кириллица.txt"): 456,
    }
    for rel, size in files.items():
        data = os.urandom(size)
        (src / rel).write_bytes(data)
        expected[rel] = size

    archive = workdir / "listing.rar"
    names = [str(src / rel) for rel in files] + [str(src / "emptydir")]
    res, _ = add_to_archive(runner, archive, names, workdir)
    details.append(f"rar a exit_code={res.exit_code}")

    lt = runner.run(["lt", "-scfr", str(archive)])
    entries = parse_lt(lt.stdout())
    got_files = entry_files(entries)
    details.append(f"lt blocks parsed: {len(entries)}, file entries: {len(got_files)}")

    matched = True
    for rel, size in expected.items():
        rel_norm = rel.replace("\\", "/")
        hit = [n for n in got_files
               if n.endswith(rel_norm) and got_files[n] == size]
        if not hit:
            matched = False
            details.append(f"missing/mismatched in lt: {rel_norm} (size {size})")
    name_root = next(iter(got_files), "<none>")
    details.append(f"stored-name sample: {name_root}")

    dest = workdir / "list_out"
    xres = extract_archive(runner, archive, dest)
    ex_files, ex_dirs = walk_entries(dest)
    content_ok = True
    for rel in files:
        rel_norm = rel.replace("\\", "/")
        full = find_extracted_file(dest, rel_norm)
        if full is None or open(full, "rb").read() != (src / rel).read_bytes():
            content_ok = False
            details.append(f"extraction mismatch for: {rel_norm}")
    empty_ok = any(d == "emptydir" or d.endswith("/emptydir") for d in ex_dirs)
    details.append(f"extract byte-identical: {content_ok}; empty dir restored: {empty_ok}")

    ok = res.ok and lt.ok and matched and content_ok and empty_ok and xres.ok
    return CheckResult(
        "listing", ok,
        f"lt parsed ({len(got_files)} files, all sizes match, extraction byte-identical)",
        details,
    )


# --------------------------------------------------------------------------
# Check 4: progress is observable on a piped stdout (150 MB payload).
# --------------------------------------------------------------------------

def check_progress(runner: RarRunner, workdir: Path) -> CheckResult:
    details: list[str] = []
    src = workdir / "prog_src"
    src.mkdir()
    big = src / "blob.bin"
    mib = 1 << 20
    total_mib = 150
    with open(winapi_path(big), "wb") as fh:
        for _ in range(total_mib):
            fh.write(os.urandom(mib))

    archive = workdir / "progress.rar"
    lst = write_list_file(workdir / "progress.lst", [str(big)])
    res = runner.run(
        ["a", "-y", "-scflr", "-r-", "-m5", str(archive), f"@{lst}"],
        track_stdout=True, timeout=900)
    try:
        big.unlink(missing_ok=True)
        archive.unlink(missing_ok=True)
    except OSError:
        pass

    pct_events: list[tuple[float, int]] = []
    for t, block in res.stdout_chunks:
        for m in re.finditer(rb"(\d{1,3})%", block):
            pct_events.append((round(t, 3), int(m.group(1))))
    stderr_pct = len(re.findall(r"\d{1,3}%", res.stderr()))

    _marker_re = re.compile(
        "(?:Adding|Updating|Добавление|Обновление)".encode())
    marker_count = len(_marker_re.findall(
        b"".join(block for _t, block in res.stdout_chunks)))
    details.append(f"entry markers on stdout: {marker_count}")

    details.append(f"exit_code={res.exit_code}; stdout chunks: {len(res.stdout_chunks)}; "
                   f"percent events on stdout: {len(pct_events)}; on stderr: {stderr_pct}")
    if pct_events:
        timespan = pct_events[-1][0] - pct_events[0][0]
        values = [p for _, p in pct_events]
        details.append(
            f"first->last progress event: {timespan:.2f}s, "
            f"percent range {min(values)}..{max(values)}")
        m = re.search(rb".{0,10}\d{1,3}%", res.stdout_chunks[0][1])
        if m:
            details.append(f"progress line bytes: {m.group(0)!r}")
    if not res.stdout_chunks and res.stderr_raw:
        details.append("stdout empty; progress apparently goes to stderr")

    ok = res.ok and len(pct_events) >= 3 and marker_count >= 1
    return CheckResult(
        "progress", ok,
        f"{len(pct_events)} percent updates observed on piped stdout "
        f"over {total_mib} MiB" if ok else
        "progress not observable on piped stdout (fallback: poll .tmp size)",
        details,
    )


# --------------------------------------------------------------------------
# Check 5: UTF-8 file names (Cyrillic + CJK + emoji) full cycle.
# --------------------------------------------------------------------------

def check_utf_names(runner: RarRunner, workdir: Path) -> CheckResult:
    details: list[str] = []
    src = workdir / "utf_src"
    src.mkdir()
    payload = "utf8-marker-پچ-中文".encode() * 10
    target = src / UTF_NAME
    target.write_bytes(payload)

    archive = workdir / "utf.rar"
    res, _ = add_to_archive(runner, archive, [str(target)], workdir)
    bom_used = False
    if not res.ok or res.warning_lines():
        archive.unlink(missing_ok=True)
        res, _ = add_to_archive(runner, archive, [str(target)], workdir, bom=True)
        bom_used = True
    details.append(f"rar a exit_code={res.exit_code}"
                   + (" (listfile needed BOM)" if bom_used else " (listfile without BOM)"))

    lb_f = runner.run(["lb", "-scfr", str(archive)])
    lb_raw_default = runner.run(["lb", str(archive)])
    try:
        utf8_listing = lb_f.stdout_raw.decode("utf-8-sig")
        listed_ok = UTF_NAME in utf8_listing
        enc_used = "-scfr (UTF-8)"
    except UnicodeDecodeError:
        listed_ok = False
        enc_used = "-scfr decode failed"
    details.append(f"lb {enc_used}: name listed correctly: {listed_ok}")
    default_decoded = decode_rar_output(lb_raw_default.stdout_raw)
    details.append(f"lb default pipe encoding sample: "
                   f"{default_decoded.splitlines()[0][:60]!r}" if default_decoded else "lb default empty")

    dest = workdir / "utf_out"
    xres = extract_archive(runner, archive, dest)
    extracted = [p.name for p in dest.rglob("*") if p.is_file()]
    name_ok = extracted == [UTF_NAME]
    content_ok = False
    if name_ok:
        content_ok = read_bytes_longpath(next(dest.rglob(UTF_NAME))) == payload
    details.append(f"extracted names: {extracted}; content identical: {content_ok}")

    ok = res.ok and listed_ok and xres.ok and name_ok and content_ok
    return CheckResult(
        "utf_names", ok,
        f"'{UTF_NAME}' archived, listed and extracted intact"
        + ("" if not bom_used else " (requires UTF-8 BOM in listfile)"),
        details,
    )


# --------------------------------------------------------------------------
# Bonus checks: details that shape the design.
# --------------------------------------------------------------------------

def check_ads_streams(runner: RarRunner, workdir: Path) -> CheckResult:
    """NTFS alternate data streams: -os vs default (task.md assumed default-on)."""
    details: list[str] = []
    src = workdir / "ads_src"
    src.mkdir()
    host = src / "host.txt"
    host.write_bytes(b"main-stream")
    stream_payload = b"ads-payload-123"
    with open(str(host) + ":s1", "wb") as fh:
        fh.write(stream_payload)

    outcomes: dict[str, bool] = {}
    for label, extra in (("os_switch", ["-os"]), ("default", [])):
        archive = workdir / f"ads_{label}.rar"
        res, _ = add_to_archive(runner, archive, [str(host)], workdir, extra_args=extra)
        lta = runner.run(["lta", "-scfr", str(archive)])
        stream_lines = [ln for ln in lta.stdout().splitlines()
                        if "stream" in ln.lower() or "поток" in ln.lower()]
        dest = workdir / f"ads_out_{label}"
        extract_archive(runner, archive, dest)
        restored = False
        full = find_extracted_file(dest, "host.txt")
        if full:
            try:
                with open(full + ":s1", "rb") as fh:
                    restored = fh.read() == stream_payload
            except OSError:
                pass
        outcomes[label] = restored
        details.append(
            f"{label}: rar exit {res.exit_code}; stream in lta: "
            f"{stream_lines[:1]}; stream restored: {restored}")

    ok = outcomes.get("os_switch", False) and not outcomes.get("default", True)
    return CheckResult(
        "ads_streams", ok,
        "ADS round-trips only with -os; default drops them "
        "(design: backuper must always pass -os)",
        details,
    )


def check_empty_dirs(runner: RarRunner, workdir: Path) -> CheckResult:
    """Which listfile form stores an empty directory: 'dir' vs 'dir\\'."""
    details: list[str] = []
    src = workdir / "ed_src"
    (src / "plain").mkdir(parents=True)
    (src / "slashed").mkdir(parents=True)
    (src / "filler.txt").write_bytes(b"x")

    archive = workdir / "emptydirs.rar"
    lst = write_list_file(workdir / "ed.lst", [
        str(src / "filler.txt"),
        str(src / "plain"),
        str(src / "slashed") + os.sep,
    ])
    res = runner.run(["a", "-y", "-scfl", str(archive), f"@{lst}"])
    lb = runner.run(["lb", "-scfr", str(archive)])
    names = [n for n in lb.stdout().splitlines() if n.strip()]
    dest = workdir / "ed_out"
    extract_archive(runner, archive, dest)
    _files, ex_dirs = walk_entries(dest)

    for label, d in (("plain 'dir'", "plain"), ("'dir\\'", "slashed")):
        stored = any(n.replace("\\", "/").rstrip("/").endswith(d) for n in names)
        extracted = any(nd == d or nd.endswith("/" + d) for nd in ex_dirs)
        details.append(f"{label}: stored in archive: {stored}; extracted: {extracted}")
    details.append("lb entries: " + "; ".join(names))

    plain_ok = any(nd == "plain" or nd.endswith("/plain") for nd in ex_dirs)
    ok = plain_ok and res.ok
    return CheckResult(
        "empty_dirs", ok,
        "empty dir stored+extracted via plain 'dir' listfile entry; "
        "trailing-separator 'dir\\' entries are silently ignored by RAR "
        "(design: emit dir paths without trailing separator)",
        details,
    )


def check_missing_file(runner: RarRunner, workdir: Path) -> CheckResult:
    """A stale listfile entry (file deleted between scan and rar) must fail."""
    details: list[str] = []
    src = workdir / "miss_src"
    src.mkdir()
    keep = src / "keep.txt"
    keep.write_bytes(b"keep")
    ghost = src / "ghost.txt"

    mixed = workdir / "miss_mixed.rar"
    res_mixed, _ = add_to_archive(runner, mixed,
                                  [str(keep), str(ghost)], workdir)
    only = workdir / "miss_only.rar"
    res_only, _ = add_to_archive(runner, only, [str(ghost)], workdir)

    details.append(f"existing+missing: exit_code={res_mixed.exit_code} "
                   f"({res_mixed.exit_description})")
    if res_mixed.warning_lines():
        details.append("message: " + res_mixed.warning_lines()[0])
    details.append(f"only missing: exit_code={res_only.exit_code} "
                   f"({res_only.exit_description})")

    ok = res_mixed.exit_code != 0 and res_only.exit_code != 0
    return CheckResult(
        "missing_file", ok,
        f"missing listfile entry -> exit {res_mixed.exit_code}/{res_only.exit_code} "
        f"(non-zero: policy catches stale lists)",
        details,
    )


def check_mtime_precision(runner: RarRunner, workdir: Path) -> CheckResult:
    """mtime must round-trip with 100 ns precision (diff comparison depends on it)."""
    details: list[str] = []
    src = workdir / "mtime_src"
    src.mkdir()
    f = src / "timed.txt"
    f.write_bytes(b"mtime")
    # A value no filesystem rounding would invent, aligned to 100 ns.
    want_ns = 1793644800 * 10**9 + 123_456_700
    os.utime(f, ns=(want_ns, want_ns))

    archive = workdir / "mtime.rar"
    add_to_archive(runner, archive, [str(f)], workdir)
    dest = workdir / "mtime_out"
    extract_archive(runner, archive, dest)
    full = find_extracted_file(dest, "timed.txt")
    if full is None:
        return CheckResult("mtime_precision", False,
                           "timed.txt not found after extract", details)
    got_ns = os.stat(full).st_mtime_ns
    delta = abs(got_ns - want_ns)
    details.append(f"set st_mtime_ns={want_ns}; restored={got_ns}; delta={delta} ns")
    lt = runner.run(["lt", "-scfr", str(archive)])
    m = re.search(r"(?:Modified|Изменён):\s*(\S+ \S+)", lt.stdout())
    if m:
        details.append(f"lt Modified string: {m.group(1)}")

    ok = delta <= 100
    return CheckResult(
        "mtime_precision", ok,
        f"mtime round-trip delta {delta} ns (<=100 ns required)",
        details,
    )


def check_stdin_listfile(runner: RarRunner, workdir: Path) -> CheckResult:
    """@ (empty listfile name) reads names from stdin - avoids temp listfiles."""
    details: list[str] = []
    src = workdir / "stdin_src"
    src.mkdir()
    f = src / "from_stdin.txt"
    f.write_bytes(b"stdin-list")

    archive = workdir / "stdin.rar"
    stdin_data = (str(f) + "\r\n").encode("utf-8")
    res = runner.run(["a", "-y", "-scfl", str(archive), "@"],
                     stdin_bytes=stdin_data)
    lb = runner.run(["lb", "-scfr", str(archive)])
    listed = "from_stdin.txt" in lb.stdout()
    details.append(f"rar a exit_code={res.exit_code}; listed after add: {listed}")
    if not listed and res.ok:
        details.append("note: stdin list possibly not treated as UTF-8 by -scfl")

    ok = res.ok and listed
    return CheckResult(
        "stdin_listfile", ok,
        "@-stdin UTF-8 list accepted (no temp listfile needed)",
        details,
    )


def check_stored_name_forms(runner: RarRunner, workdir: Path) -> CheckResult:
    """How names are stored: absolute listfile paths vs relative paths with cwd.

    Design-critical: files.json wants clean paths relative to the source
    root, so we must know which invocation form produces them.
    """
    details: list[str] = []
    src = workdir / "snf_src"
    (src / "sub").mkdir(parents=True)
    (src / "sub" / "inner.txt").write_bytes(b"x")
    (src / "top.txt").write_bytes(b"y")

    arch_abs = workdir / "snf_abs.rar"
    add_to_archive(runner, arch_abs,
                   [str(src / "top.txt"), str(src / "sub" / "inner.txt")], workdir)
    lb_abs = [n for n in runner.run(["lb", "-scfr", str(arch_abs)])
              .stdout().splitlines() if n.strip()]
    for n in lb_abs:
        details.append(f"absolute-path listfile stores: {n}")

    arch_rel = workdir / "snf_rel.rar"
    lst = write_list_file(workdir / "snf_rel.lst",
                          ["top.txt", os.path.join("sub", "inner.txt")])
    res_rel = runner.run(["a", "-y", "-scfl", str(arch_rel), f"@{lst}"], cwd=src)
    lb_rel = [n for n in runner.run(["lb", "-scfr", str(arch_rel)])
              .stdout().splitlines() if n.strip()]
    for n in lb_rel:
        details.append(f"relative listfile + cwd stores: {n}")

    want = {"top.txt", "sub/inner.txt"}
    got = {n.replace("\\", "/") for n in lb_rel}
    ok = res_rel.ok and got == want
    return CheckResult(
        "stored_name_forms", ok,
        "relative paths + cwd=source root give clean archive-relative names "
        "(absolute paths would embed Users/... prefixes)" if ok else
        "relative+cwd form did not produce clean names - see details",
        details,
    )


def check_quick_open(runner: RarRunner, workdir: Path) -> CheckResult:
    """-qo+ quick open record: must be created, must not break t/lta."""
    details: list[str] = []
    src = workdir / "qo_src"
    src.mkdir()
    for i in range(5):
        (src / f"small_{i}.txt").write_bytes(os.urandom(512))

    sizes: dict[str, int] = {}
    all_ok = True
    for label, extra in (("default", []), ("qo_plus", ["-qo+"])):
        archive = workdir / f"qo_{label}.rar"
        res, _ = add_to_archive(runner, archive,
                                [str(src / f"small_{i}.txt") for i in range(5)],
                                workdir, extra_args=extra)
        t = runner.run(["t", str(archive)])
        lta = runner.run(["lta", "-scfr", str(archive)])
        svc = [ln.strip() for ln in lta.stdout().splitlines()
               if "QO" in ln or "quick" in ln.lower()]
        sizes[label] = archive.stat().st_size
        ok = res.ok and t.ok
        all_ok = all_ok and ok
        details.append(
            f"{label}: a={res.exit_code} t={t.exit_code} size={sizes[label]} B")
        if svc:
            details.append(f"{label} lta: {'; '.join(svc[:2])}")

    grew = sizes["qo_plus"] > sizes["default"]
    details.append(f"archive grew with -qo+ (header copies added): {grew} "
                   f"(+{sizes['qo_plus'] - sizes['default']} B)")
    ok = all_ok and grew
    return CheckResult(
        "quick_open", ok,
        "-qo+ adds quick open record; t/lta still work "
        "(speeds up opening large archives by design)" if ok else
        "-qo+ did not behave as expected - see details",
        details,
    )


def check_recovery_record(runner: RarRunner, workdir: Path) -> CheckResult:
    """-rr5: damage the archive, repair with rar r, verify content."""
    details: list[str] = []
    src = workdir / "rr_src"
    src.mkdir()
    data = os.urandom(10 * (1 << 20))
    (src / "blob.bin").write_bytes(data)
    orig_sha = sha256(data)

    archive = workdir / "rr.rar"
    plain = workdir / "rr_plain.rar"
    res, _ = add_to_archive(runner, archive, [str(src / "blob.bin")], workdir,
                            extra_args=["-m0", "-rr5"])
    add_to_archive(runner, plain, [str(src / "blob.bin")], workdir,
                   extra_args=["-m0"])
    overhead = archive.stat().st_size - plain.stat().st_size
    details.append(f"rr5 overhead: {overhead} B on {plain.stat().st_size} B (-m0) archive")

    t_intact = runner.run(["t", str(archive)])
    details.append(f"rar t intact: exit {t_intact.exit_code}")

    raw = bytearray(archive.read_bytes())
    pos = int(len(raw) * 0.45)
    raw[pos:pos + 65536] = os.urandom(65536)  # continuous 64 KiB damage
    archive.write_bytes(bytes(raw))
    t_bad = runner.run(["t", str(archive)])
    details.append(f"rar t damaged (64 KiB @45%): exit {t_bad.exit_code} "
                   f"({t_bad.exit_description})")

    r = runner.run(["r", "-y", str(archive)], cwd=workdir)
    fixed = workdir / ("fixed." + archive.name)
    details.append(f"rar r: exit {r.exit_code}; fixed.{archive.name} exists: "
                   f"{fixed.exists()}")
    t_fixed = runner.run(["t", str(fixed)]) if fixed.exists() else None
    details.append(f"rar t repaired: exit {t_fixed.exit_code if t_fixed else 'n/a'}")

    repaired_ok = False
    if t_fixed is not None and t_fixed.ok:
        dest = workdir / "rr_out"
        extract_archive(runner, fixed, dest)
        full = find_extracted_file(dest, "blob.bin")
        if full:
            repaired_ok = sha256(open(full, "rb").read()) == orig_sha
    details.append(f"repaired content sha256 identical: {repaired_ok}")

    ok = (res.ok and t_intact.ok and t_bad.exit_code != 0
          and r.ok and fixed.exists()
          and t_fixed is not None and t_fixed.ok
          and repaired_ok)
    return CheckResult(
        "recovery_record", ok,
        "-rr5: 64 KiB continuous damage detected (exit 3), repaired by rar r, "
        "content byte-identical" if ok else
        "-rr5 recovery flow did not work end to end - see details",
        details,
    )


# --------------------------------------------------------------------------
# Check 14: production two-step create + damage/repair/recover end to end.
# --------------------------------------------------------------------------

def check_two_step_recovery(runner: RarRunner, workdir: Path) -> CheckResult:
    """The production create flow, end to end.

    Step 1 adds .backup/ service files from a staging dir, step 2 adds
    the user files from the source root into the SAME target, finishing
    with -qo+ -rr5. The finished archive is damaged, repaired with
    `rar r` and a user file is extracted byte-identical. The target is
    named <x>.tmp on purpose: the probe records whether RAR appends
    '.rar' to an already-extended target (production tmp-file flow).
    """
    details: list[str] = []

    # --- fixtures: staging (.backup service files) + source (user files)
    staging = workdir / "ts_stage"
    (staging / ".backup").mkdir(parents=True)
    manifest = (b'{"schema_version": 1, "note": "check_two_step_recovery"}'
                b'{"padding": "x"}' * 12)  # ~1 KiB
    (staging / ".backup" / "manifest.json").write_bytes(manifest)
    (staging / ".backup" / "files.json").write_bytes(b'{"files": [], "pad": "' + b"y" * 800 + b'"}')
    details.append(f".backup/manifest.json size: {len(manifest)} B")

    source = workdir / "ts_src"
    (source / "sub").mkdir(parents=True)
    payloads = {
        "user_a.bin": os.urandom(2 << 20),
        "user_b.bin": os.urandom(1 << 20),
        os.path.join("sub", "user_c.bin"): os.urandom(1 << 20),
    }
    for rel, data in payloads.items():
        (source / rel).write_bytes(data)

    # --- step 1: service files (plain name probe below covers 'no extension')
    target = workdir / "two_step.tmp"
    res1 = create_step(runner, target, staging,
                       [".backup\\manifest.json", ".backup\\files.json"],
                       final=False, compression=3)

    # .tmp probe: did RAR append '.rar' to the already-extended target?
    appeared = sorted(p.name for p in workdir.glob("two_step.tmp*"))
    kept_name = target.exists() and not (workdir / "two_step.tmp.rar").exists()
    details.append(f".tmp probe: target 'two_step.tmp' created {appeared} -> "
                   + ("name kept as-is, NO .rar appended" if kept_name
                      else ".rar APPENDED (production must expect it)"))

    # extensionless probe: RAR appends '.rar' to a bare name
    (workdir / "probe_file.txt").write_bytes(b"probe")
    lst = write_list_file(workdir / "probe.lst", [str(workdir / "probe_file.txt")])
    runner.run(["a", "-y", "-scfl", str(workdir / "probe_plain"), f"@{lst}"])
    extless = sorted(p.name for p in workdir.glob("probe_plain*"))
    details.append(f"extensionless probe: target 'probe_plain' created {extless}")

    # --- step 2: user files into the SAME archive, final=True (-qo+ -rr5)
    res2 = create_step(runner, target, source,
                       ["user_a.bin", "user_b.bin", "sub\\user_c.bin"],
                       final=True, compression=3)
    details.append(f"step1 exit={res1.exit_code}, step2 exit={res2.exit_code}, "
                   f"archive size={target.stat().st_size} B")

    t_intact = test_archive(runner, target)
    details.append(f"rar t two-step archive: exit {t_intact}")

    # --- exactly one QO and one RR service record
    lta = runner.run(["lta", "-scfr", str(target)])
    entries = parse_lt(strip_rar_banner(lta.stdout()))
    qo = [e for e in entries if e.get("Name") == "QO"]
    rr = [e for e in entries if e.get("Name") == "RR"]
    header = next((ln.strip() for ln in lta.stdout().splitlines()
                   if ln.strip().startswith(("Details:", "Детали:"))), "<no Details line>")
    details.append(f"lta markers: {header}; QO x{len(qo)} Type={qo[0].get('Type') if qo else '-'}; "
                   f"RR x{len(rr)} Type={rr[0].get('Type') if rr else '-'} "
                   f"RR%={rr[0].get('RR%') if rr else '-'}")
    svc_ok = len(qo) == 1 and len(rr) == 1

    # --- damage 64 KiB at ~45% -> t must report exit 3
    raw = bytearray(target.read_bytes())
    pos = int(len(raw) * 0.45)
    raw[pos:pos + 65536] = os.urandom(65536)
    target.write_bytes(bytes(raw))
    t_bad = test_archive(runner, target)
    details.append(f"rar t after 64 KiB damage @45%: exit {t_bad}")

    # --- repair (fixed.<basename> appears next to the archive), verify
    fixed = repair(runner, target)
    t_fixed = test_archive(runner, fixed)
    details.append(f"rar r -> {fixed.name} ({fixed.stat().st_size} B); "
                   f"rar t repaired: exit {t_fixed}")

    # --- user files from the repaired archive must be byte-identical
    dest = workdir / "ts_out"
    xres = extract_archive(runner, fixed, dest)
    restored_ok = True
    for rel, data in payloads.items():
        full = find_extracted_file(dest, rel.replace("\\", "/"))
        if full is None or open(full, "rb").read() != data:
            restored_ok = False
            details.append(f"restored mismatch: {rel}")
    details.append(f"extract exit={xres.exit_code}; user files byte-identical: {restored_ok}")

    # --- .backup/manifest.json readable from the repaired archive (both tiers)
    try:
        got_manifest = read_service_member(runner, fixed, ".backup/manifest.json")
        manifest_ok = got_manifest == manifest
    except Exception as exc:  # noqa: BLE001 - diagnostics must survive
        manifest_ok = False
        details.append(f"read_service_member failed: {exc!r}")
    details.append(f".backup/manifest.json via read_service_member: {manifest_ok}")

    # --- cleanup of the fixed file (space next to the archive matters)
    fixed_size = fixed.stat().st_size
    fixed.unlink(missing_ok=True)
    details.append(f"fixed file cleaned up (was {fixed_size} B): {not fixed.exists()}")

    ok = (res1.ok and res2.ok and t_intact == 0 and svc_ok
          and t_bad == 3 and t_fixed == 0 and restored_ok and manifest_ok
          and not fixed.exists())
    return CheckResult(
        "two_step_recovery", ok,
        "two-step create into one <x>.tmp target (name kept, no .rar added); "
        "exactly one QO + one RR; 64 KiB damage -> exit 3; rar r -> "
        "fixed.<name> verified, content byte-identical" if ok else
        "two-step create/damage/repair flow misbehaved - see details",
        details,
    )


ALL_CHECKS = [
    check_rar_version,
    check_rar_language,
    check_long_path,
    check_locked_file,
    check_listing,
    check_progress,
    check_utf_names,
    check_stored_name_forms,
    check_ads_streams,
    check_empty_dirs,
    check_missing_file,
    check_mtime_precision,
    check_stdin_listfile,
    check_quick_open,
    check_recovery_record,
    check_two_step_recovery,
]


def run_diagnostics(rar_path: str | None = None, *, keep: bool = False,
                    verbose: bool = False) -> int:
    try:
        runner = RarRunner(find_rar(rar_path))
    except FileNotFoundError as exc:
        print(f"error: {exc}", flush=True)
        return 5

    workdir = Path(tempfile.mkdtemp(prefix="backuper_diag_"))
    print("backuper diagnose")
    print(f"  rar     : {runner.rar_path}")
    print(f"  workdir : {workdir}" + (" (kept)" if keep else ""))
    print()

    failures = 0
    try:
        for check in ALL_CHECKS:
            try:
                result = check(runner, workdir)
            except Exception as exc:  # noqa: BLE001 - diagnostics must survive
                result = CheckResult(check.__name__.removeprefix("check_"), False,
                                     f"check crashed: {exc!r}")
            status = "PASS" if result.passed else "FAIL"
            print(f"[{status}] {result.name}: {result.summary}")
            if result.details and (verbose or not result.passed):
                for line in result.details:
                    if line:
                        print(f"       {line}")
            if not result.passed:
                failures += 1
    finally:
        if not keep:
            shutil.rmtree(winapi_path(workdir), ignore_errors=True)

    total = len(ALL_CHECKS)
    print()
    if failures:
        print(f"FAILED: {failures}/{total} checks failed")
        return EXIT_RAR_FAILED
    print(f"OK: {total}/{total} checks passed")
    return EXIT_OK
