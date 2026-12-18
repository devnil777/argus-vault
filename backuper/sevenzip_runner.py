"""7-Zip console backend and its self-contained diagnostic probes."""

from __future__ import annotations

import os
import re
import secrets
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

from backuper.archive_backend import redact, winapi_path, write_list_file
from backuper.diagnose import UTF_NAME, CheckResult, walk_entries
from backuper.errors import PreflightError

FORMAT = "7z"
STAGE_EMPTY_DIRS = True
SUPPORTS_REPAIR = False
DAMAGE_EXIT = None
TEMP_PATTERNS = ("*.7z.tmp", "*.7z.tmp.tmp")
LIST_LABEL = "7z l"
TEST_LABEL = "7z t"
_LEVELS = (0, 1, 3, 5, 7, 9)
_VERSION = re.compile(r"7-Zip(?: \([^)]+\))? (\d+\.\d+)")
_EXIT = {
    -1: "killed by backuper after timeout",
    0: "successful operation",
    1: "warning (one or more files may have been skipped)",
    2: "fatal error",
    7: "command line error",
    8: "not enough memory",
    255: "user stopped the process",
}


@dataclass
class SevenZipResult:
    cmd: list[str]
    exit_code: int
    stdout_raw: bytes = b""
    stderr_raw: bytes = b""
    stdout_chunks: list[tuple[float, bytes]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    @property
    def exit_description(self) -> str:
        return _EXIT.get(self.exit_code, "unknown exit code")

    def stdout(self) -> str:
        return self.stdout_raw.decode("utf-8-sig", errors="replace")

    def stderr(self) -> str:
        return self.stderr_raw.decode("utf-8-sig", errors="replace")

    def warning_lines(self) -> list[str]:
        # stderr includes the failing paths on separate lines.
        lines = [line.strip() for line in self.stderr().splitlines() if line.strip()]
        lines.extend(line.strip() for line in self.stdout().splitlines()
                     if re.match(r"\s*(?:WARNINGS?|ERRORS?|Cannot|Open ERROR)\b", line, re.I))
        return lines


class SevenZipRunner:
    format = FORMAT

    def __init__(self, path: Path | str):
        self.path = Path(path).absolute()
        if not self.path.is_file():
            raise FileNotFoundError(f"7-Zip executable not found: {self.path}")

    def run(
        self, args: list[str], *, cwd: Path | str | None = None,
        stdin_bytes: bytes | None = None, track_stdout: bool = False,
        timeout: float | None = None, stdout_callback: Callable[[bytes], None] | None = None,
    ) -> SevenZipResult:
        """Drain both pipes concurrently. A failed callback must not block the child."""
        cmd = [str(self.path), *args]
        result = SevenZipResult(redact(cmd, stdin_bytes.rstrip(b"\n") if stdin_bytes else None), -1)
        parts: list[bytes] = []
        errors: list[Exception] = []
        start = time.monotonic()
        proc = subprocess.Popen(
            cmd, cwd=cwd, stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

        def stdout() -> None:
            assert isinstance(proc.stdout, BufferedReader)
            with proc.stdout as pipe:
                while block := pipe.read1(65536):
                    parts.append(block)
                    if track_stdout:
                        result.stdout_chunks.append((time.monotonic() - start, block))
                    if stdout_callback is not None and not errors:
                        try:
                            stdout_callback(block)
                        except Exception as exc:
                            errors.append(exc)

        def stderr() -> None:
            assert proc.stderr is not None
            with proc.stderr as pipe:
                result.stderr_raw = pipe.read()

        def stdin() -> None:
            assert proc.stdin is not None and stdin_bytes is not None
            try:
                with proc.stdin as pipe:
                    pipe.write(stdin_bytes)
            except OSError:
                pass  # An unencrypted archive or an early error may close stdin.

        threads = [threading.Thread(target=fn, daemon=True) for fn in (stdout, stderr)]
        if stdin_bytes is not None:
            threads.append(threading.Thread(target=stdin, daemon=True))
        try:
            for thread in threads:
                thread.start()
            result.exit_code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        except BaseException:
            proc.kill()
            proc.wait()
            raise
        finally:
            for thread in threads:
                if thread.ident is not None:
                    thread.join()
        if errors:
            raise errors[0]
        result.stdout_raw = b"".join(parts)
        return result


def find_7z(explicit: str | None = None) -> Path:
    """Prefer a complete local kit; an explicit executable is never substituted."""
    if explicit is not None:
        candidates = [Path(explicit)]
    else:
        roots = [Path(__file__).resolve().parent.parent]
        if getattr(sys, "frozen", False):
            roots.insert(0, Path(sys.executable).resolve().parent)
        elif sys.argv and sys.argv[0]:
            roots.append(Path(sys.argv[0]).resolve().parent)
        candidates = [root / "7z" / "7z.exe" for root in roots]
        for key in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"):
            if base := os.environ.get(key):
                candidates.append(Path(base) / "7-Zip" / "7z.exe")
        if found := shutil.which("7z.exe") or shutil.which("7z"):
            candidates.append(Path(found))

    missing = []
    for candidate in dict.fromkeys(candidates):
        exe = candidate.absolute()  # subprocess cwd will be the probe's source root
        if not exe.is_file():
            missing.append(exe)
        elif exe.name.lower() == "7z.exe" and not exe.with_name("7z.dll").is_file():
            missing.append(exe.with_name("7z.dll"))
        else:
            return exe
    raise FileNotFoundError("7-Zip not found or incomplete; missing: " + ", ".join(map(str, missing)))


def resolve(path: str | None) -> tuple[SevenZipRunner, str]:
    try:
        runner = SevenZipRunner(find_7z(path))
        result = runner.run(["i", "-sccUTF-8"], timeout=30)
    except OSError as exc:
        raise PreflightError(str(exc)) from exc
    version = _VERSION.search(result.stdout())
    if not result.ok or not version:
        raise PreflightError(f"7-Zip version probe failed on {runner.path} (exit {result.exit_code})")
    return runner, version[1]


def is_repair_artifact(name: str) -> bool:
    return False


def cleanup_repair_artifacts(archive: Path) -> None:
    """7-Zip produces no repair artifacts."""


def repair(
    runner: SevenZipRunner, archive: Path, *, password: bytes | None = None,
    raw_sink: Callable[[SevenZipResult], None] | None = None,
) -> Path:
    raise NotImplementedError("7-Zip repair is unsupported")


class _NoEntryCounter:
    """7-Zip reports overall percentages; no entry lines are counted."""

    def feed(self, chunk: bytes) -> int:
        return 0


def entry_counter(*, testing: bool) -> _NoEntryCounter:
    """Create the no-op entry counter for 7-Zip progress streams."""
    return _NoEntryCounter()


def _password_line(password: bytes | None) -> bytes | None:
    if password is None:
        return None
    if not isinstance(password, bytes):
        raise TypeError("password must be bytes")
    if not password or any(c in password for c in (b"\r", b"\n", b"\0")):
        raise ValueError("password must be a single non-empty line")
    return password + b"\n"


def _progress(callback: Callable[[bytes], None] | None) -> Callable[[bytes], None] | None:
    update = getattr(callback, "update_percent", None)
    if update is None:
        return callback
    # 7z rewrites lines with CR. Only the leading percentage is overall
    # progress; file names and the temporary archive move can contain more.
    prefix = b"\r"

    def feed(block: bytes) -> None:
        nonlocal prefix
        data = prefix + block
        for match in re.finditer(rb"[\r\n] {0,2}([0-9]{1,3})%", data):
            percent = int(match[1])
            if percent <= 100:
                update(percent)
        prefix = data[-6:]
        if b"%" in prefix:
            prefix = prefix.rsplit(b"%", 1)[1]

    return feed


def _list_name(name: str) -> str:
    # 7-Zip trims whitespace around listfile lines before removing quotes.
    normalized = name.replace("/", "\\").rstrip("\\")
    return f'"{normalized}"'


def create_step(
    runner: SevenZipRunner, target: Path, cwd: Path, names: list[str], *,
    final: bool, compression: int, progress_callback: Callable[[bytes], None] | None = None,
    bom: bool = False, password: bytes | None = None,
) -> SevenZipResult:
    """Append one exact list. Explicit directories recurse even with -r-;
    only the staging tree may supply directories, and those must be empty.
    """
    payload = _password_line(password)
    target = target.absolute()
    with tempfile.TemporaryDirectory(prefix="backuper_7z_") as folder:
        lst = write_list_file(Path(folder) / "names.lst", [_list_name(n) for n in names], bom=bom)
        args = [
            "a", "-y", "-t7z", "-sae", "-r-", "-spd", "-scsUTF-8", "-sccUTF-8",
            "-ms=off", "-mhe=off", f"-mx={_LEVELS[compression]}", f"-w{target.parent}", "-bsp1",
        ]
        if payload is not None:
            args.append("-p")
        return runner.run(
            [*args, str(target), f"@{lst}"], cwd=cwd, stdin_bytes=payload,
            track_stdout=True, stdout_callback=_progress(progress_callback),
        )


def _capture(result: SevenZipResult, sink: Callable[[SevenZipResult], None] | None) -> None:
    if sink is not None:
        try:
            sink(result)
        except Exception:
            pass  # Logging is best effort even on archiver failure.


def _records(text: str) -> Iterable[dict[str, str]]:
    # Split on real line endings only: Unicode line separators are legal in names.
    for block in text.replace("\r\n", "\n").strip("\n").split("\n\n"):
        if block:
            yield dict(line.split(" = ", 1) for line in block.split("\n") if " = " in line)


def list_entries(
    runner: SevenZipRunner, archive: Path, *, password: bytes | None = None,
    raw_sink: Callable[[SevenZipResult], None] | None = None,
) -> list[dict]:
    """Headers are public. -ba removes the archive's own Path record."""
    result = runner.run(["l", "-t7z", "-sccUTF-8", "-slt", "-ba", str(archive.absolute())], timeout=120)
    _capture(result, raw_sink)
    if not result.ok:
        tail = (result.stderr() or result.stdout()).strip()[-500:]
        raise RuntimeError(f"7z l failed on {archive.name}: exit {result.exit_code} "
                           f"({result.exit_description}): {tail}")
    entries = []
    for fields in _records(result.stdout()):
        if (not fields.get("Path") or not fields.get("Size", "").isdigit()
                or fields.get("Encrypted") not in ("+", "-") or "Attributes" not in fields):
            raise RuntimeError(f"malformed 7z listing on {archive.name}")
        entries.append({
            "Name": fields["Path"],
            "Type": "Directory" if "D" in fields["Attributes"] else "File",
            "Size": fields["Size"],
            "Modified": fields.get("Modified", ""),
            "Encrypted": fields["Encrypted"],
        })
    return entries


def validate_encryption(entries: list[dict], encrypted: bool) -> list[str]:
    errors = []
    for entry in entries:
        name = entry["Name"].replace("\\", "/")
        service = name.split("/", 1)[0].casefold() == ".backup"
        if not service and (entry["Type"] != "File" or int(entry["Size"]) == 0):
            continue
        expected = "+" if encrypted and not service else "-"
        if entry.get("Encrypted") != expected:
            errors.append(f"{name}: expected Encrypted = {expected}, got {entry.get('Encrypted')!r}")
    return errors


def read_service_members(
    runner: SevenZipRunner, archive: Path, members: Iterable[str], *, password: bytes | None = None,
) -> dict[str, bytes]:
    """Pipe each open service member separately; never decode binary stdout."""
    out = {}
    empty_files = None
    for member in dict.fromkeys(members):
        name = member.replace("\\", "/")
        if not name or name.endswith("/"):
            raise RuntimeError(f"invalid service member: {member!r}")
        result = runner.run(["x", "-t7z", "-sccUTF-8", "-so", "-spd", "-y", str(archive.absolute()), name])
        if not result.ok:
            raise RuntimeError(f"7z x failed for {member!r}: exit {result.exit_code} "
                               f"({result.exit_description}): {result.stderr().strip()[-500:]}")
        if not result.stdout_raw:
            # Missing and zero-length members both yield exit 0 and zero bytes.
            if empty_files is None:
                empty_files = {e["Name"].replace("\\", "/") for e in list_entries(runner, archive)
                               if e["Type"] == "File" and e["Size"] == "0"}
            if name not in empty_files:
                raise RuntimeError(f"7z x: missing service member {member!r}")
        out[member] = result.stdout_raw
    return out


def read_service_member(runner: SevenZipRunner, archive: Path, member: str) -> bytes:
    return read_service_members(runner, archive, [member])[member]


def test_archive(
    runner: SevenZipRunner, archive: Path, *, progress_callback: Callable[[bytes], None] | None = None,
    password: bytes | None = None, raw_sink: Callable[[SevenZipResult], None] | None = None,
) -> int:
    # Unlike add, test prompts implicitly; bare -p would select an empty password.
    result = runner.run(
        ["t", "-t7z", "-sccUTF-8", "-bsp1", str(archive.absolute())],
        stdin_bytes=_password_line(password), stdout_callback=_progress(progress_callback),
    )
    _capture(result, raw_sink)
    return result.exit_code


# Self-contained diagnostics. --keep retains all fixtures under one scratch root.
@dataclass
class _Unsupported:
    name: str
    summary: str


class _Probe:
    """One check's source tree, UTF-8 lists, archives and extraction directory."""

    def __init__(self, exe: Path, root: Path):
        self.exe = exe
        self.root = root
        self.src = root / "src"
        self.src.mkdir(parents=True)
        self.dest = root / "out"

    def file(self, name: str, data: bytes) -> Path:
        path = Path(winapi_path(self.src / name))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def command(self, op: str, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [self.exe, op, "-sccUTF-8", "-y", *args], cwd=self.src,
            stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8", timeout=120,
        )
        if check and result.returncode:
            message = result.stderr.strip() or result.stdout.strip()
            raise RuntimeError(f"7z {op} exit {result.returncode}: {message[-500:]}")
        return result

    def add(self, names: list[str], *flags: str, stem: str = "probe",
            check: bool = True) -> subprocess.CompletedProcess[str]:
        lst = write_list_file(self.root / f"{stem}.lst", [_list_name(name) for name in names])
        return self.command("a", "-t7z", "-scsUTF-8", "-r-", *flags,
                            str(self.root / f"{stem}.7z"), f"@{lst}", check=check)

    def listing(self) -> dict[str, dict[str, str]]:
        # -ba suppresses the archive header (which also has its own Path field).
        output = self.command("l", "-slt", "-ba", str(self.root / "probe.7z")).stdout
        entries = {}
        for fields in _records(output):
            name = fields["Path"].replace("\\", "/")
            if name in entries:
                raise ValueError(f"duplicate archive member: {name}")
            entries[name] = fields
        return entries

    def extract(self, *flags: str) -> None:
        self.command("x", *flags, str(self.root / "probe.7z"), f"-o{self.dest}")

    def roundtrip(self, files: dict[str, bytes], dirs: tuple[str, ...] = (),
                  flags: tuple[str, ...] = ()) -> list[str]:
        """Check exact relative member names, types, sizes and extracted bytes."""
        for name, data in files.items():
            self.file(name, data)
        for name in dirs:
            (self.src / name).mkdir(parents=True, exist_ok=True)
        self.add([*files, *dirs], *flags)
        entries = self.listing()
        sizes = {name: None if "D" in entry["Attributes"] else int(entry["Size"])
                 for name, entry in entries.items()}
        expected = {name: len(data) for name, data in files.items()} | dict.fromkeys(dirs)
        if sizes != expected:
            raise ValueError(f"l -slt members: {sizes}; expected {expected}")

        self.extract()
        restored, folders = walk_entries(self.dest)
        expected_dirs = set(dirs)
        for name in expected:
            expected_dirs.update(p.as_posix() for p in Path(name).parents if p != Path("."))
        if restored.keys() != files.keys() or folders != expected_dirs:
            raise ValueError(f"unexpected extraction tree: files={list(restored)}, dirs={folders}")
        for name, data in files.items():
            if Path(restored[name]).read_bytes() != data:
                raise ValueError(f"extracted bytes differ: {name}")
        return [f"l -slt: {sizes}", "extracted tree and bytes match"]


def check_7z_version(p: _Probe) -> CheckResult:
    output = p.command("i").stdout
    match = _VERSION.search(output)
    if not match:
        return CheckResult("7z_version", False, "unrecognized 7-Zip banner", output.splitlines()[:4])
    libs = [line.strip() for line in output.splitlines() if "7z.dll" in line.lower()]
    return CheckResult("7z_version", True, f"7-Zip {match[1]}", libs)


def check_listing(p: _Probe) -> CheckResult:
    details = p.roundtrip({"alpha.txt": b"a" * 1000, "zero.bin": b"",
                           "sub/with = spaces.bin": os.urandom(4096)}, ("empty",))
    return CheckResult("listing", True, "l -slt -ba: exact file sizes and directory types", details)


def check_utf_names(p: _Probe) -> CheckResult:
    details = p.roundtrip({UTF_NAME: "тест-日本語".encode()})
    return CheckResult("utf_names", True, "UTF-8 @listfile without BOM, listing and extraction", details)


def check_stored_name_forms(p: _Probe) -> CheckResult:
    details = p.roundtrip({"same.txt": b"root", " same.txt": b"leading space", "sub/same.txt": b"nested"})
    return CheckResult("stored_name_forms", True, "relative list + source cwd preserves paths", details)


def check_long_path(p: _Probe) -> CheckResult:
    name = "/".join(["длинный_日本語_" * 5] * 6 + [UTF_NAME])
    details = p.roundtrip({name: os.urandom(128 * 1024)})
    return CheckResult("long_path", True, f"{len(name)}-character Unicode member restored intact", details)


def check_empty_dirs(p: _Probe) -> CheckResult:
    # -r- controls name search, not traversal of an explicitly listed directory.
    p.file("filtered/excluded.txt", b"omit")
    p.file("filtered/sub/excluded.bin", b"omit too")
    details = p.roundtrip({"keep.txt": b"keep"}, ("empty", "filtered"), (r"-x!filtered\*",))
    return CheckResult("empty_dirs", True, r"-x!filtered\* keeps the directory but no children", details)


def check_mtime_precision(p: _Probe) -> CheckResult:
    path = p.file("timed.txt", b"time")
    want = 1_793_644_800_123_456_700  # aligned to a 100 ns NTFS tick
    os.utime(path, ns=(want, want))
    p.add(["timed.txt"])
    modified = p.listing()["timed.txt"]["Modified"]
    p.extract()
    got = (p.dest / "timed.txt").stat().st_mtime_ns
    return CheckResult("mtime_precision", got == want, f"NTFS mtime delta {abs(got - want)} ns",
                       [f"expected={want}, restored={got}, l -slt Modified={modified}"])


def check_progress(p: _Probe) -> CheckResult:
    p.file("blob.bin", os.urandom(8 << 20))
    result = p.add(["blob.bin"], "-bsp1", "-mx5", "-mmt=1")
    values = [int(n) for n in re.findall(r"(\d{1,3})%", result.stdout)]
    ok = len(set(values)) >= 2 and any(0 < n < 100 for n in values)
    return CheckResult("progress", ok, f"-bsp1: {len(values)} percent updates on piped stdout",
                       [f"8 MiB: {values}"])


def check_locked_file(p: _Probe) -> CheckResult:
    import _winapi

    path = p.file("locked.txt", b"locked")
    # No sharing. Keep the handle open across the child process, even on timeout.
    handle = _winapi.CreateFile(str(path), _winapi.GENERIC_READ, 0, 0, _winapi.OPEN_EXISTING, 0, 0)
    try:
        locked = p.add([path.name], stem="locked", check=False)
    finally:
        _winapi.CloseHandle(handle)
    free = p.add([path.name], check=False)
    return CheckResult("locked_file", locked.returncode in (1, 2) and free.returncode == 0,
                       f"locked exit {locked.returncode}; unlocked exit {free.returncode}",
                       [locked.stderr.strip(), free.stderr.strip(),
                        f"archive created while locked: {(p.root / 'locked.7z').exists()}"])


def check_missing_file(p: _Probe) -> CheckResult:
    keep = p.file("keep.txt", b"keep")
    ghost = p.file("ghost.txt", b"gone")
    ghost.unlink()
    mixed = p.add([keep.name, ghost.name], stem="mixed", check=False)
    only = p.add([ghost.name], stem="only", check=False)
    ok = all(r.returncode in (1, 2) and ghost.name in r.stderr + r.stdout for r in (mixed, only))
    return CheckResult("missing_file", ok,
                       f"existing + missing exit {mixed.returncode}; only missing exit {only.returncode}",
                       [mixed.stderr.strip(), only.stderr.strip()])


def check_ads_streams(p: _Probe) -> CheckResult | _Unsupported:
    host = p.file("host.txt", b"main")
    try:
        Path(f"{host}:probe").write_bytes(b"stream")
    except OSError as exc:
        return _Unsupported("ads_streams", f"cannot create NTFS stream: {exc}")
    result = p.add([host.name], "-sns", check=False)
    if result.returncode == 2:
        return _Unsupported("ads_streams", "-t7z -sns rejected NTFS alternate streams (exit 2)")
    if result.returncode:
        return CheckResult("ads_streams", False, f"-sns exit {result.returncode}", [result.stderr])
    p.extract("-sns")
    stream = p.dest / "host.txt:probe"
    if not stream.exists():
        return _Unsupported("ads_streams", "NTFS stream not restored with -sns")
    ok = stream.read_bytes() == b"stream" and (p.dest / host.name).read_bytes() == b"main"
    return CheckResult("ads_streams", ok, "main and alternate stream byte comparison")


ALL_CHECKS = [
    check_7z_version, check_listing, check_utf_names, check_stored_name_forms,
    check_long_path, check_empty_dirs, check_mtime_precision, check_progress,
    check_locked_file, check_missing_file, check_ads_streams,
]


def _emit(line: str = "") -> None:
    # Direct callers may redirect output through a legacy Windows code page.
    try:
        print(line, flush=True)
    except UnicodeEncodeError:
        encoding = sys.stdout.encoding or "ascii"
        print(line.encode(encoding, "backslashreplace").decode(encoding), flush=True)


def run(seven_zip_path: str | None = None, *, keep: bool = False, verbose: bool = False) -> int:
    try:
        exe = find_7z(seven_zip_path)
        workdir = Path(tempfile.mkdtemp(prefix="backuper_diag_7z_")).absolute()
    except OSError as exc:
        _emit(f"error: {exc}")
        return 5

    failures = total = unsupported = 0

    def report(result: CheckResult | _Unsupported) -> None:
        nonlocal failures, total, unsupported
        if isinstance(result, _Unsupported):
            unsupported += 1
            _emit(f"[UNSUPPORTED] {result.name}: {result.summary}")
            return
        total += 1
        if not result.passed:
            failures += 1
        status = "PASS" if result.passed else "FAIL"
        _emit(f"[{status}] {result.name}: {result.summary}")
        if verbose or not result.passed:
            for detail in result.details:
                for line in detail.splitlines():
                    if line:
                        _emit(f"       {line}")

    try:
        _emit("backuper diagnose 7-Zip")
        _emit(f"  7z      : {exe}")
        _emit(f"  workdir : {workdir}" + (" (kept)" if keep else "") + "\n")
        for check in ALL_CHECKS:
            name = check.__name__.removeprefix("check_")
            try:
                result = check(_Probe(exe, workdir / name))
            except Exception as exc:
                result = CheckResult(name, False, f"{exc!r}")
            report(result)
        report(_Unsupported("recovery_record", "no RAR recovery record or repair command in 7-Zip"))
        report(_Unsupported("quick_open", "no RAR Quick Open (QO) record in .7z"))

        try:
            results = integrity_checks(exe, workdir)
        except Exception as exc:
            results = [CheckResult("integrity", False, f"probe failed: {type(exc).__name__}")]
        for result in results:
            report(result)
    finally:
        if not keep:
            try:
                shutil.rmtree(winapi_path(workdir))
            except OSError as exc:
                report(CheckResult("cleanup", False, f"cannot remove {workdir}: {exc}"))

    _emit()
    if failures:
        _emit(f"FAILED: {failures}/{total} checks failed; {unsupported} unsupported")
        return 2
    _emit(f"OK: {total}/{total} checks passed; {unsupported} unsupported")
    return 0


_SERVICE = {
    ".backup/manifest.json": b'{"schema_version":1}',
    ".backup/files.json": b'{"files":[]}',
}
_PAYLOAD = "payload.bin"


class _ProbeError(Exception):
    """Only messages safe to display, never subprocess output or stdin."""


def _check(name: str, summary: str, probe: Callable[[], None]) -> CheckResult:
    try:
        probe()
    except _ProbeError as exc:
        return CheckResult(name, False, str(exc))
    except subprocess.TimeoutExpired as exc:
        return CheckResult(name, False, f"7z timed out after {exc.timeout}s")
    except Exception as exc:  # Diagnostics must survive; exception text may contain secrets.
        return CheckResult(name, False, f"probe failed: {type(exc).__name__}")
    return CheckResult(name, True, summary)


def _verify_listing(output: bytes, payload_size: int | None) -> None:
    """Compare all records, including duplicates, without printing raw 7z output."""
    expected = [(name, str(len(data)), "-") for name, data in _SERVICE.items()]
    if payload_size is not None:
        expected.append((_PAYLOAD, str(payload_size), "+"))

    entries = []
    for fields in _records(output.decode("utf-8-sig")):
        name = fields.get("Path", "").replace("\\", "/")
        entries.append((name, fields.get("Size"), fields.get("Encrypted")))
    if sorted(entries, key=lambda e: e[0]) != sorted(expected):
        step = 1 if payload_size is None else 2
        raise _ProbeError(f"step {step}: unexpected paths, sizes or Encrypted flags in l -slt")


def integrity_checks(exe: Path, workdir: Path) -> list[CheckResult]:
    """Leave fixtures under workdir so the caller's --keep policy applies."""
    try:
        root = Path(tempfile.mkdtemp(prefix="7z_integrity_", dir=workdir)).resolve()
        exe = exe.resolve()
        password = secrets.token_hex(32).encode("ascii")
        payload = secrets.token_bytes(64 * 1024)
    except Exception as exc:
        return [CheckResult("7z_integrity", False, f"fixture setup failed: {type(exc).__name__}")]

    archive = root / "probe.7z.tmp"

    def run(
        command: str, *args: str, cwd: Path = root, secret: bytes | None = None, expect_error: bool = False
    ) -> bytes:
        # 26.06 reads one line: bare -p on add, implicit prompt on test/extract.
        result = subprocess.run(
            [exe, command, "-t7z", "-sccUTF-8", *args],
            cwd=cwd,
            input=b"" if secret is None else secret + b"\n",
            capture_output=True,
            timeout=15,
        )
        if expect_error and secret is None:
            # EOF at the password prompt can produce exit 255 before any file error.
            if result.returncode == 0:
                raise _ProbeError(f"7z {command} succeeded without a password on closed stdin")
            return result.stdout
        expected = 2 if expect_error else 0
        if result.returncode != expected:
            raise _ProbeError(f"7z {command}: exit {result.returncode}, expected {expected}")
        if expect_error and _PAYLOAD.encode() not in result.stderr:
            raise _ProbeError(f"7z {command}: exit 2 without a reported error for {_PAYLOAD}")
        return result.stdout

    def verify_step(step: int) -> None:
        if [p for p in root.iterdir() if p.is_file()] != [archive]:
            raise _ProbeError(f"step {step}: expected exactly one archive named {archive.name}")
        listing = run("l", "-slt", "-ba", archive.name)
        _verify_listing(listing, None if step == 1 else len(payload))

    def create() -> None:
        stage = root / "stage"
        (stage / ".backup").mkdir(parents=True)
        for name, data in _SERVICE.items():
            (stage / name).write_bytes(data)
        source = root / "source"
        source.mkdir()
        (source / _PAYLOAD).write_bytes(payload)

        # Store mode keeps the large encrypted block uncompressed for the damage probe.
        run("a", "-sae", "-mx=0", str(archive), *_SERVICE, cwd=stage)
        verify_step(1)
        run("a", "-sae", "-mx=0", "-mhe=off", "-p", str(archive), _PAYLOAD, cwd=source, secret=password)
        verify_step(2)

    def read_service() -> None:
        for name, data in _SERVICE.items():
            if run("x", "-so", archive.name, name) != data:
                raise _ProbeError(f"{name}: password-free extraction returned different bytes")

    def decrypt() -> None:
        run("t", archive.name, secret=password)
        if run("x", "-so", archive.name, _PAYLOAD, secret=password) != payload:
            raise _ProbeError("decrypted payload differs from the original")

    def reject_password() -> None:
        wrong = (b"1" if password.startswith(b"0") else b"0") + password[1:]
        run("t", archive.name, secret=wrong, expect_error=True)
        # Even with exit 2, x -so can emit a full buffer of invalid bytes.
        if run("x", "-so", archive.name, _PAYLOAD, secret=wrong, expect_error=True) == payload:
            raise _ProbeError("wrong password returned the original payload")
        if run("x", "-so", archive.name, _PAYLOAD, expect_error=True) == payload:
            raise _ProbeError("closed stdin without a password returned the original payload")

    def detect_damage() -> None:
        copy = root / "damaged.7z.tmp"
        shutil.copyfile(archive, copy)
        run("t", copy.name, secret=password)
        # The 64 KiB stored payload dwarfs both service data and 7z headers.
        offset = copy.stat().st_size // 2
        with copy.open("r+b") as stream:
            stream.seek(offset)
            byte = stream.read(1)[0]
            stream.seek(offset)
            stream.write(bytes([byte ^ 1]))
        run("t", copy.name, secret=password, expect_error=True)

    created = _check(
        "7z_two_step", "one .7z.tmp; l -slt verified plain .backup then encrypted payload", create
    )
    if not created.passed:
        return [created]
    return [
        created,
        _check("7z_service", "both .backup files read byte-identically without a password", read_service),
        _check("7z_decrypt", "stdin password: t passed, x returned the original payload", decrypt),
        _check(
            "7z_wrong_password",
            "t and x rejected a wrong password (exit 2); x also rejected closed stdin without a password",
            reject_password,
        ),
        _check("7z_corruption", "t on copy: exit 0 intact, exit 2 after one bit flip", detect_damage),
    ]
