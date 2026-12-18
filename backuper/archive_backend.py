"""Shared archive operations and lazy selection of the format-specific module."""

from __future__ import annotations

import codecs
import os
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Protocol, cast

from backuper.errors import ConfigError

FORMATS = ("rar", "7z")


class ChunkCounter(Protocol):
    """Counts archive entries across chunks of a progress stream."""

    def feed(self, chunk: bytes) -> int: ...


class ArchiveRunner(Protocol):
    """An archiver executable and the format it handles."""

    format: str
    path: Path


class ArchiveResult(Protocol):
    """Captured output and status of one archiver invocation."""

    cmd: list[str]
    exit_code: int
    stdout_raw: bytes
    stderr_raw: bytes
    stdout_chunks: list[tuple[float, bytes]]

    @property
    def ok(self) -> bool: ...

    @property
    def exit_description(self) -> str: ...

    def stdout(self) -> str: ...
    def stderr(self) -> str: ...
    def warning_lines(self) -> list[str]: ...


class Backend(Protocol):
    """Module-level operations for runners of a single format."""

    FORMAT: str
    SUPPORTS_REPAIR: bool
    STAGE_EMPTY_DIRS: bool
    DAMAGE_EXIT: int | None
    TEMP_PATTERNS: tuple[str, ...]
    LIST_LABEL: str
    TEST_LABEL: str

    def is_repair_artifact(self, name: str) -> bool: ...
    def resolve(self, path: str | None) -> tuple[ArchiveRunner, str]: ...

    def create_step(
        self,
        runner: ArchiveRunner,
        target: Path,
        cwd: Path,
        names: list[str],
        *,
        final: bool,
        compression: int,
        progress_callback: Callable[[bytes], None] | None = None,
        bom: bool = False,
        password: bytes | None = None,
    ) -> ArchiveResult: ...

    def list_entries(
        self,
        runner: ArchiveRunner,
        archive: Path,
        *,
        password: bytes | None = None,
        raw_sink: Callable[[ArchiveResult], None] | None = None,
    ) -> list[dict]: ...

    def test_archive(
        self,
        runner: ArchiveRunner,
        archive: Path,
        *,
        progress_callback: Callable[[bytes], None] | None = None,
        password: bytes | None = None,
        raw_sink: Callable[[ArchiveResult], None] | None = None,
    ) -> int: ...

    def read_service_member(self, runner: ArchiveRunner, archive: Path, member: str) -> bytes: ...

    def repair(
        self,
        runner: ArchiveRunner,
        archive: Path,
        *,
        password: bytes | None = None,
        raw_sink: Callable[[ArchiveResult], None] | None = None,
    ) -> Path: ...

    def cleanup_repair_artifacts(self, archive: Path) -> None: ...
    def validate_encryption(self, entries: list[dict], encrypted: bool) -> list[str]: ...
    def entry_counter(self, *, testing: bool) -> ChunkCounter: ...


def format_of(path: Path) -> str:
    """Identify an archive by its case-insensitive extension."""
    fmt = path.suffix[1:].lower()
    if fmt not in FORMATS:
        raise ConfigError(f"unsupported archive extension: {path}")
    return fmt


def backend_for_format(fmt: str) -> Backend:
    if fmt == "rar":
        from backuper import rar_runner

        return cast(Backend, rar_runner)
    if fmt == "7z":
        from backuper import sevenzip_runner

        return cast(Backend, sevenzip_runner)
    raise ConfigError(f"unsupported archive format: {fmt!r}")


def backend_for(runner: ArchiveRunner) -> Backend:
    """Legacy runners without a format attribute use RAR."""
    return backend_for_format(getattr(runner, "format", "rar"))


def resolve(fmt: str, path: str | None = None) -> tuple[ArchiveRunner, str]:
    """Return a runner and version, or raise PreflightError if the probe fails."""
    return backend_for_format(fmt).resolve(path)


def read_service_member(runner: ArchiveRunner, archive: Path, member: str) -> bytes:
    return backend_for(runner).read_service_member(runner, archive, member)


def winapi_path(path: Path | str) -> str:
    r"""Return a \\?\ prefixed path (win32 namespace) so Python can cross MAX_PATH."""
    p = os.path.abspath(str(path))
    if p.startswith("\\\\?\\"):
        return p
    if p.startswith("\\\\"):  # UNC share
        return "\\\\?\\UNC" + p[1:]
    return "\\\\?\\" + p


def write_list_file(path: Path | str, names: list[str], bom: bool = False) -> Path:
    """Write a UTF-8 list file with CRLF line endings and an optional BOM."""
    path = Path(path)
    text = "\r\n".join(names) + "\r\n"
    data = text.encode("utf-8")
    if bom:
        data = codecs.BOM_UTF8 + data
    path.write_bytes(data)
    return path


def redact(args: Iterable[str], password: bytes | None = None) -> list[str]:
    """Return a log-safe copy of the arguments with the password removed."""
    args = [str(a) for a in args]
    if not password:
        return args
    secret = password.decode("utf-8", errors="replace")
    return [a.replace(secret, "<redacted>") if secret else a for a in args]
