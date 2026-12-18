"""Shared diagnostic utilities and the default diagnostic entry point."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path

from backuper.archive_backend import winapi_path

UTF_NAME = "тест-日本語-😀.txt"


@dataclass
class CheckResult:
    name: str
    passed: bool
    summary: str
    details: list[str] = field(default_factory=list)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_bytes_longpath(path: Path | str) -> bytes:
    with open(winapi_path(path), "rb") as fh:
        return fh.read()


def walk_entries(base: Path) -> tuple[dict[str, str], set[str]]:
    """Walk a directory tree (long-path safe).

    Returns ({relative/name/with/slashes: full_winapi_path},
             {relative/dir/name set}) relative to base.
    """
    top = winapi_path(base)
    files: dict[str, str] = {}
    dirs: set[str] = set()
    for root, dir_names, file_names in os.walk(top):
        rel_root = root[len(top):].replace("\\", "/").strip("/")
        for d in dir_names:
            dirs.add(f"{rel_root}/{d}" if rel_root else d)
        for fn in file_names:
            files[f"{rel_root}/{fn}" if rel_root else fn] = os.path.join(root, fn)
    return files, dirs


def find_extracted_file(base: Path, rel_suffix: str) -> str | None:
    rel_suffix = rel_suffix.replace("\\", "/")
    files, _ = walk_entries(base)
    for rel, full in files.items():
        if rel == rel_suffix or rel.endswith("/" + rel_suffix):
            return full
    return None


def run(rar_path: str | None = None, *, keep: bool = False,
        verbose: bool = False) -> int:
    from backuper.rar_runner import run_diagnostics

    return run_diagnostics(rar_path, keep=keep, verbose=verbose)
