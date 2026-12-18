"""Filesystem scan of the source directory -> :class:`Snapshot` + warnings.

Walks the ``\\\\?\\``-prefixed source tree once with ``os.scandir`` recursion
and records every archivable file as a :class:`~backuper.models.FileEntry`.

Long paths
    Every filesystem operation goes through
    :func:`backuper.archive_backend.winapi_path` prefixed paths. Relative ``fn``
    values are computed by string slicing from the prefixed root length
    (``os.path.relpath`` cannot parse ``\\\\?\\`` paths) and use forward
    slashes.

Reparse points
    Symlinks (``IO_REPARSE_TAG_SYMLINK``) and junctions/mount points
    (``IO_REPARSE_TAG_MOUNT_POINT``) are skipped entirely: not recorded,
    not recursed into, one warning each. Any OTHER reparse tag (OneDrive
    cloud placeholders and friends) is treated as a normal file/dir.

Exclusions
    Files whose extension is in ``config.exclude_extensions`` and dirs
    matching ``config.exclude_dirs`` are dropped silently (no warning, no
    recursion, no entry). Bare directory names match that name anywhere in
    the tree; absolute Windows full paths match that directory and its
    descendants. Matching is case-insensitive.
    Exclusions are evaluated BEFORE the reparse-point and readability
    checks: an excluded entry never warns (a junction named like an
    excluded dir is pruned silently) and an unreadable excluded entry is
    dropped silently too.

Sharing probes
    ``scan_source`` itself never probes locks: every readable file is
    recorded with its real size/mtime and ``skipped=False``. A separate
    :func:`probe_snapshot` phase re-opens selected entries exactly the way
    RAR does (``GENERIC_READ``, sharing only ``FILE_SHARE_READ``) and marks
    the ones another process holds open as ``skipped`` -- keeping their
    real size/mtime -- with a ``shared:``/``locked:`` warning. Probing
    after the scan keeps the scan fast and lets the caller report progress
    for this phase separately.

Empty dirs
    Computed bottom-up from the recursion's return value: a directory is
    in ``Snapshot.empty_dirs`` iff its subtree contains ZERO recorded
    files (a dir holding only empty subdirs is itself empty). The top
    source dir itself is never listed anywhere.

Case handling: ``fn`` keys are case-SENSITIVE and never casefolded -- two
names differing only by case are legal on NTFS and stay distinct entries.
Only the exclusion matching is case-insensitive (as configured).
"""

from __future__ import annotations

import ctypes
import ntpath
import os
import stat
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from backuper.archive_backend import winapi_path
from backuper.config import Config, normalize_exclude_dir
from backuper.errors import PreflightError
from backuper.models import FileEntry, Snapshot

# Reparse tags that mean "a link": skip the entry entirely. Any other
# reparse tag (e.g. OneDrive placeholders) is a normal file/dir for us.
IO_REPARSE_TAG_SYMLINK = 0xA000000C
IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_LINK_REPARSE_TAGS = frozenset({IO_REPARSE_TAG_SYMLINK, IO_REPARSE_TAG_MOUNT_POINT})

# CreateFileW constants for the RAR-compatible sharing probe
# (see probe_rar_readable).
_GENERIC_READ = 0x80000000
_FILE_SHARE_READ = 0x00000001  # RAR shares reads only
_OPEN_EXISTING = 3
_FILE_ATTRIBUTE_NORMAL = 0x80
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

# Win32 error codes reported by probe_rar_readable.
_ERROR_SHARING_VIOLATION = 32
_ERROR_LOCK_VIOLATION = 33


def probe_rar_readable(path: str) -> int:
    """Win32 error of a RAR-compatible read-open probe (0 == readable).

    RAR opens files with GENERIC_READ and shares only FILE_SHARE_READ;
    using FILE_SHARE_READ here reproduces its sharing checks exactly
    (a writer that does not share write makes this call fail with
    ERROR_SHARING_VIOLATION even though a read-only share would pass).
    """
    k32 = ctypes.windll.kernel32
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CreateFileW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
    ]
    k32.CloseHandle.restype = ctypes.c_bool
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.SetLastError.argtypes = [ctypes.c_uint32]
    k32.SetLastError(0)
    handle = k32.CreateFileW(
        path,
        _GENERIC_READ,
        _FILE_SHARE_READ,
        None,
        _OPEN_EXISTING,
        _FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if handle is None or handle == _INVALID_HANDLE_VALUE:
        return ctypes.GetLastError()
    k32.CloseHandle(handle)
    return 0


def is_excluded_dir_name(name: str, exclude_dirs: list[str]) -> bool:
    """Case-insensitive single-component directory-name match.

    Absolute Windows paths in ``exclude_dirs`` are not name matches;
    ``name`` is one path component as delivered by ``os.scandir``.
    """
    lowered = name.lower()
    return any(
        not ntpath.isabs(normalized := normalize_exclude_dir(entry))
        and lowered == normalized
        for entry in exclude_dirs
    )


def _path_is_excluded(path: str, exclude_paths: tuple[str, ...]) -> bool:
    """Match an absolute Windows path or a descendant on a component edge."""
    canonical = normalize_exclude_dir(path)
    return any(
        canonical == excluded
        or canonical.startswith(excluded.rstrip("\\") + "\\")
        for excluded in exclude_paths
    )


def leaves(empty_dirs: list[str]) -> list[str]:
    """Dirs from the set that have NO other dir from the set below them.

    ``d`` is not a leaf if any ``e != d`` starts with ``d + "/"``. Sorted.
    This is what goes into RAR listfiles and cross-checks: restoring the
    leaves restores all ancestors implicitly.
    """
    result = [
        d for d in empty_dirs
        if not any(e != d and e.startswith(d + "/") for e in empty_dirs)
    ]
    return sorted(result)


@dataclass
class ScanStats:
    """Mutable counters filled while ``scan_source`` walks the tree.

    ``files`` counts the entries RECORDED in the snapshot (both archivable
    and skipped); ``bytes`` covers archivable ones only. ``dirs`` counts the
    directories actually walked (excluded and reparse-point dirs are not
    walked). ``empty_dirs`` is only known post-walk (= len of the snapshot
    list, mirrored here for one-stop reporting).

    ``files_skipped`` counts the entries recorded as unreadable by the scan
    itself (stat failures); :func:`probe_snapshot` later adds the entries
    it marks skipped and subtracts their bytes from ``bytes``.
    """

    files: int = 0
    bytes: int = 0
    dirs: int = 0
    empty_dirs: int = 0
    files_excluded: int = 0      # dropped by exclude_extensions
    dirs_excluded: int = 0       # pruned by exclude_dirs (subtree not walked)
    links_skipped: int = 0       # junction/symlink entries (files + dirs)
    files_skipped: int = 0       # unreadable at scan time or skipped by a probe


@dataclass
class ProbeResult:
    """Outcome of one :func:`probe_snapshot` pass."""

    checked: int = 0
    skipped: int = 0      # marked skipped by this phase (shared/locked/failed)
    shared: int = 0       # skipped specifically due to win32 errors 32/33
    warnings: list[str] = field(default_factory=list)


def probe_snapshot(snapshot: Snapshot, source: Path, candidates: Iterable[str],
                   *, tolerate_shared: bool,
                   progress: Callable[[], None] | None = None,
                   stats: ScanStats | None = None) -> ProbeResult:
    """Probe ``candidates`` for RAR-compatible sharing; mutate ``snapshot``.

    ``candidates`` are relative forward-slash ``fn`` values (already filtered
    by the caller). Entries missing from the snapshot or already ``skipped``
    are left alone. A sharing/lock violation marks the entry ``skipped`` in
    place (its real size/mtime are kept) and records a ``shared:`` warning;
    other Win32 errors either mark it ``locked:`` (``tolerate_shared=True``,
    the full/old-diff behaviour) or raise :class:`PreflightError`
    (``tolerate_shared=False``, the new diff behaviour).

    ``stats`` (a :class:`ScanStats`) is updated in place: ``files_skipped``
    grows and ``bytes`` shrinks by the skipped entry's size. ``progress`` is
    called once per candidate after the probe attempt. The snapshot is never
    re-sorted or rebuilt.
    """
    result = ProbeResult()
    entries = snapshot.file_map()
    for fn in candidates:
        entry = entries.get(fn)
        if entry is None or entry.skipped:
            if progress is not None:
                progress()
            continue
        result.checked += 1
        path = winapi_path(Path(source).joinpath(*fn.split("/")))
        err = probe_rar_readable(path)
        if err == 0:
            if progress is not None:
                progress()
            continue
        if err in (_ERROR_SHARING_VIOLATION, _ERROR_LOCK_VIOLATION):
            entry.skipped = True
            result.warnings.append(f"shared: {fn}")
            result.skipped += 1
            result.shared += 1
        elif not tolerate_shared:
            raise PreflightError(
                f"cannot inspect {fn} for sharing (win32 error {err})")
        else:
            entry.skipped = True
            result.warnings.append(f"locked: {fn} (win32 error {err})")
            result.skipped += 1
        if stats is not None:
            stats.files_skipped += 1
            stats.bytes = max(0, stats.bytes - entry.sz)
        if progress is not None:
            progress()
    return result


def scan_source(source: Path, config: Config, *,
                stats: ScanStats | None = None,
                progress: Callable[[], None] | None = None,
                ) -> tuple[Snapshot, list[str]]:
    """Walk ``source`` and return ``(snapshot, warnings)``.

    The snapshot's ``files`` are sorted by ``fn`` (case-sensitive) and
    ``empty_dirs`` is sorted; ``fn`` values are relative forward-slash
    paths. ``warnings`` holds English one-liners (may be empty) for every
    skipped reparse point and unreadable entry. Sharing/lock probing is a
    separate phase (:func:`probe_snapshot`): this function records every
    readable file with its real size/mtime and ``skipped=False``. Raises
    ``OSError`` if the source itself cannot be stated.

    ``stats``, when given, is updated in place with the per-category
    counters (a fresh one is created otherwise). ``progress``, when given,
    is called after every visited entry — throttling the repaints is the
    renderer's job (see progress.ScanProgress).
    """
    if stats is None:
        stats = ScanStats()
    root = winapi_path(source)
    os.lstat(root)  # fail fast with the real OSError if the source is gone

    files: list[FileEntry] = []
    empty_dirs: list[str] = []
    warnings: list[str] = []
    exclude_exts = frozenset(config.exclude_extensions)
    exclude_paths = tuple(
        normalized
        for entry in config.exclude_dirs
        if ntpath.isabs(normalized := normalize_exclude_dir(entry))
    )

    # The source root is not visited as a child entry, so prune it explicitly
    # when it is itself excluded or lies below an excluded absolute path.
    if _path_is_excluded(root, exclude_paths):
        stats.dirs_excluded += 1
        stats.empty_dirs = 0
        return Snapshot(files=[], empty_dirs=[]), warnings

    def rel_of(full: str) -> str:
        """Relative forward-slash path by slicing off the prefixed root."""
        return full[len(root):].lstrip("\\").replace("\\", "/")

    def scan_dir(dir_path: str) -> bool:
        """Scan one directory; return True iff its subtree has any file.

        ``dir_path`` is a ``\\\\?\\``-prefixed path under ``root``.
        """
        has_files = False
        try:
            with os.scandir(dir_path) as it:
                # Materialize (and sort) while the handle is open; DirEntry
                # keeps its find data, so attributes stay valid afterwards.
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            warnings.append(f"unreadable: {rel_of(dir_path) or '.'} ({exc})")
            return True  # cannot verify emptiness -> never report as empty

        for entry in entries:
            if progress is not None:
                progress()
            rel = rel_of(entry.path)
            ext = os.path.splitext(entry.name)[1].lower()
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError as exc:
                # Trailing-dot/reserved names and friends: name-based
                # exclusions still apply silently; otherwise record without
                # size/mtime, keeping the entry out of the warning-less void.
                if _path_is_excluded(entry.path, exclude_paths):
                    stats.dirs_excluded += 1
                elif ext in exclude_exts:
                    stats.files_excluded += 1
                elif is_excluded_dir_name(entry.name, config.exclude_dirs):
                    stats.dirs_excluded += 1
                else:
                    files.append(FileEntry(fn=rel, sz=0, mt_ns=0, skipped=True))
                    warnings.append(f"unreadable: {rel} ({exc})")
                    stats.files += 1
                    stats.files_skipped += 1
                    has_files = True
                continue

            is_dir = stat.S_ISDIR(st.st_mode)

            # Exclusions are evaluated FIRST (before the reparse-point check):
            # an excluded entry is dropped silently whatever its readability
            # or link status is -- no warning, no snapshot record.
            if is_dir and (
                    is_excluded_dir_name(entry.name, config.exclude_dirs)
                    or _path_is_excluded(entry.path, exclude_paths)):
                stats.dirs_excluded += 1
                continue  # prune the whole subtree, silently
            if not is_dir and ext in exclude_exts:
                stats.files_excluded += 1
                continue  # silently

            if (st.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                    and st.st_reparse_tag in _LINK_REPARSE_TAGS):
                warnings.append(
                    f"skipped reparse point (junction/symlink): {rel}")
                stats.links_skipped += 1
                continue  # no recursion, no record
            # Other reparse tags: fall through, treated as normal.

            if is_dir:
                stats.dirs += 1
                if scan_dir(entry.path):
                    has_files = True
                else:
                    empty_dirs.append(rel)
                continue

            # A file (or a non-link reparse entry such as a cloud placeholder).
            # Regular files get a plain os.stat after the reparse check so
            # sz/mt_ns come from the real file, not cached find data.
            try:
                fst = os.stat(entry.path)
            except OSError as exc:
                files.append(FileEntry(fn=rel, sz=0, mt_ns=0, skipped=True))
                warnings.append(f"unreadable: {rel} ({exc})")
                stats.files += 1
                stats.files_skipped += 1
                has_files = True
                continue

            files.append(FileEntry(fn=rel, sz=fst.st_size, mt_ns=fst.st_mtime_ns))
            stats.files += 1
            stats.bytes += fst.st_size
            has_files = True

        return has_files

    scan_dir(root)  # the top source dir itself is not recorded anywhere
    files.sort(key=lambda e: e.fn)
    empty_dirs.sort()
    stats.empty_dirs = len(empty_dirs)
    return Snapshot(files=files, empty_dirs=empty_dirs), warnings
