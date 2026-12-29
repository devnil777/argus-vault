"""Orchestration of the four backup commands: full / diff / verify / list.

The runner layer wires everything together:

- preflight (archiver location, job/source directory layout),
- the job lock held for the duration of a run,
- scan -> diff -> manifest/spec construction,
- :func:`backuper.archiver.create_archive` for the actual archive work,
- failure bookkeeping (``<ts>_<type>_failed.log`` / ``<ts>_diff_nothing.log``)
  and one-line success summaries.

Exit-code semantics come from :mod:`backuper.errors`; the runner raises,
:mod:`backuper.cli` translates to exit codes.
"""

from __future__ import annotations

import contextlib
import dataclasses
import datetime
import hashlib
import json
import os
import sys
import time
import traceback
import uuid
from collections.abc import Iterable
from pathlib import Path

import yaml

from backuper import __version__, archiver, chain, crypto, diffing, runlog
from backuper.archive_backend import (
    FORMATS,
    ArchiveRunner,
    backend_for_format,
    format_of,
    read_service_member,
    resolve,
    winapi_path,
)
from backuper.archiver import CreateSpec
from backuper.config import (
    CONFIG_NAME,
    RECIPIENT_PRIVATE_NAME,
    Config,
    config_from_bytes,
    load_config,
    private_key_path,
    resolve_allow_shared_files,
    rewrite_config_with_public_keys,
)
from backuper.errors import (
    ArchiveError,
    BackuperError,
    ConfigError,
    EpochError,
    NoOpResult,
    PreflightError,
    VerificationError,
)
from backuper.lock import JobLock
from backuper.models import (
    ENCRYPTION_DATA,
    Manifest,
    Snapshot,
    ns_to_iso,
)
from backuper.progress import CounterProgress, ScanProgress, fmt_duration
from backuper.scanner import ProbeResult, ScanStats, leaves, probe_snapshot, scan_source
from backuper.verify import print_reports, verify_archive, verify_chain

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _abs_dir(job_dir: Path) -> Path:
    """Normalize a job dir to an absolute path.

    Archive targets are handed to the archiver as literal paths while it
    runs with cwd=staging/source, so a relative job dir would resolve against
    the wrong cwd (exit 9, "cannot find the path").
    """
    return Path(os.path.abspath(job_dir))


def _resolve_runner(rar_path: str | None) -> tuple[ArchiveRunner, str]:
    """Compatibility entry point for RAR jobs."""
    return resolve("rar", rar_path)


def _resolve_archiver(
    fmt: str, rar_path: str | None, seven_zip_path: str | None,
) -> tuple[ArchiveRunner, str]:
    if fmt == "rar":
        return _resolve_runner(rar_path)
    return resolve(fmt, seven_zip_path)


def _preflight_layout(
    job_dir: Path,
    source: Path,
    *,
    create_job_dir: bool,
    need_job_config: bool,
) -> None:
    """Job-directory and source-directory layout checks.

    - ``create_job_dir`` (full runs): create the job dir when missing;
      otherwise it must already exist (diff/verify/list).
    - ``need_job_config`` (full runs): config.yaml must be present.
    - source must exist as a directory, must not nest with the job dir
      (either way, nor be equal) and must not contain a ``.backup`` entry
      at its root.
    """
    job_dir = _abs_dir(job_dir)
    source = Path(source)

    if create_job_dir:
        try:
            job_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise PreflightError(f"cannot create job directory {job_dir}: {exc}") from exc
    elif not job_dir.is_dir():
        raise PreflightError(f"job directory not found: {job_dir}")

    if need_job_config and not (job_dir / CONFIG_NAME).is_file():
        raise ConfigError(f"config file not found: {job_dir / CONFIG_NAME}")

    if not source.is_dir():
        raise PreflightError(f"source directory not found: {source}")

    job_abs = os.path.normcase(os.path.abspath(job_dir))
    src_abs = os.path.normcase(os.path.abspath(source))
    if job_abs == src_abs:
        raise PreflightError(
            f"the job directory and the source directory must differ ({job_dir})")
    if src_abs.startswith(job_abs + os.sep):
        raise PreflightError(
            f"the source directory must not be inside the job directory: {source}")
    if job_abs.startswith(src_abs + os.sep):
        raise PreflightError(
            f"the job directory must not be inside the source directory: {job_dir}")

    if os.path.lexists(winapi_path(source / ".backup")):
        raise ConfigError(
            "refused: source contains a '.backup' directory at its root "
            "(collides with service data)")


def _human_size(num: int) -> str:
    """Binary-unit human size, e.g. ``12.3 MiB``."""
    size = float(num)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024.0 or unit == "TiB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} TiB"  # unreachable


def _local_ts() -> str:
    """Local-time archive name timestamp: ``YYYY-MM-DD_HHMMSS``."""
    return time.strftime("%Y-%m-%d_%H%M%S")


def _bump_ts(ts: str) -> str:
    """Add one second to a ``YYYY-MM-DD_HHMMSS`` name timestamp."""
    dt = datetime.datetime.strptime(ts, "%Y-%m-%d_%H%M%S")
    return (dt + datetime.timedelta(seconds=1)).strftime("%Y-%m-%d_%H%M%S")


def _name_variants(base: str) -> list[str]:
    """Every file name an archive with this base name may have produced."""
    names = [f"{base}.{fmt}{suffix}" for fmt in FORMATS for suffix in ("", ".sha256", ".log")]
    return [*names, f"{base}_failed.log", f"{base}_nothing.log"]


def _free_archive_ts(epoch_dir: Path, archive_type: str) -> str:
    """Bump the timestamp seconds until the archive base name is unused AND
    sorts strictly after the current tip of the epoch.

    Prevents silent overwrites when a run happens within the same second
    as an existing archive, log or sidecar. Also prevents a chain-order
    bug: within one second "..._diff" sorts BEFORE "..._full" ("d" < "f"),
    so a diff created in the same second as its epoch's full (or tip) would
    name-sort before it and corrupt the filename-ordered chain that tip
    selection, list linkage and verify --scope chain all rely on.
    """
    archives = sorted(p.stem for p in chain.epoch_archives(epoch_dir)) \
        if epoch_dir.is_dir() else []
    tip_stem = archives[-1] if archives else ""
    ts = _local_ts()
    for _ in range(600):  # ~10 minutes of collisions is beyond pathological
        if f"{ts}_{archive_type}" > tip_stem and not any(
                (epoch_dir / name).exists()
                for name in _name_variants(f"{ts}_{archive_type}")):
            return ts
        ts = _bump_ts(ts)
    raise EpochError(
        f"could not find a free {archive_type} archive timestamp in "
        f"{epoch_dir} (all seconds taken)")


def _pick_full_epoch(job_dir: Path) -> tuple[str, Path]:
    """Timestamp + epoch dir for a new full run.

    The epoch dir is derived from the local date; an epoch that already
    contains ANY archive (a full or a diff-only chain whose full was
    deleted) refuses a new full (one full run creates the epoch). Name
    collisions bump the timestamp seconds (possibly rolling into the next
    day, which starts a fresh epoch dir).
    """
    ts = _local_ts()
    for _ in range(600):
        epoch_dir = job_dir / ts[:10]
        # Any archive (full or diff, repair leftovers excluded) blocks a new
        # full: an epoch is created by exactly one full run.
        if chain.epoch_archives(epoch_dir):
            raise EpochError(
                f"epoch {ts[:10]} already exists — delete it to start a new full epoch")
        if not any(
                (epoch_dir / name).exists()
                for name in _name_variants(f"{ts}_full")):
            return ts, epoch_dir
        ts = _bump_ts(ts)
    raise EpochError("could not find a free full-archive timestamp (all seconds taken)")


def _sweep_tmp_files(*dirs: Path) -> None:
    """Best-effort deletion of stale leftovers (startup sweep).

    Removes unfinished archives and backend work files. Repair leftovers (``fixed.*`` /
    ``rebuilt.*``) are NOT deleted here: they are excluded from the chain
    via ``chain.epoch_archives`` instead, so a user's ``fixed.*`` artifact
    is never destroyed. ``verify --fix`` cleans its own repair leftovers.
    """
    patterns = [pattern for fmt in FORMATS for pattern in backend_for_format(fmt).TEMP_PATTERNS]
    for d in dirs:
        try:
            if not d.is_dir():
                continue
            for pattern in patterns:
                for p in d.glob(pattern):
                    try:
                        p.unlink()
                    except OSError:
                        pass
        except OSError:
            pass


def _config_summary(cfg: Config) -> list[str]:
    """Human-readable config summary for the failed-run log."""
    return [
        "config summary:",
        f"  source                 : {cfg.source}",
        f"  archiver               : {cfg.archiver}",
        f"  exclude_extensions     : {cfg.exclude_extensions}",
        f"  exclude_dirs           : {cfg.exclude_dirs}",
        f"  lock_check_extensions  : {cfg.lock_check_extensions}",
        f"  allow_shared_files     : {cfg.allow_shared_files}",
        f"  compression            : {cfg.compression}",
    ]


def _write_failed_log(
    job_dir: Path,
    epoch_dir: Path | None,
    ts: str,
    archive_type: str,
    stage: str,
    message: str,
    warnings: list[str],
    cfg: Config,
    exc: BaseException | None,
) -> None:
    """Write ``<ts>_<type>_failed.log`` (epoch dir when it exists, else job dir)."""
    target_dir = epoch_dir if epoch_dir is not None and epoch_dir.is_dir() else job_dir
    # Hardening (stage 1.3): if the archive was already committed, do not
    # write a failed-run log over it (the post-commit boundary swallows the
    # exception instead, but this guards against unexpected escapes).
    committed_archive = target_dir / f"{ts}_{archive_type}.{cfg.archiver}"
    if os.path.lexists(winapi_path(committed_archive)):
        print(f"warning: archive {committed_archive.name} already committed; "
              f"failed-run log suppressed", file=sys.stderr)
        return
    lines = [
        "backuper run failed",
        "===================",
        f"attempted archive : {committed_archive.name}",
        f"started (UTC)     : {ns_to_iso(time.time_ns())}",
        f"stage             : {stage}",
        f"error             : {message}",
        "",
    ]
    lines += _config_summary(cfg)
    lines.append("")
    lines.append("scan warnings:")
    if warnings:
        lines += [f"  {w}" for w in warnings]
    else:
        lines.append("  (none)")
    lines.append("")
    lines.append("traceback:")
    if exc is not None:
        formatted = "".join(traceback.format_exception(exc)).rstrip("\n")
        lines += formatted.splitlines()
    else:
        lines.append("  (not an exception path)")
    lines.append("")

    path = target_dir / f"{ts}_{archive_type}_failed.log"
    try:
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write("\n".join(lines))
        print(f"failed run log written: {path}", file=sys.stderr)
    except OSError as log_exc:
        print(f"warning: could not write failed-run log {path}: {log_exc}", file=sys.stderr)


def _mismatch_warning_for_full(runner: ArchiveRunner, job_dir: Path, cfg: Config) -> str | None:
    """Best-effort job-config-vs-latest-archive mismatch warning for full runs.

    Any epoch-layer problem (no epochs, unreadable tip) silently skips the
    warning -- it must never block a fresh full run.
    """
    try:
        epoch_dir = chain.latest_epoch(job_dir)
        tip = chain.tip_archive(epoch_dir)
        if format_of(tip) != cfg.archiver:
            return f"warning: changing archive format from {format_of(tip)} to {cfg.archiver}"
        embedded = chain.load_embedded_config(runner, tip)
    except EpochError:
        return None
    return chain.config_mismatch_warning(cfg, embedded)


def _print_warnings(warnings: list[str]) -> None:
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)


def _print_config_encryption_status(cfg: Config) -> None:
    """Report the effective run config's content-encryption setting."""
    if cfg.encryption_enabled:
        print("encryption: ON")


def _warn_private_keys_next_to_config(config_path: Path) -> None:
    """Warn when the expected private-key file exists beside a config path.

    This only checks file presence. It does not imply the file is included
    in an archive or protected by archive encryption.
    """
    names = (RECIPIENT_PRIVATE_NAME,)
    present = [name for name in names if (Path(config_path).parent / name).is_file()]
    if present:
        print("warning: private key file(s) present next to config.yaml: "
              + ", ".join(present), file=sys.stderr)


def _print_manifest_encryption_status(reports: list) -> None:
    """Report encryption only for archives with encrypted manifests."""
    for report in reports:
        manifest = report.manifest
        if manifest is not None and manifest.encryption == ENCRYPTION_DATA:
            print(f"encryption: {report.archive.name}: ON")


def _scan_phase(source: Path, cfg: Config) -> tuple[Snapshot, ScanStats, list[str], float]:
    """Scan with live counters; return the snapshot, stats, warnings, elapsed.

    The live lines repaint in place on a tty only. The ``scan:`` summary is
    deliberately NOT printed here: it must come after the probe phase so the
    file count and byte total reflect probe-reported skips.
    """
    print(f"scanning {source} ...", flush=True)
    stats = ScanStats()
    scan_progress = ScanProgress(stats)
    t0 = time.monotonic()
    try:
        snapshot, scan_warnings = scan_source(
            source, cfg, stats=stats, progress=scan_progress.report)
    finally:
        scan_progress.finish()
    elapsed = time.monotonic() - t0
    _print_warnings(scan_warnings)
    return snapshot, stats, scan_warnings, elapsed


def _print_scan_summary(snapshot: Snapshot, stats: ScanStats, elapsed: float) -> None:
    """Print the final ``scan:`` block (call AFTER the probe phase).

    Stat-failure entries are recorded with ``sz=0``/``mt_ns=0`` by the
    scanner; probe-skipped entries keep their real values and are summarized
    by the probe phase, so only the stat failures are listed here.
    """
    skipped = sum(1 for e in snapshot.files if e.skipped)
    stat_skipped = sum(
        1 for e in snapshot.files if e.skipped and e.sz == 0 and e.mt_ns == 0)
    print(f"scan: {len(snapshot.files) - skipped} files, "
          f"{_human_size(stats.bytes)} in {stats.dirs} dirs "
          f"({stats.empty_dirs} empty) in {fmt_duration(elapsed)}",
          flush=True)
    if stats.files_excluded or stats.dirs_excluded or stats.links_skipped:
        parts = []
        if stats.files_excluded:
            parts.append(f"{stats.files_excluded} files by extension")
        if stats.dirs_excluded:
            parts.append(f"{stats.dirs_excluded} dirs by name")
        if stats.links_skipped:
            parts.append(f"{stats.links_skipped} junctions/symlinks")
        print("  excluded: " + ", ".join(parts))
    if stat_skipped:
        print(f"  skipped: {stat_skipped} unreadable files "
              f"(details in warnings above)")


def _probe_phase(snapshot: Snapshot, source: Path, candidates: Iterable[str],
                 *, tolerate_shared: bool,
                 stats: ScanStats | None = None,
                 label: str = "probing") -> tuple[ProbeResult, float]:
    """Probe ``candidates`` for sharing conflicts with live progress.

    Returns the result and the elapsed seconds; the caller prints the
    one-line summary via :func:`_print_probe_summary` AFTER the scan summary,
    so the run log reads ``scan:`` then ``probe:``.
    """
    candidates = list(candidates)
    if not candidates:
        return ProbeResult(), 0.0
    progress = CounterProgress(f"  {label}", total=len(candidates))
    t0 = time.monotonic()
    try:
        result = probe_snapshot(
            snapshot, source, candidates,
            tolerate_shared=tolerate_shared,
            progress=progress.step, stats=stats)
    finally:
        progress.finish()
    return result, time.monotonic() - t0


def _print_probe_summary(result: ProbeResult, elapsed: float) -> None:
    """Permanent probe line (always printed, also when redirected)."""
    if not result.checked:
        return
    print(f"probe: {result.checked} checked, "
          f"{result.skipped} shared/locked (skipped) in {fmt_duration(elapsed)}",
          flush=True)
    _print_warnings(result.warnings)


def _full_probe_candidates(snapshot: Snapshot, exts: frozenset[str]) -> list[str]:
    """Full-run candidates: every readable file with a configured extension."""
    return [
        e.fn for e in snapshot.files
        if not e.skipped and os.path.splitext(e.fn)[1].lower() in exts
    ]


def _diff_probe_candidates(delta: diffing.DiffResult, *, allow_shared: bool,
                           exts: frozenset[str]) -> list[str]:
    """Diff-run candidates.

    With ``allow_shared`` (the feature enabled) every added file is probed so
    a shared one is skipped instead of failing the archive run. Otherwise only
    the configured lock-check extensions are probed, as before.
    """
    if allow_shared:
        return list(delta.added)
    return [
        fn for fn in delta.added
        if os.path.splitext(fn)[1].lower() in exts
    ]


def _print_diff_stats(delta: diffing.DiffResult, snapshot: Snapshot) -> None:
    """One-line summary of what a diff run is about to archive."""
    fmap = snapshot.file_map()
    added_bytes = sum(fmap[fn].sz for fn in delta.added if fn in fmap)
    skipped = sum(1 for e in snapshot.files if e.skipped)
    print(f"diff: +{len(delta.added)} files ({_human_size(added_bytes)}), "
          f"-{len(delta.deleted_files)} deleted files, "
          f"-{len(delta.deleted_dirs)} deleted dirs, "
          f"+{len(delta.added_empty_dirs)} new empty dirs, "
          f"{skipped} skipped", flush=True)


# ---------------------------------------------------------------------------
# init
# ---------------------------------------------------------------------------

_CONFIG_TEMPLATE = """\
# backuper job configuration (created by: backuper init)
#
# Workflow:
#   1. set 'source' below (the directory to back up)
#   2. backuper full <this directory>      -> starts the first epoch
#   3. backuper diff <this directory>      -> incremental run into the newest epoch
#   4. backuper verify <this directory> [--scope chain|last]   /  backuper list <this directory>

# Exactly ONE source directory (absolute path, required before the first full).
source: {source}

# Archive format: 7z or rar. Changing it requires a new full epoch.
archiver: 7z

# File extensions excluded from the backup (case-insensitive, ".tmp" form).
exclude_extensions: [".tmp"]

# Directory names excluded anywhere in the source tree, or absolute Windows
# directory paths to exclude. Quote Windows paths with YAML single quotes so
# backslashes stay literal, e.g. 'C:\\Data\\Cache' or '\\\\server\\share\\cache'.
exclude_dirs: []

# File extensions probed for locks before archiving; locked/shared files are
# recorded as "skipped" and retried by the next diff.
lock_check_extensions: []

# diff only, optional (default: false). true = tolerate files another
# process holds open: skip them instead of failing the diff. Unset = inherit the
# value embedded in the archive config, then false. Overridable per run:
# --allow-shared-files / --no-allow-shared-files.
# allow_shared_files: true

# Compression level, 0 (store) .. 5 (best). Default: 3.
compression: 3
"""


def cmd_init(job_dir: Path, source: str | None, *, generate_keys: bool = False) -> int:
    """Create a job directory with a config.yaml template.

    With ``--generate-keys`` the keygen flow runs right after the template
    is written (the same shared function as ``backuper keygen``), so the
    directory starts fully encryption-enabled.
    """
    job_dir = _abs_dir(job_dir)
    # Validate the source BEFORE anything is written: a failed init must
    # leave no directory and no config behind.
    if source is not None and not Path(source).is_dir():
        raise PreflightError(f"source directory {source} does not exist")
    if job_dir.exists() and not job_dir.is_dir():
        raise PreflightError(f"job directory path is a file: {job_dir}")
    try:
        os.makedirs(job_dir, exist_ok=True)
    except OSError as exc:
        raise PreflightError(f"cannot create job directory {job_dir}: {exc}") from exc

    config_path = job_dir / CONFIG_NAME
    if config_path.exists():
        raise ConfigError(
            f"already initialized: {config_path} exists (not overwritten)")

    # Absolute path: load_config rejects relative sources, so a relative
    # --source would init fine and then brick the first full run.
    source_value = json.dumps(os.path.abspath(source)) if source is not None else '""'
    config_path.write_text(
        _CONFIG_TEMPLATE.format(source=source_value), encoding="utf-8", newline="\n")

    print(f"created {config_path}")
    if generate_keys:
        generate_job_keys(config_path, force=False)
    if source is None:
        print(f"next: edit 'source' in it, then run: backuper full {job_dir}")
    else:
        print(f"next: run: backuper full {job_dir}")
    return 0


# ---------------------------------------------------------------------------
# keygen
# ---------------------------------------------------------------------------

_KEYGEN_WARNING = (
    "WARNING: encrypted archives are only restorable while "
    f"'{RECIPIENT_PRIVATE_NAME}' exists next to config.yaml. Keep a backed-up "
    f"copy of {RECIPIENT_PRIVATE_NAME} in a safe place OUTSIDE this job "
    "directory -- losing it means losing access to every archive encrypted "
    "for this job."
)


def _fingerprint(pem: bytes) -> str:
    """Human-comparable fingerprint of a PUBLIC key PEM (its SHA-256 hex)."""
    digest = hashlib.sha256(pem).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def generate_job_keys(config_path: Path, *, force: bool = False) -> str:
    """The shared keygen flow of ``backuper keygen`` and ``init --generate-keys``.

    Generates the RSA recipient keypair, writes ``recipient_private.pem``
    next to ``config.yaml`` (refusing to overwrite an existing file unless
    ``force``) and rewrites the config adding the public PEM (also refuses
    to REPLACE a different existing public key without ``force``). Legacy
    ``signing_private.pem`` / ``signing_public.pem`` files are never
    touched. Prints the key id + fingerprint to stdout and the
    lose-your-keys warning to stderr.

    NEVER prints or logs private key material. Returns the key id.
    """
    config_path = Path(config_path)
    if not config_path.is_file():
        raise ConfigError(f"config file not found: {config_path}")

    recipient_priv, recipient_pub, recipient_id = crypto.generate_recipient_keypair()

    priv_path = private_key_path(config_path, "recipient")
    if priv_path.exists() and not force:
        raise ConfigError(
            f"refusing to overwrite existing private key file: {priv_path.name} "
            f"(use --force)")

    rewrite_config_with_public_keys(config_path, recipient_pub, force=force)
    try:
        priv_path.write_bytes(recipient_priv)
    except OSError as exc:
        raise PreflightError(f"cannot write private key file {priv_path}: {exc}") from exc

    print(f"recipient key: id {recipient_id}  fingerprint {_fingerprint(recipient_pub)}")
    print(f"private key file written next to {config_path.parent}: {priv_path.name}")
    print(_KEYGEN_WARNING, file=sys.stderr)
    return recipient_id


def cmd_keygen(job_dir: Path, *, force: bool = False) -> int:
    """Generate the recipient keypair for a job dir and install it (config + file)."""
    job_dir = _abs_dir(job_dir)
    generate_job_keys(job_dir / CONFIG_NAME, force=force)
    print(f"next: run: backuper full {job_dir}")
    return 0


# ---------------------------------------------------------------------------
# password
# ---------------------------------------------------------------------------

def _find_job_dir_for_archive(archive_path: Path) -> Path:
    """The job dir holding the config for an archive: config.yaml at the
    archive's directory or any ancestor (archives live in an epoch dir one
    level below the job dir)."""
    probe = Path(os.path.abspath(archive_path)).parent
    while True:
        if (probe / CONFIG_NAME).is_file():
            return probe
        parent = probe.parent
        if parent == probe:
            raise ConfigError(
                f"could not find a config.yaml next to or above {archive_path} "
                f"(pass --keys-dir explicitly)")
        probe = parent


def extract_archive_password(
    archive_path: Path,
    keys_dir: Path | None = None,
    *,
    rar_path: str | None = None,
    seven_zip_path: str | None = None,
    recipient_private_key_path: str | None = None,
) -> bytes:
    """Unwrap the archive password of an encrypted archive.

    Reads the UNENCRYPTED ``.backup/manifest.json`` member, unwraps the DEK
    with the recipient private key and returns the exact password bytes
    handed to the archiver (64 lowercase hex characters).
    Errors raise :class:`BackuperError` subclasses; the password itself is
    never part of any message.

    ``keys_dir`` overrides where config.yaml + the private PEM live;
    default: walk up from the archive's directory until a config.yaml is
    found. When an explicit ``recipient_private_key_path`` is given, no
    config.yaml is required at all: an existing one (discovered or given via
    ``keys_dir``) only supplies the recipient key id used to pick the
    wrapped key, otherwise ``wrapped_keys[0]`` is tried. Private key files
    are only read here, never logged.
    """
    archive_path = Path(archive_path)

    # Manifest first: "archive is not encrypted" must be reported regardless
    # of what the job config / key files look like.
    runner, _ = _resolve_archiver(format_of(archive_path), rar_path, seven_zip_path)
    try:
        raw_manifest = read_service_member(runner, archive_path, ".backup/manifest.json")
    except RuntimeError as exc:
        raise ArchiveError(f"cannot read .backup/manifest.json from {archive_path}: {exc}") from exc
    try:
        manifest = Manifest.from_json(json.loads(raw_manifest.decode("utf-8")))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ConfigError(f"manifest of {archive_path} is invalid: {exc}") from exc
    if manifest.encryption is None:
        raise ConfigError(
            f"{archive_path} is not encrypted (manifest carries no encryption envelope)")

    # Where config.yaml + the private PEM live: explicit dir or walk-up.
    job_dir: Path | None
    if keys_dir is not None:
        job_dir = Path(keys_dir)
        if not (job_dir / CONFIG_NAME).is_file():
            raise ConfigError(f"config file not found: {job_dir / CONFIG_NAME}")
    else:
        try:
            job_dir = _find_job_dir_for_archive(archive_path)
        except ConfigError:
            # An explicit private key makes config.yaml optional.
            if recipient_private_key_path is None:
                raise ConfigError(
                    f"cannot find a config.yaml for {archive_path}; pass "
                    f"--recipient-private-key (and optionally --keys-dir) to "
                    f"decrypt it") from None
            job_dir = None

    recipient_key_id: str | None = None
    if job_dir is not None:
        cfg = load_config(job_dir / CONFIG_NAME)
        recipient_key_id = cfg.recipient_key_id

    wrapped_json = None
    if recipient_key_id is not None:
        for item in manifest.wrapped_keys or []:
            if item.get("recipient_key_id") == recipient_key_id:
                wrapped_json = item
                break
    if wrapped_json is None and manifest.wrapped_keys:
        wrapped_json = manifest.wrapped_keys[0]
    if wrapped_json is None:
        raise ConfigError(f"manifest of {archive_path} has no wrapped keys")
    try:
        wrapped = crypto.WrappedKey.from_json(wrapped_json)
    except crypto.CryptoError as exc:
        raise ConfigError(f"wrapped key of {archive_path} is invalid: {exc}") from exc

    if recipient_private_key_path is not None:
        priv_path = Path(recipient_private_key_path)
    elif job_dir is not None:
        priv_path = private_key_path(job_dir / CONFIG_NAME, "recipient")
    else:  # defensive: the branch above already required an explicit key
        raise ConfigError(
            f"recipient private key is required to decrypt the encrypted archive "
            f"{archive_path} (pass --recipient-private-key)")
    try:
        priv_pem = priv_path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read recipient private key {priv_path}: {exc}") from exc
    try:
        dek = crypto.unwrap_key(priv_pem, wrapped)
        password = crypto.password_for_archive(dek)
    except crypto.CryptoError as exc:
        raise ConfigError(f"cannot decrypt the archive password: {exc}") from exc
    return password


def cmd_password(
    archive: Path,
    *,
    rar_path: str | None = None,
    seven_zip_path: str | None = None,
    keys_dir: str | None = None,
    recipient_private_key_path: str | None = None,
) -> int:
    """Print the archive password (64 lowercase hex chars) to stdout.

    stdout carries EXACTLY the password and one newline; every diagnostic
    goes to stderr (via the CLI error translation).
    """
    archive_path = Path(archive)
    if not archive_path.is_file():
        raise PreflightError(f"archive not found: {archive_path}")
    resolved_keys_dir = Path(keys_dir) if keys_dir is not None else None
    password = extract_archive_password(
        archive_path, resolved_keys_dir, rar_path=rar_path, seven_zip_path=seven_zip_path,
        recipient_private_key_path=recipient_private_key_path)
    print(password.decode("ascii"))  # exactly one line, nothing else
    return 0


# ---------------------------------------------------------------------------
# full
# ---------------------------------------------------------------------------

def cmd_full(job_dir: Path, rar_path: str | None, *, progress: bool = True,
             dry_run: bool = False, seven_zip_path: str | None = None) -> int:
    """Start a new epoch: scan the configured source and store a full archive."""
    job_dir = _abs_dir(job_dir)

    if not dry_run:  # a dry run must not leave a job dir behind
        try:
            job_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise PreflightError(
                f"cannot create job directory {job_dir}: {exc}") from exc
    cfg = load_config(job_dir / CONFIG_NAME)
    runner, version = _resolve_archiver(cfg.archiver, rar_path, seven_zip_path)
    _print_config_encryption_status(cfg)
    _warn_private_keys_next_to_config(job_dir / CONFIG_NAME)
    _preflight_layout(job_dir, cfg.source, create_job_dir=False, need_job_config=True)

    warning = _mismatch_warning_for_full(runner, job_dir, cfg)
    if warning:
        print(warning, file=sys.stderr)

    if dry_run:
        snapshot, stats, _warnings, scan_elapsed = _scan_phase(cfg.source, cfg)
        probe_result, probe_elapsed = _probe_phase(
            snapshot, cfg.source,
            _full_probe_candidates(snapshot, frozenset(cfg.lock_check_extensions)),
            tolerate_shared=True, stats=stats)
        _print_scan_summary(snapshot, stats, scan_elapsed)
        _print_probe_summary(probe_result, probe_elapsed)
        skipped = sum(1 for e in snapshot.files if e.skipped)
        print(f"dry run: would archive {len(snapshot.files) - skipped} files "
              f"into a new full archive; nothing was written")
        return 0

    ts, epoch_dir = _pick_full_epoch(job_dir)

    lock = JobLock(job_dir)
    lock.acquire()  # LockHeldError -> exit 4 (cli)
    try:
        _sweep_tmp_files(job_dir, epoch_dir)
        # re-check under the lock: the pre-lock pick above is advisory only
        ts, epoch_dir = _pick_full_epoch(job_dir)

        stage = "scan"
        warnings: list[str] = []
        try:
            started_utc = ns_to_iso(time.time_ns())
            snapshot, stats, warnings, scan_elapsed = _scan_phase(cfg.source, cfg)

            stage = "probe"
            probe_result, probe_elapsed = _probe_phase(
                snapshot, cfg.source,
                _full_probe_candidates(snapshot, frozenset(cfg.lock_check_extensions)),
                tolerate_shared=True, stats=stats)
            warnings += probe_result.warnings
            _print_scan_summary(snapshot, stats, scan_elapsed)
            _print_probe_summary(probe_result, probe_elapsed)

            stage = "manifest"
            skipped = sum(1 for e in snapshot.files if e.skipped)
            files_to_add = [e.fn for e in snapshot.files if not e.skipped]
            empty_dirs_to_add = leaves(snapshot.empty_dirs)
            manifest = Manifest(
                manifest_id=str(uuid.uuid4()),
                filename=f"{ts}_full.{cfg.archiver}",
                archive_type="full",
                created_utc=started_utc,
                config_name=CONFIG_NAME,
                config_sha256=hashlib.sha256(cfg.raw_bytes).hexdigest(),
                script_version=__version__,
                rar_version=version,
                archive_format=cfg.archiver,
                sources=[str(cfg.source)],
                base_full=None,
                previous_manifest_id=None,
                previous_filename=None,
                excludes={
                    "extensions": list(cfg.exclude_extensions),
                    "dirs": list(cfg.exclude_dirs),
                },
                added_empty_dirs=[],
                counters={
                    "files": len(files_to_add),
                    "empty_dirs": len(empty_dirs_to_add),
                    "skipped": skipped,
                    "shared_files": probe_result.shared,
                    "bytes": sum(e.sz for e in snapshot.files if not e.skipped),
                    "deleted_files": 0,
                    "deleted_dirs": 0,
                    "added_empty_dirs": 0,
                },
            )
            # Per-archive encryption: a fresh random DEK per archive, wrapped
            # to the recipient public key from the operative config; None
            # for an unencrypted job.
            dek: bytes | None = None
            if cfg.encryption_enabled:
                dek = crypto.generate_archive_password()
            spec = CreateSpec(
                epoch_dir=epoch_dir,
                source=cfg.source,
                archive_type="full",
                name_ts=ts,
                manifest=manifest,
                snapshot=snapshot,
                config_bytes=cfg.raw_bytes,
                compression=cfg.compression,
                files_to_add=files_to_add,
                empty_dirs_to_add=empty_dirs_to_add,
                warnings=warnings,
                config=cfg,
                dek=dek,
            )

            stage = "archive creation"
            outcome = archiver.create_archive(runner, spec, progress=progress)
        except KeyboardInterrupt:
            _write_failed_log(job_dir, epoch_dir, ts, "full", stage,
                              "interrupted by user", warnings, cfg, None)
            return 2
        except (ArchiveError, VerificationError) as exc:
            _write_failed_log(job_dir, epoch_dir, ts, "full", stage,
                              str(exc), warnings, cfg, exc)
            raise
        except PreflightError as exc:
            # e.g. a strict probe failure: the file cannot be inspected.
            _write_failed_log(job_dir, epoch_dir, ts, "full", stage,
                              str(exc), warnings, cfg, exc)
            raise
        except OSError as exc:
            err = ArchiveError(f"{stage} failed: {exc}")
            _write_failed_log(job_dir, epoch_dir, ts, "full", stage,
                              str(err), warnings, cfg, exc)
            raise err from exc
    finally:
        lock.release()

    counters = outcome.counters
    print(f"OK {outcome.archive.name} ({_human_size(outcome.archive.stat().st_size)}): "
          f"{counters.get('files', 0)} files, {counters.get('skipped', 0)} skipped, "
          f"{counters.get('empty_dirs', 0)} empty dirs, {fmt_duration(outcome.duration_s)}")
    return 0


# ---------------------------------------------------------------------------
# diff base resolution (shared by dry-run and the real run)
# ---------------------------------------------------------------------------

def _resolve_epoch_keys(
    tip: Path,
    manifest: Manifest,
    operative: Config,
    job_cfg: Config | None,
    job_cfg_path: Path,
) -> None:
    """STRICT epoch/key consistency gate before a diff may be appended.

    Appending a diff re-uses the epoch's embedded config, so the recipient
    key that protects the epoch must be confirmed by the job's own
    ``config.yaml``. Any mismatch stops the diff (EpochError, exit 5) rather
    than producing an archive that cannot be restored consistently.
    """
    arch_id = operative.recipient_key_id
    job_id = job_cfg.recipient_key_id if job_cfg is not None else None

    if manifest.encryption == ENCRYPTION_DATA:
        if job_cfg is None:
            raise EpochError(
                f"epoch tip {tip.name} is encrypted but the job's config.yaml "
                f"({job_cfg_path}) is missing or unreadable; it is required to "
                f"confirm the recipient key before appending a diff "
                f"(restore config.yaml and the original public key)")
        if job_id is None:
            raise EpochError(
                f"epoch tip {tip.name} is encrypted but the job config "
                f"{job_cfg_path} enables no encryption (no recipient public key); "
                f"restore the recipient public key in the job config")
        if arch_id is None:
            raise EpochError(
                f"manifest of {tip.name} claims an encryption envelope but the "
                f"embedded config enables no encryption; the epoch metadata is "
                f"inconsistent, start a new full epoch")
        if job_id != arch_id:
            raise EpochError(
                f"recipient key mismatch: the embedded config of {tip.name} was "
                f"encrypted for key {arch_id} but the job config {job_cfg_path} "
                f"pins key {job_id}; restore the original public key or start a "
                f"new full epoch")
        wrapped_ids = {
            str(item.get("recipient_key_id"))
            for item in (manifest.wrapped_keys or [])
            if isinstance(item, dict) and item.get("recipient_key_id") is not None
        }
        if arch_id not in wrapped_ids:
            raise EpochError(
                f"manifest of {tip.name} carries no wrapped key for recipient "
                f"key {arch_id}; the archive cannot be unlocked with this job "
                f"config")
        return

    if job_cfg is not None and job_id is not None:
        raise EpochError(
            f"epoch tip {tip.name} is unencrypted but the job config "
            f"{job_cfg_path} enables encryption (key {job_id}); restore the "
            f"unencrypted job config or start a new full epoch")


def _prepare_diff_base(job_dir: Path, epoch: str | None, job_cfg: Config | None,
                       rar_path: str | None, seven_zip_path: str | None, *, sweep: bool = False):
    '''Resolve epoch/full/tip/base/operative config for one diff run.

    sweep=True runs the startup sweep inside the caller's lock context
    BEFORE tip selection, so repair leftovers cannot become the tip.

    A missing epoch full archive is NOT an error: the diff chain continues
    from the tip (warned on stderr; restoring the epoch requires the full).
    The returned ``full`` is therefore None in a full-less epoch.
    '''
    job_cfg_path = job_dir / CONFIG_NAME
    epoch_dir = chain.resolve_epoch(job_dir, epoch)
    if sweep:
        _sweep_tmp_files(job_dir, epoch_dir)
    full = chain.epoch_full_or_none(epoch_dir)
    tip = chain.tip_archive(epoch_dir)
    fmt = format_of(tip)
    # An omitted key defaults to rar for full, but does not request a format
    # change when continuing an existing epoch.
    if job_cfg is not None and job_cfg.archiver != fmt and "archiver" in yaml.safe_load(job_cfg.raw_bytes):
        raise EpochError(
            f"archiver mismatch: {job_cfg_path} specifies {job_cfg.archiver} but "
            f"epoch tip {tip.name} uses {fmt}; restore archiver: {fmt} or start a new full epoch")
    runner, version = _resolve_archiver(fmt, rar_path, seven_zip_path)
    base = chain.check_base_archive(runner, tip)
    if full is None:
        print(f"warning: epoch {epoch_dir.name} has no full archive; the diff chain "
              f"continues from {tip.name} (restoring this epoch requires its full "
              f"archive)", file=sys.stderr)
    for note in base.notes:
        print(f"warning: {note}", file=sys.stderr)
    if job_cfg is not None:
        warning = chain.config_mismatch_warning(job_cfg, base.config_bytes)
        if warning:
            print(warning, file=sys.stderr)
    try:
        operative = config_from_bytes(base.config_bytes)
    except ConfigError as exc:
        raise EpochError(f"embedded config of {tip.name} is invalid: {exc}") from exc
    if operative.archiver != fmt:
        operative = dataclasses.replace(operative, archiver=fmt)
    # Strict gate: runs before any scanning/archiving and also under --dry-run.
    _resolve_epoch_keys(tip, base.manifest, operative, job_cfg, job_cfg_path)
    _print_config_encryption_status(operative)
    if not base.manifest.sources:
        raise EpochError(f"manifest of {tip.name} lists no sources")
    source = Path(base.manifest.sources[0])
    _preflight_layout(job_dir, source, create_job_dir=False, need_job_config=False)
    return epoch_dir, full, tip, base, operative, source, runner, version


# ---------------------------------------------------------------------------
# diff
# ---------------------------------------------------------------------------

def cmd_diff(
    job_dir: Path,
    epoch: str | None,
    rar_path: str | None,
    *,
    seven_zip_path: str | None = None,
    progress: bool = True,
    dry_run: bool = False,
    allow_shared_files: bool | None = None,
) -> int:
    """Append a diff archive to the tip of the chosen (or latest) epoch."""
    job_dir = _abs_dir(job_dir)

    if not job_dir.is_dir():
        raise PreflightError(f"job directory not found: {job_dir}")
    job_cfg_path = job_dir / CONFIG_NAME
    _warn_private_keys_next_to_config(job_cfg_path)

    # job config is optional for a diff: the archive's embedded config rules
    job_cfg = load_config(job_cfg_path) if job_cfg_path.is_file() else None

    # Dry run and real run share the same base resolution; only the real run
    # takes the job lock and sweeps before tip selection.
    if dry_run:
        _, _, _, base, operative, source, _, _ = _prepare_diff_base(
            job_dir, epoch, job_cfg, rar_path, seven_zip_path, sweep=False)
        snapshot, stats, _warnings, scan_elapsed = _scan_phase(source, operative)
        delta = diffing.compute_diff(base.snapshot, snapshot)
        allow_shared = resolve_allow_shared_files(
            allow_shared_files, job_cfg, operative)
        probe_result, probe_elapsed = _probe_phase(
            snapshot, source,
            _diff_probe_candidates(
                delta, allow_shared=allow_shared,
                exts=frozenset(operative.lock_check_extensions)),
            tolerate_shared=not allow_shared, stats=stats)
        fmap = snapshot.file_map()
        delta = dataclasses.replace(
            delta, added=[fn for fn in delta.added if not fmap[fn].skipped])
        _print_scan_summary(snapshot, stats, scan_elapsed)
        _print_probe_summary(probe_result, probe_elapsed)
        if delta.is_no_op:
            print("dry run: no changes detected — no diff archive would be created")
        else:
            _print_diff_stats(delta, snapshot)
            print("dry run: no archive created")
        return 0

    lock = JobLock(job_dir)
    lock.acquire()
    try:
        epoch_dir, full, tip, base, operative, source, runner, version = _prepare_diff_base(
            job_dir, epoch, job_cfg, rar_path, seven_zip_path, sweep=True)
        ts = _free_archive_ts(epoch_dir, "diff")

        stage = "scan"
        warnings: list[str] = []
        try:
            started_utc = ns_to_iso(time.time_ns())
            snapshot, stats, warnings, scan_elapsed = _scan_phase(source, operative)

            stage = "diff"
            delta = diffing.compute_diff(base.snapshot, snapshot)
            allow_shared = resolve_allow_shared_files(
                allow_shared_files, job_cfg, operative)
            stage = "probe"
            probe_result, probe_elapsed = _probe_phase(
                snapshot, source,
                _diff_probe_candidates(
                    delta, allow_shared=allow_shared,
                    exts=frozenset(operative.lock_check_extensions)),
                tolerate_shared=not allow_shared, stats=stats)
            warnings += probe_result.warnings
            fmap = snapshot.file_map()
            delta = dataclasses.replace(
                delta, added=[fn for fn in delta.added if not fmap[fn].skipped])
            stage = "diff"
            _print_scan_summary(snapshot, stats, scan_elapsed)
            _print_probe_summary(probe_result, probe_elapsed)
            if delta.is_no_op:
                _write_nothing_log(epoch_dir, ts, version, source, tip, warnings)
                raise NoOpResult(
                    "no changes detected: no new/changed files, no new empty "
                    "dirs, no deletions")
            _print_diff_stats(delta, snapshot)

            stage = "manifest"
            skipped = sum(1 for e in snapshot.files if e.skipped)
            files_to_add = list(delta.added)
            empty_dirs_to_add = leaves(delta.added_empty_dirs)
            manifest = Manifest(
                manifest_id=str(uuid.uuid4()),
                filename=f"{ts}_diff.{operative.archiver}",
                archive_type="diff",
                created_utc=started_utc,
                config_name=CONFIG_NAME,
                config_sha256=hashlib.sha256(base.config_bytes).hexdigest(),
                script_version=__version__,
                rar_version=version,
                archive_format=operative.archiver,
                sources=[str(source)],
                base_full=full.name if full is not None else base.manifest.base_full,
                previous_manifest_id=base.manifest.manifest_id,
                previous_filename=tip.name,
                excludes={
                    "extensions": list(operative.exclude_extensions),
                    "dirs": list(operative.exclude_dirs),
                },
                added_empty_dirs=list(delta.added_empty_dirs),
                counters={
                    "files": len(files_to_add),
                    "empty_dirs": len(empty_dirs_to_add),
                    "skipped": skipped,
                    "shared_files": probe_result.shared,
                    "bytes": sum(fmap[fn].sz for fn in files_to_add),
                    "deleted_files": len(delta.deleted_files),
                    "deleted_dirs": len(delta.deleted_dirs),
                    "added_empty_dirs": len(delta.added_empty_dirs),
                },
            )
            # Same per-archive encryption as full, driven by the OPERATIVE
            # (embedded) config. The strict epoch gate above guarantees the
            # job config confirms the same recipient key.
            dek: bytes | None = None
            if operative.encryption_enabled:
                dek = crypto.generate_archive_password()
            spec = CreateSpec(
                epoch_dir=epoch_dir,
                source=source,
                archive_type="diff",
                name_ts=ts,
                manifest=manifest,
                snapshot=snapshot,
                config_bytes=base.config_bytes,
                compression=operative.compression,
                delete_files=list(delta.deleted_files),
                delete_dirs=list(delta.deleted_dirs),
                added_empty_dirs=list(delta.added_empty_dirs),
                files_to_add=files_to_add,
                empty_dirs_to_add=empty_dirs_to_add,
                warnings=warnings,
                config=operative,
                dek=dek,
            )

            stage = "archive creation"
            outcome = archiver.create_archive(runner, spec, progress=progress)
        except NoOpResult:
            raise
        except KeyboardInterrupt:
            _write_failed_log(job_dir, epoch_dir, ts, "diff", stage,
                              "interrupted by user", warnings, operative, None)
            return 2
        except (ArchiveError, VerificationError) as exc:
            _write_failed_log(job_dir, epoch_dir, ts, "diff", stage,
                              str(exc), warnings, operative, exc)
            raise
        except PreflightError as exc:
            # e.g. a strict probe failure: the file cannot be inspected.
            _write_failed_log(job_dir, epoch_dir, ts, "diff", stage,
                              str(exc), warnings, operative, exc)
            raise
        except OSError as exc:
            err = ArchiveError(f"{stage} failed: {exc}")
            _write_failed_log(job_dir, epoch_dir, ts, "diff", stage,
                              str(err), warnings, operative, exc)
            raise err from exc
    finally:
        lock.release()

    counters = outcome.counters
    print(f"OK {outcome.archive.name} ({_human_size(outcome.archive.stat().st_size)}): "
          f"+{counters.get('files', 0)} files, "
          f"-{counters.get('deleted_files', 0)} files/"
          f"-{counters.get('deleted_dirs', 0)} dirs deleted, "
          f"{counters.get('added_empty_dirs', 0)} new empty dirs, "
          f"{counters.get('skipped', 0)} skipped, {fmt_duration(outcome.duration_s)}")
    return 0


def _write_nothing_log(
    epoch_dir: Path,
    ts: str,
    version: str,
    source: Path,
    tip: Path,
    warnings: list[str],
) -> None:
    """``<ts>_diff_nothing.log``: a diff run happened but had nothing to store."""
    lines = [
        "backuper diff run: nothing to do",
        "================================",
        f"started (UTC)  : {ns_to_iso(time.time_ns())}",
        f"backuper       : {__version__}",
        f"{format_of(tip) + ' version':<15}: {version}",
        f"source         : {source}",
        f"epoch          : {epoch_dir.name}",
        f"base archive   : {tip.name}",
        "",
        "no changes detected: no new/changed files, no new empty dirs, no deletions",
        "",
        "scan warnings:",
    ]
    if warnings:
        lines += [f"  {w}" for w in warnings]
    else:
        lines.append("  (none)")
    lines.append("")
    path = epoch_dir / f"{ts}_diff_nothing.log"
    try:
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write("\n".join(lines))
    except OSError as exc:
        print(f"warning: could not write no-op log {path}: {exc}", file=sys.stderr)


# ---------------------------------------------------------------------------
# verify
# ---------------------------------------------------------------------------

def _verify_run_log_header(
    *,
    epoch_dir: Path,
    job_dir: Path,
    scope: str,
    check_hash: bool,
    check_archiver: bool,
    fix: bool,
    accept_new_hash: bool,
) -> str:
    """Plain-text header written at the top of every verify run log."""
    now_local = datetime.datetime.now()
    now_utc = datetime.datetime.now(datetime.UTC)
    command = [
        "verify",
        "--scope", scope,
        "--hash", "yes" if check_hash else "no",
        "--archiver-test", "yes" if check_archiver else "no",
    ]
    if fix:
        command.append("--fix")
    if accept_new_hash:
        command.append("--accept-new-hash")
    lines = [
        "backuper verify run log",
        f"started_local: {now_local.strftime('%Y-%m-%d %H:%M:%S')}",
        f"started_utc: {now_utc.strftime('%Y-%m-%d %H:%M:%SZ')}",
        f"backuper: {__version__}",
        f"scope: {scope}",
        f"hash: {'yes' if check_hash else 'no'}",
        f"archiver-test: {'yes' if check_archiver else 'no'}",
        f"fix: {'yes' if fix else 'no'}",
        f"accept-new-hash: {'yes' if accept_new_hash else 'no'}",
        f"job_dir: {job_dir}",
        f"epoch_dir: {epoch_dir}",
        f"command: {' '.join(command)}",
        "=" * 64,
        "",
    ]
    return "\n".join(lines)


def cmd_verify(
    job_dir: Path,
    epoch: str | None,
    *,
    scope: str = "chain",
    check_hash: bool = True,
    check_archiver: bool = False,
    fix: bool = False,
    accept_new_hash: bool = False,
    rar_path: str | None,
    seven_zip_path: str | None = None,
    recipient_private_key_path: str | None = None,
) -> int:
    """Verify the epoch tip (or the whole chain with linkage checks)."""
    if scope not in ("chain", "last"):
        raise ConfigError(f"unknown verify scope {scope!r} (choose chain or last)")
    if fix and not check_archiver:
        raise ConfigError("--fix requires --archiver-test yes")
    if accept_new_hash and not check_hash:
        raise ConfigError("--accept-new-hash requires --hash yes")
    if scope == "last" and not check_hash and not check_archiver:
        raise ConfigError(
            "nothing to verify: --hash no and --archiver-test no disable every "
            "check; enable --hash yes and/or --archiver-test yes, or use "
            "--scope chain for the linkage check")

    job_dir = _abs_dir(job_dir)
    if not job_dir.is_dir():
        raise PreflightError(f"job directory not found: {job_dir}")
    epoch_dir = chain.resolve_epoch(job_dir, epoch)
    if fix:
        # Refuse before opening the run log: an unsupported repair must leave
        # the epoch untouched (no new verify log, no archive changes).
        fix_fmt = format_of(chain.tip_archive(epoch_dir))
        if not backend_for_format(fix_fmt).SUPPORTS_REPAIR:
            raise EpochError(f"--fix is not supported for {fix_fmt} archives")

    header = _verify_run_log_header(
        epoch_dir=epoch_dir, job_dir=job_dir, scope=scope,
        check_hash=check_hash, check_archiver=check_archiver,
        fix=fix, accept_new_hash=accept_new_hash)
    log = runlog.open_run_log(epoch_dir, job_dir, header)  # warn-only, never fatal
    start = time.monotonic()
    exit_code: int | None = 0

    with contextlib.ExitStack() as stack:
        def _finish_log() -> None:
            if log is not None:
                log.finish(exit_code=exit_code,
                           elapsed_s=time.monotonic() - start)
                log.close()

        stack.callback(_finish_log)
        stack.enter_context(runlog.tee(log))
        try:
            lock = JobLock(job_dir)
            lock.acquire()
            stack.callback(lock.release)
            tip = chain.tip_archive(epoch_dir)
            fmt = format_of(tip)
            if fix and not backend_for_format(fmt).SUPPORTS_REPAIR:
                raise EpochError(f"--fix is not supported for {fmt} archives")
            # Every chain check reads manifests; archiver checks need the executable.
            runner: ArchiveRunner | None = None
            if scope == "chain" or check_archiver:
                runner, version = _resolve_archiver(fmt, rar_path, seven_zip_path)
                print(f"{fmt}: {version} ({runner.path})")

            # Encrypted-archive wiring (unencrypted jobs verify exactly as
            # before): the recipient PRIVATE key is read from the explicit
            # flag, or from recipient_private.pem next to config.yaml when the
            # job config enables encryption (its bytes go nowhere except into
            # the in-process unlock call). Its key id comes from the job
            # config when readable. Hash-only and linkage-only modes need no
            # keys at all; per-archive verification reports the missing key
            # for encrypted archives when none is available.
            recipient_private_pem: bytes | None = None
            recipient_key_id: str | None = None
            if check_archiver:
                config_path = job_dir / CONFIG_NAME
                _warn_private_keys_next_to_config(config_path)
                cfg: Config | None = None
                if config_path.is_file():
                    try:
                        cfg = load_config(config_path)
                    except ConfigError as exc:
                        print(f"warning: job config is unreadable ({exc}); encrypted "
                              f"archives cannot be unlocked without it",
                              file=sys.stderr)
                    else:
                        recipient_key_id = cfg.recipient_key_id
                priv_path: Path | None = None
                if recipient_private_key_path is not None:
                    priv_path = Path(recipient_private_key_path)
                elif cfg is not None and cfg.encryption_enabled:
                    candidate = private_key_path(config_path, "recipient")
                    if candidate.is_file():
                        priv_path = candidate
                if priv_path is not None:
                    try:
                        recipient_private_pem = priv_path.read_bytes()
                    except OSError as exc:
                        raise ConfigError(
                            f"cannot read the recipient private key "
                            f"{priv_path}: {exc}") from exc

            raw_sink = log.raw_archive if log is not None else None
            if scope == "chain":
                assert runner is not None  # chain checks always read manifests
                reports = verify_chain(
                    runner, epoch_dir, fix=fix,
                    accept_new_hash=accept_new_hash,
                    recipient_private_pem=recipient_private_pem,
                    recipient_key_id=recipient_key_id,
                    check_hash=check_hash, check_archiver=check_archiver,
                    raw_sink=raw_sink)
            else:
                reports = [verify_archive(
                    runner, tip, fix=fix,
                    accept_new_hash=accept_new_hash,
                    recipient_private_pem=recipient_private_pem,
                    recipient_key_id=recipient_key_id,
                    check_hash=check_hash, check_archiver=check_archiver,
                    raw_sink=raw_sink)]

            _print_manifest_encryption_status(reports)
            # The legacy per-archive printer labels every non-failure "OK",
            # even when an exact diff check was impossible.
            if all(r.ok and not _verify_partial(r) and hasattr(r, "chain_status") for r in reports):
                print_reports(reports)
            else:
                # Preserve the single-tip CLI's integrity verdict, scoped to
                # the completed checks, never to the exact file list.
                if scope == "last" and reports[0].ok:
                    tip_report = reports[0]
                    if (getattr(tip_report, "files_status", None) == "PARTIAL"
                            and getattr(tip_report, "rar_status", None) == "OK"
                            and (not check_hash
                                 or getattr(tip_report, "sha256_status", None) == "OK")):
                        checks = (f"SHA256 + {_format_label(fmt)} only" if check_hash
                                  else f"{_format_label(fmt)} only")
                        print("Files PARTIAL (use --scope chain for exact comparison); "
                              f"{checks}: 1 archive(s) verified OK "
                              f"{tip_report.archive.name}")
                notes = dict.fromkeys(note for r in reports for note in getattr(r, "notes", ()))
                for note in notes:
                    print(f"note: {note}")
                for report in reports:
                    for problem in getattr(report, "problems", ()):
                        print(f"{report.archive.name}: error: {problem}", file=sys.stderr)
            exit_code = 3 if any(not r.ok for r in reports) else 0
            _print_verify_summary(
                reports, epoch=epoch_dir.name, scope=scope,
                check_hash=check_hash, check_archiver=check_archiver)
            return exit_code
        except BackuperError as exc:
            exit_code = exc.exit_code
            if log is not None:
                log.write(f"error: {exc}\n")
            raise
        except KeyboardInterrupt:
            exit_code = 130
            if log is not None:
                log.write("interrupted\n")
            raise
        except Exception as exc:  # noqa: BLE001 — recorded, then re-raised
            exit_code = None
            if log is not None:
                try:
                    log.write(f"error: {exc}\n")
                except Exception:  # noqa: BLE001 — logging must never break the run
                    pass
            raise


def _verify_partial(report) -> bool:
    return bool(getattr(report, "missing_full", None)) or any(
        getattr(report, field, None) == "PARTIAL"
        for field in ("content_status", "sha256_status", "rar_status", "files_status")
    )


def _format_label(fmt: str) -> str:
    return "RAR" if fmt == "rar" else fmt


def _print_verify_summary(
    reports, *, epoch: str, scope: str, check_hash: bool, check_archiver: bool) -> None:
    """Render the final report to both the terminal and the active run-log tee."""
    reports = sorted(reports, key=lambda r: r.archive.name)
    fmt = format_of(reports[0].archive)
    header = ("#", "Archive", "Chain", "SHA256", _format_label(fmt), "Files")
    present_names = {r.archive.name for r in reports}
    missing_names = set()
    if scope == "chain":
        for report in reports:
            manifest = getattr(report, "manifest", None)
            if manifest is None:
                continue
            for name in (
                getattr(manifest, "previous_filename", None),
                getattr(manifest, "base_full", None),
            ):
                if name and name not in present_names:
                    missing_names.add(name)
    missing_names.difference_update(present_names)
    rows = []
    main = []
    forks: dict[tuple[str, str], list[str]] = {}
    missing = set()
    diagnostics = []
    gaps = failed = partial = 0
    entries = [(r.archive.name, r) for r in reports]
    entries.extend((name, None) for name in missing_names)
    entries.sort(key=lambda entry: entry[0])
    for index, (name, report) in enumerate(entries, 1):
        if report is None:
            rows.append((str(index), name, "MISSING", "-", "-", "-"))
            continue
        label = getattr(report, "chain_label", "-") if scope == "chain" else "-"
        rows.append((str(index), name, label, getattr(report, "sha256_status", "-"),
                     getattr(report, "rar_status", "-"), getattr(report, "files_status", "-")))
        if not report.ok:
            failed += 1
        elif _verify_partial(report):
            partial += 1
        if full := getattr(report, "missing_full", None):
            missing.add(full)
        if label in ("BASE", "MAIN"):
            main.append(f"#{index}")
        elif label == "GAP":
            gaps += 1

        reason = getattr(report, "chain_reason", None)
        parent = getattr(report, "fork_parent", None)
        winner = getattr(report, "fork_winner", None)
        grouped = label == "FORK" and parent and winner
        if grouped:
            forks.setdefault((parent, winner), []).append(name)
        problems = dict.fromkeys([reason, *getattr(report, "problems", ())])
        for problem in problems:
            if problem and not (grouped and problem == reason):
                diagnostics.append(f"#{index}: {problem}")

    print("\n=== Verify summary ===")
    print(
        f"Epoch: {epoch}    Scope: {scope} "
        f"(hash={'yes' if check_hash else 'no'}, "
        f"archiver-test={'yes' if check_archiver else 'no'})\n")
    widths = [max(map(len, column)) for column in zip(header, *rows, strict=True)]
    rule = "+" + "+".join("-" * (width + 2) for width in widths) + "+"
    print(rule)
    for row in [header, *rows]:
        cells = [cell.ljust(width) for cell, width in zip(row, widths, strict=True)]
        cells[0] = row[0].rjust(widths[0])
        print("| " + " | ".join(cells) + " |")
        if row is header:
            print(rule)
    print(rule)
    print()
    if scope == "chain":
        print("Main chain: " + (" -> ".join(main) or "(none)"))
    for full in sorted(missing):
        print(f"Warning: missing full archive {full} (required for restore)")
    for (parent, winner), rejected in forks.items():
        print(f"Fork at {parent}: winner {winner}; rejected {', '.join(rejected)}")
    for diagnostic in diagnostics:
        print(diagnostic)

    total = len(rows)
    passed = len(reports) - failed
    counts = f"Archives: {total}; passed: {passed}; missing: {len(missing_names)}; failed: {failed}"
    if scope == "chain":
        counts += f"; forks: {len(forks)}; gaps: {gaps}"
    print(counts)
    result = "FAILED" if failed else "PARTIAL" if partial else "OK"
    if result == "OK":
        test_label = backend_for_format(fmt).TEST_LABEL
        if check_hash and check_archiver:
            message = f"{total} archive(s) verified OK"
        elif check_archiver:
            message = (f"{total} archive(s) verified OK "
                       f"({test_label} + structure; hash not checked)")
        elif check_hash:
            if scope == "chain":
                message = (f"{total} archive(s) hash OK; chain linkage OK "
                           f"(content not verified)")
            else:
                message = (f"{total} archive(s) hash OK "
                           f"(content and manifest were not verified)")
        else:
            message = (f"chain linkage OK for {total} archive(s) "
                       f"(content not checked)")
        print(message)
    print(f"Result: {result}")


# ---------------------------------------------------------------------------
# list
# ---------------------------------------------------------------------------

def cmd_list(job_dir: Path, rar_path: str | None = None, *, seven_zip_path: str | None = None) -> int:
    """Print the epochs and their chains; never locks, archivers are optional."""
    job_dir = _abs_dir(job_dir)
    if not job_dir.is_dir():
        raise PreflightError(f"job directory not found: {job_dir}")

    epochs = chain.list_epochs(job_dir)
    if not epochs:
        print(f"no epochs found in {job_dir}")
        print("hint: run 'backuper init <dir>' to create a job dir with a "
              "config.yaml, then 'backuper full <dir>' to start a new epoch")
        return 0

    print(f"job: {job_dir}")
    runners: dict[str, ArchiveRunner | None] = {}
    for epoch_dir in epochs:
        archives = chain.epoch_archives(epoch_dir)
        try:
            full = chain.epoch_full_or_none(epoch_dir)
        except EpochError as exc:
            full = None
            full_note = f"full: ERROR ({exc})"
        else:
            full_note = f"full: {full.name}" if full is not None else "full: MISSING"
        print(f"{epoch_dir.name}  ({full_note})")
        if not archives:
            print("  (no archives)")
            continue

        fmt = format_of(archives[-1])
        if fmt not in runners:
            try:
                runners[fmt], _ = _resolve_archiver(fmt, rar_path, seven_zip_path)
            except PreflightError:
                runners[fmt] = None
        runner = runners[fmt]
        prev_name: str | None = None
        prev_manifest: Manifest | None = None
        for archive in archives:
            try:
                size = _human_size(archive.stat().st_size)
            except OSError:
                size = "?"
            if runner is None:
                print(f"  {archive.name}  {size}  UNREADABLE "
                      f"(manifest unreadable ({fmt} not found))")
                prev_name, prev_manifest = archive.name, None
                continue
            try:
                manifest = chain.load_manifest(runner, archive)
            except EpochError as exc:
                print(f"  {archive.name}  {size}  UNREADABLE ({exc})")
                prev_name, prev_manifest = archive.name, None
                continue

            counters = manifest.counters
            if manifest.archive_type == "full":
                marker = "first"
            elif (prev_manifest is not None
                    and manifest.previous_filename == prev_name
                    and manifest.previous_manifest_id == prev_manifest.manifest_id):
                marker = "\u2713 linked"          # ✓
            elif (full is None and manifest.previous_filename is not None
                    and chain.is_full_name(manifest.previous_filename)):
                # the chain continues from a diff after the epoch full was
                # deleted/moved away (verify --scope chain tolerates this too)
                marker = "\u2713 linked (full missing)"   # ✓
            else:
                marker = "\u2717 broken"          # ✗
            created = manifest.created_utc[:19] + "Z"
            print(f"  {archive.name}  {manifest.archive_type:<5} {size:>10}  "
                  f"created {created}  "
                  f"files={counters.get('files', 0)} skipped={counters.get('skipped', 0)} "
                  f"empty_dirs={counters.get('empty_dirs', 0)} "
                  f"deleted_files={counters.get('deleted_files', 0)} "
                  f"deleted_dirs={counters.get('deleted_dirs', 0)}  {marker}")
            prev_name, prev_manifest = archive.name, manifest
    return 0
