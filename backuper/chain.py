"""Epoch/chain layer: discovery, tip resolution, archive metadata reading.

This module owns everything around the on-disk "chain" layout of a job::

    <job_dir>/
      config.yaml
      .lock
      <YYYY-MM-DD>/                  # epoch dir, name = date of the full run
        2026-11-02_030000_full.<format>
        2026-11-02_030000_full.<format>.sha256
        2026-11-02_030000_full.<format>.log
        2026-11-02_050000_diff.<format> ...

Responsibilities:

- epoch discovery (``list_epochs``/``latest_epoch``/``resolve_epoch``),
- per-epoch archive listing and full/tip resolution (``epoch_archives``,
  ``epoch_full``, ``tip_archive``, ``archive_base_names``),
- reading the self-describing ``.backup/`` service members out of an
  archive (``load_manifest``, ``load_snapshot``, ``load_embedded_config``),
- validating that a candidate base archive is usable for a diff run
  (``check_base_archive`` -- the explicit "previous archive unavailable"
  checks, including the chain-sanity check of the referenced previous
  archive),
- comparing the job config against the config embedded in the previous
  archive (``config_mismatch_warning``) so a diff run can warn when the
  configuration semantics changed without warning on mere editor
  re-saves (BOM/CRLF/key order).

Every failure raised here is :class:`backuper.errors.EpochError` (CLI
exit code 5). Directory listings use plain pathlib: job/epoch dirs are
chosen by the user, so no ``\\\\?\\`` path handling is applied here.

Manifests are not signed: archives from older versions may still carry a
detached ``.backup/manifest.json.sig`` member (and a stale
``signing_key_id`` field in the manifest); both are tolerated and ignored.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from backuper.archive_backend import (
    FORMATS,
    ArchiveRunner,
    backend_for_format,
    format_of,
    read_service_member,
)
from backuper.config import (
    CONFIG_NAME,
    Config,
    normalize_exclude_dir,
    normalize_ext,
    semantic_key,
)
from backuper.errors import EpochError
from backuper.models import (
    Manifest,
    Snapshot,
)

# The crypto layer is imported defensively (see backuper.config): without
# it, key-bearing embedded configs still compare via None ids (guaranteed
# mismatch).
try:
    from backuper import crypto as _crypto
except ImportError:  # pragma: no cover - exercised without the layer
    _crypto = None

# Strict ASCII full match: an epoch directory is named exactly YYYY-MM-DD.
# fullmatch (not match + $) so a trailing newline cannot sneak through.
EPOCH_DIR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$", re.ASCII)

# Service members stored inside every archive (forward-slash spelling;
# read_service_member accepts both separator spellings).
_MANIFEST_MEMBER = ".backup/manifest.json"
_SNAPSHOT_MEMBER = ".backup/files.json"
_CONFIG_MEMBER = f".backup/{CONFIG_NAME}"

# Aspects compared by config_mismatch_warning, in semantic_key order.
_ASPECT_NAMES: tuple[str, ...] = (
    "source",
    "exclude_extensions",
    "exclude_dirs",
    "lock_check_extensions",
    "compression",
    "archiver",
    "recipient_public_key",
)


# ---------------------------------------------------------------------------
# Epoch discovery / tip resolution
# ---------------------------------------------------------------------------

def list_epochs(job_dir: Path) -> list[Path]:
    """Return the epoch directories of ``job_dir``, sorted ascending by name.

    An epoch is a subdirectory whose name matches :data:`EPOCH_DIR_RE`
    (``YYYY-MM-DD``). A missing or non-directory ``job_dir`` yields an
    empty list (a fresh job simply has no epochs yet).
    """
    job_dir = Path(job_dir)
    if not job_dir.is_dir():
        return []
    epochs = [
        p for p in job_dir.iterdir()
        if p.is_dir() and EPOCH_DIR_RE.fullmatch(p.name) is not None
    ]
    return sorted(epochs, key=lambda p: p.name)


def latest_epoch(job_dir: Path) -> Path:
    """Return the newest epoch directory (max name)."""
    epochs = list_epochs(job_dir)
    if not epochs:
        raise EpochError(f"no epochs found in {job_dir}")
    return epochs[-1]


def resolve_epoch(job_dir: Path, name: str | None) -> Path:
    """Resolve the epoch to operate on.

    ``name=None`` selects :func:`latest_epoch`. Otherwise ``name`` is
    user CLI input (e.g. ``--epoch``): it must be a bare ``YYYY-MM-DD``
    name -- matching :data:`EPOCH_DIR_RE` and containing no path
    separators, so ``..\\x`` cannot escape the job dir -- and the epoch
    directory must exist. Failures raise :class:`EpochError`; the
    not-found message lists the available epochs.
    """
    if name is None:
        return latest_epoch(job_dir)
    name = str(name)
    if "/" in name or "\\" in name:
        raise EpochError(
            f"invalid epoch {name!r}: epoch names must not contain path separators")
    if EPOCH_DIR_RE.fullmatch(name) is None:
        raise EpochError(
            f"invalid epoch {name!r}: expected an epoch directory named YYYY-MM-DD")
    epoch_dir = Path(job_dir) / name
    if not epoch_dir.is_dir():
        available = [p.name for p in list_epochs(job_dir)]
        avail_txt = ", ".join(available) if available else "none"
        raise EpochError(
            f"epoch {name!r} does not exist in {job_dir} (available epochs: {avail_txt})")
    return epoch_dir


# ---------------------------------------------------------------------------
# Per-epoch archive listing
# ---------------------------------------------------------------------------

def is_repair_artifact(name: str) -> bool:
    """True if the archive backend recognizes a repair leftover."""
    fmt = Path(name).suffix[1:].lower()
    return fmt in FORMATS and backend_for_format(fmt).is_repair_artifact(name)


def epoch_archives(epoch_dir: Path) -> list[Path]:
    """List a single format's archives by filename, excluding sidecars and repair leftovers."""
    epoch_dir = Path(epoch_dir)
    archives = []
    formats = set()
    for path in epoch_dir.glob("*"):
        fmt = path.suffix[1:].lower()
        if fmt not in FORMATS or not path.is_file() or is_repair_artifact(path.name):
            continue
        archives.append(path)
        formats.add(fmt)
    if len(formats) > 1:
        raise EpochError(f"epoch {epoch_dir.name} has mixed archive formats: {', '.join(sorted(formats))}")
    return sorted(archives, key=lambda p: p.name)


def is_full_name(name: str) -> bool:
    """True if ``name`` is an epoch full archive name."""
    return any(name.lower().endswith(f"_full.{fmt}") for fmt in FORMATS)


def epoch_full(epoch_dir: Path) -> Path:
    """Return the epoch's single full archive.

    Strict: a full-less epoch is an :class:`EpochError` (use
    :func:`epoch_full_or_none` where a missing full is tolerated).
    """
    full = epoch_full_or_none(epoch_dir)
    if full is None:
        raise EpochError(f"epoch {epoch_dir.name} has no full archive")
    return full


def epoch_full_or_none(epoch_dir: Path) -> Path | None:
    """Return the epoch's single full archive, or None when absent.

    A full-less epoch returns None (the diff chain may continue from a diff
    archive: restoring the epoch then requires its full archive). Multiple
    full archives stay an :class:`EpochError`.
    """
    fulls = [p for p in epoch_archives(epoch_dir) if is_full_name(p.name)]
    if len(fulls) > 1:
        names = ", ".join(p.name for p in fulls)
        raise EpochError(f"epoch {epoch_dir.name} has multiple full archives: {names}")
    return fulls[0] if fulls else None


def tip_archive(epoch_dir: Path) -> Path:
    """Return the epoch's newest archive (last by filename)."""
    archives = epoch_archives(epoch_dir)
    if not archives:
        raise EpochError(f"epoch {epoch_dir.name} contains no archives")
    return archives[-1]


def archive_base_names(epoch_dir: Path) -> set[str]:
    """Basenames (with extension) of all archives in the epoch.

    Used for previous-archive reference checks: a manifest's
    ``previous_filename`` must name one of these.
    """
    return {p.name for p in epoch_archives(epoch_dir)}


# ---------------------------------------------------------------------------
# Self-describing metadata inside an archive
# ---------------------------------------------------------------------------

def _reason(exc: BaseException) -> str:
    """One-line reason string for an exception (type name + message)."""
    text = str(exc).strip()
    if not text:
        return type(exc).__name__
    return f"{type(exc).__name__}: {text}"


def load_manifest(
    runner: ArchiveRunner,
    archive: Path,
) -> Manifest:
    """Read and parse ``.backup/manifest.json`` from the archive.

    The member is stored open (service members are never encrypted), so the
    read never carries a password. Manifests are not signed: a legacy
    ``.backup/manifest.json.sig`` member is neither required nor read, and a
    legacy ``signing_key_id`` field is silently ignored by
    :meth:`Manifest.from_json`.
    """
    try:
        raw = read_service_member(runner, archive, _MANIFEST_MEMBER)
        data = json.loads(raw)
        manifest = Manifest.from_json(data)
        if manifest.archive_format != format_of(archive):
            raise ValueError(f"archive_format {manifest.archive_format!r} does not match {archive.name}")
        return manifest
    except Exception as exc:  # noqa: BLE001 — any read/parse failure is an EpochError
        raise EpochError(
            f"manifest of {archive.name} is unreadable: {_reason(exc)}") from exc


def load_snapshot(runner: ArchiveRunner, archive: Path) -> Snapshot:
    """Read and parse ``.backup/files.json`` from the archive."""
    try:
        raw = read_service_member(runner, archive, _SNAPSHOT_MEMBER)
        data = json.loads(raw)
        return Snapshot.from_json(data)
    except Exception as exc:  # noqa: BLE001 — any read/parse failure is an EpochError
        raise EpochError(
            f"snapshot of {archive.name} is unreadable: {_reason(exc)}") from exc


def load_embedded_config(runner: ArchiveRunner, archive: Path) -> bytes:
    """Read the raw bytes of ``.backup/config.yaml`` from the archive."""
    try:
        return read_service_member(runner, archive, _CONFIG_MEMBER)
    except Exception as exc:  # noqa: BLE001 — any read failure is an EpochError
        raise EpochError(
            f"embedded config of {archive.name} is unreadable: {_reason(exc)}") from exc


# ---------------------------------------------------------------------------
# Base-archive validation for diff runs
# ---------------------------------------------------------------------------

@dataclass
class BaseInfo:
    """Everything a diff run needs to know about its base archive."""

    archive: Path          # tip archive path
    manifest: Manifest
    snapshot: Snapshot
    config_bytes: bytes    # embedded config.yaml raw bytes (the operative config for a diff run)
    notes: list[str] = field(default_factory=list)  # tolerated chain deviations (warn, don't fail)


def check_base_archive(
    runner: ArchiveRunner,
    archive: Path,
) -> BaseInfo:
    """Validate that ``archive`` is a usable base for a diff run.

    Checks, in order, every failure raising :class:`EpochError`:

    1. the archive file exists,
    2. its manifest parses (see :func:`load_manifest`),
    3. its files.json parses,
    4. its embedded config is readable,
    5. the manifest's ``previous_filename`` (when not None) names an
       existing archive in the same directory (chain sanity for the
       base itself).

    A missing previous FULL archive is tolerated instead of failing: the
    epoch's full was deleted/moved away and the diff chain continues
    without it (restoring the epoch then requires that full archive). The
    deviation is collected in :attr:`BaseInfo.notes` for the caller to
    warn about; a missing previous DIFF archive stays an error.
    """
    archive = Path(archive)
    if not archive.is_file():
        raise EpochError(f"{archive} is missing")
    manifest = load_manifest(runner, archive)
    snapshot = load_snapshot(runner, archive)
    config_bytes = load_embedded_config(runner, archive)
    notes: list[str] = []
    prev = manifest.previous_filename
    if prev is not None:
        prev_path = archive.parent / prev
        if not prev_path.is_file():
            if is_full_name(prev):
                notes.append(
                    f"previous archive {prev} referenced by {archive.name} is missing "
                    f"(the epoch's full archive)")
            else:
                raise EpochError(
                    f"previous archive {prev} referenced by {archive.name} is missing")
    return BaseInfo(
        archive=archive, manifest=manifest, snapshot=snapshot, config_bytes=config_bytes,
        notes=notes)


# ---------------------------------------------------------------------------
# Job config vs embedded config comparison
# ---------------------------------------------------------------------------

# The normalized semantic tuple for a raw embedded config dict. Sentinels
# (None) mark values whose shape is unusable, guaranteeing a mismatch.
_EmbeddedKey = tuple[
    str | None,                       # source
    tuple[str, ...] | None,           # exclude_extensions
    tuple[str, ...] | None,           # exclude_dirs
    tuple[str, ...] | None,           # lock_check_extensions
    int | None,                       # compression
    str | None,                       # archiver
    str | None,                       # recipient key id
]


def _string_list_key(data: dict, key: str,
                     normalize: Callable[[str], str]) -> tuple[str, ...] | None:
    """Normalize one optional string-list config key like load_config does.

    Missing/null -> ``()``; present but not a list of strings -> ``None``
    (sentinel: can never match a validated job config).
    """
    value = data.get(key)
    if value is None:
        return ()
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        return None
    return tuple(sorted(normalize(item) for item in value))


def _embedded_key_id(value: object) -> str | None:
    """Key id for one embedded public-key PEM value; unusable shapes -> ``None``.

    Mirrors the id computation of :func:`backuper.config._parse_public_key`
    without its strictness: the embedded config is never re-validated
    here, so a missing value or an unparseable PEM just yields ``None``
    (versus the job config's real id -> a guaranteed mismatch aspect).
    """
    if _crypto is None:
        return None
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        public = _crypto.load_public_pem(value.strip().encode("ascii"))
    except (ValueError, TypeError, _crypto.CryptoError):
        return None
    return _crypto.key_id_for_public(public)


def _embedded_semantic_key(data: object) -> _EmbeddedKey:
    """Mirror :func:`backuper.config.semantic_key` for a raw YAML dict.

    Applies the same normalization ``load_config`` applies, then sorts
    exactly as ``semantic_key`` does. Missing keys fall back to the same
    defaults as ``load_config`` (no excludes, compression 3, no key). A
    non-mapping payload yields all-None sentinels (everything differs);
    the key aspect is the embedded PEM's key id (see
    :func:`_embedded_key_id`). A legacy inline ``signing_public_key`` is
    simply not read (signing is gone), so it never affects the comparison.
    """
    if not isinstance(data, dict):
        return (None, None, None, None, None, None, None)

    raw_source = data.get("source")
    if isinstance(raw_source, str) and raw_source.strip():
        source_key: str | None = os.path.normcase(str(Path(raw_source)))
    else:
        source_key = None

    exts = _string_list_key(data, "exclude_extensions", normalize_ext)
    dirs = _string_list_key(data, "exclude_dirs", normalize_exclude_dir)
    locks = _string_list_key(data, "lock_check_extensions", normalize_ext)

    raw_compression = data.get("compression", 3)
    if isinstance(raw_compression, bool) or not isinstance(raw_compression, int):
        compression_key: int | None = None
    else:
        compression_key = raw_compression

    archiver = data.get("archiver", "rar")
    if archiver not in FORMATS:
        archiver = None
    recipient_id = _embedded_key_id(data.get("recipient_public_key"))

    return (source_key, exts, dirs, locks, compression_key, archiver, recipient_id)


def config_mismatch_warning(job_cfg: Config, embedded_bytes: bytes) -> str | None:
    """Compare the job config against the archive's embedded config.

    Returns ``None`` when the semantics are equal. Raw bytes are never
    compared: the embedded YAML is parsed and normalized exactly like
    :func:`backuper.config.load_config` + :func:`backuper.config.semantic_key`
    would, so BOM/CRLF re-saves or key reordering of an unchanged config
    do not produce spurious warnings.

    Returns a one-line warning listing the differing aspects otherwise.
    An unparsable embedded config yields its own warning (the archive
    config is used as-is by the caller).
    """
    import yaml  # noqa: PLC0415 — lazy import: only this function needs pyyaml

    try:
        data = yaml.safe_load(embedded_bytes)
    except yaml.YAMLError:
        return ("warning: previous archive's embedded config is not valid YAML; "
                "using the archive config as-is")

    job_key = semantic_key(job_cfg)
    embedded_key = _embedded_semantic_key(data)
    if embedded_key == job_key:
        return None
    differing = [
        name for name, job_val, emb_val in zip(
            _ASPECT_NAMES, job_key, embedded_key, strict=False)
        if job_val != emb_val
    ]
    return (f"warning: job config differs from the last archive's config "
            f"({', '.join(differing)}); the archive config is used for this diff")
