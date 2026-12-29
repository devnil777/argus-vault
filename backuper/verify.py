"""Archive and chain verification, including the recovery-record repair flow.

Order of checks per archive (:func:`verify_archive`):

1. the archive file exists,
2. with ``check_hash``: the ``.sha256`` sidecar (missing -> note;
   mismatch -> deferred decision),
3. with ``check_archiver``: manifest + snapshot metadata, backend
   integrity test (optional repair for recoverable damage), and
   structural checks -- every service member is readable and the archive
   listing matches the expectations (reusing
   :func:`backuper.archiver.cross_check_entries`),
4. self-heal: a missing sidecar is regenerated after successful
   verification.

With ``check_archiver=False`` only the sidecar hash is verified (no
manifest, listing, archiver or keys). With ``check_hash=False`` the
sidecar is skipped entirely except for the repair flow's sidecar write.

For ENCRYPTED archives (``manifest.encryption == ENCRYPTION_DATA``) one
gate runs before any slow step (no partial results): the DEK
is unwrapped with the recipient private key to derive the archive password.
All ``.backup/`` service-member reads stay passwordless
(they are stored unencrypted).

Manifests are not signed. Archives created by older versions still carry a
detached ``.backup/manifest.json.sig`` member: it is treated as optional
legacy service metadata (never required, never counted as a user file,
never compared against the snapshot).

The repair flow (:func:`repair_flow`) only REPLACES the archive after the
repaired copy passes the integrity test, parses and cross-checks -- per
spec "замена только после успешной сверки".

Diff archives store only the delta, so their user-file expectations are
not derivable from the archive alone. :func:`verify_archive` therefore
checks diffs non-exactly (service members + folders + counters), while
:func:`verify_chain` derives the exact expected file list from the
previous archive's snapshot (``compute_diff``) and passes it in.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from backuper import chain, crypto, diffing
from backuper.archive_backend import (
    ArchiveResult,
    ArchiveRunner,
    backend_for,
    read_service_member,
    redact,
    winapi_path,
)
from backuper.archiver import (
    SERVICE_MEMBERS_DIFF,
    SERVICE_MEMBERS_FULL,
    cross_check_entries,
    hash_file_with_progress,
    read_sidecar_hash,
    split_entries,
    write_sidecar_with_progress,
)
from backuper.errors import EpochError, VerificationError
from backuper.models import (
    ENCRYPTION_DATA,
    LEGACY_MANIFEST_SIGNATURE_MEMBER,
    Manifest,
    Snapshot,
)
from backuper.progress import PercentProgress, fmt_duration
from backuper.scanner import leaves

# Mode disclaimers printed as report notes (exact text is user-facing).
_HASH_ONLY_NOTE = "check: hash only (archive content was not verified with the archiver)"
_CHAIN_ONLY_NOTE = "check: linkage-only (hash and {test_label} were not verified)"


@dataclass
class VerifyReport:
    """Outcome of verifying one archive."""

    archive: Path
    ok: bool
    repaired: bool = False
    notes: list[str] = field(default_factory=list)  # informational
    problems: list[str] = field(default_factory=list)  # reasons for failure
    # Loaded metadata (None when unreadable); used by verify_chain for the
    # linkage and diff-expectation checks without re-reading the archive.
    manifest: Manifest | None = None
    snapshot: Snapshot | None = None
    chain_status: str = "unchecked"
    content_status: str = "unchecked"
    off_main: bool = False
    chain_problems: list[str] = field(default_factory=list)
    content_problems: list[str] = field(default_factory=list)
    chain_reason: str | None = None
    sha256_status: str = "-"
    rar_status: str = "-"
    files_status: str = "-"
    chain_label: str = "-"
    missing_full: str | None = None
    fork_parent: str | None = None
    fork_winner: str | None = None


@dataclass
class ForkDetail:
    parent: str
    winner: str
    winner_utc: str
    rejected: list[tuple[str, str]]
    descendants: dict[str, list[str]]


@dataclass
class ChainAnalysis:
    main: list[str]
    gaps: list[tuple[str, str]]
    forks: list[ForkDetail]


# ---------------------------------------------------------------------------
# Encrypted-archive unlock (DEK unwrap)
# ---------------------------------------------------------------------------


class ArchiveUnlockError(VerificationError):
    """An encrypted archive's password could not be derived from its manifest.

    Raised by :func:`resolve_archive_password` when the manifest carries
    no usable wrapped key or the DEK cannot be unwrapped with the provided
    recipient private key (CLI exit code 3, verification failure).
    """


def resolve_archive_password(
    manifest: Manifest,
    recipient_private_pem: bytes,
    recipient_key_id: str | None = None,
) -> bytes:
    """Unwrap the manifest's DEK and derive the archive password (64-char hex).

    Prefers the wrapped key whose ``recipient_key_id`` equals
    ``recipient_key_id`` (the job config's id); falls back to the first
    wrapped key when there is no match (single-recipient archives made
    before the pinning field, or a key rotation with a kept legacy entry).

    Raises :class:`ArchiveUnlockError` when the manifest carries no
    wrapped keys, the wrapped-key data is malformed, or decryption with
    the provided private key fails (wrong/foreign key, corrupted
    payload). The underlying crypto errors never contain key material.
    """
    wrapped_entries = manifest.wrapped_keys or []
    if not wrapped_entries:
        raise ArchiveUnlockError("manifest has no wrapped_keys; the archive password cannot be derived")
    chosen = None
    if recipient_key_id is not None:
        chosen = next(
            (item for item in wrapped_entries if item.get("recipient_key_id") == recipient_key_id), None
        )
    if chosen is None:
        chosen = wrapped_entries[0]
    try:
        wrapped = crypto.WrappedKey.from_json(chosen)
    except crypto.CryptoError as exc:
        raise ArchiveUnlockError(f"wrapped key data is invalid: {exc}") from exc
    try:
        dek = crypto.unwrap_key(recipient_private_pem, wrapped)
        return crypto.password_for_archive(dek)
    except crypto.CryptoError as exc:
        raise ArchiveUnlockError(
            f"cannot unwrap the archive password with the provided recipient private key: {exc}"
        ) from exc


# ---------------------------------------------------------------------------
# Per-archive verification
# ---------------------------------------------------------------------------


def _tail(text: str, lines: int = 10) -> str:
    """Last non-empty lines of a command output, for error messages."""
    parts = [ln for ln in text.splitlines() if ln.strip()]
    return " | ".join(parts[-lines:]) if parts else "(no output)"


def _wrap_raw_sink(
    raw_sink: Callable[[str, object], None] | None,
    title: str,
    password: bytes | None = None,
) -> Callable[[ArchiveResult], None] | None:
    """Adapt the verify-layer ``(title, result)`` sink to the backend's shape."""
    if raw_sink is None:
        return None

    def forward(result: ArchiveResult) -> None:
        # Never forward a command or diagnostic that echoed the password.
        if password:
            secret = password.decode("ascii")
            if any(secret in s for s in (*result.cmd, result.stdout(), result.stderr())):
                return
        raw_sink(title, result)

    return forward


def _verify_sha256_only(report: VerifyReport, *, accept_new_hash: bool) -> None:
    """Hash-only sidecar verification (``--hash yes --archiver-test no``).

    Never touches the manifest, the listing or the archiver. A read error is
    reported as a problem instead of escaping (the archive can still be a
    valid backup, but its hash cannot be checked).
    """
    report.sha256_status = "FAILED"
    sidecar = Path(str(report.archive) + ".sha256")
    if not sidecar.is_file():
        report.notes.append("sha256 sidecar is missing (archive can still be valid)")
        try:
            actual = hash_file_with_progress(report.archive, "the sha256 sidecar", label="sha256 sidecar")
        except OSError as exc:
            report.problems.append(f"cannot read the archive for the sha256 check: {exc}")
            return
        written, _ = write_sidecar_with_progress(report.archive, digest=actual)
        if not written:
            report.problems.append("sha256 sidecar could not be written after successful verification")
            return
        report.sha256_status = "SKIPPED"
        report.notes.append(
            "sha256 sidecar was missing and has been regenerated after successful verification"
        )
        return

    expected_hash = read_sidecar_hash(report.archive)
    if expected_hash is None:
        report.notes.append("sha256 sidecar is malformed")
    try:
        actual = hash_file_with_progress(report.archive, "the sha256 check", label="sha256 check")
    except OSError as exc:
        report.problems.append(f"cannot read the archive for the sha256 check: {exc}")
        return
    if expected_hash is not None and actual == expected_hash:
        report.sha256_status = "OK"
        return

    report.problems.append("sha256 mismatch: archive content differs from its sidecar")
    if not accept_new_hash:
        return
    written, _ = write_sidecar_with_progress(report.archive, digest=actual, backup_existing=True)
    if not written:
        report.problems.append("sha256 sidecar could not be regenerated after successful verification")
        return
    report.sha256_status = "SKIPPED"
    report.notes.append("sha256 sidecar regenerated (new hash accepted)")
    report.problems = [
        p for p in report.problems if "sha256 mismatch: archive content differs from its sidecar" not in p
    ]


def verify_archive(
    runner: ArchiveRunner | None,
    archive: Path,
    *,
    fix: bool = False,
    accept_new_hash: bool = False,
    expected_files: dict[str, int] | None = None,
    recipient_private_pem: bytes | None = None,
    recipient_key_id: str | None = None,
    check_hash: bool = True,
    check_archiver: bool = False,
    raw_sink: Callable[[str, object], None] | None = None,
) -> VerifyReport:
    """Verify one archive; ``fix=True`` enables repair via the recovery record.

    ``check_hash`` verifies the ``.sha256`` sidecar; ``check_archiver``
    loads manifest/snapshot metadata, unlocks encrypted archives, lists and
    integrity-tests the archive, and runs the structural checks. At least
    one of the two must be enabled.

    ``expected_files`` (name -> expected unpacked size) overrides the
    user-file expectations for DIFF archives in chain mode; for full
    archives the expectation is always derived from the archive's own
    files.json. ``None`` verifies a diff non-exactly (service members +
    folders + counters only).

    Encrypted-archive kwargs (used only when the manifest carries
    ``encryption == ENCRYPTION_DATA``; legacy archives behave exactly as
    before and a legacy ``.sig`` member on them is ignored):
    ``recipient_private_pem`` -- the RSA private PEM read from the
    operator's ``recipient_private.pem`` (absence fails: no key, no
    password); ``recipient_key_id`` -- the job config's recipient key id,
    preferred when picking the manifest entry to unwrap. A failed unlock
    fails the whole archive BEFORE the sha256/listing/integrity steps --
    no partial results.
    """
    if not check_hash and not check_archiver:
        raise ValueError("verify_archive requires check_hash or check_archiver")
    report = VerifyReport(archive=Path(archive), ok=True)
    # Selected stages stay SKIPPED until reached; "-" is reserved for disabled checks.
    report.content_status = "FAILED"
    if check_hash:
        report.sha256_status = "SKIPPED"
    if check_archiver:
        report.rar_status = report.files_status = "SKIPPED"

    # 1. exists -----------------------------------------------------------
    if not report.archive.is_file():
        report.problems.append("archive file is missing")
        report.ok = False
        return report

    # 1b. hash-only: no manifest, no listing, no archiver ------------------
    if not check_archiver:
        report.notes.append(_HASH_ONLY_NOTE)
        _verify_sha256_only(report, accept_new_hash=accept_new_hash)
        report.ok = not report.problems
        if report.ok:
            report.content_status = "HASH ONLY"
        return report

    if runner is None:
        report.problems.append("archive check requires an archiver")
        report.ok = False
        return report
    backend = backend_for(runner)
    if fix and not backend.SUPPORTS_REPAIR:
        report.problems.append(f"--fix is not supported for {backend.FORMAT} archives")
        report.ok = False
        return report

    # 2. metadata ------------------------------------------------------------
    print(f"reading archive metadata ({report.archive.name}) ...", flush=True)
    try:
        manifest = chain.load_manifest(runner, report.archive)
        snapshot = chain.load_snapshot(runner, report.archive)
    except EpochError as exc:
        report.files_status = "FAILED"
        report.problems.append(f"manifest/files.json unreadable: {exc}")
        report.ok = False
        return report
    report.manifest = manifest
    report.snapshot = snapshot

    # 2b. encrypted-manifest gate: the DEK password BEFORE any slow
    #     verification step; a failure here fails the whole archive (no
    #     partial results). Service members stay OPEN: the reads below
    #     never carry a password.
    password: bytes | None = None
    if manifest.encryption == ENCRYPTION_DATA:
        password, unlock_problem = _unlock_encrypted_manifest(
            runner,
            report.archive,
            manifest,
            recipient_private_pem=recipient_private_pem,
            recipient_key_id=recipient_key_id,
        )
        if unlock_problem is not None:
            report.problems.append(unlock_problem)
            report.ok = False
            return report

    # 3. sidecar (skipped when check_hash is False) --------------------------
    sidecar_missing = False
    sha_mismatch = False
    actual_digest: str | None = None
    if check_hash:
        sidecar = Path(str(report.archive) + ".sha256")
        sidecar_missing = not sidecar.is_file()
        if sidecar_missing:
            report.notes.append("sha256 sidecar is missing (archive can still be valid)")
        else:
            expected_hash = read_sidecar_hash(report.archive)
            if expected_hash is None:
                report.notes.append("sha256 sidecar is malformed")
            try:
                actual = hash_file_with_progress(report.archive, "the sha256 check", label="sha256 check")
            except OSError as exc:
                report.sha256_status = "FAILED"
                report.problems.append(f"cannot read the archive for the sha256 check: {exc}")
                report.ok = False
                return report
            sha_mismatch = expected_hash is None or actual != expected_hash
            report.sha256_status = "FAILED" if sha_mismatch else "OK"
            actual_digest = actual

    # 4. listing (once; feeds both the progress indicator and the check) -----
    entries = _list_archive(runner, report.archive, raw_sink=raw_sink)
    if entries is None:
        report.files_status = "FAILED"
        report.problems.append("archive listing failed")
        report.ok = False
        return report

    skip_structure = False
    # 5. integrity test ------------------------------------------------------
    test_result: ArchiveResult | None = None
    test_sink = _wrap_raw_sink(raw_sink, f"{backend.TEST_LABEL} {report.archive.name}", password)

    def capture_test(result: ArchiveResult) -> None:
        nonlocal test_result
        test_result = result
        if test_sink is not None:
            test_sink(result)

    total_files, cum_bytes, total_bytes = _test_totals(entries)
    print(f"testing {report.archive.name} ...", flush=True)
    tester = PercentProgress(backend.TEST_LABEL, total_files, cum_bytes=cum_bytes,
                             total_bytes=total_bytes,
                             counter=backend.entry_counter(testing=True))
    try:
        t_exit = backend.test_archive(
            runner,
            report.archive,
            progress_callback=tester,
            password=password,
            raw_sink=capture_test,
        )
    finally:
        tester.finish()
    report.rar_status = "OK" if t_exit == 0 else "FAILED"
    if backend.SUPPORTS_REPAIR and t_exit == backend.DAMAGE_EXIT:
        if not fix:
            report.problems.append(
                f"archive is damaged ({backend.TEST_LABEL} exit {t_exit}) — "
                "recovery record may allow repair, rerun with --fix"
            )
            report.ok = False
            return report
        ok, repaired, notes, problems = repair_flow(
            runner,
            report.archive,
            password=password,
            recipient_private_pem=recipient_private_pem,
            recipient_key_id=recipient_key_id,
            expected_files=expected_files,
            raw_sink=raw_sink,
        )
        report.repaired = repaired
        report.notes.extend(notes)
        if not ok:
            report.problems.extend(problems)
            report.ok = False
            return report
        # successful repair rewrote archive + sidecar: re-read metadata,
        # listing and re-run structural checks on the replaced archive so
        # the report never reflects stale pre-repair data.
        report.rar_status = "OK"
        if check_hash:
            report.sha256_status = "SKIPPED"
        post_ok = True
        post_problems: list[str] = []
        new_manifest: Manifest | None = None
        new_snapshot: Snapshot | None = None
        try:
            new_manifest = chain.load_manifest(runner, report.archive)
            new_snapshot = chain.load_snapshot(runner, report.archive)
        except EpochError as exc:
            report.files_status = "FAILED"
            post_ok = False
            post_problems.append(f"repaired archive metadata unreadable: {exc}")
        if (
            post_ok
            and new_manifest is not None
            and new_snapshot is not None
            and new_manifest.encryption == ENCRYPTION_DATA
        ):
            _, unlock_problem = _unlock_encrypted_manifest(
                runner,
                report.archive,
                new_manifest,
                recipient_private_pem=recipient_private_pem,
                recipient_key_id=recipient_key_id,
            )
            if unlock_problem is not None:
                post_ok = False
                post_problems.append(unlock_problem)
        new_entries = None
        if post_ok:
            new_entries = _list_archive(runner, report.archive, raw_sink=raw_sink)
            if new_entries is None:
                report.files_status = "FAILED"
                post_ok = False
                post_problems.append("listing of the repaired archive failed")
        if post_ok and new_manifest is not None and new_snapshot is not None and new_entries is not None:
            if new_manifest.archive_type == "full":
                post_expectation: dict[str, int] | None = {
                    e.fn: e.sz for e in new_snapshot.files if not e.skipped
                }
            else:
                post_expectation = expected_files
            post_problems += _structural_check(
                runner, report.archive, new_manifest, new_snapshot, post_expectation, new_entries
            )
            if post_problems:
                report.files_status = "FAILED"
                post_ok = False
        if post_ok and new_manifest is not None and new_snapshot is not None and new_entries is not None:
            manifest = new_manifest
            snapshot = new_snapshot
            entries = new_entries
            report.manifest = manifest
            report.snapshot = snapshot
            sha_mismatch = False
            sidecar_missing = False
            skip_structure = True
        else:
            report.problems.extend(post_problems)
            report.problems.append("repaired archive failed post-repair verification")
            report.notes.append("repaired archive failed post-repair verification")
            report.ok = False
            return report
    elif t_exit != 0:
        output = "(no output)"
        if test_result is not None:
            output = _tail(test_result.stdout() + "\n" + test_result.stderr())
        report.problems.append(f"{backend.TEST_LABEL} exited {t_exit}: {redact([output], password)[0]}")
        report.ok = False
        return report
    elif sha_mismatch:
        report.problems.append("sha256 mismatch: archive content differs from its sidecar")
        report.ok = False
        # the archive passed the integrity test, so also show the structural result

    # 6. structure ----------------------------------------------------------
    if not skip_structure:
        if manifest.archive_type == "full":
            expectation: dict[str, int] | None = {e.fn: e.sz for e in snapshot.files if not e.skipped}
        else:
            expectation = expected_files
        problems = _structural_check(runner, report.archive, manifest, snapshot, expectation, entries)
        if problems:
            report.files_status = "FAILED"
            report.problems.extend(problems)
            report.ok = False
            return report

    report.files_status = "PARTIAL" if manifest.archive_type == "diff" and expected_files is None else "OK"

    # 7. self-heal a missing sidecar ------------------------------------------
    if sidecar_missing:
        written, _ = write_sidecar_with_progress(report.archive)
        if not written:
            report.sha256_status = "FAILED"
            report.problems.append("sha256 sidecar could not be written after successful verification")
            report.ok = False
            return report
        report.notes.append(
            "sha256 sidecar was missing and has been regenerated after successful verification"
        )

    # 8. regenerate a mismatched sidecar only when explicitly accepted -------
    if sha_mismatch:
        if accept_new_hash:
            written, _ = write_sidecar_with_progress(
                report.archive, digest=actual_digest, backup_existing=True
            )
            if not written:
                report.problems.append(
                    "sha256 sidecar could not be regenerated after successful verification"
                )
                report.ok = False
                return report
            report.sha256_status = "SKIPPED"
            report.notes.append(
                "sha256 sidecar regenerated (archive passed structural checks; new hash accepted)"
            )
            # resolve the deferred mismatch problem recorded earlier
            report.problems = [
                p
                for p in report.problems
                if "sha256 mismatch: archive content differs from its sidecar" not in p
            ]
            report.ok = True
        else:
            if not any("sha256 mismatch" in p for p in report.problems):
                report.problems.append("sha256 mismatch: archive content differs from its sidecar")
            report.ok = False
            return report
    report.content_status = report.files_status
    return report


def _unlock_encrypted_manifest(
    runner: ArchiveRunner,
    archive: Path,
    manifest: Manifest,
    *,
    recipient_private_pem: bytes | None,
    recipient_key_id: str | None,
) -> tuple[bytes | None, str | None]:
    """DEK gate for one encrypted archive's manifest.

    Returns ``(password, problem)``: on success problem is None and
    password is the derived archive password; on any failure password is None
    and problem is the (already provenance-of-failure descriptive) report
    text. Missing key placeholders name exactly which piece of access is
    missing. Raises nothing.

    ``runner``/``archive`` are accepted for call-site symmetry with the
    rest of the module: the manifest is already parsed, so nothing is read
    here (service members -- including the legacy ``.sig`` member -- are
    never part of unlocking and are never read with a password).
    """
    if recipient_private_pem is None:
        return None, (
            "manifest is encrypted but no recipient private key was provided "
            "(the job's recipient_private.pem); the archive password cannot "
            "be derived"
        )
    try:
        return resolve_archive_password(manifest, recipient_private_pem, recipient_key_id), None
    except ArchiveUnlockError as exc:
        return None, str(exc)


def _list_archive(
    runner: ArchiveRunner,
    archive: Path,
    *,
    raw_sink: Callable[[str, object], None] | None = None,
) -> list[dict] | None:
    """List ``archive`` once with timing prints; None + logged problem on failure.

    The entry dicts are shared by the progress indicator (totals) and the
    structural cross-check, so the (slow on huge archives) listing runs once.
    """
    print(f"listing {archive.name} ...", flush=True)
    t_list = time.monotonic()
    try:
        backend = backend_for(runner)
        entries = backend.list_entries(
            runner, archive, raw_sink=_wrap_raw_sink(raw_sink, f"{backend.LIST_LABEL} {archive.name}")
        )
    except RuntimeError as exc:
        print(f"  listing failed: {exc}", flush=True)
        return None
    print(f"  listed {len(entries)} entries in {fmt_duration(time.monotonic() - t_list)}", flush=True)
    return entries


def _test_totals(entries: list[dict]) -> tuple[int, list[int] | None, int]:
    """Totals for the integrity test indicator from a parsed listing.

    Returns ``(entry count, cumulative unpacked sizes in listing order,
    total bytes)``; ``(0, None, 0)`` when nothing is known, in which case
    the indicator degrades to a plain counter.
    """
    if not entries:
        return 0, None, 0
    cum: list[int] = [0]
    total = 0
    for entry in entries:
        size = 0
        if str(entry.get("Type", "")).strip().lower() == "file":
            try:
                size = int(entry.get("Size", 0))
            except (TypeError, ValueError):
                size = 0
        total += size
        cum.append(total)
    return len(entries), cum, total


def _structural_check(
    runner: ArchiveRunner,
    archive: Path,
    manifest: Manifest,
    snapshot: Snapshot,
    expected_files: dict[str, int] | None,
    entries: list[dict],
) -> list[str]:
    """Service members + listing cross-check; ``expected_files=None`` skips
    the exact user-file check (diff archives without chain context).

    The legacy ``.backup/manifest.json.sig`` member of old archives is
    optional service metadata and is ignored entirely.

    ``entries`` is the shared listing (see :func:`_list_archive`); no second
    listing happens here.
    """
    backend = backend_for(runner)
    if backend.FORMAT == "7z":
        encryption_errors = backend.validate_encryption(entries, manifest.encryption == ENCRYPTION_DATA)
        if encryption_errors:
            return encryption_errors
    members = SERVICE_MEMBERS_FULL if manifest.archive_type == "full" else SERVICE_MEMBERS_DIFF
    svc_bytes: dict[str, bytes] = {}
    problems: list[str] = []
    for member in members:
        try:
            svc_bytes[member] = read_service_member(runner, archive, member)
        except Exception as exc:  # noqa: BLE001 — any read failure is a problem
            problems.append(f"service member {member} is unreadable: {exc}")
    if problems:
        return problems

    expected_config_sha = manifest.config_sha256
    actual_config_sha = hashlib.sha256(svc_bytes[".backup/config.yaml"]).hexdigest()
    if expected_config_sha != actual_config_sha:
        problems.append(
            f"manifest config_sha256={expected_config_sha} does not match "
            f"the embedded .backup/config.yaml (actual {actual_config_sha})"
        )

    files, folders, split_problems = split_entries(entries)
    problems.extend(split_problems)
    # Legacy archives carry a detached manifest-signature member. Signing is
    # gone, so exactly that one member is optional service metadata: never
    # required, never counted as a user file, never compared against the
    # snapshot. Only this exact normalized path is dropped (a real user file
    # such as "docs/contract.pdf.sig" stays a normal user file).
    files.pop(LEGACY_MANIFEST_SIGNATURE_MEMBER, None)

    if manifest.archive_type == "full":
        expected_folders = leaves(snapshot.empty_dirs)
    else:
        expected_folders = leaves(manifest.added_empty_dirs)

    problems += cross_check_entries(
        files,
        folders,
        expected_files or {},
        svc_bytes,
        expected_folders,
        exact_files=expected_files is not None,
    )

    # counters.files must describe exactly the stored user files
    stored_user_files = len(files) - sum(1 for m in members if m in files)
    claimed = manifest.counters.get("files")
    if isinstance(claimed, int) and claimed != stored_user_files:
        problems.append(
            f"manifest counters.files={claimed} but the archive stores {stored_user_files} user files"
        )
    return problems


# ---------------------------------------------------------------------------
# Repair flow
# ---------------------------------------------------------------------------


def repair_flow(
    runner: ArchiveRunner,
    archive: Path,
    *,
    password: bytes | None = None,
    recipient_private_pem: bytes | None = None,
    recipient_key_id: str | None = None,
    expected_files: dict[str, int] | None = None,
    raw_sink: Callable[[str, object], None] | None = None,
) -> tuple[bool, bool, list[str], list[str]]:
    """Repair ``archive`` via its recovery record.

    Returns ``(ok, repaired, notes, problems)``. The repaired copy is only
    substituted after it passes the integrity test, parses and cross-checks
    (svc members + folders; full archives also against their own snapshot);
    on any failure the fixed file is deleted and the original is left
    untouched.

    ``password`` (optional) travels via the bare ``-p`` + stdin forms to
    ``rar t``/``rar r`` run against an encrypted archive (the recovery -
    record repair itself does not need it, but the integrity test of the
    encrypted content does).
    """
    notes: list[str] = []
    problems: list[str] = []
    backend = backend_for(runner)
    if not backend.SUPPORTS_REPAIR:
        return False, False, notes, [f"--fix is not supported for {backend.FORMAT} archives"]
    archive = Path(archive)

    # free space for the fixed copy next to the archive
    try:
        size = archive.stat().st_size
        free = shutil.disk_usage(archive.parent).free
    except OSError as exc:
        return False, False, notes, [f"cannot assess free space for the repair: {exc}"]
    if free < size + size // 10:  # size * 1.1, integer math
        return False, False, notes, ["not enough free space next to the archive for the repaired copy"]

    print(f"repairing {archive.name} via the recovery record ...", flush=True)
    try:
        fixed = backend.repair(
            runner, archive, password=password,
            raw_sink=_wrap_raw_sink(raw_sink, f"{backend.FORMAT} r {archive.name}", password),
        )
    except RuntimeError as exc:
        backend.cleanup_repair_artifacts(archive)
        return False, False, notes, redact([f"repair failed: {exc}"], password)

    ok = True
    # one listing of the fixed copy: feeds both the test indicator and the
    # structural cross-check below
    fixed_entries = _list_archive(runner, fixed, raw_sink=raw_sink)
    if fixed_entries is None:
        problems.append("listing of the repaired copy failed")
        ok = False
    total_files, cum_bytes, total_bytes = _test_totals(fixed_entries or [])
    print(f"testing repaired copy {fixed.name} ...", flush=True)
    label = f"{backend.TEST_LABEL} (repaired)"
    tester = PercentProgress(label, total_files, cum_bytes=cum_bytes,
                             total_bytes=total_bytes,
                             counter=backend.entry_counter(testing=True))
    try:
        fixed_exit = backend.test_archive(
            runner,
            fixed,
            progress_callback=tester,
            password=password,
            raw_sink=_wrap_raw_sink(raw_sink, f"{label} {fixed.name}", password),
        )
    finally:
        tester.finish()
    if fixed_exit != 0:
        problems.append(f"repaired copy {fixed.name} failed the integrity test")
        ok = False
    manifest: Manifest | None = None
    snapshot: Snapshot | None = None
    try:
        manifest = chain.load_manifest(runner, fixed)
        snapshot = chain.load_snapshot(runner, fixed)
    except EpochError as exc:
        problems.append(f"repaired copy metadata unreadable: {exc}")
        ok = False
    if ok and fixed_entries is not None and manifest is not None and snapshot is not None:
        # Encrypted manifests: unlock the DEK on the repaired copy before
        # any structural check.
        if manifest.encryption == ENCRYPTION_DATA:
            _, unlock_problem = _unlock_encrypted_manifest(
                runner,
                fixed,
                manifest,
                recipient_private_pem=recipient_private_pem,
                recipient_key_id=recipient_key_id,
            )
            if unlock_problem is not None:
                problems.append(unlock_problem)
                ok = False
        if ok:
            expectation = None
            if manifest.archive_type == "full":
                expectation = {e.fn: e.sz for e in snapshot.files if not e.skipped}
            elif expected_files is not None:
                expectation = expected_files
            problems += _structural_check(runner, fixed, manifest, snapshot, expectation, fixed_entries)
            if problems:
                ok = False

    if not ok:
        try:
            fixed.unlink()
        except OSError:
            pass
        backend.cleanup_repair_artifacts(archive)
        return False, False, notes, problems

    os.replace(winapi_path(fixed), winapi_path(archive))
    backend.cleanup_repair_artifacts(archive)
    written, _ = write_sidecar_with_progress(archive, backup_existing=True)
    if written:
        notes.append("repaired via recovery record; sidecar updated")
    else:
        notes.append("repaired via recovery record; sidecar write failed")
    return True, True, notes, problems


# ---------------------------------------------------------------------------
# Chain verification
# ---------------------------------------------------------------------------


def _apply_linkage_checks(
    report: VerifyReport,
    reports: list[VerifyReport],
    *,
    full_name: str | None,
    full_problem: str,
) -> None:
    """Append the chain-linkage notes/problems of one diff report."""
    manifest = report.manifest
    if manifest is None or manifest.archive_type != "diff":
        return
    if full_problem:
        report.problems.append(f"epoch has no resolvable full archive: {full_problem}")
    elif full_name is None:
        report.notes.append("epoch has no full archive; base_full linkage was not checked")
    elif manifest.base_full != full_name:
        report.problems.append(
            f"manifest.base_full={manifest.base_full!r} does not match the epoch full archive {full_name!r}"
        )
    prev_name = manifest.previous_filename
    prev = next((r for r in reports if r.archive.name == prev_name), None)
    if prev_name is None:
        report.problems.append("diff manifest has no previous_filename")
    elif prev is None and chain.is_full_name(prev_name):
        report.notes.append(
            f"previous archive {prev_name} is missing (the epoch's full "
            f"archive); linkage to it was not checked"
        )
    elif prev is None or prev.manifest is None:
        report.problems.append(f"previous archive {prev_name!r} is missing or unreadable")
    else:
        if manifest.previous_filename != prev.manifest.filename:
            report.problems.append(
                f"manifest.previous_filename={manifest.previous_filename!r} "
                f"does not match the actual previous archive name "
                f"{prev.manifest.filename!r}"
            )
        if manifest.previous_manifest_id != prev.manifest.manifest_id:
            report.problems.append(
                f"manifest.previous_manifest_id={manifest.previous_manifest_id!r} "
                f"does not match {prev.manifest.filename!r} id "
                f"{prev.manifest.manifest_id!r}"
            )


def _created_sort_key(value: str) -> tuple[datetime, int] | None:
    """Strict UTC ordering key retaining all seven fractional digits."""
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,7}))?(Z|[+-]\d\d:\d\d)", value)
    if match is None:
        return None
    try:
        dt = datetime.fromisoformat(match.group(1) + match.group(3).replace("Z", "+00:00"))
    except ValueError:
        return None
    fraction = (match.group(2) or "").ljust(7, "0")
    utc = dt.astimezone(UTC).replace(microsecond=0)
    return utc.replace(microsecond=int(fraction or "0") // 10), int(fraction or "0") % 10


def _created_utc_label(value: str) -> str:
    """Render a valid manifest timestamp in UTC without dropping 100 ns precision."""
    key = _created_sort_key(value)
    if key is None:
        return f"{value} (invalid UTC)"
    dt, last_tick = key
    label = dt.strftime("%Y-%m-%dT%H:%M:%S")
    ticks = dt.microsecond * 10 + last_tick
    return f"{label}.{ticks:07d}Z" if ticks else f"{label}Z"


def _analyze_main_chain(
    reports: list[VerifyReport],
    full_name: str | None,
) -> ChainAnalysis:
    """Validate manifest edges and select deterministic main/fork branches."""
    by_name = {r.archive.name: r for r in reports}
    valid: dict[str, list[VerifyReport]] = {}
    gaps: list[tuple[str, str]] = []
    fork_details: list[ForkDetail] = []
    virtual_children: dict[tuple[str, str], list[VerifyReport]] = {}
    for r in reports:
        m = r.manifest
        if m is None or m.archive_type != "diff":
            continue
        prev_name = m.previous_filename or ""
        prev = by_name.get(prev_name)
        tolerated = (
            prev is None
            and full_name is None
            and m.previous_filename is not None
            and chain.is_full_name(m.previous_filename)
        )
        if tolerated:
            r.missing_full = m.previous_filename
            r.notes.append(
                f"previous archive {m.previous_filename} is missing "
                "(the epoch's full archive); linkage to it was not checked"
            )
            # Missing-full references are a virtual root. Both fields are
            # part of the key: manifests claiming different full IDs do not
            # silently compete in the same fork.
            virtual_children.setdefault(
                (m.previous_filename, m.previous_manifest_id or ""), []
            ).append(r)
            continue
        reason = None
        if prev is None or prev.manifest is None:
            reason = f"previous archive {m.previous_filename!r} is missing or unreadable"
        elif prev_name >= r.archive.name:
            reason = "forward or self previous_filename link is invalid (GAP)"
        elif m.previous_filename != prev.manifest.filename:
            reason = "previous_filename does not match the referenced manifest filename (GAP)"
        elif m.previous_manifest_id != prev.manifest.manifest_id:
            reason = (
                f"manifest.previous_manifest_id={m.previous_manifest_id!r} does not match "
                f"{prev.manifest.filename!r} id {prev.manifest.manifest_id!r} (GAP)"
            )
        if reason:
            r.chain_label = "GAP"
            r.chain_status = "FAILED"
            r.chain_problems.append(reason)
            r.chain_reason = reason
            gaps.append((r.archive.name, reason))
        else:
            valid.setdefault(prev_name, []).append(r)
    roots = sorted(
        (r for r in reports if r.manifest and r.manifest.archive_type == "full"), key=lambda r: r.archive.name
    )
    main: set[str] = {roots[0].archive.name} if roots else set()
    parent = roots[0].archive.name if roots else None
    queue: list[tuple[str, bool]] = []
    if parent:
        queue.append((parent, True))
    if parent is None and full_name is None:
        # A single missing-full identity can seed a legacy chain. Conflicting
        # missing-full identities are separate gaps, not competing epochs.
        if len(virtual_children) == 1:
            root, children = next(iter(virtual_children.items()))
            virtual_name = f"{root[0]} [{root[1]}]"
            queue.append((virtual_name, True))
            valid[virtual_name] = children
        elif len(virtual_children) > 1:
            for (missing_name, missing_id), children in virtual_children.items():
                reason = (
                    f"conflicting missing-full reference {missing_name!r} "
                    f"with manifest id {missing_id!r}"
                )
                for child in children:
                    child.chain_label = "GAP"
                    child.chain_status = "FAILED"
                    child.chain_reason = reason
                    child.chain_problems.append(reason)
                    gaps.append((child.archive.name, reason))

    visited: set[str] = set()
    while queue:
        parent, is_main_parent = queue.pop(0)
        if parent in visited:
            continue
        visited.add(parent)
        children = valid.get(parent, [])
        if not children:
            continue
        # Only readable diff manifests enter the child lists above.
        child_manifests = {c.archive.name: c.manifest for c in children if c.manifest is not None}
        keys = {name: _created_sort_key(m.created_utc) for name, m in child_manifests.items()}
        if any(key is None for key in keys.values()):
            for c in children:
                c.chain_status = "FAILED"
                reason = "invalid created_utc; fork winner cannot be selected"
                c.chain_problems.append(reason)
                c.chain_reason = reason
            continue
        winner = min(children, key=lambda c: (keys[c.archive.name], c.archive.name))
        winner_utc = child_manifests[winner.archive.name].created_utc
        rejected = [c for c in children if c is not winner]
        descendants: dict[str, list[str]] = {}
        for child in rejected:
            found: set[str] = set()
            pending = [child.archive.name]
            while pending:
                node = pending.pop()
                for descendant in valid.get(node, []):
                    if descendant.archive.name not in found:
                        found.add(descendant.archive.name)
                        pending.append(descendant.archive.name)
            descendants[child.archive.name] = sorted(found)
            for name in found:
                descendant = by_name[name]
                if descendant.chain_status == "unchecked":
                    descendant.chain_label = "SIDE"
                    descendant.chain_status = "FRAGMENT"
                    descendant.chain_reason = (
                        f"off-main descendant of rejected fork child {child.archive.name}"
                    )
            child.chain_status = "FORK"
            child.chain_label = "FORK"
            child.fork_parent = child_manifests[child.archive.name].previous_filename
            child.fork_winner = winner.archive.name
            child.chain_reason = (
                f"fork child of {parent} rejected; {winner.archive.name} selected "
                f"({winner_utc} UTC)"
            )
            child.chain_problems.append(child.chain_reason)
        if rejected:
            fork_details.append(ForkDetail(
                parent=parent, winner=winner.archive.name,
                winner_utc=winner_utc,
                rejected=[(c.archive.name, child_manifests[c.archive.name].created_utc) for c in rejected],
                descendants=descendants,
            ))
        if is_main_parent:
            main.add(winner.archive.name)
        else:
            winner.chain_status = "FRAGMENT"
            winner.chain_reason = "descendant of a rejected fork branch"
        queue.append((winner.archive.name, is_main_parent))

    # Descendants below broken links are disconnected even when their local
    # parent->child manifest reference is internally valid.
    for gap_name, gap_reason in gaps:
        pending = [gap_name]
        seen: set[str] = set()
        while pending:
            node = pending.pop()
            for descendant in valid.get(node, []):
                if descendant.archive.name in seen:
                    continue
                seen.add(descendant.archive.name)
                if descendant.archive.name not in main and descendant.chain_status != "FORK":
                    descendant.chain_status = "FRAGMENT"
                    descendant.chain_reason = f"disconnected below GAP {gap_name}: {gap_reason}"
                pending.append(descendant.archive.name)

    for r in reports:
        if r.manifest and r.manifest.archive_type == "diff":
            r.off_main = r.archive.name not in main
            if r.off_main and r.chain_status == "unchecked":
                r.chain_status = "FRAGMENT"
                r.chain_reason = "disconnected/off the selected main chain"
                r.chain_problems.append(r.chain_reason)
            elif r.chain_status == "unchecked":
                r.chain_status = "OK"
        if r.manifest is None:
            r.chain_label = "UNREADABLE"
        elif r.chain_label == "-":
            if r.chain_status == "FRAGMENT":
                r.chain_label = "FRAGMENT"
            elif r.chain_status == "FAILED" or r.chain_problems:
                r.chain_label = "FAILED"
            else:
                r.chain_label = "BASE" if r.manifest.archive_type == "full" else "MAIN"
    return ChainAnalysis(
        main=sorted(main),
        gaps=sorted(set(gaps)),
        forks=sorted(fork_details, key=lambda f: (f.parent, f.winner)),
    )


def _print_chain_analysis(analysis: ChainAnalysis) -> None:
    """Print the linkage section before any snapshot or archive-content work."""
    print("Main chain: " + (" -> ".join(analysis.main) if analysis.main else "(none)"))
    for fork in analysis.forks:
        print(
            f"Fork at {fork.parent}: MAIN {fork.winner} "
            f"created_utc={_created_utc_label(fork.winner_utc)}"
        )
        for rejected, rejected_utc in sorted(fork.rejected):
            descendants = fork.descendants.get(rejected, [])
            branch = ", ".join(descendants) if descendants else "(none)"
            print(
                f"  FORK rejected {rejected} "
                f"created_utc={_created_utc_label(rejected_utc)}; "
                f"winner={fork.winner}; off-main descendants: {branch}"
            )
    for gap_name, reason in analysis.gaps:
        print(f"GAP {gap_name}: {reason}")


def verify_chain(
    runner: ArchiveRunner,
    epoch_dir: Path,
    *,
    fix: bool = False,
    accept_new_hash: bool = False,
    recipient_private_pem: bytes | None = None,
    recipient_key_id: str | None = None,
    check_hash: bool = True,
    check_archiver: bool = False,
    raw_sink: Callable[[str, object], None] | None = None,
) -> list[VerifyReport]:
    """Analyze every manifest first, then snapshots and archive contents.

    With ``check_archiver=False`` snapshots and exact diff expectations are
    not loaded and only sidecar hashes are checked (or, when ``check_hash``
    is also False, only the chain linkage analysis runs).
    """
    backend = backend_for(runner)
    if fix and not backend.SUPPORTS_REPAIR:
        raise EpochError(f"--fix is not supported for {backend.FORMAT} archives")
    archives = chain.epoch_archives(epoch_dir)
    if not archives:
        raise EpochError(f"epoch {Path(epoch_dir).name} contains no archives")
    print(f"preparing chain verification ({len(archives)} archives) ...", flush=True)

    # Phase 1: every manifest, strictly in archive-name order. Do not read a
    # snapshot or start content verification until all linkage is analyzed.
    manifests: dict[str, Manifest] = {}
    errors: dict[str, str] = {}
    t_meta = time.monotonic()
    for archive in archives:
        try:
            manifests[archive.name] = chain.load_manifest(runner, archive)
        except EpochError as exc:
            errors[archive.name] = str(exc)
    print(f"  metadata loaded in {fmt_duration(time.monotonic() - t_meta)}", flush=True)
    resolved_full, full_problem = _resolve_epoch_full(epoch_dir)
    full_name = resolved_full.name if resolved_full is not None else None

    reports: list[VerifyReport] = []
    for archive in archives:
        report = VerifyReport(
            archive=archive, ok=True, manifest=manifests.get(archive.name))
        if report.manifest is None:
            report.problems.append(
                "manifest/files.json unreadable: "
                + errors.get(archive.name, "unknown error"))
            report.chain_status = "FAILED"
        if full_problem:
            report.chain_problems.append(
                f"epoch full archive is not uniquely resolvable: {full_problem}")
        if report.manifest and report.manifest.archive_type == "diff":
            if not full_problem and full_name is None:
                report.notes.append(
                    "epoch has no full archive; base_full linkage was not checked")
            elif (not full_problem
                  and report.manifest.base_full != full_name):
                report.chain_problems.append(
                    f"manifest.base_full={report.manifest.base_full!r} does not match "
                    f"the epoch full archive {full_name!r}")
        reports.append(report)

    # Phase 2: resolve references and emit linkage diagnostics before touching
    # snapshots, listings, hashes, or integrity tests.
    analysis = _analyze_main_chain(reports, full_name)
    for report in reports:
        if report.chain_status in ("unchecked", "OK") and report.chain_problems:
            report.chain_status = "FAILED"
        elif report.chain_status == "unchecked":
            report.chain_status = "FAILED" if report.chain_problems else "OK"
    _print_chain_analysis(analysis)
    for report in reports:
        for problem in report.chain_problems:
            if "base_full" in problem or "uniquely resolvable" in problem:
                print(f"Chain issue {report.archive.name}: {problem}")

    # Linkage-only deliberately stops here; hash-only mode also avoids snapshots.
    if not check_hash and not check_archiver:
        for report in reports:
            report.notes.append(_CHAIN_ONLY_NOTE.format(test_label=backend.TEST_LABEL))
            report.content_status = "NOT CHECKED"
            report.problems.extend(p for p in report.chain_problems if p not in report.problems)
            report.ok = not report.problems
        return reports

    # Phase 3: snapshots and exact diff expectations are only read/derived
    # after chain analysis has completed, and only when the archiver checks run.
    snapshots: dict[str, Snapshot] = {}
    if check_archiver:
        for archive in archives:
            if archive.name not in manifests:
                continue
            try:
                snapshots[archive.name] = chain.load_snapshot(runner, archive)
            except EpochError as exc:
                errors[archive.name] = str(exc)

    expectations: dict[str, dict[str, int]] = {}
    if check_archiver:
        for name, manifest in manifests.items():
            if manifest.archive_type != "diff":
                continue
            prev_name = manifest.previous_filename or ""
            previous = manifests.get(prev_name)
            before, after = snapshots.get(prev_name), snapshots.get(name)
            if (previous is not None and before is not None and after is not None
                    and manifest.previous_filename == previous.filename
                    and previous.filename < name
                    and manifest.previous_manifest_id == previous.manifest_id):
                added = diffing.compute_diff(before, after).added
                fmap = after.file_map()
                expectations[name] = {fn: fmap[fn].sz for fn in added if fn in fmap}

    # Phase 4: expensive per-archive checks always visit every archive.
    for report in reports:
        checked = verify_archive(
            runner, report.archive, fix=fix, accept_new_hash=accept_new_hash,
            expected_files=expectations.get(report.archive.name),
            recipient_private_pem=recipient_private_pem,
            recipient_key_id=recipient_key_id,
            check_hash=check_hash, check_archiver=check_archiver,
            raw_sink=raw_sink)
        report.sha256_status = checked.sha256_status
        report.rar_status = checked.rar_status
        report.files_status = checked.files_status
        report.repaired = checked.repaired
        report.notes.extend(checked.notes)
        report.problems.extend(checked.problems)
        report.content_problems = list(checked.problems)
        report.manifest = report.manifest or checked.manifest
        report.snapshot = report.snapshot or checked.snapshot
        if checked.problems:
            report.content_status = "FAILED"
        elif not check_archiver:
            report.content_status = "HASH ONLY"
        elif (report.manifest is not None
              and report.manifest.archive_type == "diff"
              and report.archive.name not in expectations):
            report.content_status = "PARTIAL"
            report.notes.append(
                "content check PARTIAL: exact diff file expectations unavailable "
                "without a valid previous snapshot")
        else:
            report.content_status = "OK"
        report.problems.extend(p for p in report.chain_problems if p not in report.problems)
        report.ok = not report.problems
    return reports


def _resolve_epoch_full(epoch_dir: Path) -> tuple[Path | None, str]:
    """``epoch_full_or_none`` with the error text kept for the report."""
    try:
        return chain.epoch_full_or_none(epoch_dir), ""
    except EpochError as exc:
        return None, str(exc)


def _print_report(report: VerifyReport) -> None:
    """Human-readable one-archive output used by cmd_verify."""
    status = "OK" if report.ok else "FAILED"
    print(f"{status} {report.archive.name}")
    if report.chain_status != "unchecked" or report.content_status != "unchecked":
        print(f"  chain: {report.chain_status}; file-check: {report.content_status}")
    stream = sys.stdout
    for note in report.notes:
        print(f"note: {note}", file=stream)
    if not report.ok:
        stream = sys.stderr
    for problem in report.problems:
        print(f"error: {problem}", file=stream)


def print_reports(reports: list[VerifyReport]) -> None:
    """Print a list of verify reports (public helper for the runner)."""
    for report in reports:
        _print_report(report)
