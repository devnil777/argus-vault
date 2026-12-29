"""Verification tests: intact, sidecar healing, real damage + repair, chain."""

import hashlib
import os
import re
import shutil
import time
import uuid

import conftest
import pytest
from conftest import member_text, run_cli, stored_files

from backuper import crypto, rar_runner
from backuper.archiver import sha256_file
from backuper.models import (
    ENCRYPTION_DATA,
    LEGACY_MANIFEST_SIGNATURE_MEMBER,
    FileEntry,
    Snapshot,
    json_bytes,
    json_bytes_compact,
)
from backuper.verify import repair_flow, verify_archive, verify_chain

pytestmark = pytest.mark.skipif(conftest.RAR_PATH is None, reason="Rar.exe not found")

# Real keypairs, generated once per module (RSA-3072 keygen is slowish).
_RECIPIENT = None   # (private_pem, public_pem, key_id)


def _recipient():
    global _RECIPIENT
    if _RECIPIENT is None:
        _RECIPIENT = crypto.generate_recipient_keypair()
    return _RECIPIENT


def _make_full_and_diff(job):
    """full with blob1, diff adding blob2 (both ~4 MiB so the diff archive
    has a recovery record big enough to absorb the 64 KiB test damage)."""
    job.make_source(**{"blob1.bin": os.urandom(4 * 1024 * 1024)})
    assert run_cli(["full", job.dir]) == 0
    full = job.full_archive()
    job.make_source(**{"blob2.bin": os.urandom(4 * 1024 * 1024)})
    assert run_cli(["diff", job.dir]) == 0
    diff = job.tip()
    assert diff != full
    return full, diff


def test_verify_intact_single_and_chain(job, capsys):
    _make_full_and_diff(job)
    assert run_cli(
        ["verify", job.dir, "--scope", "last", "--archiver-test", "yes"]) == 0
    out = capsys.readouterr().out
    assert "sha256 check:" in out
    assert "rar t:" in out
    assert "listed" in out
    assert "reading archive metadata" in out
    assert "listing " in out
    assert run_cli(["verify", job.dir, "--archiver-test", "yes"]) == 0
    chain_out = capsys.readouterr().out
    assert "preparing chain verification (" in chain_out
    assert "metadata loaded in" in chain_out


def test_verify_regenerates_missing_sidecar(job, capsys):
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0
    full = job.full_archive()
    sidecar = full.with_name(full.name + ".sha256")
    sidecar.unlink()

    assert run_cli(
        ["verify", job.dir, "--scope", "last", "--archiver-test", "yes"]) == 0
    assert sidecar.is_file()
    out = capsys.readouterr().out
    assert "regenerated" in out
    m = re.fullmatch(rf"([0-9a-f]{{64}}) \*{re.escape(full.name)}\n",
                     sidecar.read_text(encoding="utf-8"))
    assert m and m.group(1) == sha256_file(full)


def test_verify_tampered_sidecar_fails_then_fix_regenerates(job, capsys):
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0
    full = job.full_archive()
    sidecar = full.with_name(full.name + ".sha256")

    # 1) mismatch + --fix: still fails, sidecar unchanged, no backup
    sidecar.write_text("0" * 64 + " *" + full.name + "\n", encoding="utf-8")
    assert run_cli(
        ["verify", job.dir, "--scope", "last", "--archiver-test", "yes",
         "--fix"]) == 3
    captured = capsys.readouterr()
    assert "sha256 mismatch" in captured.err + captured.out
    assert sidecar.read_text(encoding="utf-8") == "0" * 64 + " *" + full.name + "\n"
    assert list(full.parent.glob(full.name + ".sha256.bak-*")) == []

    # 2) mismatch + --accept-new-hash: succeeds, sidecar updated, backup kept
    assert run_cli(
        ["verify", job.dir, "--scope", "last", "--archiver-test", "yes",
         "--accept-new-hash"]) == 0
    m = re.fullmatch(r"([0-9a-f]{64}) \*" + re.escape(full.name) + r"\n",
                      sidecar.read_text(encoding="utf-8"))
    assert m and m.group(1) == sha256_file(full)
    baks = list(full.parent.glob(full.name + ".sha256.bak-*"))
    assert baks
    assert baks[0].read_text(encoding="utf-8").split()[0] == "0" * 64

    # 3) mismatch + --accept-new-hash + structural failure: fails, no regen
    for b in full.parent.glob(full.name + ".sha256.bak-*"):
        b.unlink()
    sidecar.write_text("0" * 64 + " *" + full.name + "\n", encoding="utf-8")
    import subprocess
    subprocess.run([str(conftest.RAR_PATH), "d", "-inul", str(full), "a"],
                   check=True)
    assert run_cli(
        ["verify", job.dir, "--scope", "last", "--archiver-test", "yes",
         "--accept-new-hash"]) == 3
    captured = capsys.readouterr()
    assert "sha256 mismatch" in captured.err + captured.out
    assert sidecar.read_text(encoding="utf-8") == "0" * 64 + " *" + full.name + "\n"
    assert list(full.parent.glob(full.name + ".sha256.bak-*")) == []

def test_verify_real_damage_fails_then_fix_repairs(job, tmp_path, capsys):
    _full, diff = _make_full_and_diff(job)
    pristine = tmp_path / "pristine.rar"
    shutil.copy2(diff, pristine)

    # 64 KiB continuous damage at ~40% of the diff archive
    raw = bytearray(pristine.read_bytes())
    pos = int(len(raw) * 0.4)
    raw[pos:pos + 65536] = os.urandom(65536)
    diff.write_bytes(bytes(raw))

    try:
        assert run_cli(
            ["verify", job.dir, "--scope", "last", "--archiver-test", "yes"]) == 3
        assert "damaged" in capsys.readouterr().err

        assert run_cli(
            ["verify", job.dir, "--scope", "last", "--archiver-test", "yes",
             "--fix"]) == 0
        assert run_cli(["verify", job.dir, "--archiver-test", "yes"]) == 0

        # the repaired archive must not have left repair artifacts behind
        assert list(diff.parent.glob("fixed.*")) == []
        assert list(diff.parent.glob("rebuilt.*")) == []
    except BaseException:
        shutil.copy2(pristine, diff)   # leave the job consistent on failure
        raise


def test_repair_flow_needs_no_signing_material(job, tmp_path):
    """repair_flow is pure recovery-record + structural work: no signatures."""
    _full, diff = _make_full_and_diff(job)
    pristine = tmp_path / "pristine_repair.rar"
    shutil.copy2(diff, pristine)

    raw = bytearray(pristine.read_bytes())
    pos = int(len(raw) * 0.4)
    raw[pos] ^= 0xFF                  # one flipped byte: CRC damage, repairable
    diff.write_bytes(bytes(raw))

    ok, repaired, _notes, problems = repair_flow(job.rar, diff)
    assert ok, problems
    assert repaired
    report = verify_archive(job.rar, diff, fix=False, check_archiver=True)
    assert report.ok, report.problems
    assert list(diff.parent.glob("fixed.*")) == []
    assert list(diff.parent.glob("rebuilt.*")) == []


def test_chain_verify_tolerates_missing_full_with_notes(job, capsys):
    # A deleted full archive must not fail the chain: the diff chain still
    # verifies, with notes saying the full (and the linkage to it) is gone.
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0
    full_name = job.full_archive().name
    job.make_source(b="y")
    assert run_cli(["diff", job.dir]) == 0

    job.full_archive().unlink()        # full gone, diff still there

    rc = run_cli(["verify", job.dir, "--archiver-test", "yes"])
    assert rc == 0
    captured = capsys.readouterr()
    assert "note: epoch has no full archive; base_full linkage was not checked" in captured.out
    assert f"note: previous archive {full_name} is missing" in captured.out
    assert "linkage to it was not checked" in captured.out
    assert "FAILED" not in captured.out + captured.err
    assert "error:" not in captured.out + captured.err


def test_verify_chain_checks_linkage_metadata(job):
    # A healthy chain must pass --chain verification with exact per-diff
    # expectations derived from the previous archive's snapshot.
    job.make_source(**{"a.txt": "1", "sub/old.txt": "o"})
    assert run_cli(["full", job.dir]) == 0
    (job.src / "a.txt").write_bytes(b"2")
    (job.src / "sub" / "old.txt").unlink()
    assert run_cli(["diff", job.dir]) == 0

    assert run_cli(["verify", job.dir, "--archiver-test", "yes"]) == 0
    diff = job.tip()
    files, _ = stored_files(job, diff)
    assert "a.txt" in files and "sub/old.txt" not in files
    assert member_text(job, diff, ".backup/delete_files.txt").splitlines() == \
        ["sub/old.txt"]


# ---------------------------------------------------------------------------
# Encrypted archives: DEK unlock + password-bearing rar t
# (real archives built from the production create_step primitives: step 1
# stores the OPEN service members, step 2 adds the encrypted user files)
# ---------------------------------------------------------------------------

_VALID_CONFIG = b"source: C:/nonexistent-source\n"

_ENCRYPTED_MANIFEST_KEYS = {
    "schema_version": 1,
    "created_utc": "2026-01-01T00:00:00Z",
    "config_name": "config.yaml",
    "script_version": "0.2.0",
    "rar_version": "7.22",
}


def _craft_encrypted_full(rar, tmp_path, *, target, dek, recipient,
                          content=None, extra_members=None,
                          user_files=None, snapshot_entries=None):
    """Create a real encrypted FULL archive via the two-step production flow.

    Step 1 stores the OPEN ``.backup/`` members (manifest wrapping ``dek``
    for ``recipient``), step 2 adds the user files encrypted with
    ``crypto.password_for_rar(dek)``. Returns the archive path (the password
    is derivable by the caller via ``crypto.password_for_rar(dek)``).

    ``extra_members`` adds further OPEN members to step 1 (e.g. a legacy
    ``.backup/manifest.json.sig``); ``user_files``/``snapshot_entries``
    override the default single ``data.bin`` payload and its snapshot
    expectation (a deliberately wrong size in ``snapshot_entries`` makes the
    structural check fail).
    """
    content = b"payload-" * 8 if content is None else content
    _private_recipient_pem, public_pem, _rid = recipient
    if user_files is None:
        user_files = {"data.bin": content}
    if snapshot_entries is None:
        mt_ns = time.time_ns()
        snapshot_entries = [
            FileEntry(fn=fn, sz=len(data), mt_ns=mt_ns)
            for fn, data in user_files.items()
        ]
    wrapped = crypto.wrap_key(public_pem, dek)
    manifest_data = {
        **_ENCRYPTED_MANIFEST_KEYS,
        "manifest_id": str(uuid.uuid4()),
        "filename": target.name,
        "archive_type": "full",
        "config_sha256": hashlib.sha256(_VALID_CONFIG).hexdigest(),
        "sources": ["C:/nonexistent-source"],
        "base_full": target.name,
        "previous_manifest_id": None,
        "previous_filename": None,
        "excludes": {"extensions": [], "dirs": []},
        "added_empty_dirs": [],
        "counters": {"files": len(user_files), "empty_dirs": 0, "skipped": 0,
                     "bytes": sum(len(d) for d in user_files.values()),
                     "deleted_files": 0, "deleted_dirs": 0, "added_empty_dirs": 0},
        "encryption": ENCRYPTION_DATA,
        "wrapped_keys": [wrapped.to_json()],
    }
    snapshot = Snapshot(files=snapshot_entries, empty_dirs=[])
    members = {
        ".backup/manifest.json": json_bytes(manifest_data),
        ".backup/files.json": json_bytes_compact(snapshot.to_json()),
        ".backup/config.yaml": _VALID_CONFIG,
    }
    if extra_members:
        members.update(extra_members)

    staging = tmp_path / "stage_encrypted"
    src = tmp_path / "src_encrypted"
    src.mkdir(parents=True, exist_ok=True)
    for rel, data in members.items():
        p = staging / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    for rel, data in user_files.items():
        p = src.joinpath(*rel.split("/"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    svc_names = [rel.replace("/", "\\") for rel in members]
    res = rar_runner.create_step(rar, target, staging, svc_names,
                                 final=False, compression=0)
    assert res.ok, res.stdout() + res.stderr()
    password = crypto.password_for_rar(dek)
    res = rar_runner.create_step(
        rar, target, src, [fn.replace("/", "\\") for fn in user_files],
        final=True, compression=0, password=password)
    assert res.ok, res.stdout() + res.stderr()
    return target


def test_verify_encrypted_archive_ok(rar, tmp_path):
    dek = crypto.generate_archive_password()
    target = tmp_path / "2026-01-01_000000_full.rar"
    _craft_encrypted_full(
        rar, tmp_path, target=target, dek=dek, recipient=_recipient(),
        extra_members={
            LEGACY_MANIFEST_SIGNATURE_MEMBER: b'{"legacy": "signature"}\n',
        })
    # sanity: the sealed content is NOT testable with a wrong password
    assert rar_runner.test_archive(rar, target, password=b"0" * 64) == 11

    report = verify_archive(
        rar, target, fix=False, check_archiver=True,
        recipient_private_pem=_recipient()[0],
        recipient_key_id=_recipient()[2])
    assert report.ok, report.problems
    assert report.manifest.encryption == ENCRYPTION_DATA


def test_verify_encrypted_without_private_key_reports_missing_key(
        rar, tmp_path, capsys):
    dek = crypto.generate_archive_password()
    target = tmp_path / "2026-01-01_000004_full.rar"
    _craft_encrypted_full(rar, tmp_path, target=target, dek=dek,
                          recipient=_recipient())

    report = verify_archive(rar, target, fix=False, check_archiver=True)   # no keys at all
    assert not report.ok
    problem = "\n".join(report.problems)
    assert "no recipient private key was provided" in problem
    assert dek.hex() not in problem                  # never leak the secret
    out = capsys.readouterr().out
    assert "testing " not in out                     # unlock gate before rar t


def test_verify_encrypted_ignores_legacy_sig_member_but_flags_user_sig(
        rar, tmp_path):
    """Only the exact legacy service member is ignored; a user *.sig is not."""
    dek = crypto.generate_archive_password()
    target = tmp_path / "2026-01-01_000006_full.rar"
    user_files = {
        "data.bin": b"payload-" * 4,
        "docs/contract.pdf.sig": b"a real user file that merely ends in .sig",
    }
    mt_ns = time.time_ns()
    snapshot_entries = [
        FileEntry(fn="data.bin", sz=len(user_files["data.bin"]), mt_ns=mt_ns),
        # deliberately wrong size: the USER .sig file must be reported
        FileEntry(fn="docs/contract.pdf.sig",
                  sz=len(user_files["docs/contract.pdf.sig"]) + 7, mt_ns=mt_ns),
    ]
    _craft_encrypted_full(
        rar, tmp_path, target=target, dek=dek, recipient=_recipient(),
        user_files=user_files, snapshot_entries=snapshot_entries,
        extra_members={
            LEGACY_MANIFEST_SIGNATURE_MEMBER: b'{"legacy": "signature"}\n',
        })

    listing = rar_runner.list_entries(rar, target)
    names = {str(e.get("Name", "")).replace("\\", "/") for e in listing}
    assert LEGACY_MANIFEST_SIGNATURE_MEMBER in names   # present, yet ignored

    report = verify_archive(
        rar, target, fix=False, check_archiver=True,
        recipient_private_pem=_recipient()[0],
        recipient_key_id=_recipient()[2])
    assert not report.ok
    problems = "\n".join(report.problems)
    assert "docs/contract.pdf.sig" in problems
    assert "size mismatch" in problems
    assert LEGACY_MANIFEST_SIGNATURE_MEMBER not in problems
    assert "counters.files" not in problems            # .sig not counted as a file


def test_verify_encrypted_wrong_recipient_key_fails_gracefully(rar, tmp_path):
    dek = crypto.generate_archive_password()
    target = tmp_path / "2026-01-01_000005_full.rar"
    _craft_encrypted_full(rar, tmp_path, target=target, dek=dek,
                          recipient=_recipient())
    other = crypto.generate_recipient_keypair()    # foreign private key
    report = verify_archive(
        rar, target, fix=False, check_archiver=True,
        recipient_private_pem=other[0],
        recipient_key_id=None)
    assert not report.ok
    problem = "\n".join(report.problems)
    assert "cannot unwrap the archive password" in problem
    # the key id may appear (a fingerprint); the DEK/password never does
    assert dek.hex() not in problem


def test_verify_chain_encrypted_threads_keys(rar, tmp_path):
    """verify_chain passes the unlock kwargs to every archive's check."""
    epoch = tmp_path / "2026-01-01"
    epoch.mkdir()
    dek = crypto.generate_archive_password()
    target = epoch / "2026-01-01_000000_full.rar"
    _craft_encrypted_full(rar, tmp_path, target=target, dek=dek,
                          recipient=_recipient())

    bad = verify_chain(
        rar, epoch, fix=False, check_archiver=True)      # no keys -> clear failure
    assert len(bad) == 1 and not bad[0].ok
    assert "no recipient private key was provided" in "\n".join(bad[0].problems)

    good = verify_chain(
        rar, epoch, fix=False, check_archiver=True,
        recipient_private_pem=_recipient()[0],
        recipient_key_id=_recipient()[2])
    assert len(good) == 1 and good[0].ok, good[0].problems
