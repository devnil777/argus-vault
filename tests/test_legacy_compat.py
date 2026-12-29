"""Backward compatibility with archives created by the signed (Ed25519) version.

``tests/fixtures/legacy_signed/job`` is a genuine job directory produced by the
pre-removal code: an encrypted epoch (full + two diffs), every archive carrying
a detached ``.backup/manifest.json.sig`` member and a stale ``signing_key_id``.
The fixtures are read-only; every test copies them into ``tmp_path`` first.

The current code must verify, unlock, repair and CONTINUE such an epoch, while
silently ignoring all signing leftovers (a normal user file such as
``docs/contract.pdf.sig`` stays a normal user file).
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import conftest
import pytest

from backuper import chain, crypto, rar_runner, runner
from backuper.archiver import split_entries
from backuper.models import ENCRYPTION_DATA, LEGACY_MANIFEST_SIGNATURE_MEMBER

pytestmark = pytest.mark.skipif(conftest.RAR_PATH is None, reason="Rar.exe not found")

FIXTURE_JOB = conftest.PROJECT_ROOT / "tests" / "fixtures" / "legacy_signed" / "job"
LEGACY_EPOCH_NAME = "2026-12-13"
FULL_NAME = "2026-12-13_215812_full.rar"
DIFF1_NAME = "2026-12-13_215813_diff.rar"
DIFF2_NAME = "2026-12-13_215814_diff.rar"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

@pytest.fixture()
def legacy_job(tmp_path):
    """A writable copy of the read-only legacy fixture job (no stale .lock)."""
    dst = tmp_path / "job"
    shutil.copytree(FIXTURE_JOB, dst, ignore=shutil.ignore_patterns(".lock"))
    return dst


def _key(job) -> str:
    return str(job / "recipient_private.pem")


def _epoch(job):
    return job / LEGACY_EPOCH_NAME


def _full(job):
    return _epoch(job) / FULL_NAME


def _tip(job):
    return sorted(_epoch(job).glob("*_diff.rar"))[-1]


def _stored(runner_obj, archive) -> tuple[dict[str, int], set[str]]:
    entries = rar_runner.list_entries(runner_obj, archive)
    files, folders, problems = split_entries(entries)
    assert not problems, problems
    return files, folders


def _manifest_json(runner_obj, archive) -> dict:
    raw = rar_runner.read_service_member(runner_obj, archive, ".backup/manifest.json")
    return json.loads(raw.decode("utf-8"))


# ---------------------------------------------------------------------------
# verification: every mode accepts the legacy epoch
# ---------------------------------------------------------------------------

def test_legacy_chain_verifies_with_explicit_key(legacy_job, rar, capsys):
    assert conftest.run_cli(
        ["verify", legacy_job, "--archiver-test", "yes", "--recipient-private-key", _key(legacy_job)]) == 0
    captured = capsys.readouterr()
    out = captured.out
    assert "3 archive(s) verified OK" in out
    for name in (FULL_NAME, DIFF1_NAME, DIFF2_NAME):
        assert f"OK {name}" in out
    # signing leftovers are never mentioned as a problem
    everything = (out + captured.err).lower()
    assert "signature" not in everything
    assert "signing" not in everything


def test_legacy_chain_verifies_with_discovered_key(legacy_job, capsys):
    """recipient_private.pem next to config.yaml is discovered automatically."""
    assert conftest.run_cli(["verify", legacy_job, "--archiver-test", "yes"]) == 0
    assert "3 archive(s) verified OK" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("mode_args", "summary"),
    [
        (["--hash", "no", "--archiver-test", "yes"],
         "verified OK (rar t + structure; hash not checked)"),
        (["--hash", "no", "--archiver-test", "no"],
         "chain linkage OK for 3 archive(s) (content not checked)"),
        ([], "3 archive(s) hash OK; chain linkage OK (content not verified)"),
    ],
)
def test_legacy_chain_verifies_each_check_mode(legacy_job, capsys, mode_args, summary):
    assert conftest.run_cli(
        ["verify", legacy_job, *mode_args,
         "--recipient-private-key", _key(legacy_job)]) == 0
    assert summary in capsys.readouterr().out


def test_legacy_tip_only_verify(legacy_job, capsys):
    assert conftest.run_cli(
        ["verify", legacy_job, "--scope", "last", "--archiver-test", "yes",
         "--recipient-private-key", _key(legacy_job)]) == 0
    out = capsys.readouterr().out
    assert "1 archive(s) verified OK" in out
    assert f"1 archive(s) verified OK {DIFF2_NAME}" in out


# ---------------------------------------------------------------------------
# the detached signature member vs. a user .sig file
# ---------------------------------------------------------------------------

def test_legacy_sig_member_is_ignored_and_user_sig_is_counted(legacy_job, rar):
    full = _full(legacy_job)
    manifest = chain.load_manifest(rar, full)
    snapshot = chain.load_snapshot(rar, full)

    # the legacy detached signature is stored in the archive but is not part
    # of the snapshot and not counted in counters.files
    files, _folders = _stored(rar, full)
    assert LEGACY_MANIFEST_SIGNATURE_MEMBER in files
    assert manifest.counters["files"] == 5
    names = [e.fn for e in snapshot.files]
    assert len(names) == 5
    assert LEGACY_MANIFEST_SIGNATURE_MEMBER not in names
    # ... while the user file that merely ends in .sig is a normal user file
    assert "docs/contract.pdf.sig" in names

    report = conftest.run_cli(
        ["verify", legacy_job, "--archiver-test", "yes", "--recipient-private-key", _key(legacy_job)])
    assert report == 0


# ---------------------------------------------------------------------------
# password recovery with only the archive + its key
# ---------------------------------------------------------------------------

def test_legacy_password_from_orphan_archive_and_key(tmp_path, legacy_job, capsys):
    orphan = tmp_path / "orphan"
    orphan.mkdir()
    archive = orphan / FULL_NAME
    shutil.copy2(_full(legacy_job), archive)

    # no config.yaml anywhere above ``orphan``: the explicit key is enough
    assert conftest.run_cli(
        ["password", archive, "--recipient-private-key", _key(legacy_job)]) == 0
    password = capsys.readouterr().out.strip()
    assert re.fullmatch(r"[0-9a-f]{64}", password)


def test_legacy_password_with_wrong_key_fails_cleanly(tmp_path, legacy_job, capsys):
    wrong_priv, _pub, _key_id = crypto.generate_recipient_keypair()
    wrong = tmp_path / "wrong_private.pem"
    wrong.write_bytes(wrong_priv)

    assert conftest.run_cli(
        ["password", _full(legacy_job), "--recipient-private-key", str(wrong)]) == 5
    captured = capsys.readouterr()
    assert "not this key" in captured.err
    assert captured.out.strip() == ""          # no password ever printed


# ---------------------------------------------------------------------------
# recovery-record repair still works on a legacy archive
# ---------------------------------------------------------------------------

def test_legacy_full_repair_keeps_sig_member_ignored(legacy_job, rar, capsys):
    """The full archive's content is damaged (service members stay readable)."""
    full = _full(legacy_job)
    original = full.read_bytes()
    damaged = bytearray(original)
    pos = int(len(original) * 0.32)     # inside the encrypted content area
    damaged[pos] ^= 0xFF
    full.write_bytes(bytes(damaged))

    assert conftest.run_cli(
        ["verify", legacy_job, "--archiver-test", "yes",
         "--recipient-private-key", _key(legacy_job)]) == 3
    assert "damaged" in capsys.readouterr().err

    assert conftest.run_cli(
        ["verify", legacy_job, "--archiver-test", "yes", "--fix",
         "--recipient-private-key", _key(legacy_job)]) == 0
    assert conftest.run_cli(
        ["verify", legacy_job, "--archiver-test", "yes",
         "--recipient-private-key", _key(legacy_job)]) == 0
    # no repair leftovers, and the ignored .sig member is still there
    assert list(_epoch(legacy_job).glob("fixed.*")) == []
    files, _folders = _stored(rar, full)
    assert LEGACY_MANIFEST_SIGNATURE_MEMBER in files


# ---------------------------------------------------------------------------
# mixed chain: a new diff continues the old epoch
# ---------------------------------------------------------------------------

def test_legacy_epoch_accepts_new_diffs(legacy_job, rar, monkeypatch, capsys):
    manifest = chain.load_manifest(rar, _full(legacy_job))
    src = Path(manifest.sources[0])
    if src.exists():
        pytest.skip(f"legacy source path already exists: {src}")
    try:
        src.mkdir(parents=True)
    except OSError as exc:  # wrong drive / permission: nothing to continue from
        pytest.skip(f"cannot create the legacy source dir {src}: {exc}")

    try:
        (src / "readme.txt").write_bytes(b"brand new content")
        (src / "vault.pst").write_bytes(b"outlook data")
        (src / "notes").mkdir()
        (src / "notes" / "a.bin").write_bytes(bytes(range(64)))

        # a deterministic timestamp that sorts after the legacy tip (21:58)
        monkeypatch.setattr(runner, "_local_ts", lambda: "2031-02-03_040506")

        for expected_count in (1, 2):
            assert conftest.run_cli(["diff", legacy_job]) == 0
            capsys.readouterr()          # drop the diff output
            diffs = sorted(_epoch(legacy_job).glob("*_diff.rar"))
            assert len(diffs) == 2 + expected_count
            new_diff = diffs[-1]
            files, _ = _stored(rar, new_diff)
            assert LEGACY_MANIFEST_SIGNATURE_MEMBER not in files
            data = _manifest_json(rar, new_diff)
            assert "signing_key_id" not in data
            assert data["encryption"] == ENCRYPTION_DATA
            assert data["wrapped_keys"][0]["recipient_key_id"] == \
                manifest.wrapped_keys[0]["recipient_key_id"]
            # the new diff opens with the legacy private key
            assert conftest.run_cli(
                ["password", new_diff, "--recipient-private-key",
                 _key(legacy_job)]) == 0
            assert re.fullmatch(r"[0-9a-f]{64}", capsys.readouterr().out.strip())
            (src / "readme.txt").write_bytes(b"changed again " + bytes([expected_count]))

        # the whole mixed chain verifies: 2 legacy diffs + 2 new ones + full
        assert conftest.run_cli(
            ["verify", legacy_job, "--archiver-test", "yes",
             "--recipient-private-key", _key(legacy_job)]) == 0
        assert "5 archive(s) verified OK" in capsys.readouterr().out
    finally:
        shutil.rmtree(src, ignore_errors=True)
