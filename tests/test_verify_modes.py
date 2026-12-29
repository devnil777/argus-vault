"""Verify scopes and checks: chain/last, hash/archiver-test, run logs, conflicts."""

from __future__ import annotations

import dataclasses
import os
import re
import shutil

import conftest
import pytest
from conftest import run_cli

from backuper import chain
from backuper import runner as runner_module
from backuper.archiver import sha256_file
from backuper.errors import EpochError
from backuper.verify import verify_chain

pytestmark = pytest.mark.skipif(conftest.RAR_PATH is None, reason="Rar.exe not found")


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


def _make_small_full_and_diff(job):
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0
    full = job.full_archive()
    job.make_source(b="y")
    assert run_cli(["diff", job.dir]) == 0
    diff = job.tip()
    assert diff != full
    return full, diff


def _tamper_sidecar(archive):
    sidecar = archive.with_name(archive.name + ".sha256")
    sidecar.write_text("0" * 64 + " *" + archive.name + "\n", encoding="utf-8")
    return sidecar


def _latest_verify_log(job) -> str:
    logs = list(job.latest_epoch().glob("*_verify.log"))
    assert len(logs) == 1, logs
    return logs[0].read_text(encoding="utf-8")


def test_verify_writes_run_log_default(job):
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0

    assert run_cli(["verify", job.dir]) == 0

    log = _latest_verify_log(job)
    assert "scope: chain" in log
    assert "hash: yes" in log
    assert "archiver-test: no" in log
    assert "fix: no" in log
    assert "accept-new-hash: no" in log
    assert "command: verify --scope chain --hash yes --archiver-test no" in log
    assert "OK " in log
    assert "=== rar lt " not in log
    assert "=== rar t " not in log
    assert "finished: exit code 0" in log


def test_verify_writes_run_log_archiver_output(job):
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0

    assert run_cli(["verify", job.dir, "--archiver-test", "yes"]) == 0

    log = _latest_verify_log(job)
    assert "scope: chain" in log
    assert "hash: yes" in log
    assert "archiver-test: yes" in log
    assert "command: verify --scope chain --hash yes --archiver-test yes" in log
    assert "=== rar lt " in log
    assert "=== rar t " in log
    assert "OK " in log
    assert "finished: exit code 0" in log


def test_verify_writes_run_log_on_failure(job):
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0
    _tamper_sidecar(job.full_archive())

    assert run_cli(
        ["verify", job.dir, "--scope", "last", "--archiver-test", "yes"]) == 3

    log = _latest_verify_log(job)
    assert "scope: last" in log
    assert "FAILED" in log
    assert "exit code 3" in log
    assert "sha256 mismatch: archive content differs from its sidecar" in log


def test_default_verify_is_chain_hash_only(job, capsys):
    _make_small_full_and_diff(job)
    capsys.readouterr()

    assert run_cli(["verify", job.dir]) == 0

    out = capsys.readouterr().out
    assert "preparing chain verification (" in out
    assert "Main chain:" in out
    assert "hashing " in out
    assert "testing " not in out
    assert "rar t" not in out


def test_default_verify_checks_linkage(job, monkeypatch):
    _full, diff = _make_small_full_and_diff(job)
    real_load_manifest = chain.load_manifest

    def fake_load_manifest(runner_arg, archive, **kwargs):
        manifest = real_load_manifest(runner_arg, archive, **kwargs)
        if archive.name == diff.name:
            return dataclasses.replace(
                manifest, previous_manifest_id="bogus-id")
        return manifest

    monkeypatch.setattr(chain, "load_manifest", fake_load_manifest)

    assert run_cli(["verify", job.dir]) == 3


def test_default_verify_fails_hash_mismatch(job, capsys):
    _full, diff = _make_small_full_and_diff(job)
    _tamper_sidecar(diff)
    capsys.readouterr()

    assert run_cli(["verify", job.dir]) == 3

    captured = capsys.readouterr()
    assert "sha256 mismatch" in captured.out + captured.err
    assert "testing " not in captured.out


def test_sha256_mode_hashes_without_rar(job, monkeypatch, capsys):
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0

    def _no_archiver(*_args):
        pytest.fail("--scope last hash-only verification must not resolve an archiver")

    monkeypatch.setattr(runner_module, "_resolve_archiver", _no_archiver)
    capsys.readouterr()

    assert run_cli(["verify", job.dir, "--scope", "last"]) == 0

    out = capsys.readouterr().out
    assert "reading archive metadata" not in out
    assert "listing " not in out
    assert "testing " not in out
    assert "rar t:" not in out


def test_scope_last_hashes_only_tip_without_archiver(job, monkeypatch, capsys):
    full, diff = _make_small_full_and_diff(job)

    def _no_archiver(*_args):
        pytest.fail("--scope last hash-only verification must not resolve an archiver")

    monkeypatch.setattr(runner_module, "_resolve_archiver", _no_archiver)
    capsys.readouterr()

    assert run_cli(["verify", job.dir, "--scope", "last"]) == 0

    out = capsys.readouterr().out
    assert full.name not in out
    assert diff.name in out
    assert "testing " not in out
    assert "rar t" not in out


def test_sha256_mode_detects_mismatch_and_accepts_new_hash(job):
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0
    full = job.full_archive()
    sidecar = _tamper_sidecar(full)

    assert run_cli(["verify", job.dir, "--scope", "last"]) == 3
    assert run_cli(
        ["verify", job.dir, "--scope", "last", "--accept-new-hash"]) == 0

    match = re.fullmatch(r"([0-9a-f]{64}) \*" + re.escape(full.name) + r"\n",
                         sidecar.read_text(encoding="utf-8"))
    assert match and match.group(1) == sha256_file(full)


def test_sha256_mode_heals_missing_sidecar(job):
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0
    full = job.full_archive()
    sidecar = full.with_name(full.name + ".sha256")
    sidecar.unlink()

    assert run_cli(["verify", job.dir, "--scope", "last"]) == 0

    assert sidecar.is_file()
    assert sidecar.read_text(encoding="utf-8").startswith(sha256_file(full))


def test_rar_mode_skips_sidecar(job, capsys):
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0
    full = job.full_archive()
    sidecar = full.with_name(full.name + ".sha256")
    sidecar.unlink()
    capsys.readouterr()

    assert run_cli(
        ["verify", job.dir, "--scope", "last", "--hash", "no",
         "--archiver-test", "yes"]) == 0

    assert not sidecar.exists()
    out = capsys.readouterr().out
    assert "sha256 check:" not in out
    assert "sha256 sidecar is missing" not in out


def test_tip_archiver_test_without_hash_skips_sidecar_mismatch(job, capsys):
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0
    full = job.full_archive()
    sidecar = _tamper_sidecar(full)
    capsys.readouterr()

    assert run_cli(
        ["verify", job.dir, "--scope", "last", "--hash", "no",
         "--archiver-test", "yes"]) == 0

    out = capsys.readouterr().out
    assert "testing " in out
    assert "listed " in out
    assert "sha256 mismatch" not in out
    assert "hashing " not in out
    assert sidecar.read_text(encoding="utf-8") == "0" * 64 + " *" + full.name + "\n"


def test_rar_mode_repairs_damage(job, tmp_path):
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
            ["verify", job.dir, "--scope", "last", "--hash", "no",
             "--archiver-test", "yes"]) == 3
        assert run_cli(
            ["verify", job.dir, "--scope", "last", "--hash", "no",
             "--archiver-test", "yes", "--fix"]) == 0
        assert list(diff.parent.glob("fixed.*")) == []
        assert list(diff.parent.glob("rebuilt.*")) == []
    except BaseException:
        shutil.copy2(pristine, diff)   # leave the job consistent on failure
        raise


def test_chain_mode_linkage_only(job, capsys):
    _make_full_and_diff(job)
    capsys.readouterr()

    assert run_cli(
        ["verify", job.dir, "--hash", "no", "--archiver-test", "no"]) == 0

    out = capsys.readouterr().out
    assert "linkage-only" in out
    assert "sha256 check:" not in out
    assert "testing " not in out


def test_chain_mode_detects_broken_linkage(job, monkeypatch):
    _full, diff = _make_small_full_and_diff(job)
    real_load_manifest = chain.load_manifest

    def fake_load_manifest(runner_arg, archive, **kwargs):
        manifest = real_load_manifest(runner_arg, archive, **kwargs)
        if archive.name == diff.name:
            return dataclasses.replace(
                manifest, previous_manifest_id="bogus-id")
        return manifest

    monkeypatch.setattr(chain, "load_manifest", fake_load_manifest)

    reports = verify_chain(
        job.rar, job.latest_epoch(), fix=False,
        check_hash=False, check_archiver=False)
    diff_report = next(r for r in reports if r.archive.name == diff.name)
    assert not diff_report.ok
    assert any("previous_manifest_id" in p for p in diff_report.problems)


def test_linkage_only_cli_detects_broken_linkage(job, monkeypatch, capsys):
    _full, diff = _make_small_full_and_diff(job)
    real_load_manifest = chain.load_manifest

    def fake_load_manifest(runner_arg, archive, **kwargs):
        manifest = real_load_manifest(runner_arg, archive, **kwargs)
        if archive.name == diff.name:
            return dataclasses.replace(
                manifest, previous_manifest_id="bogus-id")
        return manifest

    monkeypatch.setattr(chain, "load_manifest", fake_load_manifest)
    capsys.readouterr()

    assert run_cli(
        ["verify", job.dir, "--hash", "no", "--archiver-test", "no"]) == 3

    captured = capsys.readouterr()
    assert "previous_manifest_id" in captured.out + captured.err


def test_sha256_chain_flags_unreadable_manifest(job, monkeypatch):
    _full, diff = _make_small_full_and_diff(job)
    real_load_manifest = chain.load_manifest

    def fake_load_manifest(runner_arg, archive, **kwargs):
        if archive.name == diff.name:
            raise EpochError("deliberately unreadable")
        return real_load_manifest(runner_arg, archive, **kwargs)

    monkeypatch.setattr(chain, "load_manifest", fake_load_manifest)

    reports = verify_chain(
        job.rar, job.latest_epoch(), fix=False,
        check_hash=True, check_archiver=False)
    diff_report = next(r for r in reports if r.archive.name == diff.name)
    assert not diff_report.ok
    assert any("manifest/files.json unreadable" in p
               for p in diff_report.problems)


def test_chain_mode_missing_full_tolerated(job, capsys):
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0
    full_name = job.full_archive().name
    job.make_source(b="y")
    assert run_cli(["diff", job.dir]) == 0
    job.full_archive().unlink()
    capsys.readouterr()

    assert run_cli(
        ["verify", job.dir, "--hash", "no", "--archiver-test", "no"]) == 0

    captured = capsys.readouterr()
    assert ("note: epoch has no full archive; base_full linkage was not checked"
            in captured.out)
    assert f"note: previous archive {full_name} is missing" in captured.out
    assert "error:" not in captured.out + captured.err


@pytest.mark.parametrize(
    "argv",
    [
        ["--fix"],
        ["--scope", "last", "--fix"],
        ["--hash", "no", "--accept-new-hash"],
        ["--hash", "no", "--archiver-test", "yes", "--accept-new-hash"],
        ["--scope", "last", "--hash", "no"],
        ["--scope", "last", "--hash", "no", "--archiver-test", "no"],
    ],
)
def test_flag_conflicts(job, argv):
    assert run_cli(["verify", job.dir, *argv]) == 5


def test_flag_conflict_messages(job, capsys):
    assert run_cli(["verify", job.dir, "--fix"]) == 5
    assert "--fix requires --archiver-test yes" in capsys.readouterr().err

    assert run_cli(["verify", job.dir, "--hash", "no", "--accept-new-hash"]) == 5
    assert "--accept-new-hash requires --hash yes" in capsys.readouterr().err


def test_scope_last_nothing_to_verify_message(job, capsys):
    assert run_cli(
        ["verify", job.dir, "--scope", "last", "--hash", "no",
         "--archiver-test", "no"]) == 5
    assert "nothing to verify" in capsys.readouterr().err


def test_chain_mode_skips_private_key_requirement(job, capsys):
    assert run_cli(["keygen", job.dir]) == 0
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0
    capsys.readouterr()

    assert run_cli(
        ["verify", job.dir, "--hash", "no", "--archiver-test", "no"]) == 0

    captured = capsys.readouterr()
    assert "no recipient private key" not in captured.err + captured.out
