"""Verify stage outcomes independently of CLI rendering and the RAR executable."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from backuper import rar_runner, verify
from backuper.archiver import write_sidecar
from backuper.errors import EpochError
from backuper.models import ENCRYPTION_DATA, Snapshot
from backuper.sevenzip_runner import SevenZipResult

RAR = SimpleNamespace(format="rar")


def _stages(report):
    return report.sha256_status, report.rar_status, report.files_status


@pytest.fixture
def epoch(tmp_path, monkeypatch):
    manifests = {}

    def add(name, previous=None):
        path = tmp_path / name
        path.write_bytes(b"archive")
        assert write_sidecar(path)[0]
        manifests[name] = SimpleNamespace(
            filename=name, manifest_id=name, archive_type="diff" if previous else "full",
            previous_filename=previous, previous_manifest_id=previous, base_full="00_full.rar",
            created_utc="2026-01-01T00:00:00Z", encryption=None,
        )
        return path

    def load(_runner, path):
        if path.name not in manifests:
            raise EpochError("unreadable")
        return manifests[path.name]

    monkeypatch.setattr(verify.chain, "load_manifest", load)
    monkeypatch.setattr(verify.chain, "load_snapshot", lambda *_: Snapshot(files=[], empty_dirs=[]))
    monkeypatch.setattr(verify, "_list_archive", lambda *a, **kw: [])
    monkeypatch.setattr(rar_runner, "test_archive", lambda *a, **kw: 0)
    monkeypatch.setattr(verify, "_structural_check", lambda *_: [])
    return add


@pytest.mark.parametrize(("kwargs", "stages", "content"), [
    ({"check_hash": True, "check_archiver": True}, ("OK", "OK", "OK"), "OK"),
    ({"check_hash": False, "check_archiver": True}, ("-", "OK", "OK"), "OK"),
    ({"check_hash": True, "check_archiver": False}, ("OK", "-", "-"), "HASH ONLY"),
])
def test_single_and_chain_modes(epoch, kwargs, stages, content):
    full = epoch("00_full.rar")
    epoch("10_diff.rar", full.name)
    single = verify.verify_archive(RAR, full, fix=False, **kwargs)
    base, diff = verify.verify_chain(RAR, full.parent, fix=False, **kwargs)
    assert (single.chain_label, base.chain_label, diff.chain_label) == ("-", "BASE", "MAIN")
    for report in (single, base, diff):
        assert report.ok and _stages(report) == stages
        assert report.content_status == content


def test_linkage_only_chain_mode(epoch):
    full = epoch("00_full.rar")
    epoch("10_diff.rar", full.name)
    with pytest.raises(ValueError):
        verify.verify_archive(
            RAR, full, fix=False, check_hash=False, check_archiver=False)
    base, diff = verify.verify_chain(
        RAR, full.parent, fix=False, check_hash=False, check_archiver=False)
    assert (base.chain_label, diff.chain_label) == ("BASE", "MAIN")
    for report in (base, diff):
        assert report.ok and _stages(report) == ("-", "-", "-")
        assert report.content_status == "NOT CHECKED"


@pytest.mark.parametrize(("check_archiver", "expected"), [
    (False, None),
    (True, ("FAILED", "OK", "OK")),
])
def test_sidecar_creation_and_replacement_are_not_matches(
        epoch, check_archiver, expected):
    full = epoch("00_full.rar")
    full.with_suffix(".rar.sha256").unlink()
    created = verify.verify_archive(
        RAR, full, fix=False, check_hash=True, check_archiver=check_archiver)
    assert created.ok and created.sha256_status == "SKIPPED"
    full.write_bytes(b"changed")
    mismatch = verify.verify_archive(
        RAR, full, fix=False, check_hash=True, check_archiver=check_archiver)
    assert not mismatch.ok and mismatch.sha256_status == "FAILED"
    if expected is not None:
        assert _stages(mismatch) == expected
    replaced = verify.verify_archive(
        RAR, full, fix=False, check_hash=True, check_archiver=check_archiver,
        accept_new_hash=True)
    assert replaced.ok and replaced.sha256_status == "SKIPPED"
    assert verify.verify_archive(
        RAR, full, fix=False, check_hash=True,
        check_archiver=check_archiver).sha256_status == "OK"


def test_skipped_and_failed_stages(epoch, monkeypatch, tmp_path):
    def stages(path):
        report = verify.verify_archive(RAR, path, fix=False, check_archiver=True)
        assert not report.ok and report.content_status == "FAILED"
        return _stages(report)

    path = tmp_path / "00_full.rar"
    assert stages(path) == ("SKIPPED", "SKIPPED", "SKIPPED")
    path.touch()
    assert stages(path) == ("SKIPPED", "SKIPPED", "FAILED")
    epoch(path.name)
    monkeypatch.setattr(verify, "_structural_check", lambda *_: ["bad files"])
    assert stages(path) == ("OK", "OK", "FAILED")
    monkeypatch.setattr(rar_runner, "test_archive", lambda *a, **kw: 3)
    assert stages(path) == ("OK", "FAILED", "SKIPPED")
    monkeypatch.setattr(verify, "_list_archive", lambda *a, **kw: None)
    assert stages(path) == ("OK", "SKIPPED", "FAILED")


@pytest.mark.parametrize("encrypted", [False, True])
def test_7z_failure_uses_first_result_and_protects_password(epoch, monkeypatch, encrypted):
    path = epoch("00_full.7z")
    secret = b"abcd" * 16
    result = SevenZipResult(["7z", "t"], 3, b"test failed", secret if encrypted else b"details")
    runner = SimpleNamespace(format="7z", run=Mock(return_value=result))
    if encrypted:
        verify.chain.load_manifest(runner, path).encryption = ENCRYPTION_DATA
        monkeypatch.setattr(verify, "resolve_archive_password", lambda *_: secret)
    logged = []
    report = verify.verify_archive(
        runner, path, fix=False, check_hash=False, check_archiver=True,
        recipient_private_pem=b"key",
        raw_sink=lambda title, res: logged.append((title, res)),
    )
    runner.run.assert_called_once()
    assert not report.ok and _stages(report) == ("-", "FAILED", "SKIPPED")
    detail = "<redacted>" if encrypted else "details"
    assert report.problems == [f"7z t exited 3: test failed | {detail}"]
    assert logged == ([] if encrypted else [("7z t 00_full.7z", result)])


def test_7z_rejects_repair_before_running_archiver(epoch):
    path = epoch("00_full.7z")
    runner = SimpleNamespace(format="7z", run=Mock())
    report = verify.verify_archive(runner, path, fix=True, check_archiver=True)
    assert not report.ok and not report.repaired
    assert "--fix" in report.problems[0] and "7z" in report.problems[0]
    with pytest.raises(EpochError, match="--fix"):
        verify.verify_chain(runner, path.parent, fix=True, check_archiver=True)
    assert verify.repair_flow(runner, path)[:2] == (False, False)
    runner.run.assert_not_called()


@pytest.mark.parametrize("post_failure", [False, True])
def test_chain_repair_replaces_pre_repair_results(epoch, monkeypatch, post_failure):
    full = epoch("00_full.rar")
    monkeypatch.setattr(rar_runner, "test_archive", lambda *a, **kw: 3)
    monkeypatch.setattr(verify, "repair_flow", lambda *a, **kw: (True, True, [], []))
    if post_failure:
        monkeypatch.setattr(verify, "_structural_check", lambda *_: ["post-repair mismatch"])
    report, = verify.verify_chain(RAR, full.parent, fix=True, check_archiver=True)
    assert report.repaired and report.ok != post_failure
    assert _stages(report) == ("SKIPPED", "OK", "FAILED" if post_failure else "OK")


def test_virtual_root_and_disconnected_branches(epoch, tmp_path):
    full = "00_full.rar"
    main = epoch("10_diff.rar", full)
    fork = epoch("20_diff.rar", full)
    epoch("30_diff.rar", fork.name)
    gap = epoch("40_diff.rar", "lost_diff.rar")
    epoch("50_diff.rar", gap.name)
    (tmp_path / "60_diff.rar").touch()
    reports = verify.verify_chain(RAR, tmp_path, fix=False, check_archiver=True)
    assert [r.chain_label for r in reports] == ["MAIN", "FORK", "SIDE", "GAP", "FRAGMENT", "UNREADABLE"]
    winner, rejected, side, broken, fragment, unreadable = reports
    assert winner.missing_full == rejected.missing_full == full
    assert (rejected.fork_parent, rejected.fork_winner) == (full, main.name)
    assert side.chain_status == fragment.chain_status == "FRAGMENT"
    assert broken.chain_status == unreadable.chain_status == "FAILED"
    assert _stages(winner) == _stages(broken) == ("OK", "OK", "PARTIAL")
    assert _stages(side) == _stages(fragment) == ("OK", "OK", "OK")
    single = verify.verify_archive(RAR, main, fix=False, check_archiver=True)
    assert single.files_status == single.content_status == "PARTIAL"
