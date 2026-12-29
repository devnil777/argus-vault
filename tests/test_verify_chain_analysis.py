"""Synthetic chain topology tests; no RAR executable required."""

from backuper.errors import EpochError
from backuper.models import Manifest, Snapshot
from backuper.verify import (
    VerifyReport,
    _analyze_main_chain,
    _created_sort_key,
    _created_utc_label,
    verify_chain,
)


def _manifest(name, kind, created, previous=None, previous_id=None):
    return Manifest(
        manifest_id=f"id-{name}",
        filename=name,
        archive_type=kind,
        created_utc=created,
        config_name="config.yaml",
        config_sha256="0" * 64,
        script_version="test",
        rar_version="test",
        sources=[],
        base_full="full.rar",
        previous_manifest_id=previous_id,
        previous_filename=previous,
        excludes={"extensions": [], "dirs": []},
        added_empty_dirs=[],
        counters={"files": 0},
    )


def _report(tmp_path, name, kind, created, previous=None, previous_id=None):
    return VerifyReport(
        archive=tmp_path / name,
        ok=True,
        manifest=_manifest(name, kind, created, previous, previous_id),
    )


def test_fork_uses_earliest_timestamp_and_keeps_winner_descendants(tmp_path):
    full = _report(tmp_path, "00_full.rar", "full", "2026-01-01T00:00:00Z")
    late_name_early_date = _report(
        tmp_path, "20_diff.rar", "diff", "2026-01-01T00:00:01.0000001Z", "00_full.rar", "id-00_full.rar"
    )
    early_name_late_date = _report(
        tmp_path, "10_diff.rar", "diff", "2026-01-01T00:00:02Z", "00_full.rar", "id-00_full.rar"
    )
    winner_child = _report(
        tmp_path, "30_diff.rar", "diff", "2026-01-01T00:00:03Z", "20_diff.rar", "id-20_diff.rar"
    )
    loser_descendant = _report(
        tmp_path, "40_diff.rar", "diff", "2026-01-01T00:00:04Z", "10_diff.rar", "id-10_diff.rar"
    )
    loser_child = early_name_late_date
    analysis = _analyze_main_chain(
        [full, late_name_early_date, loser_child, winner_child, loser_descendant], "00_full.rar"
    )
    assert analysis.main == ["00_full.rar", "20_diff.rar", "30_diff.rar"]
    assert not analysis.gaps
    assert [name for fork in analysis.forks for name, _ in fork.rejected] == ["10_diff.rar"]
    assert loser_child.off_main and loser_child.chain_status == "FORK"
    assert loser_child.chain_reason and "20_diff.rar" in loser_child.chain_reason
    assert not winner_child.off_main and winner_child.chain_status == "OK"
    assert analysis.forks[0].descendants["10_diff.rar"] == ["40_diff.rar"]
    assert loser_child.chain_reason and "rejected" in loser_child.chain_reason
    assert loser_child.chain_status == "FORK"
    assert analysis.forks[0].descendants["10_diff.rar"][0] == "40_diff.rar"
    assert loser_descendant.chain_status == "FRAGMENT"
    assert (
        loser_descendant.chain_reason
        and "rejected fork child 10_diff.rar" in loser_descendant.chain_reason
    )


def test_equal_timestamps_choose_lexicographically_smallest_name(tmp_path):
    full = _report(tmp_path, "00_full.rar", "full", "2026-01-01T00:00:00Z")
    children = [
        _report(tmp_path, name, "diff", "2026-01-01T00:00:01Z", "00_full.rar", "id-00_full.rar")
        for name in ("20_diff.rar", "10_diff.rar")
    ]
    analysis = _analyze_main_chain([full, *children], "00_full.rar")
    assert "10_diff.rar" in analysis.main and "20_diff.rar" not in analysis.main
    assert [name for fork in analysis.forks for name, _ in fork.rejected] == ["20_diff.rar"]


def test_seven_digit_timestamp_precision_is_preserved():
    assert _created_sort_key("2026-01-01T00:00:00.0000001Z") < _created_sort_key(
        "2026-01-01T00:00:00.0000002Z"
    )
    assert _created_sort_key("not-a-date") is None


def test_missing_full_is_legacy_main_root(tmp_path):
    diff = _report(
        tmp_path,
        "10_diff.rar",
        "diff",
        "2026-01-01T00:00:01Z",
        "00_full.rar",
        "old-full-id",
    )
    analysis = _analyze_main_chain([diff], None)
    assert analysis.main == ["10_diff.rar"]
    assert not analysis.gaps and not analysis.forks
    assert not diff.off_main


def test_missing_full_siblings_form_virtual_root_fork(tmp_path):
    winner = _report(
        tmp_path, "20_diff.rar", "diff", "2026-01-01T00:00:01.0000001Z",
        "00_full.rar", "legacy-full-id",
    )
    loser = _report(
        tmp_path, "10_diff.rar", "diff", "2026-01-01T00:00:02Z",
        "00_full.rar", "legacy-full-id",
    )
    descendant = _report(
        tmp_path, "30_diff.rar", "diff", "2026-01-01T00:00:03Z",
        "20_diff.rar", "id-20_diff.rar",
    )
    analysis = _analyze_main_chain([winner, loser, descendant], None)
    assert analysis.main == ["20_diff.rar", "30_diff.rar"]
    assert analysis.forks[0].rejected == [("10_diff.rar", "2026-01-01T00:00:02Z")]
    assert loser.chain_status == "FORK"
    assert not descendant.off_main


def test_distinct_missing_full_references_are_reported_as_gaps(tmp_path):
    a = _report(
        tmp_path, "10_diff.rar", "diff", "2026-01-01T00:00:01Z",
        "00_full.rar", "id-a",
    )
    b = _report(
        tmp_path, "20_diff.rar", "diff", "2026-01-01T00:00:02Z",
        "01_full.rar", "id-b",
    )
    analysis = _analyze_main_chain([a, b], None)
    assert not analysis.main
    assert len(analysis.gaps) == 2
    assert all(report.chain_status == "FAILED" for report in (a, b))
    assert all("conflicting missing-full reference" in reason for _, reason in analysis.gaps)


def test_verify_chain_prints_fork_winner_loser_and_branch(tmp_path, monkeypatch, capsys):
    epoch = tmp_path / "epoch"
    epoch.mkdir()
    names = [
        "00_full.rar",
        "10_diff.rar",
        "20_diff.rar",
        "30_diff.rar",
        "40_diff.rar",
    ]
    for name in names:
        (epoch / name).touch()
    manifests = {
        "00_full.rar": _manifest("00_full.rar", "full", "2026-01-01T00:00:00Z"),
        "10_diff.rar": _manifest(
            "10_diff.rar", "diff", "2026-01-01T00:00:02Z",
            "00_full.rar", "id-00_full.rar",
        ),
        "20_diff.rar": _manifest(
            "20_diff.rar", "diff", "2026-01-01T00:00:01.0000001Z",
            "00_full.rar", "id-00_full.rar",
        ),
        "30_diff.rar": _manifest(
            "30_diff.rar", "diff", "2026-01-01T00:00:03Z",
            "20_diff.rar", "id-20_diff.rar",
        ),
        "40_diff.rar": _manifest(
            "40_diff.rar", "diff", "2026-01-01T00:00:04Z",
            "10_diff.rar", "id-10_diff.rar",
        ),
    }
    monkeypatch.setattr(
        "backuper.verify.chain.load_manifest",
        lambda _runner, archive: manifests[archive.name],
    )
    reports = verify_chain(
        object(), epoch, fix=False, check_hash=False, check_archiver=False)
    output = capsys.readouterr().out
    assert "Main chain: 00_full.rar -> 20_diff.rar -> 30_diff.rar" in output
    assert "Fork at 00_full.rar: MAIN 20_diff.rar" in output
    assert "created_utc=2026-01-01T00:00:01.0000001Z" in output
    assert "FORK rejected 10_diff.rar" in output
    assert "off-main descendants: 40_diff.rar" in output
    assert next(r for r in reports if r.archive.name == "40_diff.rar").chain_status == "FRAGMENT"
    assert next(r for r in reports if r.archive.name == "10_diff.rar").chain_status == "FORK"


def test_multiple_gaps_propagate_diagnostics_to_descendants(tmp_path):
    broken = _report(
        tmp_path, "10_diff.rar", "diff", "2026-01-01T00:00:01Z",
        "missing_diff.rar", "lost",
    )
    child = _report(
        tmp_path, "20_diff.rar", "diff", "2026-01-01T00:00:02Z",
        "10_diff.rar", "id-10_diff.rar",
    )
    other_gap = _report(
        tmp_path, "30_diff.rar", "diff", "2026-01-01T00:00:03Z",
        "other_missing.rar", "lost-too",
    )
    analysis = _analyze_main_chain([broken, child, other_gap], None)
    assert [name for name, _ in analysis.gaps] == ["10_diff.rar", "30_diff.rar"]
    assert child.chain_status == "FRAGMENT"
    assert child.chain_reason and "GAP 10_diff.rar" in child.chain_reason
    assert broken.chain_reason and "missing_diff.rar" in broken.chain_reason


def test_invalid_earlier_child_cannot_win(tmp_path):
    full = _report(tmp_path, "00_full.rar", "full", "2026-01-01T00:00:00Z")
    invalid = _report(tmp_path, "10_diff.rar", "diff", "2026-01-01T00:00:01Z", "00_full.rar", "wrong-id")
    valid = _report(tmp_path, "20_diff.rar", "diff", "2026-01-01T00:00:02Z", "00_full.rar", "id-00_full.rar")
    analysis = _analyze_main_chain([full, invalid, valid], "00_full.rar")
    assert analysis.main == ["00_full.rar", "20_diff.rar"]
    assert [name for name, _ in analysis.gaps] == ["10_diff.rar"]
    assert invalid.chain_status == "FAILED"


def test_chain_errors_do_not_skip_any_archive_content_check(tmp_path, monkeypatch, capsys):
    archives = [tmp_path / f"{n:02}.rar" for n in range(3)]
    for path in archives:
        path.touch()
    manifests = {
        archives[0].name: _manifest(archives[0].name, "full", "2026-01-01T00:00:00Z"),
        archives[1].name: _manifest(
            archives[1].name, "diff", "2026-01-01T00:00:01Z", archives[0].name, "bad-id"
        ),
        archives[2].name: _manifest(
            archives[2].name, "diff", "2026-01-01T00:00:02Z", archives[1].name, f"id-{archives[1].name}"
        ),
    }
    visited = []
    monkeypatch.setattr("backuper.verify.chain.epoch_archives", lambda _epoch: archives)
    monkeypatch.setattr(
        "backuper.verify.chain.load_manifest",
        lambda _runner, archive: manifests[archive.name],
    )
    monkeypatch.setattr("backuper.verify.chain.load_snapshot", lambda *_args: None)

    def fake_verify(_runner, archive, **_kwargs):
        visited.append(archive.name)
        return VerifyReport(archive=archive, ok=True, manifest=manifests[archive.name])

    monkeypatch.setattr("backuper.verify.verify_archive", fake_verify)
    reports = verify_chain(object(), tmp_path, fix=False, check_archiver=True)
    assert visited == [path.name for path in archives]
    assert reports[0].content_status == "OK"
    assert reports[1].content_status == "PARTIAL"
    assert reports[1].chain_status == "FAILED"
    assert reports[2].chain_status == "FRAGMENT"
    output = capsys.readouterr().out
    assert "Main chain:" in output
    assert "GAP" in output
    assert "chain summary" not in output  # CLI owns the final per-run summary


def test_created_utc_diagnostic_is_normalized_and_precise():
    assert _created_utc_label("2026-01-01T01:00:00.0000001+01:00") == (
        "2026-01-01T00:00:00.0000001Z"
    )
    assert _created_utc_label("2026-01-01T00:00:00Z") == "2026-01-01T00:00:00Z"


def test_verify_chain_phase_order_and_chain_mode_short_circuit(tmp_path, monkeypatch):
    epoch = tmp_path / "epoch"
    epoch.mkdir()
    full_path = epoch / "00_full.rar"
    diff_path = epoch / "10_diff.rar"
    full_path.touch()
    diff_path.touch()
    manifests = {
        full_path.name: _manifest(full_path.name, "full", "2026-01-01T00:00:00Z"),
        diff_path.name: _manifest(
            diff_path.name, "diff", "2026-01-01T00:00:01Z",
            full_path.name, f"id-{full_path.name}",
        ),
    }
    def run_trace(**kwargs):
        trace = []
        monkeypatch.setattr(
            "backuper.verify.chain.load_manifest",
            lambda _runner, archive: (trace.append(f"manifest:{archive.name}")
                                      or manifests[archive.name]),
        )
        monkeypatch.setattr(
            "backuper.verify.chain.load_snapshot",
            lambda _runner, archive: (trace.append(f"snapshot:{archive.name}")
                                      or Snapshot(files=[], empty_dirs=[])),
        )
        real_analyze = _analyze_main_chain

        def analyze(reports, full_name):
            trace.append("analyze")
            return real_analyze(reports, full_name)

        monkeypatch.setattr("backuper.verify._analyze_main_chain", analyze)

        def content(_runner, archive, **_kwargs):
            trace.append(f"content:{archive.name}")
            return VerifyReport(
                archive=archive, ok=True, manifest=manifests[archive.name],
                snapshot=Snapshot(files=[], empty_dirs=[]),
            )

        monkeypatch.setattr("backuper.verify.verify_archive", content)
        verify_chain(object(), epoch, fix=False, **kwargs)
        return trace

    assert run_trace(check_archiver=True) == [
        "manifest:00_full.rar", "manifest:10_diff.rar", "analyze",
        "snapshot:00_full.rar", "snapshot:10_diff.rar",
        "content:00_full.rar", "content:10_diff.rar",
    ]
    assert run_trace(check_hash=False, check_archiver=False) == [
        "manifest:00_full.rar", "manifest:10_diff.rar", "analyze",
    ]


def test_diff_without_previous_snapshot_is_partial_and_sha_is_hash_only(
    tmp_path, monkeypatch,
):
    epoch = tmp_path / "epoch"
    epoch.mkdir()
    full_path = epoch / "00_full.rar"
    diff_path = epoch / "10_diff.rar"
    full_path.touch()
    diff_path.touch()
    manifests = {
        full_path.name: _manifest(full_path.name, "full", "2026-01-01T00:00:00Z"),
        diff_path.name: _manifest(
            diff_path.name, "diff", "2026-01-01T00:00:01Z",
            full_path.name, f"id-{full_path.name}",
        ),
    }
    manifests[diff_path.name].base_full = full_path.name
    monkeypatch.setattr(
        "backuper.verify.chain.load_manifest",
        lambda _runner, archive: manifests[archive.name],
    )

    def snapshot(_runner, archive):
        if archive.name == full_path.name:
            raise EpochError("synthetic previous snapshot unreadable")
        return Snapshot(files=[], empty_dirs=[])

    monkeypatch.setattr("backuper.verify.chain.load_snapshot", snapshot)

    def content(_runner, archive, **kwargs):
        assert kwargs["expected_files"] is None
        return VerifyReport(archive=archive, ok=True, manifest=manifests[archive.name])

    monkeypatch.setattr("backuper.verify.verify_archive", content)
    reports = verify_chain(object(), epoch, fix=False, check_archiver=True)
    diff_report = next(r for r in reports if r.archive.name == diff_path.name)
    assert diff_report.content_status == "PARTIAL"
    assert diff_report.ok

    def hash_only(_runner, archive, **_kwargs):
        return VerifyReport(archive=archive, ok=True)

    monkeypatch.setattr("backuper.verify.verify_archive", hash_only)
    reports = verify_chain(
        object(), epoch, fix=False, check_hash=True, check_archiver=False)
    assert all(r.content_status == "HASH ONLY" for r in reports)
