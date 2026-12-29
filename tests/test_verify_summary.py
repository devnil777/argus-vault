from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import run_cli

from backuper.runner import _print_verify_summary
from backuper.verify import VerifyReport

TITLE = "=== Verify summary ==="


def _summary(capsys, reports, *, scope="chain", check_hash=True, check_archiver=True):
    _print_verify_summary(reports, epoch="2026-01-01", scope=scope,
                          check_hash=check_hash, check_archiver=check_archiver)
    captured = capsys.readouterr()
    assert not captured.err
    return captured.out.strip()


def _table(output):
    lines = [line for line in output.splitlines() if line.startswith(("|", "+"))]
    assert len({len(line) for line in lines}) == 1
    assert lines[0] == lines[2] == lines[-1]
    assert len({tuple(i for i, char in enumerate(line) if char in "|+") for line in lines}) == 1
    return [[cell.strip() for cell in line.split("|")[1:-1]] for line in lines if line.startswith("|")]


def test_sorted_aligned_table_and_numbered_main_chain(capsys):
    reports = [
        VerifyReport(archive=Path(f"{i:02}_diff.rar"), ok=True, chain_label="MAIN",
                     sha256_status="OK", rar_status="OK", files_status="OK")
        for i in range(10, 1, -1)
    ]
    reports.append(VerifyReport(archive=Path("01_a_much_longer_full.rar"), ok=True,
                                chain_label="BASE", sha256_status="REGENERATED",
                                rar_status="OK", files_status="OK"))
    output = _summary(capsys, reports)
    assert output.startswith(
        f"{TITLE}\nEpoch: 2026-01-01    Scope: chain (hash=yes, archiver-test=yes)")
    table = _table(output)
    assert table[0] == ["#", "Archive", "Chain", "SHA256", "RAR", "Files"]
    assert table[1] == ["1", "01_a_much_longer_full.rar", "BASE", "REGENERATED", "OK", "OK"]
    assert table[2:] == [[str(i), f"{i:02}_diff.rar", "MAIN", "OK", "OK", "OK"] for i in range(2, 11)]
    assert "Main chain: #1 -> #2 -> #3 -> #4 -> #5 -> #6 -> #7 -> #8 -> #9 -> #10" in output
    assert output.endswith("Result: OK")


def test_forks_group_siblings_and_gaps_exclude_descendants(capsys):
    reason = "previous archive 'lost.rar' is missing"
    reports = [
        VerifyReport(Path("01.rar"), ok=True, chain_label="BASE"),
        VerifyReport(Path("02.rar"), ok=False, chain_label="FORK", fork_parent="01.rar",
                     fork_winner="03.rar", chain_reason="rejected sibling", problems=["rejected sibling"]),
        VerifyReport(Path("03.rar"), ok=True, chain_label="MAIN"),
        VerifyReport(Path("04.rar"), ok=False, chain_label="FORK", fork_parent="01.rar",
                     fork_winner="03.rar"),
        VerifyReport(Path("05.rar"), ok=False, chain_label="GAP", chain_reason=reason, problems=[reason]),
        VerifyReport(Path("06.rar"), ok=False, chain_label="FRAGMENT",
                     chain_reason="disconnected below GAP 05.rar", files_status="PARTIAL"),
        VerifyReport(Path("07.rar"), ok=False, chain_label="UNREADABLE",
                     rar_status="FAILED", problems=["bad archive header"]),
    ]
    output = _summary(capsys, reports)
    assert [row[2] for row in _table(output)[1:]] == [
        "BASE", "FORK", "MAIN", "FORK", "GAP", "FRAGMENT", "UNREADABLE",
    ]
    assert "Main chain: #1 -> #3\n" in output
    assert "Fork at 01.rar: winner 03.rar; rejected 02.rar, 04.rar" in output
    assert "rejected sibling" not in output
    assert output.count(reason) == 1
    assert "#7: bad archive header" in output
    assert "failed: 5; forks: 1; gaps: 1" in output
    assert output.endswith("Result: FAILED")


def test_missing_full_warns_once_even_in_linkage_only_mode(capsys):
    reports = [VerifyReport(Path(name), ok=True, chain_label="MAIN", missing_full="base.rar",
                            content_status="NOT CHECKED") for name in ("a.rar", "b.rar")]
    output = _summary(capsys, reports, check_hash=False, check_archiver=False)
    assert output.count("base.rar") == output.count("required for restore") == 1
    assert "chain linkage OK" not in output
    assert output.endswith("Result: PARTIAL")


def test_missing_manifest_references_appear_as_sorted_table_rows(capsys):
    reports = [
        VerifyReport(
            Path("2026-11-06_132844_diff.rar"), ok=False, chain_label="GAP",
            manifest=SimpleNamespace(
                previous_filename="2026-11-05_223738_full.rar",
                base_full="2026-11-05_223738_full.rar",
            ),
            chain_reason="previous archive is missing",
        ),
        VerifyReport(
            Path("2026-11-12_090000_diff.rar"), ok=False, chain_label="GAP",
            manifest=SimpleNamespace(
                previous_filename="2026-11-11_025604_diff.rar",
                base_full="2026-11-05_223738_full.rar",
            ),
            chain_reason="previous archive is missing",
        ),
    ]
    output = _summary(capsys, reports)
    assert _table(output)[1:] == [
        ["1", "2026-11-05_223738_full.rar", "MISSING", "-", "-", "-"],
        ["2", "2026-11-06_132844_diff.rar", "GAP", "-", "-", "-"],
        ["3", "2026-11-11_025604_diff.rar", "MISSING", "-", "-", "-"],
        ["4", "2026-11-12_090000_diff.rar", "GAP", "-", "-", "-"],
    ]
    assert "Archives: 4; passed: 0; missing: 2; failed: 2; forks: 0; gaps: 2" in output
    assert output.count("2026-11-05_223738_full.rar") == 1


@pytest.mark.parametrize("field", ["files_status", "content_status"])
def test_partial_check_without_missing_full(capsys, field):
    report = VerifyReport(Path("diff.rar"), ok=True, chain_label="MAIN", **{field: "PARTIAL"})
    output = _summary(capsys, [report])
    assert "Archives: 1; passed: 1; missing: 0; failed: 0" in output
    assert "verified OK" not in output
    assert output.endswith("Result: PARTIAL")


def test_single_hash_check_with_minimal_report(capsys):
    report = SimpleNamespace(archive=Path("tip.rar"), ok=True, sha256_status="OK", chain_label="MAIN")
    output = _summary(capsys, [report], scope="last",
                      check_hash=True, check_archiver=False)
    assert "Scope: last (hash=yes, archiver-test=no)" in output
    assert _table(output)[1] == ["1", "tip.rar", "-", "OK", "-", "-"]
    assert "Main chain" not in output and "forks:" not in output
    assert output.endswith("Result: OK")


def test_cli_failed_hash_in_summary_and_log(job, capsys):
    job.make_source(a="one")
    assert run_cli(["full", job.dir]) == 0
    tip = job.tip()
    tip.with_suffix(".rar.sha256").write_text(f"{'0' * 64} *{tip.name}\n", encoding="utf-8")
    capsys.readouterr()
    assert run_cli(["verify", job.dir, "--scope", "last"]) == 3
    stdout = capsys.readouterr().out
    summary = stdout[stdout.index(TITLE):]
    assert _table(summary)[1] == ["1", tip.name, "-", "FAILED", "-", "-"]
    assert "#1: sha256 mismatch" in summary
    assert summary.endswith("Result: FAILED\n")
    log_path, = job.latest_epoch().glob("*_verify.log")
    assert summary + "---\nfinished: exit code 3" in log_path.read_text(encoding="utf-8")


@pytest.mark.parametrize("missing_full", [False, True])
def test_cli_summary_matches_log_immediately_before_footer(job, capsys, missing_full):
    job.make_source(a="one")
    assert run_cli(["full", job.dir]) == 0
    full = job.full_archive()
    job.make_source(b="two")
    assert run_cli(["diff", job.dir]) == 0
    if missing_full:
        full.unlink()
    capsys.readouterr()
    assert run_cli(["verify", job.dir, "--archiver-test", "yes"]) == 0
    stdout = capsys.readouterr().out
    log_path, = job.latest_epoch().glob("*_verify.log")
    log = log_path.read_text(encoding="utf-8")
    assert stdout.count(TITLE) == log.count(TITLE) == 1
    assert "chain summary:" not in stdout
    assert log.index("=== rar t ") < log.index(TITLE)
    summary = stdout[stdout.index(TITLE):]
    assert summary + "---\nfinished: exit code 0" in log
    table = _table(summary)
    assert table[-1][1] == job.tip().name
    if missing_full:
        assert table[-1][2:] == ["MAIN", "OK", "OK", "PARTIAL"]
        assert full.name in summary and stdout.count("required for restore") == 1
        assert "verified OK" not in stdout and f"OK {job.tip().name}" not in stdout
        assert summary.endswith("Result: PARTIAL\n")
    else:
        assert table[1][1:] == [full.name, "BASE", "OK", "OK", "OK"]
        assert table[-1][2:] == ["MAIN", "OK", "OK", "OK"]
        assert summary.endswith("Result: OK\n")
