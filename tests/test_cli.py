"""CLI wiring tests: exit codes through backuper.cli.main."""

import os
import subprocess
import sys
from unittest.mock import Mock

import conftest
import pytest

from backuper import __version__
from backuper.cli import build_parser
from backuper.lock import JobLock


def test_list_empty_job_exit0(job, capsys):
    assert conftest.run_cli(["list", job.dir]) == 0
    assert "no epochs" in capsys.readouterr().out


def test_list_with_epoch_exit0(job, capsys):
    job.make_source(a="x")
    assert conftest.run_cli(["full", job.dir]) == 0
    capsys.readouterr()
    assert conftest.run_cli(["list", job.dir]) == 0
    out = capsys.readouterr().out
    assert "full:" in out and "_full.rar" in out


def test_no_command_prints_usage_and_exit5(capsys):
    assert conftest.run_cli([]) == 5
    assert "usage" in capsys.readouterr().err.lower()


def test_backup_level_is_gone():
    # The old nested "backup" group must not linger as a hidden alias.
    with pytest.raises(SystemExit) as ei:
        conftest.run_cli(["backup", "full", "whatever"])
    assert ei.value.code == 2  # argparse: invalid choice


def test_diagnose_help_is_systemexit_zero():
    with pytest.raises(SystemExit) as ei:
        conftest.run_cli(["diagnose", "--help"])
    assert ei.value.code == 0


@pytest.mark.parametrize("command", ["full", "diff", "list", "password", "verify"])
@pytest.mark.parametrize("rar", [None, "Win RAR/Rar.exe"])
def test_archiver_paths_forwarded(monkeypatch, command, rar):
    run = Mock(return_value=0)
    monkeypatch.setattr(f"backuper.runner.cmd_{command}", run)
    target = "archive.7z" if command == "password" else "job"
    argv = [command, target, "--7z", "7 Zip/7z.exe"]
    if rar is not None:
        argv.extend(["--rar", rar])
    assert conftest.run_cli(argv) == 0
    run.assert_called_once()
    assert run.call_args.kwargs["seven_zip_path"] == "7 Zip/7z.exe"
    if command in ("full", "diff"):
        assert run.call_args.args[-1] == rar
    else:
        assert run.call_args.kwargs["rar_path"] == rar


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        ([], {"scope": "chain", "check_hash": True, "check_archiver": False}),
        (["--scope", "last", "--archiver-test", "yes"],
         {"scope": "last", "check_hash": True, "check_archiver": True}),
        (["--scope", "last", "--hash", "no", "--archiver-test", "yes"],
         {"scope": "last", "check_hash": False, "check_archiver": True}),
        (["--hash", "no", "--archiver-test", "no"],
         {"scope": "chain", "check_hash": False, "check_archiver": False}),
    ],
)
def test_verify_passes_mode_flags_to_runner(monkeypatch, extra, expected):
    run = Mock(return_value=0)
    monkeypatch.setattr("backuper.runner.cmd_verify", run)
    assert conftest.run_cli(["verify", *extra]) == 0
    assert run.call_args.args[:2] == (".", None)
    for key, value in expected.items():
        assert run.call_args.kwargs[key] == value
    assert "seven_zip_path" not in run.call_args.kwargs


def test_diff_allow_shared_files_tri_state():
    parser = build_parser()
    # absent stays None so config precedence can apply
    assert parser.parse_args(["diff", "."]).allow_shared_files is None
    assert parser.parse_args(["diff", ".", "--allow-shared-files"]).allow_shared_files is True
    assert parser.parse_args(["diff", ".", "--no-allow-shared-files"]).allow_shared_files is False


def test_diff_allow_shared_files_mutually_exclusive():
    parser = build_parser()
    with pytest.raises(SystemExit) as ei:
        parser.parse_args(["diff", ".", "--allow-shared-files", "--no-allow-shared-files"])
    assert ei.value.code == 2


def test_full_has_no_allow_shared_files_flag():
    parser = build_parser()
    with pytest.raises(SystemExit) as ei:
        parser.parse_args(["full", ".", "--allow-shared-files"])
    assert ei.value.code == 2


def test_schedule_add_allow_shared_files_tri_state():
    parser = build_parser()
    base = ["schedule", "add", ".", "diff", "--daily", "03:00"]
    assert parser.parse_args(base).allow_shared_files is None
    assert parser.parse_args([*base, "--allow-shared-files"]).allow_shared_files is True
    assert parser.parse_args([*base, "--no-allow-shared-files"]).allow_shared_files is False


def test_noop_diff_maps_to_exit6(job):
    job.make_source(a="x")
    assert conftest.run_cli(["full", job.dir]) == 0
    assert conftest.run_cli(["diff", job.dir]) == 6


@pytest.mark.skipif(conftest.RAR_PATH is None, reason="Rar.exe not found")
def test_full_without_config_is_exit5(tmp_path):
    job_dir = tmp_path / "job"
    job_dir.mkdir()                      # no config.yaml inside
    assert conftest.run_cli(["full", job_dir]) == 5


def test_full_with_missing_source_is_exit1(job):
    gone = job.src.parent / "does_not_exist"
    job.write_config(f"source: {gone.as_posix()}\n")
    assert conftest.run_cli(["full", job.dir]) == 1


def test_lock_held_maps_to_exit4(job):
    job.make_source(a="x")
    lock = JobLock(job.dir)
    lock.acquire()
    try:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(conftest.PROJECT_ROOT)
        r = subprocess.run(
            [sys.executable, "-m", "backuper", "full", str(job.dir)],
            cwd=str(conftest.PROJECT_ROOT), env=env,
            capture_output=True, text=True, timeout=300,
        )
        assert r.returncode == 4, r.stdout + r.stderr
    finally:
        lock.release()


def test_python_m_version_subprocess():
    env = os.environ.copy()
    env["PYTHONPATH"] = str(conftest.PROJECT_ROOT)
    r = subprocess.run(
        [sys.executable, "-m", "backuper", "--version"],
        cwd=str(conftest.PROJECT_ROOT), env=env,
        capture_output=True, text=True, timeout=120,
    )
    assert r.returncode == 0, r.stderr
    assert f"backuper {__version__}" in r.stdout
