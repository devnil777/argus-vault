"""CLI routing and exit codes without installed archivers."""

from unittest.mock import Mock, call

import pytest

import backuper
from backuper.cli import main


@pytest.fixture
def suites(monkeypatch):
    suites = Mock()
    suites.rar.run.return_value = 0
    suites.seven_zip.run.return_value = 0
    monkeypatch.setattr(backuper, "diagnose", suites.rar, raising=False)
    monkeypatch.setattr(backuper, "diagnose_7z", suites.seven_zip, raising=False)
    return suites


def test_diagnose_defaults_to_rar(suites):
    assert main(["diagnose"]) == 0
    assert suites.mock_calls == [call.rar.run(None, keep=False, verbose=False)]


@pytest.mark.parametrize("selection", [[], ["--archiver", "rar"]])
def test_diagnose_rar_path_and_options(suites, selection):
    suites.rar.run.return_value = 5
    assert main(["diagnose", *selection, "--rar", "Rar.exe", "--keep", "-v"]) == 5
    assert suites.mock_calls == [call.rar.run("Rar.exe", keep=True, verbose=True)]


@pytest.mark.parametrize(("options", "path"), [
    (["--archiver", "7z"], None),
    (["--7z", "7-Zip/7z.exe"], "7-Zip/7z.exe"),
    (["--archiver", "7z", "--7z", "7z.exe"], "7z.exe"),
])
def test_diagnose_7z_without_rar(suites, options, path):
    suites.seven_zip.run.return_value = 2
    assert main(["diagnose", *options, "--keep", "--verbose"]) == 2
    assert suites.mock_calls == [call.seven_zip.run(path, keep=True, verbose=True)]


@pytest.mark.parametrize("options", [
    ["--archiver", "rar", "--7z", "7z.exe"],
    ["--archiver", "7z", "--rar", "Rar.exe"],
    ["--rar", "Rar.exe", "--7z", "7z.exe"],
])
def test_diagnose_rejects_conflicting_paths(suites, capsys, options):
    assert main(["diagnose", *options]) == 5
    assert "--archiver" in capsys.readouterr().err
    assert not suites.mock_calls


@pytest.mark.parametrize(("rar_code", "seven_zip_code", "expected"), [
    (0, 0, 0), (5, 0, 5), (0, 2, 2), (2, 5, 2),
])
def test_diagnose_all_runs_both_and_returns_first_failure(suites, rar_code, seven_zip_code, expected):
    suites.rar.run.return_value = rar_code
    suites.seven_zip.run.return_value = seven_zip_code
    assert main(["diagnose", "--archiver", "all", "--rar", "Rar.exe", "--7z", "7z.exe",
                 "--keep", "-v"]) == expected
    assert suites.mock_calls == [
        call.rar.run("Rar.exe", keep=True, verbose=True),
        call.seven_zip.run("7z.exe", keep=True, verbose=True),
    ]


def test_diagnose_all_continues_after_exception(suites, capsys):
    suites.rar.run.side_effect = OSError("cannot create temporary directory")
    assert main(["diagnose", "--archiver", "all"]) == 2
    assert "cannot create temporary directory" in capsys.readouterr().err
    suites.seven_zip.run.assert_called_once_with(None, keep=False, verbose=False)
