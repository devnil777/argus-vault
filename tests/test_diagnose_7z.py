"""End-to-end diagnostics with a real Windows 7-Zip installation."""

import os
import sys
import tempfile

import pytest

from backuper import diagnose_7z, sevenzip_runner

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")


@pytest.fixture()
def seven_zip(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    try:
        return sevenzip_runner.find_7z()
    except FileNotFoundError:
        pytest.skip("7z.exe not found")


@pytest.mark.parametrize("keep", [False, True])
def test_real_diagnostics(seven_zip, tmp_path, keep):
    assert diagnose_7z.run(str(seven_zip), keep=keep) == 0
    if keep:
        assert any(p.stat().st_size > 0 for p in tmp_path.rglob("*.7z") if p.is_file())
    else:
        assert not list(tmp_path.iterdir())


def test_invalid_explicit_path_never_falls_back(seven_zip, tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(seven_zip.parent), prepend=os.pathsep)
    assert diagnose_7z.run(str(tmp_path / "missing" / "7z.exe")) == 5
