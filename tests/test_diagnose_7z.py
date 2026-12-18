"""End-to-end diagnostics with a real Windows 7-Zip installation."""

import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest
from conftest import PROJECT_ROOT

from backuper import diagnose_7z

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")


@pytest.fixture()
def seven_zip(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    candidates = [PROJECT_ROOT / "7z" / "7z.exe"]
    if installed := shutil.which("7z.exe"):
        candidates.append(Path(installed))
    for key in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"):
        if root := os.getenv(key):
            candidates.append(Path(root) / "7-Zip" / "7z.exe")
    for exe in candidates:
        if exe.is_file():
            return exe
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
