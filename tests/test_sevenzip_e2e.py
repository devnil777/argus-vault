"""Real 7-Zip CLI runs. Only the cross-format round trip also needs Rar.exe."""

import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
import yaml
from conftest import EMPTY_DIR, default_config_text, make_tree, run_cli

from backuper import chain, crypto, runner, sevenzip_runner
from backuper.archiver import split_entries
from backuper.models import ENCRYPTION_DATA

FULL_META = {".backup/manifest.json", ".backup/files.json", ".backup/config.yaml"}
DIFF_META = FULL_META | {".backup/delete_files.txt", ".backup/delete_dirs.txt"}


@pytest.fixture(scope="module")
def seven():
    if sys.platform != "win32":
        pytest.skip("Windows required")
    try:
        path = sevenzip_runner.find_7z()
    except FileNotFoundError:
        pytest.skip("7z.exe not found")
    return sevenzip_runner.SevenZipRunner(path)


@pytest.fixture
def job7(tmp_path, seven):
    job, src = tmp_path / "job", tmp_path / "src"
    job.mkdir()
    src.mkdir()
    (job / "config.yaml").write_text(
        default_config_text(src) + "archiver: 7z\nexclude_dirs: [cache]\n", encoding="utf-8"
    )
    return job, src


def _contents(seven, archive):
    files, folders, problems = split_entries(sevenzip_runner.list_entries(seven, archive))
    assert not problems, problems
    return set(files), folders


def _extract(seven, archive, member, password=None, *, selector=None):
    with tempfile.TemporaryDirectory(dir=archive.parents[2]) as output:
        result = subprocess.run(
            [seven.path, "x", "-y", f"-o{output}", archive, selector or member],
            input=(password + "\n").encode("ascii") if password else b"",
            capture_output=True, timeout=30,
        )
        assert result.returncode == 0, result.stderr
        return (Path(output) / member).read_bytes()


def _epoch_state(epoch: Path):
    return {p.relative_to(epoch): p.read_bytes() for p in epoch.rglob("*") if p.is_file()}


def test_init_defaults_to_7z_without_rar(tmp_path, seven):
    job, src = tmp_path / "job", tmp_path / "src"
    src.mkdir()
    (src / "data.bin").write_bytes(b"first")
    assert run_cli(["init", job, "--source", src]) == 0
    assert yaml.safe_load((job / "config.yaml").read_bytes())["archiver"] == "7z"
    options = ["--rar", tmp_path / "missing-rar.exe", "--7z", seven.path]
    assert run_cli(["full", job, *options]) == 0
    full = chain.epoch_full(chain.latest_epoch(job))
    assert full.name.endswith("_full.7z")
    assert _extract(seven, full, "data.bin") == b"first"
    (src / "data.bin").write_bytes(b"second")
    assert run_cli(["diff", job, *options]) == 0
    assert run_cli(["verify", job, "--archiver-test", "yes", *options]) == 0


def test_explicit_missing_7z_does_not_fall_back(job7, capsys):
    job, src = job7
    (src / "data").write_bytes(b"payload")
    missing = job / "missing-7z.exe"
    assert run_cli(["full", job, "--7z", missing]) == 1
    assert missing.name in capsys.readouterr().err
    assert not list(job.rglob("*_full.*"))


def test_full_diff_list_and_dry_run(job7, seven, capsys):
    job, src = job7
    name = "данные/отчёт 東京.bin"
    original = bytes(range(256))
    distinct_names = {" leading.txt": b"with leading space", "leading.txt": b"no space"}
    make_tree(src, {
        **distinct_names,
        name: original, "keep": b"same", "old/gone": b"bye",
        "пусто/лист": EMPTY_DIR, "только мусор/secret.tmp": b"excluded",
        "только мусор/cache/secret.bin": b"excluded",
    })
    assert run_cli(["full", job, "--dry-run"]) == 0
    assert "would archive" in capsys.readouterr().out
    assert not chain.list_epochs(job)
    assert run_cli(["full", job]) == 0
    epoch = chain.latest_epoch(job)
    full = chain.epoch_full(epoch)
    assert full.name.endswith("_full.7z")
    files, folders = _contents(seven, full)
    expected = {name, "keep", "old/gone", *distinct_names}
    assert files == FULL_META | expected
    assert {"пусто/лист", "только мусор"} <= folders
    assert "только мусор/cache" not in folders
    assert _extract(seven, full, name) == original
    for member, payload in distinct_names.items():
        assert _extract(seven, full, member, selector="*leading.txt") == payload
    assert set(chain.load_snapshot(seven, full).file_map()) == expected

    replacement = b"\x00changed\r\n\xff"
    (src / name).write_bytes(replacement)
    (src / "old/gone").unlink()
    (src / "old").rmdir()
    make_tree(src, {"new": b"added", "новая/ignored.tmp": b"excluded"})
    before = _epoch_state(epoch)
    assert run_cli(["diff", job, "--dry-run"]) == 0
    assert "no archive created" in capsys.readouterr().out
    assert _epoch_state(epoch) == before
    assert run_cli(["diff", job]) == 0
    diff = chain.tip_archive(epoch)
    assert diff.name.endswith("_diff.7z")
    files, folders = _contents(seven, diff)
    assert files == DIFF_META | {name, "new"}
    assert "новая" in folders
    assert _extract(seven, diff, name) == replacement
    assert _extract(seven, diff, ".backup/delete_files.txt").splitlines() == [b"old/gone"]
    assert _extract(seven, diff, ".backup/delete_dirs.txt").splitlines() == [b"old"]
    manifest = chain.load_manifest(seven, diff)
    assert manifest.base_full == manifest.previous_filename == full.name
    assert manifest.previous_manifest_id == chain.load_manifest(seven, full).manifest_id
    assert set(chain.load_snapshot(seven, diff).file_map()) == {name, "keep", "new", *distinct_names}
    capsys.readouterr()
    assert run_cli(["list", job, "--7z", seven.path]) == 0
    out = capsys.readouterr().out
    assert full.name in out and diff.name in out and "linked" in out
    assert "UNREADABLE" not in out
    assert run_cli(["verify", job, "--archiver-test", "yes"]) == 0
    assert run_cli(["diff", job]) == 6


def test_empty_dir_only_then_deletes_only(job7, seven):
    job, src = job7
    make_tree(src, {"keep": b"same", "gone": b"delete"})
    assert run_cli(["full", job]) == 0
    (src / "empty").mkdir()
    assert run_cli(["diff", job]) == 0
    epoch = chain.latest_epoch(job)
    first = chain.tip_archive(epoch)
    files, folders = _contents(seven, first)
    assert files == DIFF_META and "empty" in folders
    (src / "gone").unlink()
    (src / "empty").rmdir()
    assert run_cli(["diff", job]) == 0
    last = chain.tip_archive(epoch)
    assert chain.load_manifest(seven, last).previous_filename == first.name
    files, folders = _contents(seven, last)
    assert files == DIFF_META and "empty" not in folders
    assert _extract(seven, last, ".backup/delete_files.txt").splitlines() == [b"gone"]
    assert _extract(seven, last, ".backup/delete_dirs.txt").splitlines() == [b"empty"]
    assert run_cli(["verify", job, "--archiver-test", "yes"]) == 0


def test_verify_hash_archive_and_refuse_repair(job7):
    job, src = job7
    (src / "file").write_bytes(b"payload")
    assert run_cli(["full", job]) == 0
    epoch = chain.latest_epoch(job)
    full = chain.epoch_full(epoch)
    sidecar = full.with_name(full.name + ".sha256")
    digest = hashlib.sha256(full.read_bytes()).hexdigest()
    assert sidecar.read_text(encoding="utf-8") == f"{digest} *{full.name}\n"
    assert run_cli(["verify", job, "--scope", "last"]) == 0
    sidecar.write_text(f"{'0' * 64} *{full.name}\n", encoding="utf-8")
    assert run_cli(["verify", job, "--scope", "last"]) == 3
    assert run_cli(["verify", job, "--scope", "last", "--hash", "no", "--archiver-test", "yes"]) == 0
    full.write_bytes(full.read_bytes()[:20])
    assert run_cli(["verify", job, "--scope", "last", "--hash", "no", "--archiver-test", "yes"]) == 3
    before = _epoch_state(epoch)
    assert run_cli(["verify", job, "--scope", "last", "--archiver-test", "yes", "--fix"]) == 5
    assert _epoch_state(epoch) == before


def test_encrypted_full_and_diff_open_metadata_password_and_logs(job7, seven, capsys):
    job, src = job7
    private, public, key_id = crypto.generate_recipient_keypair()
    with (job / "config.yaml").open("a", encoding="utf-8") as config:
        yaml.safe_dump({"recipient_public_key": public.decode("ascii")}, config)
    payloads = [bytes(range(256)), b"\x00new content\xff"]
    passwords = []
    for command, payload in zip(("full", "diff"), payloads, strict=True):
        (src / "secret.bin").write_bytes(payload)
        assert run_cli([command, job]) == 0
        archive = chain.tip_archive(chain.latest_epoch(job))
        members = FULL_META if command == "full" else DIFF_META
        metadata = {m: sevenzip_runner.read_service_member(seven, archive, m) for m in members}
        manifest = json.loads(metadata[".backup/manifest.json"])
        assert manifest["encryption"] == ENCRYPTION_DATA
        wrapped = manifest["wrapped_keys"][0]
        assert wrapped["recipient_key_id"] == key_id
        assert json.loads(metadata[".backup/files.json"])
        assert yaml.safe_load(metadata[".backup/config.yaml"])["archiver"] == "7z"
        assert sevenzip_runner.test_archive(seven, archive, password=None) != 0
        dek = crypto.unwrap_key(private, crypto.WrappedKey.from_json(wrapped))
        passwords.append(crypto.password_for_archive(dek).decode("ascii"))

    assert passwords[0] != passwords[1]
    assert run_cli(["verify", job, "--archiver-test", "yes"]) == 3
    (job / "recipient_private.pem").write_bytes(private)
    assert run_cli(["verify", job, "--archiver-test", "yes"]) == 0
    captured = capsys.readouterr()
    diagnostics = captured.out + captured.err
    archives = chain.epoch_archives(chain.latest_epoch(job))
    for archive, password, payload in zip(archives, passwords, payloads, strict=True):
        assert run_cli(["password", archive, "--7z", seven.path]) == 0
        captured = capsys.readouterr()
        assert re.fullmatch(r"[0-9a-f]{64}\n", captured.out)
        assert captured.out == password + "\n"
        diagnostics += captured.err
        assert _extract(seven, archive, "secret.bin", password) == payload
        assert archive.with_name(archive.name + ".log").is_file()
    diagnostics += "".join(p.read_text(encoding="utf-8") for p in job.rglob("*.log"))
    assert "PRIVATE KEY" not in diagnostics
    for password in passwords:
        assert password not in diagnostics


def test_mixed_epoch_refuses_diff(job7):
    job, src = job7
    (src / "data").write_bytes(b"one")
    assert run_cli(["full", job]) == 0
    epoch = chain.latest_epoch(job)
    # Put the foreign entry before the real tip: checking the tip alone is insufficient.
    (epoch / "2000-01-01_000000_diff.rar").write_bytes(b"foreign")
    (src / "data").write_bytes(b"changed")
    before = _epoch_state(epoch)
    assert run_cli(["diff", job]) == 5
    assert _epoch_state(epoch) == before


def test_format_switch_requires_new_full_in_both_directions(job7, rar, monkeypatch, capsys):
    job, src = job7
    (src / "data").write_bytes(b"initial")
    monkeypatch.setattr(runner, "_local_ts", lambda: "2025-01-01_120000")
    assert run_cli(["full", job]) == 0
    for day, fmt in enumerate(("rar", "7z"), start=2):
        previous = chain.latest_epoch(job)
        before = _epoch_state(previous)
        (job / "config.yaml").write_text(default_config_text(src) + f"archiver: {fmt}\n", encoding="utf-8")
        (src / f"day{day}").write_bytes(b"new")
        assert run_cli(["diff", job]) == 5
        assert _epoch_state(previous) == before
        monkeypatch.setattr(runner, "_local_ts", lambda day=day: f"2025-01-{day:02d}_120000")
        assert run_cli(["full", job]) == 0
        current = chain.latest_epoch(job)
        assert current != previous
        assert chain.epoch_full(current).suffix == f".{fmt}"
        assert _epoch_state(previous) == before
        assert run_cli(["verify", job, "--epoch", previous.name, "--archiver-test", "yes"]) == 0
    capsys.readouterr()
    assert run_cli(["list", job]) == 0
    out = capsys.readouterr().out
    assert "_full.rar" in out and "_full.7z" in out
    assert "UNREADABLE" not in out
