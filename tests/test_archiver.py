"""Archive creation, encryption, hashing and sidecar tests."""

import dataclasses
import hashlib
import json
import os
import uuid
from pathlib import Path

import pytest

import backuper.archiver as archiver
import backuper.crypto as crypto
import backuper.rar_runner as rar_runner
import backuper.sevenzip_runner as sevenzip_runner
from backuper.archive_backend import winapi_path
from backuper.archiver import (
    CreateOutcome,
    CreateSpec,
    create_archive,
    hash_file_with_progress,
    sha256_file,
    write_sidecar,
    write_sidecar_with_progress,
)
from backuper.config import config_from_bytes
from backuper.errors import EpochError, VerificationError
from backuper.models import (
    ENCRYPTION_DATA,
    LEGACY_MANIFEST_SIGNATURE_MEMBER,
    FileEntry,
    Manifest,
    Snapshot,
)

# Recipient keypair for the encrypted-archive test (RSA-3072 gen is
# CPU-heavy; generated once for the whole module).
_KEYS_CACHE: dict = {}


def _recipient_keypair() -> tuple[bytes, bytes, str]:
    if "keys" not in _KEYS_CACHE:
        _KEYS_CACHE["keys"] = crypto.generate_recipient_keypair()
    return _KEYS_CACHE["keys"]


def _payload() -> bytes:
    """~2 MiB + 123 bytes of deterministic data (spans several 1 MiB chunks)."""
    block = bytes(range(256)) * 4096          # 1 MiB
    return block * 2 + bytes(123)


def test_sha256_file_progress_matches_hashlib(tmp_path):
    data = _payload()
    path = tmp_path / "payload.bin"
    path.write_bytes(data)

    seen: list[int] = []
    digest = sha256_file(path, progress=seen.append)

    assert digest == hashlib.sha256(data).hexdigest()
    assert seen == sorted(seen) and len(set(seen)) == len(seen)   # strictly increasing
    assert seen[-1] == len(data)


def test_sha256_file_without_progress(tmp_path):
    data = _payload()
    path = tmp_path / "payload.bin"
    path.write_bytes(data)

    assert sha256_file(path) == hashlib.sha256(data).hexdigest()


def test_write_sidecar_uses_precomputed_digest(tmp_path, monkeypatch):
    path = tmp_path / "archive.rar"
    path.write_bytes(b"pretend archive")
    digest = "a" * 64

    def _fail(_path, **_kwargs):
        raise AssertionError("sha256_file must not be called with a precomputed digest")

    monkeypatch.setattr(archiver, "sha256_file", _fail)

    assert write_sidecar(path, digest=digest) == (True, digest)
    sidecar = tmp_path / "archive.rar.sha256"
    assert sidecar.read_bytes() == f"{digest} *{path.name}\n".encode()
    assert not sidecar.read_bytes().startswith(b"\xef\xbb\xbf")   # no BOM


def test_hash_file_with_progress_prints_start_and_summary(capsys, tmp_path):
    data = _payload()
    path = tmp_path / "payload.bin"
    path.write_bytes(data)

    digest = hash_file_with_progress(path, "testing", label="sha256 test")
    out = capsys.readouterr().out

    assert digest == hashlib.sha256(data).hexdigest()
    assert "hashing" in out
    assert "sha256 test:" in out
    assert " in " in out


def test_write_sidecar_with_progress(capsys, tmp_path):
    data = _payload()
    path = tmp_path / "archive.rar"
    path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()

    written, returned = write_sidecar_with_progress(path)
    out = capsys.readouterr().out

    assert written is True
    assert returned == digest
    sidecar = tmp_path / "archive.rar.sha256"
    assert sidecar.read_text(encoding="utf-8") == f"{digest} *{path.name}\n"
    assert "sha256 sidecar:" in out


# ---------------------------------------------------------------------------
# stage 1.3 / 1.4: commit boundary + no-overwrite guard (direct, no RAR)
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class _StubRunner:
    format: str
    path: Path = Path("unused.exe")


def _make_spec(tmp_path, name_ts="2026-01-01_000000", *, fmt="rar"):
    epoch = tmp_path / "epoch"
    epoch.mkdir(exist_ok=True)
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    manifest = Manifest(
        manifest_id=str(uuid.uuid4()),
        filename=f"{name_ts}_full.{fmt}",
        archive_format=fmt,
        archive_type="full",
        created_utc="2026-01-01T00:00:00Z",
        config_name="config.yaml",
        config_sha256="0" * 64,
        script_version="0.0.5",
        rar_version="7.22",
        sources=[str(src)],
        base_full=None,
        previous_manifest_id=None,
        previous_filename=None,
        excludes={"extensions": [], "dirs": []},
        added_empty_dirs=[],
        counters={"files": 0, "empty_dirs": 0, "skipped": 0, "bytes": 0,
                  "deleted_files": 0, "deleted_dirs": 0, "added_empty_dirs": 0},
    )
    snapshot = Snapshot(files=[], empty_dirs=[])
    return CreateSpec(
        epoch_dir=epoch, source=src, archive_type="full", name_ts=name_ts,
        manifest=manifest, snapshot=snapshot, config_bytes=b"source: x\n",
        compression=0, files_to_add=[], empty_dirs_to_add=[], warnings=[],
        config=None, dek=None,
    ), epoch


def test_create_archive_sidecar_interrupted_still_committed(tmp_path, monkeypatch):
    spec, epoch = _make_spec(tmp_path)
    ts = spec.name_ts

    class _Res:
        def __init__(self):
            self.exit_code = 0
            self.cmd = []

        @property
        def ok(self):
            return True

        def stdout(self):
            return ""

        def stderr(self):
            return ""

    def _fake_create_step(runner, target, cwd, names, *, final, compression,
                          progress_callback=None, bom=False, password=None):
        # RAR writes the .tmp target; create it so os.replace succeeds.
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as fh:
            fh.write(b"fake archive")
        return _Res()

    monkeypatch.setattr(rar_runner, "create_step", _fake_create_step)
    monkeypatch.setattr(archiver, "cross_check", lambda *a, **k: [])

    def _boom(*a, **k):
        raise KeyboardInterrupt()

    monkeypatch.setattr(archiver, "write_sidecar_with_progress", _boom)

    outcome = create_archive(_StubRunner("rar"), spec, progress=False)
    assert isinstance(outcome, CreateOutcome)
    assert outcome.committed is True
    assert outcome.archive.is_file()
    assert outcome.sidecar_written is False
    assert not (epoch / f"{ts}_full.rar.sha256").is_file()
    # no failed-run log was written by create_archive itself
    assert not (epoch / f"{ts}_full_failed.log").is_file()


def test_create_archive_existing_target_raises(tmp_path):
    spec, epoch = _make_spec(tmp_path)
    target = epoch / f"{spec.name_ts}_full.rar"
    target.write_bytes(b"pre-existing")

    before = target.read_bytes()
    try:
        create_archive(_StubRunner("rar"), spec, progress=False)
    except EpochError:
        pass
    else:
        raise AssertionError("expected EpochError")
    assert target.read_bytes() == before
    assert not (epoch / f"{spec.name_ts}_full.rar.tmp").is_file()


# ---------------------------------------------------------------------------
# encrypted archives: envelope only, no detached signature member
# ---------------------------------------------------------------------------

def _encrypted_spec(tmp_path, *, fmt="rar") -> tuple[CreateSpec, str]:
    """A real encrypted full CreateSpec (recipient key in the config)."""
    _, rec_pub, rec_id = _recipient_keypair()
    spec, _epoch = _make_spec(tmp_path, fmt=fmt)
    pem_block = "\n".join(
        "  " + line for line in rec_pub.decode("ascii").strip().splitlines())
    cfg_bytes = (
        f"source: {spec.source.as_posix()}\n"
        f"archiver: {fmt}\n"
        f"recipient_public_key: |\n{pem_block}\n"
    ).encode()
    spec = dataclasses.replace(
        spec, config=config_from_bytes(cfg_bytes), config_bytes=cfg_bytes,
        dek=crypto.generate_archive_password())
    return spec, rec_id


def test_encrypted_archive_has_envelope_and_no_signature_member(tmp_path, rar):
    spec, rec_id = _encrypted_spec(tmp_path)

    outcome = create_archive(rar, spec, progress=False)
    assert outcome.archive.is_file()

    entries = rar_runner.list_entries(rar, outcome.archive)
    files, _folders, problems = archiver.split_entries(entries)
    assert not problems, problems
    # readable metadata stays open; no legacy detached signature was staged
    assert ".backup/manifest.json" in files
    assert ".backup/files.json" in files
    assert ".backup/config.yaml" in files
    assert LEGACY_MANIFEST_SIGNATURE_MEMBER not in files

    raw = rar_runner.read_service_member(
        rar, outcome.archive, ".backup/manifest.json")
    data = json.loads(raw.decode("utf-8"))
    man = Manifest.from_json(data)
    assert man.encryption == ENCRYPTION_DATA
    assert man.wrapped_keys is not None and len(man.wrapped_keys) == 1
    assert man.wrapped_keys[0]["recipient_key_id"] == rec_id
    assert man.wrapped_keys[0]["algorithm"] == crypto.WRAP_ALGORITHM
    # signing metadata is gone from newly created manifests
    assert "signing_key_id" not in data


@pytest.mark.parametrize("with_file", [False, True])
def test_7z_stages_logically_empty_dirs_without_excluded_contents(tmp_path, with_file):
    try:
        exe = sevenzip_runner.find_7z()
    except FileNotFoundError:
        pytest.skip("7z.exe not found")
    runner = sevenzip_runner.SevenZipRunner(exe)
    spec, _ = _encrypted_spec(tmp_path, fmt="7z")
    empty = "parent/empty"
    (spec.source / empty).mkdir(parents=True)
    (spec.source / empty / "excluded.tmp").write_bytes(b"excluded")
    spec.empty_dirs_to_add = [empty]
    spec.snapshot.empty_dirs = ["parent", empty]
    if with_file:
        (spec.source / "keep.txt").write_bytes(b"keep")
        spec.snapshot.files.append(FileEntry("keep.txt", 4, 0))
        spec.files_to_add = ["keep.txt"]

    outcome = create_archive(runner, spec, progress=True)
    entries = sevenzip_runner.list_entries(runner, outcome.archive)
    files, folders, problems = archiver.split_entries(entries)
    assert not problems
    assert empty in folders
    assert set(files) == set(archiver.SERVICE_MEMBERS_FULL + spec.files_to_add)
    assert not sevenzip_runner.validate_encryption(entries, True)
    log = outcome.archive.with_suffix(".7z.log").read_text(encoding="utf-8")
    assert "7z version" in log and "7z commands:" in log
    assert ("content step skipped" in log) == (not with_file)
    assert spec.dek is not None
    assert crypto.password_for_archive(spec.dek).decode() not in log


def test_7z_encryption_mismatch_removes_partial_archive_and_long_staging(tmp_path, monkeypatch):
    spec, epoch = _make_spec(tmp_path, fmt="7z")
    empty = "/".join(["long" * 20] * 4)
    spec.empty_dirs_to_add = [empty]
    spec.snapshot.empty_dirs = [empty]
    staged = []
    entries = []

    def create_step(runner, target, cwd, names, *, final, compression):
        assert final and cwd != spec.source and empty in names
        staged.append(cwd)
        assert not os.listdir(winapi_path(cwd / empty))
        for name in archiver.SERVICE_MEMBERS_FULL:
            entries.append({"Name": name, "Type": "File", "Size": (cwd / name).stat().st_size,
                            "Encrypted": "+"})
        entries.append({"Name": empty, "Type": "Directory", "Size": 0, "Encrypted": "-"})
        target.write_bytes(b"partial")
        return sevenzip_runner.SevenZipResult([], 0)

    monkeypatch.setattr(sevenzip_runner, "create_step", create_step)
    monkeypatch.setattr(sevenzip_runner, "list_entries", lambda *a, **kw: entries)
    with pytest.raises(VerificationError, match="Encrypted"):
        create_archive(_StubRunner("7z"), spec, progress=False)
    assert not staged[0].exists()
    assert not list(epoch.iterdir())
