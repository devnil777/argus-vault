"""Epoch/chain layer tests: resolution, tip selection, base validation."""

import os
import uuid

import conftest
import pytest
import yaml
from conftest import run_cli, stored_files

from backuper import chain, crypto, sevenzip_runner
from backuper.archive_backend import backend_for
from backuper.config import config_from_bytes, load_config, semantic_key
from backuper.errors import EpochError
from backuper.models import (
    ENCRYPTION_DATA,
    LEGACY_MANIFEST_SIGNATURE_MEMBER,
    json_bytes,
)

# Real keypairs, generated once per module (RSA-3072 keygen is slowish).
_RECIPIENT = None   # (private_pem, public_pem, key_id)


def _recipient():
    global _RECIPIENT
    if _RECIPIENT is None:
        _RECIPIENT = crypto.generate_recipient_keypair()
    return _RECIPIENT


def config_text_with_keys(src, *, recipient_pem: bytes | str | None) -> str:
    """The default job config plus (optionally) the recipient public PEM block."""
    text = conftest.default_config_text(src)

    def block(name: str, pem: bytes | str) -> str:
        lines = (pem.decode("ascii") if isinstance(pem, bytes) else pem).strip("\n").splitlines()
        return f"{name}: |\n" + "\n".join("  " + ln for ln in lines) + "\n"

    if recipient_pem is not None:
        text += block("recipient_public_key", recipient_pem)
    return text


# ---------------------------------------------------------------------------
# resolve_epoch / epoch_full rejections (CLI level -> exit 5)
# ---------------------------------------------------------------------------

def test_diff_rejects_bad_epoch_names(job):
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0
    assert run_cli(["diff", job.dir, "--epoch", "nope"]) == 5
    assert run_cli(["diff", job.dir, "--epoch", "..\\evil"]) == 5
    assert run_cli(["diff", job.dir, "--epoch", "2026/01/01"]) == 5
    assert run_cli(["diff", job.dir, "--epoch", "2099-01-01"]) == 5  # missing


def test_diff_without_any_epoch_is_exit5(job):
    assert run_cli(["diff", job.dir]) == 5


def test_diff_into_empty_epoch_dir_is_exit5(job):
    (job.dir / "2026-01-01").mkdir()      # valid name, but no archives at all
    assert run_cli(["diff", job.dir]) == 5


def test_diff_with_broken_latest_epoch_is_exit5(job):
    # spec: "если в ней битые архивы -- сбой запуска" (a broken epoch = failure);
    # this epoch has no archives at all after the full is deleted.
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0
    job.full_archive().unlink()           # full is gone -> epoch has no archives
    assert run_cli(["diff", job.dir]) == 5


def test_tip_selection_with_multiple_diffs(job):
    job.make_source(**{"a.txt": "1"})
    assert run_cli(["full", job.dir]) == 0
    (job.src / "a.txt").write_bytes(b"2")
    assert run_cli(["diff", job.dir]) == 0
    (job.src / "b.txt").write_bytes(b"3")
    assert run_cli(["diff", job.dir]) == 0

    archives = job.archives()
    assert [p.name for p in archives] == sorted(p.name for p in archives)
    assert len(archives) == 3
    assert archives[0].name.endswith("_full.rar")
    assert all(p.name.endswith("_diff.rar") for p in archives[1:])
    tip = job.tip()
    assert tip == archives[-1]
    man = job.manifest_of(tip)
    assert man.previous_filename == archives[1].name
    assert man.previous_manifest_id == job.manifest_of(archives[1]).manifest_id
    assert man.base_full == archives[0].name
    assert run_cli(["verify", job.dir, "--archiver-test", "yes"]) == 0


def test_diff_continues_without_the_epoch_full_archive(job, capsys):
    job.make_source(**{"a.txt": "1"})
    assert run_cli(["full", job.dir]) == 0
    full = job.full_archive()
    full_name = full.name

    (job.src / "a.txt").write_bytes(b"2")
    assert run_cli(["diff", job.dir]) == 0
    first_diff = job.tip()

    full.unlink()                          # the epoch full is gone
    (job.src / "b.txt").write_bytes(b"3")
    assert run_cli(["diff", job.dir, "--dry-run"]) == 0
    dry_err = capsys.readouterr().err
    assert "has no full archive" in dry_err
    assert "is missing (the epoch's full archive)" in dry_err

    assert run_cli(["diff", job.dir]) == 0

    err = capsys.readouterr().err
    assert "has no full archive" in err
    assert "is missing (the epoch's full archive)" in err

    man = job.manifest_of(job.tip())
    assert man.previous_filename == first_diff.name
    assert man.base_full == full_name       # inherited: still names the deleted full

    assert run_cli(["verify", job.dir, "--archiver-test", "yes"]) == 0
    out = capsys.readouterr().out
    assert "no full archive" in out

    assert run_cli(["list", job.dir]) == 0
    listed = capsys.readouterr().out
    assert "linked (full missing)" in listed
    assert "broken" not in listed


def test_diff_refuses_missing_previous_diff_archive(job):
    job.make_source(**{"a.txt": "1"})
    assert run_cli(["full", job.dir]) == 0
    (job.src / "a.txt").write_bytes(b"2")
    assert run_cli(["diff", job.dir]) == 0
    first_diff = job.tip()
    (job.src / "b.txt").write_bytes(b"3")
    assert run_cli(["diff", job.dir]) == 0

    first_diff.unlink()                    # a missing DIFF previous stays an error
    (job.src / "c.txt").write_bytes(b"4")
    assert run_cli(["diff", job.dir]) == 5


def test_full_refused_in_diff_only_epoch(job):
    job.make_source(**{"a.txt": "1"})
    assert run_cli(["full", job.dir]) == 0
    (job.src / "a.txt").write_bytes(b"2")
    assert run_cli(["diff", job.dir]) == 0

    job.full_archive().unlink()            # only the diff archive remains
    assert run_cli(["full", job.dir]) == 5
    assert len(job.archives()) == 1


@pytest.mark.parametrize("fmt", ["rar", "7z"])
def test_epoch_full_or_none_unit(tmp_path, fmt):
    epoch_dir = tmp_path / "2026-01-01"
    epoch_dir.mkdir()
    assert chain.epoch_full_or_none(epoch_dir) is None

    full = epoch_dir / f"2026-01-01_000000_full.{fmt}"
    diff = epoch_dir / f"2026-01-01_010000_diff.{fmt}"
    diff.touch()
    for name in ("fixed.old.rar", "rebuilt.old.rar", "x.rar.tmp", "x.7z.sha256", "x.7z.log", "x.zip"):
        (epoch_dir / name).touch()
    assert chain.epoch_full_or_none(epoch_dir) is None
    assert chain.tip_archive(epoch_dir) == diff
    full.write_bytes(b"")
    assert chain.epoch_archives(epoch_dir) == [full, diff]
    assert chain.epoch_full_or_none(epoch_dir) == full
    assert chain.epoch_full(epoch_dir) == full
    assert chain.is_full_name(full.name)
    assert not chain.is_full_name(diff.name)

    (epoch_dir / f"2026-01-01_020000_full.{fmt}").write_bytes(b"")
    with pytest.raises(EpochError) as ei:
        chain.epoch_full_or_none(epoch_dir)
    assert "multiple full archives" in str(ei.value)
    with pytest.raises(EpochError):
        chain.epoch_full(epoch_dir)


def test_mixed_epoch_rejected_even_without_full(tmp_path):
    (tmp_path / "01_diff.rar").touch()
    (tmp_path / "02_diff.7z").touch()
    with pytest.raises(EpochError, match="mixed archive formats"):
        chain.tip_archive(tmp_path)


def test_manifest_format_must_match_archive_extension(tmp_path, monkeypatch):
    monkeypatch.setattr(chain, "read_service_member", lambda *_: manifest_bytes())
    with pytest.raises(EpochError, match="archive_format"):
        chain.load_manifest(None, tmp_path / "renamed.7z")


# ---------------------------------------------------------------------------
# check_base_archive: each "previous archive unavailable" condition alone
# ---------------------------------------------------------------------------

def manifest_bytes(**overrides) -> bytes:
    data = {
        "schema_version": 1,
        "manifest_id": str(uuid.uuid4()),
        "filename": "2026-01-01_000000_diff.rar",
        "archive_type": "diff",
        "created_utc": "2026-01-01T00:00:00Z",
        "config_name": "config.yaml",
        "config_sha256": "0" * 64,
        "script_version": "0.2.0",
        "rar_version": "7.22",
        "sources": ["C:/nonexistent-source"],
        "base_full": "2026-01-01_000000_full.rar",
        "previous_manifest_id": str(uuid.uuid4()),
        "previous_filename": None,
        "excludes": {"extensions": [], "dirs": []},
        "added_empty_dirs": [],
        "counters": {"files": 0, "empty_dirs": 0, "skipped": 0, "bytes": 0,
                     "deleted_files": 0, "deleted_dirs": 0, "added_empty_dirs": 0},
    }
    data.update(overrides)
    if data.get("archive_format") == "7z":
        del data["rar_version"]
    return json_bytes(data)


VALID_FILES_JSON = json_bytes({"schema_version": 1, "files": [], "empty_dirs": []})
VALID_CONFIG = b"source: C:/nonexistent-source\n"


def craft_archive(runner, target, staging, members: dict[str, bytes]) -> None:
    """Build a real (service-members-only) archive via the production step."""
    for rel, data in members.items():
        p = staging / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    names = [rel.replace("/", "\\") for rel in members]
    res = backend_for(runner).create_step(runner, target, staging, names, final=True, compression=0)
    assert res.ok, res.stdout() + res.stderr()


def test_7z_base_without_full(tmp_path):
    try:
        runner = sevenzip_runner.SevenZipRunner(sevenzip_runner.find_7z())
    except FileNotFoundError:
        pytest.skip("7z.exe not found")
    target = tmp_path / "2026-01-01_010000_diff.7z"
    full = "2026-01-01_000000_full.7z"
    config = VALID_CONFIG + b"archiver: 7z\n"
    craft_archive(runner, target, tmp_path / "stage", {
        ".backup/manifest.json": manifest_bytes(
            filename=target.name, archive_format="7z", archiver_version="25.01",
            base_full=full, previous_filename=full),
        ".backup/files.json": VALID_FILES_JSON,
        ".backup/config.yaml": config,
    })
    info = chain.check_base_archive(runner, target)
    assert info.manifest.archive_format == "7z"
    assert info.snapshot.files == []
    assert info.config_bytes == config
    assert len(info.notes) == 1 and full in info.notes[0]


def test_check_base_archive_missing_file(rar, tmp_path):
    with pytest.raises(EpochError):
        chain.check_base_archive(rar, tmp_path / "absent.rar")


def test_check_base_archive_manifest_corrupt(rar, tmp_path):
    staging = tmp_path / "stage1"
    target = tmp_path / "bad_manifest.rar"
    craft_archive(rar, target, staging, {
        ".backup/manifest.json": b"{this is not json",
        ".backup/files.json": VALID_FILES_JSON,
        ".backup/config.yaml": VALID_CONFIG,
    })
    with pytest.raises(EpochError):
        chain.check_base_archive(rar, target)


def test_check_base_archive_files_json_unreadable(rar, tmp_path):
    staging = tmp_path / "stage2"
    target = tmp_path / "bad_files_json.rar"
    craft_archive(rar, target, staging, {
        ".backup/manifest.json": manifest_bytes(),
        ".backup/files.json": b"not json at all",
        ".backup/config.yaml": VALID_CONFIG,
    })
    with pytest.raises(EpochError):
        chain.check_base_archive(rar, target)


def test_check_base_archive_config_missing(rar, tmp_path):
    staging = tmp_path / "stage3"
    target = tmp_path / "no_config.rar"
    craft_archive(rar, target, staging, {
        ".backup/manifest.json": manifest_bytes(),
        ".backup/files.json": VALID_FILES_JSON,
    })
    with pytest.raises(EpochError):
        chain.check_base_archive(rar, target)


def test_check_base_archive_previous_file_renamed_away(rar, tmp_path):
    staging = tmp_path / "stage4"
    target = tmp_path / "dangling_prev.rar"
    craft_archive(rar, target, staging, {
        ".backup/manifest.json": manifest_bytes(previous_filename="ghost.rar"),
        ".backup/files.json": VALID_FILES_JSON,
        ".backup/config.yaml": VALID_CONFIG,
    })
    with pytest.raises(EpochError) as ei:
        chain.check_base_archive(rar, target)
    assert "ghost.rar" in str(ei.value)


def test_check_base_archive_missing_previous_full_is_a_note(rar, tmp_path):
    staging = tmp_path / "stage4b"
    target = tmp_path / "dangling_full_prev.rar"
    craft_archive(rar, target, staging, {
        ".backup/manifest.json": manifest_bytes(
            previous_filename="2026-01-01_000000_full.rar"),
        ".backup/files.json": VALID_FILES_JSON,
        ".backup/config.yaml": VALID_CONFIG,
    })
    info = chain.check_base_archive(rar, target)
    assert info.notes == [
        "previous archive 2026-01-01_000000_full.rar referenced by "
        "dangling_full_prev.rar is missing (the epoch's full archive)"]


def test_check_base_archive_valid_base_passes(rar, tmp_path):
    staging = tmp_path / "stage5"
    target = tmp_path / "good.rar"
    craft_archive(rar, target, staging, {
        ".backup/manifest.json": manifest_bytes(previous_filename=None),
        ".backup/files.json": VALID_FILES_JSON,
        ".backup/config.yaml": VALID_CONFIG,
    })
    info = chain.check_base_archive(rar, target)
    assert info.manifest.manifest_id
    assert info.snapshot.files == []
    assert info.config_bytes == VALID_CONFIG


# ---------------------------------------------------------------------------
# Other epoch refusals
# ---------------------------------------------------------------------------

def test_duplicate_full_same_day_is_exit5(job):
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0
    assert run_cli(["full", job.dir]) == 5
    assert len(job.archives()) == 1


def test_full_refuses_source_with_root_backup_dir(job):
    job.make_source(**{".backup/keep.txt": "x"})
    assert run_cli(["full", job.dir]) == 5


def test_config_mismatch_warning_on_diff_but_archive_config_operative(job, capsys):
    job.make_source(a="x")
    assert run_cli(["full", job.dir]) == 0

    # edit the JOB config after the full: the diff must warn but keep using
    # the ARCHIVE (embedded) config.
    job.write_config(conftest.default_config_text(job.src) +
                     "exclude_extensions: ['.tmp', '.zaps']\n")
    job.make_source(**{"skipme.zaps": "should be archived anyway"})

    assert run_cli(["diff", job.dir]) == 0
    err = capsys.readouterr().err
    assert "warning: job config differs" in err
    assert "exclude_extensions" in err

    diff = job.tip()
    man = job.manifest_of(diff)
    assert man.excludes["extensions"] == [".tmp"]      # archive config, not job
    files, _folders = stored_files(job, diff)
    assert "skipme.zaps" in files                      # operative config excluded nothing


# ---------------------------------------------------------------------------
# config_mismatch_warning with the archiver and encryption-key aspects
# ---------------------------------------------------------------------------

def test_archiver_mismatch_warning():
    legacy = b"source: C:/Data\n"
    cfg = config_from_bytes(legacy + b"archiver: rar\n")
    assert chain.config_mismatch_warning(cfg, legacy) is None
    warning = chain.config_mismatch_warning(cfg, legacy + b"archiver: 7z\n")
    assert warning is not None and "(archiver)" in warning


def test_embedded_semantic_key_matches_semantic_key(job, tmp_path):
    """_embedded_semantic_key mirrors config.semantic_key incl. the key id."""
    config_path = tmp_path / "config.yaml"
    text = config_text_with_keys(
        job.src,
        recipient_pem=_recipient()[1])
    config_path.write_text(text, encoding="utf-8", newline="")
    cfg = load_config(config_path)

    embedded_bytes = config_path.read_bytes()
    assert cfg.raw_bytes == embedded_bytes
    assert chain.config_mismatch_warning(cfg, embedded_bytes) is None

    data = yaml.safe_load(embedded_bytes)
    assert chain._embedded_semantic_key(data) == (
        os.path.normcase(str(cfg.source)),
        tuple(sorted(cfg.exclude_extensions)),
        tuple(sorted(cfg.exclude_dirs)),
        tuple(sorted(cfg.lock_check_extensions)),
        cfg.compression,
        cfg.archiver,
        cfg.recipient_key_id,
    )
    # signing is gone: the aspect list must stay in lockstep with the tuple
    assert len(chain._ASPECT_NAMES) == len(semantic_key(cfg)) == 7
    assert tuple(chain._ASPECT_NAMES) == (
        "source", "exclude_extensions", "exclude_dirs", "lock_check_extensions",
        "compression", "archiver", "recipient_public_key")


def test_embedded_semantic_key_normalizes_absolute_exclude_dirs():
    job_cfg = config_from_bytes(
        b"source: 'C:/Data'\nexclude_dirs: ['C:/Data/Cache/']\n")
    embedded = (
        b"source: 'C:/Data'\n"
        b"exclude_dirs: ['\\\\?\\C:\\data\\cache']\n"
    )
    assert chain.config_mismatch_warning(job_cfg, embedded) is None


def test_config_mismatch_key_reformat_is_not_a_mismatch(job, tmp_path):
    """Same keys, different whitespace in the embedded YAML -> no warning."""
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        config_text_with_keys(job.src,
                              recipient_pem=_recipient()[1]),
        encoding="utf-8", newline="")
    cfg = load_config(config_path)

    # the embedded copy re-indents the PEM blocks (contents identical)
    reformatted = conftest.default_config_text(job.src)
    name, pem = "recipient_public_key", _recipient()[1]
    lines = pem.decode("ascii").strip("\n").splitlines()
    reformatted += f"{name}: |2\n" + "\n".join("    " + ln for ln in lines) + "\n"
    assert chain.config_mismatch_warning(
        cfg, reformatted.encode("ascii")) is None


def test_config_mismatch_ignores_legacy_inline_signing_key(job, tmp_path):
    """A legacy embedded signing_public_key is not part of the comparison."""
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        config_text_with_keys(job.src, recipient_pem=_recipient()[1]),
        encoding="utf-8", newline="")
    cfg = load_config(config_path)

    base = config_text_with_keys(job.src, recipient_pem=_recipient()[1])
    legacy_block = ("signing_public_key: |\n"
                    "  -----BEGIN PUBLIC KEY-----\n"
                    "  bGVnYWN5\n"
                    "  -----END PUBLIC KEY-----\n")
    assert chain.config_mismatch_warning(
        cfg, (base + legacy_block).encode("ascii")) is None
    # ... even when that legacy value is garbage of a different shape
    assert chain.config_mismatch_warning(
        cfg, (base + "signing_public_key: 'not a pem'\n").encode("ascii")) is None


def test_config_mismatch_lists_swapped_recipient_key_aspect(job, tmp_path):
    """Swapping the recipient key warns on its aspect only (not on others)."""
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        config_text_with_keys(job.src, recipient_pem=_recipient()[1]),
        encoding="utf-8", newline="")
    cfg = load_config(config_path)

    other = crypto.generate_recipient_keypair()
    embedded = config_text_with_keys(job.src, recipient_pem=other[1])
    warning = chain.config_mismatch_warning(cfg, embedded.encode("ascii"))
    assert warning is not None
    assert "recipient_public_key" in warning
    for absent in ("source", "exclude_extensions", "lock_check_extensions",
                   "compression", "signing"):
        assert absent not in warning


def test_config_mismatch_lists_legacy_embedded_config_as_recipient_aspect(job, tmp_path):
    """A legacy embedded config (no key) mismatches only the recipient aspect."""
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        config_text_with_keys(job.src, recipient_pem=_recipient()[1]),
        encoding="utf-8", newline="")
    cfg = load_config(config_path)

    warning = chain.config_mismatch_warning(
        cfg, conftest.default_config_text(job.src).encode("utf-8"))
    assert warning is not None
    assert "recipient_public_key" in warning
    assert "signing" not in warning
    for absent in ("source", "exclude_extensions", "lock_check_extensions"):
        assert absent not in warning


def test_config_mismatch_unparsable_embedded_key_is_a_mismatch(job, tmp_path):
    """A garbage PEM in the embedded config cannot match the job key id."""
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        config_text_with_keys(job.src, recipient_pem=_recipient()[1]),
        encoding="utf-8", newline="")
    cfg = load_config(config_path)

    warning = chain.config_mismatch_warning(
        cfg, conftest.default_config_text(job.src).encode("ascii") +
        b"recipient_public_key: 'not a pem'\n")
    assert warning is not None
    assert "recipient_public_key" in warning


# ---------------------------------------------------------------------------
# Manifest loading with legacy signature leftovers (signing is gone)
# ---------------------------------------------------------------------------

_NO_LEGACY_KEY = object()


def _encrypted_members(*, signing_key_id=_NO_LEGACY_KEY, with_sig=False):
    """Fresh encrypted-manifest member set for craft_archive."""
    _private_pem, public_pem, _rid = _recipient()
    dek = crypto.generate_archive_password()
    overrides = {
        "encryption": ENCRYPTION_DATA,
        "wrapped_keys": [crypto.wrap_key(public_pem, dek).to_json()],
    }
    if signing_key_id is not _NO_LEGACY_KEY:
        overrides["signing_key_id"] = signing_key_id
    members = {
        ".backup/manifest.json": manifest_bytes(**overrides),
        ".backup/files.json": VALID_FILES_JSON,
        ".backup/config.yaml": VALID_CONFIG,
    }
    if with_sig:
        members[LEGACY_MANIFEST_SIGNATURE_MEMBER] = json_bytes(
            {"algorithm": "Ed25519", "signing_key_id": "zz", "signature": ""})
    return members


def test_load_manifest_encrypted_without_keys_or_sig(rar, tmp_path):
    staging = tmp_path / "stage_plain"
    target = tmp_path / "encrypted_plain.rar"
    craft_archive(rar, target, staging, _encrypted_members())
    manifest = chain.load_manifest(rar, target)   # no keys, no .sig member
    assert manifest.encryption == ENCRYPTION_DATA
    assert manifest.wrapped_keys


def test_load_manifest_ignores_legacy_signing_key_id(rar, tmp_path):
    """A stale signing_key_id of ANY type is tolerated and never exposed."""
    for i, legacy_value in enumerate(("stale-key-id", 42, {"nested": True}, None)):
        staging = tmp_path / f"stage_key_{i}"
        target = tmp_path / f"legacy_key_{i}.rar"
        craft_archive(rar, target, staging,
                      _encrypted_members(signing_key_id=legacy_value))
        manifest = chain.load_manifest(rar, target)
        assert manifest.encryption == ENCRYPTION_DATA
        assert not hasattr(manifest, "signing_key_id")
        assert "signing_key_id" not in manifest.to_json()


def test_load_manifest_tolerates_stray_sig_member(rar, tmp_path):
    """A legacy detached-signature member is ignored, never required."""
    staging = tmp_path / "stage_sig"
    target = tmp_path / "encrypted_stray_sig.rar"
    craft_archive(rar, target, staging, _encrypted_members(with_sig=True))
    manifest = chain.load_manifest(rar, target)
    assert manifest.encryption == ENCRYPTION_DATA
    assert manifest.wrapped_keys
