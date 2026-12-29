"""End-to-end tests for per-archive encryption (real Rar.exe, full flow).

Covers the create-side integration inside ``create_archive``: ciphered user
content (content step), OPEN ``.backup/`` metadata, the manifest encryption
envelope (no signature member any more), the password transport through
``password_for_rar`` + ``extract_archive_password``, the inertness of legacy
``signing_*.pem`` files and the byte-identical legacy behaviour when the job
config carries no keys. Secrets are asserted absent from everything printed.
"""

from __future__ import annotations

import hashlib
import json
import re

import conftest
import pytest
from conftest import stored_files

from backuper import crypto, rar_runner, runner
from backuper.errors import ConfigError, EpochError
from backuper.models import ENCRYPTION_DATA, LEGACY_MANIFEST_SIGNATURE_MEMBER

pytestmark = pytest.mark.skipif(conftest.RAR_PATH is None, reason="Rar.exe not found")

try:
    _ = crypto.CryptoError                # noqa: B018 — probe the import
    _HAS_CRYPTO = True
except (ImportError, AttributeError):     # pragma: no cover
    _HAS_CRYPTO = False

_needs_crypto = pytest.mark.skipif(not _HAS_CRYPTO,
                                   reason="backuper.crypto not importable")


# ---------------------------------------------------------------------------
# helpers (session-cached keypair: RSA-3072 generation is CPU-heavy)
# ---------------------------------------------------------------------------

_KEYS_CACHE: dict = {}


def gen_keys():
    """Generate the RSA recipient keypair once per session."""
    if "keys" not in _KEYS_CACHE:
        _KEYS_CACHE["keys"] = crypto.generate_recipient_keypair()
    return _KEYS_CACHE["keys"]


def _pem_block(pem: bytes) -> str:
    """A PEM as a YAML literal block, indented for config.yaml."""
    return "\n".join("  " + line for line in pem.decode("ascii").strip().splitlines())


def make_encrypted_job(job: conftest.Job) -> tuple:
    """Rewrite the job config with the public key + write the private PEM.

    Returns ``(rec_priv, rec_pub, rec_id)``.
    """
    rec_priv, rec_pub, rec_id = gen_keys()
    job.write_config(
        f"source: {job.src.as_posix()}\n"
        "exclude_extensions: ['.tmp']\n"
        f"recipient_public_key: |\n{_pem_block(rec_pub)}\n"
)
    (job.dir / "recipient_private.pem").write_bytes(rec_priv)
    return rec_priv, rec_pub, rec_id


def _assert_open_metadata(job: conftest.Job, archive, *, rec_id: str) -> bytes:
    """All service members must read WITHOUT a password; envelope checked."""
    raw_manifest = rar_runner.read_service_member(
        job.rar, archive, ".backup/manifest.json")
    data = json.loads(raw_manifest.decode("utf-8"))
    assert data["encryption"] == ENCRYPTION_DATA
    assert data["wrapped_keys"], "wrapped_keys must be present"
    assert data["wrapped_keys"][0]["recipient_key_id"] == rec_id
    assert data["wrapped_keys"][0]["algorithm"] == "RSA-OAEP-SHA256"
    # signing is gone: neither the field nor the detached member exists
    assert "signing_key_id" not in data
    rar_runner.read_service_member(job.rar, archive, ".backup/files.json")
    rar_runner.read_service_member(job.rar, archive, ".backup/config.yaml")
    files, _folders = stored_files(job, archive)
    assert LEGACY_MANIFEST_SIGNATURE_MEMBER not in files
    return raw_manifest


# ---------------------------------------------------------------------------
# happy path: encrypted full + content diff
# ---------------------------------------------------------------------------

@_needs_crypto
def test_encrypted_full_and_diff_e2e(job, capsys):
    rec_priv, _rec_pub, rec_id = make_encrypted_job(job)
    job.make_source(readme="hello world", **{"sub/data.bin": bytes(range(256))})

    assert runner.cmd_full(job.dir, None, progress=False) == 0
    full = job.full_archive()

    raw_manifest = _assert_open_metadata(job, full, rec_id=rec_id)
    files, _folders = stored_files(job, full)
    assert "readme" in files and "sub/data.bin" in files

    # wrapped key round-trip: unwrap with the recipient private key and get
    # the byte-identical RAR password out of the extractor helper
    dek = crypto.unwrap_key(
        rec_priv, crypto.WrappedKey.from_json(json.loads(raw_manifest.decode(
            "utf-8"))["wrapped_keys"][0]))
    password = runner.extract_archive_password(
        full, recipient_private_key_path=str(job.dir / "recipient_private.pem"))
    assert password == crypto.password_for_rar(dek)
    assert re.fullmatch(rb"[0-9a-f]{64}", password)   # 64 lowercase hex chars

    # `rar t` passes WITH the password, FAILS without it
    assert rar_runner.test_archive(job.rar, full, password=password) == 0
    without = rar_runner.test_archive(job.rar, full, password=None)
    assert without != 0   # wrong-password path, never a hang

    # --- content diff keeps the scheme alive ---------------------------------
    (job.src / "readme").write_bytes(b"changed with a different size")
    (job.src / "new.bin").write_bytes(b"added later")
    assert runner.cmd_diff(job.dir, None, None, progress=False) == 0
    diff = job.tip()
    _assert_open_metadata(job, diff, rec_id=rec_id)
    diff_password = runner.extract_archive_password(
        diff, recipient_private_key_path=str(job.dir / "recipient_private.pem"))
    assert rar_runner.test_archive(job.rar, diff, password=diff_password) == 0

    # the whole epoch verifies with the key sitting next to config.yaml
    assert runner.cmd_verify(job.dir, None, scope="chain", check_hash=True, check_archiver=True, fix=False,
                             rar_path=None) == 0

    # no password / private key material leaked into ANY captured output
    captured = capsys.readouterr()
    everything = captured.out + captured.err
    assert password.decode("ascii") not in everything
    assert diff_password.decode("ascii") not in everything
    assert rec_priv.decode("ascii").strip() not in everything
    assert "PRIVATE KEY" not in everything

    # the creation log keeps the public scheme description, never secrets
    log_text = (job.full_archive().with_name(full.name + ".log")).read_text(
        encoding="utf-8")
    assert password.decode("ascii") not in log_text
    assert "encryption" in log_text


# ---------------------------------------------------------------------------
# deletes-only diff: metadata-only archive, no signature member
# ---------------------------------------------------------------------------

@_needs_crypto
def test_encrypted_deletes_only_diff_e2e(job):
    _rec_priv, _rec_pub, rec_id = make_encrypted_job(job)
    job.make_source(**{"a.txt": "one", "b.txt": "two"})

    assert runner.cmd_full(job.dir, None, progress=False) == 0
    (job.src / "a.txt").unlink()
    assert runner.cmd_diff(job.dir, None, None, progress=False) == 0
    diff = job.tip()

    files, _folders = stored_files(job, diff)
    # zero user files, only the (open) service members -- no .sig member
    assert set(files) == {
        ".backup/manifest.json", ".backup/files.json", ".backup/config.yaml",
        ".backup/delete_files.txt", ".backup/delete_dirs.txt",
    }
    assert member_delete_lists(job, diff) == ["a.txt"]

    _assert_open_metadata(job, diff, rec_id=rec_id)

    password = runner.extract_archive_password(
        diff, recipient_private_key_path=str(job.dir / "recipient_private.pem"))
    assert rar_runner.test_archive(job.rar, diff, password=password) == 0
    # BY DESIGN the deletes-only archive stores NO encrypted member (no
    # content step): testing without a password therefore succeeds too.
    assert rar_runner.test_archive(job.rar, diff, password=None) == 0


def member_delete_lists(job: conftest.Job, archive) -> list[str]:
    raw = rar_runner.read_service_member(
        job.rar, archive, ".backup/delete_files.txt")
    return [line for line in raw.decode("utf-8").splitlines() if line]


# ---------------------------------------------------------------------------
# the encrypting machine needs NO private keys at all
# ---------------------------------------------------------------------------

@_needs_crypto
def test_create_needs_only_the_public_key(job, capsys):
    """Everything (full + diff) is created with just recipient_public_key."""
    _rec_priv, _rec_pub, rec_id = make_encrypted_job(job)
    (job.dir / "recipient_private.pem").unlink()          # no private key here
    job.make_source(some_file="content")

    assert runner.cmd_full(job.dir, None, progress=False) == 0
    _assert_open_metadata(job, job.full_archive(), rec_id=rec_id)

    (job.src / "some_file").write_bytes(b"changed")
    assert runner.cmd_diff(job.dir, None, None, progress=False) == 0
    _assert_open_metadata(job, job.tip(), rec_id=rec_id)

    # verify cannot unlock without the key: per-archive failure, exit 3
    assert runner.cmd_verify(job.dir, None, scope="chain", check_hash=True, check_archiver=True, fix=False,
                             rar_path=None) == 3
    err = capsys.readouterr().err.lower()
    assert RECIPIENT_HINT in err


RECIPIENT_HINT = "recipient private key"


# ---------------------------------------------------------------------------
# legacy signing material is inert and never touched
# ---------------------------------------------------------------------------

@_needs_crypto
def test_legacy_signing_files_are_ignored(job, capsys):
    rec_priv, _rec_pub, rec_id = make_encrypted_job(job)
    garbage_priv = b"-----BEGIN PRIVATE KEY-----\nlegacy\n"
    garbage_pub = b"-----BEGIN PUBLIC KEY-----\nlegacy\n"
    (job.dir / "signing_private.pem").write_bytes(garbage_priv)
    (job.dir / "signing_public.pem").write_bytes(garbage_pub)
    job.make_source(some_file="content")

    assert runner.cmd_full(job.dir, None, progress=False) == 0
    _assert_open_metadata(job, job.full_archive(), rec_id=rec_id)
    (job.src / "some_file").write_bytes(b"changed")
    assert runner.cmd_diff(job.dir, None, None, progress=False) == 0
    assert runner.cmd_verify(job.dir, None, scope="chain", check_hash=True, check_archiver=True, fix=False,
                             rar_path=None) == 0

    # untouched, and nothing mentioned them
    assert (job.dir / "signing_private.pem").read_bytes() == garbage_priv
    assert (job.dir / "signing_public.pem").read_bytes() == garbage_pub
    captured = capsys.readouterr()
    everything = (captured.out + captured.err).lower()
    for phrase in ("signing key", "signing_private.pem", "signing_public.pem",
                   "signing private key"):
        assert phrase not in everything
    # the private key file is never embedded into an archive
    assert rec_priv.decode("ascii").strip() not in (
        captured.out + captured.err)


# ---------------------------------------------------------------------------
# legacy behaviour byte-for-byte: no keys -> no envelope, no -p
# ---------------------------------------------------------------------------

@_needs_crypto
def test_legacy_job_without_keys_stays_unencrypted(job):
    job.make_source(plain="simple text")

    assert runner.cmd_full(job.dir, None, progress=False) == 0
    full = job.full_archive()

    man = job.manifest_of(full)
    assert man.encryption is None
    assert man.wrapped_keys is None
    assert not hasattr(man, "signing_key_id")

    files, _folders = stored_files(job, full)
    assert LEGACY_MANIFEST_SIGNATURE_MEMBER not in files
    assert "plain" in files

    # unencrypted content tests fine WITHOUT any password
    assert rar_runner.test_archive(job.rar, full, password=None) == 0

    # the extractor refuses an unencrypted archive
    with pytest.raises(ConfigError) as ei:
        runner.extract_archive_password(full)
    assert "not encrypted" in str(ei.value)


# ---------------------------------------------------------------------------
# a substituted tip (different recipient key) stops the diff BEFORE writing
# ---------------------------------------------------------------------------

@_needs_crypto
def test_encrypted_diff_tampered_tip_config_fails_before_writing(job, tmp_path):
    """The epoch's embedded key is the trust anchor: swapping it fails closed.

    With manifest signatures gone, the one thing that still ties a new diff
    to the existing epoch is the recipient key embedded in the previous
    archive's config. Rebuilding the tip with a foreign key must abort the
    diff before any archive is written.
    """
    rec_priv, _rec_pub, _rec_id = make_encrypted_job(job)
    job.make_source(readme="hello world", **{"sub/data.bin": bytes(range(256))})

    assert runner.cmd_full(job.dir, None, progress=False) == 0
    tip = job.tip()
    epoch_dir = tip.parent
    before = sorted(p.name for p in epoch_dir.iterdir())

    raw_manifest = rar_runner.read_service_member(job.rar, tip, ".backup/manifest.json")
    manifest_json = json.loads(raw_manifest.decode("utf-8"))
    dek = crypto.unwrap_key(
        rec_priv, crypto.WrappedKey.from_json(manifest_json["wrapped_keys"][0]))
    password = crypto.password_for_rar(dek)

    # embedded config re-pinned to a FOREIGN recipient public key
    _f_priv, f_pub, f_id = crypto.generate_recipient_keypair()
    foreign_config = (
        f"source: {job.src.as_posix()}\n"
        "exclude_extensions: ['.tmp']\n"
        f"recipient_public_key: |\n{_pem_block(f_pub)}\n"
    ).encode()
    manifest_json["config_sha256"] = hashlib.sha256(foreign_config).hexdigest()
    forged_manifest = json.dumps(manifest_json).encode("utf-8")

    svc_stage = tmp_path / "forge_svc"
    svc = {
        ".backup/manifest.json": forged_manifest,
        ".backup/files.json": rar_runner.read_service_member(
            job.rar, tip, ".backup/files.json"),
        ".backup/config.yaml": foreign_config,
    }
    for rel, data in svc.items():
        p = svc_stage / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    res = rar_runner.create_step(job.rar, tip, svc_stage, list(svc),
                                 final=False, compression=0)
    assert res.ok, res.stdout() + res.stderr()

    src_stage = tmp_path / "forge_src"
    src_stage.mkdir()
    (src_stage / "readme").write_bytes(b"hello world")
    (src_stage / "sub").mkdir()
    (src_stage / "sub" / "data.bin").write_bytes(bytes(range(256)))
    res = rar_runner.create_step(job.rar, tip, src_stage, ["readme", "sub\\data.bin"],
                                 final=True, compression=0, password=password)
    assert res.ok, res.stdout() + res.stderr()

    with pytest.raises(EpochError, match="recipient key mismatch") as ei:
        runner.cmd_diff(job.dir, None, None, progress=False)
    assert f_id in str(ei.value)
    # the gate fired before anything was written: no diff archive, no temp
    assert sorted(p.name for p in epoch_dir.iterdir()) == before
