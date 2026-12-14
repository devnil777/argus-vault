"""Config/model/CLI support for archive encryption.

Covers the ``recipient_public_key`` config key, the Manifest encryption
envelope, the ``keygen``/``init --generate-keys`` flow and the ``password``
command. RAR itself is never invoked: the archive-member reader is stubbed
out, so these tests run even without Rar.exe. The crypto-dependent parts skip
(not fail) when ``backuper.crypto`` cannot be imported.
"""

from __future__ import annotations

import json

import conftest
import pytest
import yaml

from backuper import runner
from backuper.config import (
    CONFIG_NAME,
    RECIPIENT_PRIVATE_NAME,
    config_from_bytes,
    load_config,
    private_key_path,
    semantic_key,
)
from backuper.errors import ConfigError
from backuper.models import (
    ENCRYPTION_DATA,
    SCHEMA_VERSION,
    Manifest,
    json_bytes,
)

try:
    from backuper import crypto
    _HAS_CRYPTO = True
except ImportError:  # pragma: no cover — only when the crypto layer is absent
    crypto = None
    _HAS_CRYPTO = False

needs_crypto = pytest.mark.skipif(not _HAS_CRYPTO, reason="backuper.crypto not importable")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

_KEYS_CACHE: dict = {}


def gen_keys():
    """Generate one RSA recipient keypair once per session (3072-bit gen is slow)."""
    if "keys" not in _KEYS_CACHE:
        _KEYS_CACHE["keys"] = crypto.generate_recipient_keypair()
    return _KEYS_CACHE["keys"]


def config_text_with_key(*, rec_pub: bytes | None = None, indent: int = 2) -> str:
    """A valid config.yaml text carrying the recipient public key."""
    def block(pem: bytes) -> str:
        pad = " " * indent
        return "\n".join(pad + line for line in pem.decode("ascii").strip().splitlines())
    text = "source: C:/Data\nexclude_extensions: ['.tmp']\ncompression: 3\n"
    if rec_pub is not None:
        text += f"recipient_public_key: |\n{block(rec_pub)}\n"
    return text


def write_config(dir_path, text) -> object:
    p = dir_path / CONFIG_NAME
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8"))
    return p


def manifest_dict(**extra) -> dict:
    """A minimal valid legacy manifest payload (no envelope)."""
    d = {
        "schema_version": SCHEMA_VERSION,
        "manifest_id": "11112222-3333-4444-5555-666677778888",
        "filename": "2026-11-07_010000_full.rar",
        "archive_type": "full",
        "created_utc": "2026-11-07T01:00:00.0000000Z",
        "config_name": "config.yaml",
        "config_sha256": "0" * 64,
        "script_version": "test",
        "rar_version": "test",
        "sources": ["C:/Data"],
        "base_full": None,
        "previous_manifest_id": None,
        "previous_filename": None,
        "excludes": {"extensions": [], "dirs": []},
        "added_empty_dirs": [],
        "counters": {"files": 0, "empty_dirs": 0, "skipped": 0, "bytes": 0,
                     "deleted_files": 0, "deleted_dirs": 0, "added_empty_dirs": 0},
    }
    d.update(extra)
    return d


def _pem_block(pem: bytes) -> str:
    return "\n".join("  " + line for line in pem.decode("ascii").strip().splitlines())


def write_encrypted_job(tmp_path, *, legacy_signing: bool = False) -> tuple[bytes, bytes]:
    """Deploy a full encryption setup in ``tmp_path`` (job dir = config + keys).

    Returns ``(manifest_json_bytes, dek)``. With ``legacy_signing`` the job dir
    also contains the old ``signing_*.pem`` files, which must be ignored.
    """
    rec_priv, rec_pub, _rec_id = gen_keys()
    text = ("source: C:/Data\n"
            "recipient_public_key: |\n" + _pem_block(rec_pub) + "\n")
    write_config(tmp_path, text)
    (tmp_path / RECIPIENT_PRIVATE_NAME).write_bytes(rec_priv)
    if legacy_signing:
        (tmp_path / "signing_private.pem").write_bytes(b"-----BEGIN PRIVATE KEY-----\n")
        (tmp_path / "signing_public.pem").write_bytes(b"-----BEGIN PUBLIC KEY-----\n")

    dek = crypto.generate_archive_password()
    wrapped = crypto.wrap_key(rec_pub, dek)
    m = Manifest.from_json({
        **manifest_dict(),
        "encryption": ENCRYPTION_DATA,
        "wrapped_keys": [wrapped.to_json()],
        "signing_key_id": "legacy-signing-id",   # old archives carry this
    })
    return json_bytes(m.to_json()), dek


# ---------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------

def test_private_key_constants_and_paths():
    assert RECIPIENT_PRIVATE_NAME == "recipient_private.pem"
    cfg_path = "D:/jobs/job1/" + CONFIG_NAME
    assert private_key_path(cfg_path, "recipient").name == "recipient_private.pem"
    assert private_key_path(cfg_path, "recipient").parent.as_posix() == "D:/jobs/job1"
    with pytest.raises(ValueError):
        private_key_path(cfg_path, "bogus")
    # signing is gone: the only accepted kind is the recipient key
    with pytest.raises(ValueError):
        private_key_path(cfg_path, "signing")


@needs_crypto
def test_config_accepts_recipient_key_alone(tmp_path):
    _, rec_pub, rec_id = gen_keys()
    p = write_config(tmp_path, config_text_with_key(rec_pub=rec_pub))
    cfg = load_config(p)
    assert cfg.encryption_enabled is True
    assert cfg.recipient_key_id == rec_id
    # canonical PEM: byte-equal to crypto's canonical form
    assert cfg.recipient_public_pem == crypto.canonical_public_pem(rec_pub).decode()
    emb = config_from_bytes(p.read_bytes())
    assert emb.recipient_key_id == rec_id


@needs_crypto
def test_config_ignores_legacy_signing_material(tmp_path):
    """A legacy inline signing_public_key and signing_*.pem files are inert."""
    _, rec_pub, rec_id = gen_keys()
    text = config_text_with_key(rec_pub=rec_pub) + (
        "signing_public_key: |\n" + _pem_block(b"not even a pem") + "\n")
    (tmp_path / "signing_public.pem").write_bytes(b"garbage")
    (tmp_path / "signing_private.pem").write_bytes(b"garbage")
    cfg = load_config(write_config(tmp_path, text))
    assert cfg.recipient_key_id == rec_id
    assert not hasattr(cfg, "signing_public_pem")
    assert not hasattr(cfg, "signing_key_id")


@needs_crypto
def test_config_rejects_bad_public_keys(tmp_path):
    # garbage recipient key
    with pytest.raises(ConfigError) as ei:
        load_config(write_config(
            tmp_path, "source: C:/Data\nrecipient_public_key: not-a-pem\n"))
    assert "valid PEM" in str(ei.value)
    # non-string values rejected
    with pytest.raises(ConfigError):
        load_config(write_config(
            tmp_path, "source: C:/Data\nrecipient_public_key: 42\n"))
    # empty strings rejected
    with pytest.raises(ConfigError):
        load_config(write_config(
            tmp_path, "source: C:/Data\nrecipient_public_key: ''\n"))
    # a non-RSA (Ed25519) key is rejected up front
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    ed_pub = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    text = "source: C:/Data\nrecipient_public_key: |\n" + _pem_block(ed_pub) + "\n"
    with pytest.raises(ConfigError) as ei:
        load_config(write_config(tmp_path, text))
    assert "RSA" in str(ei.value)


@needs_crypto
def test_unknown_keys_still_rejected_with_keys_present(tmp_path):
    _, rec_pub, _ = gen_keys()
    text = config_text_with_key(rec_pub=rec_pub) \
        .replace("compression: 3", "compression: 3\nexclude_extention: ['.tmp']")
    with pytest.raises(ConfigError) as ei:
        load_config(write_config(tmp_path, text))
    assert "unknown key" in str(ei.value)


@needs_crypto
def test_semantic_key_swaps_with_keys(tmp_path):
    _, rec_pub, rec_id = gen_keys()
    a = config_from_bytes(config_text_with_key(rec_pub=rec_pub).encode("utf-8"))
    assert semantic_key(a)[-1] == rec_id
    # same key, different formatting (deeper indentation): ids unchanged
    b = config_from_bytes(
        config_text_with_key(rec_pub=rec_pub, indent=4).encode("utf-8"))
    assert semantic_key(b) == semantic_key(a)
    # a swapped recipient key changes the semantics
    _p2, rec_pub2, rec_id2 = crypto.generate_recipient_keypair()
    assert rec_id2 != rec_id
    c = config_from_bytes(config_text_with_key(rec_pub=rec_pub2).encode("utf-8"))
    assert semantic_key(c) != semantic_key(a)
    # encryption off vs on differs
    legacy = config_from_bytes(b"source: C:/Data\n")
    assert semantic_key(legacy) != semantic_key(a)
    # a legacy inline signing key does not participate (dropped on load)
    with_legacy = config_from_bytes(
        (config_text_with_key(rec_pub=rec_pub)
         + "signing_public_key: |\n" + _pem_block(b"ignored") + "\n").encode("utf-8"))
    assert semantic_key(with_legacy) == semantic_key(a)


def test_legacy_config_summary_fields_unchanged():
    cfg = config_from_bytes(b"source: C:/Data\ncompression: 2\n")
    assert cfg.encryption_enabled is False
    assert cfg.recipient_public_pem is None and cfg.recipient_key_id is None
    assert cfg.compression == 2


def test_rewrite_config_helper_refuses_other_keys_and_preserves_fields(tmp_path):
    """rewrite_config_with_public_keys keeps other keys, needs --force on change."""
    _, rec_pub, rec_id = gen_keys()
    p = write_config(tmp_path, "source: C:/Data\ncompression: 2\n")
    from backuper.config import rewrite_config_with_public_keys
    rewrite_config_with_public_keys(p, rec_pub, force=False)
    cfg = load_config(p)
    assert cfg.compression == 2 and cfg.recipient_key_id == rec_id
    raw = p.read_bytes()
    assert b"recipient_private.pem" not in raw and b"signing_private.pem" not in raw
    # different key without --force -> ConfigError
    _p2, rec_pub2, _ = crypto.generate_recipient_keypair()
    with pytest.raises(ConfigError) as ei:
        rewrite_config_with_public_keys(p, rec_pub2, force=False)
    assert "--force" in str(ei.value)
    # with --force it replaces
    rewrite_config_with_public_keys(p, rec_pub2, force=True)
    assert load_config(p).recipient_key_id != rec_id


# ---------------------------------------------------------------------------
# models: Manifest additive envelope
# ---------------------------------------------------------------------------

def test_old_manifest_without_envelope_loads():
    m = Manifest.from_json(manifest_dict())
    assert m.encryption is None and m.wrapped_keys is None
    # legacy manifests serialize WITHOUT the new keys
    out = json.loads(json_bytes(m.to_json()))
    assert "encryption" not in out and "wrapped_keys" not in out
    assert "signing_key_id" not in out


@needs_crypto
def test_manifest_envelope_roundtrip():
    _, _, rec_id = gen_keys()
    wrapped = {"algorithm": "RSA-OAEP-SHA256", "recipient_key_id": rec_id, "wrapped": "AAA="}
    src = manifest_dict(encryption=ENCRYPTION_DATA, wrapped_keys=[wrapped],
                        signing_key_id="legacy-id")
    m = Manifest.from_json(src)
    assert m.encryption == ENCRYPTION_DATA
    assert m.wrapped_keys == [wrapped]
    assert not hasattr(m, "signing_key_id")
    # round-trip through to_json -> from_json
    m2 = Manifest.from_json(json.loads(json_bytes(m.to_json())))
    assert m2.to_json() == m.to_json()
    out = json.loads(json_bytes(m.to_json()))
    assert out["encryption"] == ENCRYPTION_DATA and out["wrapped_keys"] == [wrapped]
    assert "signing_key_id" not in out


def test_manifest_envelope_bad_types_rejected():
    with pytest.raises(ValueError):
        Manifest.from_json(manifest_dict(encryption=7))
    with pytest.raises(ValueError):
        Manifest.from_json(manifest_dict(encryption=""))
    with pytest.raises(ValueError):
        Manifest.from_json(manifest_dict(wrapped_keys=[42]))
    with pytest.raises(ValueError):
        Manifest.from_json(manifest_dict(wrapped_keys="x"))


def test_manifest_ignores_legacy_signing_key_id():
    for legacy in ("abc", None, 42, ["x"], {"a": 1}):
        m = Manifest.from_json(manifest_dict(signing_key_id=legacy))
        assert "signing_key_id" not in json.loads(json_bytes(m.to_json()))


def test_schema_version_stays_1():
    assert SCHEMA_VERSION == 1
    assert Manifest.from_json(manifest_dict()).schema_version == 1
    m = Manifest.from_json(manifest_dict(encryption=ENCRYPTION_DATA))
    assert m.to_json()["schema_version"] == 1


# ---------------------------------------------------------------------------
# keygen flow
# ---------------------------------------------------------------------------

@needs_crypto
def test_generate_job_keys_creates_one_keypair(tmp_path, capsys):
    write_config(tmp_path, "source: C:/Data\ncompression: 1\n")

    runner.generate_job_keys(tmp_path / CONFIG_NAME)

    priv = tmp_path / RECIPIENT_PRIVATE_NAME
    priv_pem = priv.read_bytes()
    assert b"PRIVATE KEY" in priv_pem
    assert not (tmp_path / "signing_private.pem").exists()
    assert not (tmp_path / "signing_public.pem").exists()
    cfg = load_config(tmp_path / CONFIG_NAME)
    assert cfg.compression == 1 and cfg.encryption_enabled is True
    # config key matches the written private key (same keypair, round-trip)
    rec_id = crypto.key_id_for_public(crypto.load_public_pem(cfg.recipient_public_pem.encode()))
    assert cfg.recipient_key_id == rec_id
    dek = crypto.generate_archive_password()
    dek_out = crypto.unwrap_key(
        priv_pem, crypto.wrap_key(cfg.recipient_public_pem.encode(), dek))
    assert dek_out == dek
    # the config never references the private key file
    raw = (tmp_path / CONFIG_NAME).read_bytes()
    assert b"recipient_private.pem" not in raw and b"signing_private.pem" not in raw
    # stdout: id + fingerprint; the PRIVATE pem text never appears anywhere
    captured = capsys.readouterr()
    assert rec_id in captured.out
    assert priv_pem.decode("ascii").strip() not in captured.out
    assert "WARNING" in captured.err
    assert "signing" not in captured.err.lower()


@needs_crypto
def test_generate_job_keys_refuses_overwrite_without_force(tmp_path):
    write_config(tmp_path, "source: C:/Data\n")
    runner.generate_job_keys(tmp_path / CONFIG_NAME)
    orig_cfg = load_config(tmp_path / CONFIG_NAME)
    priv_before = (tmp_path / RECIPIENT_PRIVATE_NAME).read_bytes()
    cfg_before = (tmp_path / CONFIG_NAME).read_bytes()

    with pytest.raises(ConfigError) as ei:
        runner.generate_job_keys(tmp_path / CONFIG_NAME)
    assert "--force" in str(ei.value)
    assert (tmp_path / RECIPIENT_PRIVATE_NAME).read_bytes() == priv_before
    assert (tmp_path / CONFIG_NAME).read_bytes() == cfg_before

    # --force regenerates the keypair (fresh random key -> id changes)
    runner.generate_job_keys(tmp_path / CONFIG_NAME, force=True)
    assert (tmp_path / CONFIG_NAME).read_bytes() != cfg_before
    new_cfg = load_config(tmp_path / CONFIG_NAME)
    assert new_cfg.encryption_enabled is True
    assert new_cfg.recipient_key_id != orig_cfg.recipient_key_id
    assert (tmp_path / RECIPIENT_PRIVATE_NAME).read_bytes() != priv_before


@needs_crypto
def test_generate_job_keys_leaves_legacy_signing_files_alone(tmp_path):
    write_config(tmp_path, "source: C:/Data\n")
    old_priv = b"-----BEGIN PRIVATE KEY-----\nlegacy\n"
    old_pub = b"-----BEGIN PUBLIC KEY-----\nlegacy\n"
    (tmp_path / "signing_private.pem").write_bytes(old_priv)
    (tmp_path / "signing_public.pem").write_bytes(old_pub)

    runner.generate_job_keys(tmp_path / CONFIG_NAME)

    assert (tmp_path / "signing_private.pem").read_bytes() == old_priv
    assert (tmp_path / "signing_public.pem").read_bytes() == old_pub
    assert load_config(tmp_path / CONFIG_NAME).encryption_enabled is True
    # --force does not touch them either
    runner.generate_job_keys(tmp_path / CONFIG_NAME, force=True)
    assert (tmp_path / "signing_private.pem").read_bytes() == old_priv
    assert (tmp_path / "signing_public.pem").read_bytes() == old_pub


@needs_crypto
def test_keygen_cli_exit_codes(tmp_path, capsys):
    # no config.yaml -> exit 5
    empty = tmp_path / "empty"
    empty.mkdir()
    assert conftest.run_cli(["keygen", str(empty)]) == 5
    assert "config" in capsys.readouterr().err.lower()

    # happy path via the CLI
    job = tmp_path / "job"
    job.mkdir()
    (job / CONFIG_NAME).write_bytes(b"source: C:/Data\n")
    assert conftest.run_cli(["keygen", str(job)]) == 0
    assert (job / RECIPIENT_PRIVATE_NAME).is_file()
    assert not (job / "signing_private.pem").exists()
    assert load_config(job / CONFIG_NAME).encryption_enabled is True

    # refusing overwrite (no --force) -> exit 5
    assert conftest.run_cli(["keygen", str(job)]) == 5
    # --force on the CLI succeeds
    assert conftest.run_cli(["keygen", str(job), "--force"]) == 0


@needs_crypto
def test_init_generate_keys(tmp_path, capsys):
    job = tmp_path / "job"
    src = tmp_path / "src"
    src.mkdir()
    assert conftest.run_cli(["init", str(job), "--source", str(src), "--generate-keys"]) == 0
    assert (job / RECIPIENT_PRIVATE_NAME).is_file()
    assert not (job / "signing_private.pem").exists()
    cfg = load_config(job / CONFIG_NAME)
    assert cfg.encryption_enabled is True
    assert cfg.recipient_key_id
    assert "created" in capsys.readouterr().out
    raw = (job / CONFIG_NAME).read_bytes()
    assert b"recipient_private.pem" not in raw and b"signing_private.pem" not in raw


@needs_crypto
def test_init_plain_has_no_key_files(tmp_path):
    job = tmp_path / "job"
    assert conftest.run_cli(["init", str(job)]) == 0
    assert not (job / RECIPIENT_PRIVATE_NAME).exists()
    assert not (job / "signing_private.pem").exists()
    # init does not run keygen -> the template carries no key config
    data = yaml.safe_load((job / CONFIG_NAME).read_text(encoding="utf-8"))
    assert "recipient_public_key" not in data and "signing_public_key" not in data


def test_cli_parser_smoke():
    from backuper.cli import build_parser
    parser = build_parser()
    a = parser.parse_args(["keygen", "somewhere", "--force"])
    assert a.command == "keygen" and a.dir == "somewhere" and a.force is True
    b = parser.parse_args(["init", "j", "--generate-keys"])
    assert b.command == "init" and b.generate_keys is True and not hasattr(b, "force")
    c = parser.parse_args(["password", "a.rar", "--keys-dir", "kd", "--rar", "r.exe"])
    assert c.command == "password" and c.archive == "a.rar" and c.keys_dir == "kd"
    assert c.rar == "r.exe"
    with pytest.raises(SystemExit) as ei:
        parser.parse_args(["keygen", "--nope"])
    assert ei.value.code == 2
    # the signing option is gone from every command that used to take it
    for argv in (["full", "j", "--signing-private-key", "k.pem"],
                 ["diff", "j", "--signing-private-key", "k.pem"],
                 ["schedule", "add", "j", "diff", "--daily", "03:00",
                  "--signing-private-key", "k.pem"]):
        with pytest.raises(SystemExit) as ei:
            parser.parse_args(argv)
        assert ei.value.code == 2


def test_cli_help_smoke():
    for argv in (["keygen", "--help"], ["password", "--help"],
                 ["full", "--help"], ["diff", "--help"]):
        with pytest.raises(SystemExit) as ei:
            conftest.run_cli(argv)
        assert ei.value.code == 0


# ---------------------------------------------------------------------------
# password command (archive member reader stubbed)
# ---------------------------------------------------------------------------

class _FauxRunner:
    """Stand-in for RarRunner; the stubbed reader never uses it."""


@pytest.fixture()
def stubbed_member_reader(monkeypatch):
    """Replace rar member reads with an in-memory dict keyed by member name."""
    store: dict[str, bytes] = {}

    def fake_read_service_member(runner_obj, archive, member):
        if member not in store:
            raise RuntimeError(f"member {member!r} not in archive")
        return store[member]

    monkeypatch.setattr(runner, "read_service_member", fake_read_service_member)
    monkeypatch.setattr(runner, "_resolve_runner", lambda rar: (_FauxRunner(), "test"))
    return store


@needs_crypto
def test_password_command_prints_only_hex_password(
        tmp_path, stubbed_member_reader, capsys):
    manifest_json, dek = write_encrypted_job(tmp_path)
    stubbed_member_reader[".backup/manifest.json"] = manifest_json
    archive = tmp_path / "epoch1" / "2026-11-07_010000_full.rar"
    archive.parent.mkdir()
    archive.write_bytes(b"RARC\xff")  # only needs to exist as a file

    assert conftest.run_cli(["password", str(archive),
                             "--recipient-private-key",
                             str(tmp_path / RECIPIENT_PRIVATE_NAME)]) == 0
    captured = capsys.readouterr()
    assert captured.out == crypto.password_for_rar(dek).decode("ascii") + "\n"
    assert captured.err == ""


@needs_crypto
def test_extract_password_walks_up_to_job_dir(
        tmp_path, stubbed_member_reader, capsys):
    manifest_json, dek = write_encrypted_job(tmp_path)
    stubbed_member_reader[".backup/manifest.json"] = manifest_json
    # deep nesting below the epoch dir; tmp_path itself holds config.yaml
    deep = tmp_path / "epoch1" / "sub"
    deep.mkdir(parents=True)
    archive = deep / "b.rar"
    archive.write_bytes(b"x")

    assert runner.extract_archive_password(
        archive,
        recipient_private_key_path=str(tmp_path / RECIPIENT_PRIVATE_NAME),
    ) == crypto.password_for_rar(dek)
    assert capsys.readouterr().out == ""


@needs_crypto
def test_password_without_any_config_works_with_explicit_key(
        tmp_path, stubbed_member_reader, capsys):
    """An archive + its private key is enough: no config.yaml is required."""
    job = tmp_path / "job"
    manifest_json, dek = write_encrypted_job(job)
    stubbed_member_reader[".backup/manifest.json"] = manifest_json
    orphan = tmp_path / "orphan"
    orphan.mkdir()
    archive = orphan / "a.rar"
    archive.write_bytes(b"x")

    assert conftest.run_cli(["password", str(archive),
                             "--recipient-private-key",
                             str(job / RECIPIENT_PRIVATE_NAME)]) == 0
    assert capsys.readouterr().out == crypto.password_for_rar(dek).decode("ascii") + "\n"


@needs_crypto
def test_password_ignores_legacy_signing_files(
        tmp_path, stubbed_member_reader, capsys):
    manifest_json, dek = write_encrypted_job(tmp_path, legacy_signing=True)
    stubbed_member_reader[".backup/manifest.json"] = manifest_json
    archive = tmp_path / "a.rar"
    archive.write_bytes(b"x")
    assert conftest.run_cli(["password", str(archive)]) == 0
    assert capsys.readouterr().out == crypto.password_for_rar(dek).decode("ascii") + "\n"


@needs_crypto
def test_password_command_unencrypted_archive_exit5(
        tmp_path, stubbed_member_reader, capsys):
    m = Manifest.from_json(manifest_dict())
    stubbed_member_reader[".backup/manifest.json"] = json_bytes(m.to_json())
    archive = tmp_path / "plain.rar"
    archive.write_bytes(b"x")
    assert conftest.run_cli(["password", str(archive)]) == 5
    assert "not encrypted" in capsys.readouterr().err


@needs_crypto
def test_password_command_wrong_recipient_key_exit5(
        tmp_path, stubbed_member_reader, capsys):
    manifest_json, _ = write_encrypted_job(tmp_path)
    stubbed_member_reader[".backup/manifest.json"] = manifest_json
    archive = tmp_path / "gone.rar"
    archive.write_bytes(b"x")
    # replace the private key with a fresh, unrelated one
    fresh_priv, _, _ = crypto.generate_recipient_keypair()
    (tmp_path / RECIPIENT_PRIVATE_NAME).write_bytes(fresh_priv)
    assert conftest.run_cli(["password", str(archive),
                             "--recipient-private-key",
                             str(tmp_path / RECIPIENT_PRIVATE_NAME)]) == 5
    assert "password" in capsys.readouterr().err.lower()


@needs_crypto
def test_password_command_missing_pieces(tmp_path, stubbed_member_reader, capsys):
    # nonexistent archive path
    assert conftest.run_cli(["password", str(tmp_path / "no.rar")]) == 1
    assert "not found" in capsys.readouterr().err.lower()
    # no config anywhere above the archive and no explicit key -> exit 5
    job = tmp_path / "job"
    manifest_json, _ = write_encrypted_job(job)
    stubbed_member_reader[".backup/manifest.json"] = manifest_json
    orphan = tmp_path / "orphan"
    orphan.mkdir()
    archive = orphan / "a.rar"
    archive.write_bytes(b"x")
    assert conftest.run_cli(["password", str(archive)]) == 5
    assert "--recipient-private-key" in capsys.readouterr().err


@needs_crypto
def test_password_keys_dir_override(tmp_path, stubbed_member_reader, capsys):
    manifest_json, dek = write_encrypted_job(tmp_path)
    stubbed_member_reader[".backup/manifest.json"] = manifest_json
    # keys live in tmp_path; the archive sits somewhere without a config chain
    other = tmp_path / "elsewhere"
    other.mkdir()
    archive = other / "a.rar"
    archive.write_bytes(b"x")
    assert conftest.run_cli(
        ["password", str(archive), "--keys-dir", str(tmp_path)]) == 0
    assert capsys.readouterr().out == crypto.password_for_rar(dek).decode("ascii") + "\n"
