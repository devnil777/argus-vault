"""Unit tests for backuper.config: loading, normalization, error matrix."""

import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from backuper.config import (
    ConfigError,
    config_from_bytes,
    load_config,
    normalize_exclude_dir,
    normalize_ext,
    private_key_path,
    resolve_allow_shared_files,
    rewrite_config_with_public_keys,
    semantic_key,
)
from backuper.crypto import generate_recipient_keypair, load_public_pem


@pytest.fixture(scope="module")
def recipient_pem() -> bytes:
    """One RSA public key PEM reused across the module (keygen is slow)."""
    return generate_recipient_keypair()[1]


def _block(pem: bytes) -> str:
    """Render a PEM as a YAML literal block (indented)."""
    body = "\n".join("  " + line for line in pem.decode("ascii").strip().splitlines())
    return "|\n" + body + "\n"


def write_cfg(dir_path, text, name="config.yaml"):
    p = dir_path / name
    p.write_bytes(text.encode("utf-8"))
    return p


def test_load_config_happy_path_and_normalization(tmp_path):
    src = tmp_path / "data"
    src.mkdir()
    p = write_cfg(tmp_path, (
        f"source: {src.as_posix()}\n"
        "exclude_extensions: [TMP, .Bak, '  tmp2  ']\n"
        "exclude_dirs: ['/Node_Modules/', 'Stuff']\n"
        "lock_check_extensions: [PST]\n"
        "compression: 5\n"
    ))
    cfg = load_config(p)
    assert cfg.source == src
    assert cfg.exclude_extensions == [".tmp", ".bak", ".tmp2"]
    assert cfg.exclude_dirs == ["node_modules", "stuff"]
    assert cfg.lock_check_extensions == [".pst"]
    assert cfg.compression == 5
    assert cfg.raw_bytes == p.read_bytes()
    assert cfg.path == p


def test_load_config_defaults(tmp_path):
    p = write_cfg(tmp_path, "source: C:/x\n")
    cfg = load_config(p)
    assert cfg.compression == 3
    assert cfg.archiver == "rar"
    assert cfg.exclude_extensions == []
    assert cfg.exclude_dirs == []
    assert cfg.lock_check_extensions == []


@pytest.mark.parametrize("value", ["RAR", "7Z", "' rar '", "zip", "null", "true", "7", "[]", "{}", "''"])
def test_archiver_rejects_invalid_values(tmp_path, value):
    p = write_cfg(tmp_path, f"source: C:/Data\narchiver: {value}\n")
    with pytest.raises(ConfigError, match="archiver"):
        load_config(p)
    with pytest.raises(ConfigError, match="archiver"):
        config_from_bytes(p.read_bytes())


def test_archiver_semantics_and_keygen(tmp_path, recipient_pem):
    legacy = config_from_bytes(b"source: C:/Data\n")
    explicit = config_from_bytes(b"source: C:/Data\narchiver: rar\n")
    assert semantic_key(legacy) == semantic_key(explicit)
    p = write_cfg(tmp_path, "source: C:/Data\narchiver: 7z\n")
    assert semantic_key(load_config(p)) != semantic_key(legacy)
    rewrite_config_with_public_keys(p, recipient_pem, force=False)
    assert config_from_bytes(p.read_bytes()).archiver == "7z"


def test_config_missing_file(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "absent.yaml")


def test_config_invalid_yaml(tmp_path):
    p = write_cfg(tmp_path, "source: [unclosed\n  - x\n")
    with pytest.raises(ConfigError):
        load_config(p)


def test_config_not_valid_utf8(tmp_path):
    p = tmp_path / "config.yaml"
    p.write_bytes(b"source: C:/\xff\xfe x\n")
    with pytest.raises(ConfigError):
        load_config(p)


def test_config_unknown_key(tmp_path):
    p = write_cfg(tmp_path, "source: C:/x\nexclude_extention: ['.tmp']\n")
    with pytest.raises(ConfigError) as ei:
        load_config(p)
    assert "unknown key" in str(ei.value)


def test_config_bad_compression(tmp_path):
    for val in ("6", "-1", "'fast'", "true", "3.5"):
        p = write_cfg(tmp_path, f"source: C:/x\ncompression: {val}\n")
        with pytest.raises(ConfigError):
            load_config(p)


def test_config_missing_or_relative_source(tmp_path):
    with pytest.raises(ConfigError):
        load_config(write_cfg(tmp_path, "exclude_extensions: []\n"))
    with pytest.raises(ConfigError):
        load_config(write_cfg(tmp_path, "source: relative/dir\n"))
    with pytest.raises(ConfigError):
        load_config(write_cfg(tmp_path, "source: '   '\n"))
    with pytest.raises(ConfigError):
        load_config(write_cfg(tmp_path, "source: ''\n"))


def test_config_other_rejections(tmp_path):
    # top level not a mapping
    with pytest.raises(ConfigError):
        load_config(write_cfg(tmp_path, "- a\n- b\n"))
    # non-string key
    with pytest.raises(ConfigError):
        load_config(write_cfg(tmp_path, "1: x\n"))
    # list fields with wrong shapes
    with pytest.raises(ConfigError):
        load_config(write_cfg(tmp_path, "source: C:/x\nexclude_extensions: 'tmp'\n"))
    with pytest.raises(ConfigError):
        load_config(write_cfg(tmp_path, "source: C:/x\nexclude_extensions: [1]\n"))
    with pytest.raises(ConfigError):
        load_config(write_cfg(tmp_path, "source: C:/x\nexclude_extensions: ['']\n"))
    with pytest.raises(ConfigError):
        load_config(write_cfg(tmp_path, "source: C:/x\nlock_check_extensions: {a: 1}\n"))
    with pytest.raises(ConfigError):
        load_config(write_cfg(tmp_path, "source: C:/x\nexclude_dirs:\n  - ok\n  - 2\n"))


def test_config_from_bytes_matches_load_config(tmp_path):
    src = tmp_path / "d"
    src.mkdir()
    text = f"source: {src.as_posix()}\ncompression: 1\nexclude_extensions: ['.tmp']\n"
    raw = text.encode("utf-8")
    a = load_config(write_cfg(tmp_path, text))
    b = config_from_bytes(raw)
    assert semantic_key(a) == semantic_key(b)
    assert a.source == b.source
    assert a.exclude_extensions == b.exclude_extensions
    assert a.compression == b.compression
    assert b.raw_bytes == raw
    # same validation rules -> same errors
    with pytest.raises(ConfigError):
        config_from_bytes(b"unknown_key: 1\n")
    with pytest.raises(ConfigError):
        config_from_bytes(b"source: [unclosed\n")
    with pytest.raises(ConfigError):
        config_from_bytes(b"source: relative/dir\n")
    with pytest.raises(ConfigError):
        config_from_bytes(b"")


def test_config_from_bytes_embed_rehash_roundtrip():
    raw = b"source: C:/Data\nexclude_extensions: ['.tmp']\n"
    cfg = config_from_bytes(raw)
    again = config_from_bytes(cfg.raw_bytes)
    assert again.raw_bytes == raw
    assert semantic_key(again) == semantic_key(cfg)


def test_semantic_key_stable_across_bom_crlf_reorder():
    base = "source: C:/Data\nexclude_extensions: ['.tmp']\ncompression: 2\n"
    a = config_from_bytes(base.encode("utf-8"))
    variant = (
        "\ufeffcompression: 2\r\n"           # BOM + CRLF
        "exclude_extensions: ['.tmp']\r\n"
        "source: C:/Data\r\n"
    )
    b = config_from_bytes(variant.encode("utf-8"))
    assert semantic_key(a) == semantic_key(b)


def test_semantic_key_detects_real_changes():
    a = config_from_bytes(b"source: C:/Data\ncompression: 2\n")
    assert semantic_key(a) != semantic_key(config_from_bytes(b"source: C:/Other\ncompression: 2\n"))
    assert semantic_key(a) != semantic_key(config_from_bytes(b"source: C:/Data\ncompression: 3\n"))
    other = config_from_bytes(
        b"source: C:/Data\ncompression: 2\nexclude_dirs: ['x']\n"
    )
    assert semantic_key(a) != semantic_key(other)


def test_allow_shared_files_parsing():
    assert config_from_bytes(b"source: C:/Data\nallow_shared_files: true\n").allow_shared_files is True
    assert config_from_bytes(b"source: C:/Data\nallow_shared_files: false\n").allow_shared_files is False
    # key absent -> None (tri-state, needed for precedence)
    assert config_from_bytes(b"source: C:/Data\n").allow_shared_files is None


@pytest.mark.parametrize("value", ["1", "0", "'yes'", "3.5", "[]", "{}"])
def test_allow_shared_files_rejects_non_bool(value):
    with pytest.raises(ConfigError) as ei:
        config_from_bytes(f"source: C:/Data\nallow_shared_files: {value}\n".encode())
    assert "allow_shared_files" in str(ei.value)


def test_allow_shared_files_not_part_of_semantic_key():
    off = config_from_bytes(b"source: C:/Data\nallow_shared_files: false\n")
    on = config_from_bytes(b"source: C:/Data\nallow_shared_files: true\n")
    assert semantic_key(off) == semantic_key(on)


def test_resolve_allow_shared_files_precedence():
    unset = config_from_bytes(b"source: C:/Data\n")
    on = config_from_bytes(b"source: C:/Data\nallow_shared_files: true\n")
    off = config_from_bytes(b"source: C:/Data\nallow_shared_files: false\n")
    # CLI wins over any config
    assert resolve_allow_shared_files(False, on) is False
    assert resolve_allow_shared_files(True, off) is True
    # first config that sets it wins
    assert resolve_allow_shared_files(None, unset, off, on) is False
    assert resolve_allow_shared_files(None, unset, on, off) is True
    # nothing sets it -> False
    assert resolve_allow_shared_files(None, unset, None) is False
    assert resolve_allow_shared_files(None) is False


def test_normalize_ext():
    assert normalize_ext("TMP") == ".tmp"
    assert normalize_ext(" .PST ") == ".pst"
    assert normalize_ext(".tmp") == ".tmp"
    assert normalize_ext("") == ""
    assert normalize_ext("   ") == ""


@pytest.mark.parametrize("path", [
    "C:/Data/Documents/",
    "C:\\Data\\Documents\\",
    r"c:\DATA\documents",
])
def test_normalize_exclude_dir_absolute_drive_path(path):
    assert normalize_exclude_dir(path) == r"c:\data\documents"


def test_normalize_exclude_dir_preserves_drive_root_as_absolute():
    assert normalize_exclude_dir("D:\\") == "d:\\"


def test_normalize_exclude_dir_unc_and_extended_paths():
    assert normalize_exclude_dir(r"//Server/Share/Folder/") == r"\\server\share\folder"
    assert normalize_exclude_dir("\\\\?\\UNC\\Server\\Share\\Folder\\") == (
        r"\\server\share\folder")
    assert normalize_exclude_dir("\\\\?\\C:\\Data\\Folder\\") == r"c:\data\folder"


def test_normalize_exclude_dir_bare_name_keeps_legacy_behavior():
    assert normalize_exclude_dir("/Node_Modules/") == "node_modules"


def test_semantic_key_normalizes_equivalent_absolute_exclude_dirs():
    slash = config_from_bytes(
        b"source: 'C:/Data'\nexclude_dirs: ['C:/Data/Cache/']\n")
    backslash = config_from_bytes(
        b"source: 'C:/Data'\nexclude_dirs: ['c:\\data\\cache']\n")
    assert slash.exclude_dirs == [r"c:\data\cache"]
    assert semantic_key(slash) == semantic_key(backslash)


# ---------------------------------------------------------------------------
# Encryption key (recipient only; legacy signing artefacts are ignored)
# ---------------------------------------------------------------------------

def test_recipient_key_enables_encryption(tmp_path, recipient_pem):
    src = tmp_path / "data"
    src.mkdir()
    p = write_cfg(tmp_path, (
        f"source: {src.as_posix()}\n"
        f"recipient_public_key: {_block(recipient_pem)}"
    ))
    cfg = load_config(p)
    assert cfg.encryption_enabled is True
    assert cfg.recipient_public_pem is not None
    assert cfg.recipient_key_id is not None
    assert len(cfg.recipient_key_id) == 32


def test_legacy_signing_files_are_ignored(tmp_path, recipient_pem):
    src = tmp_path / "data"
    src.mkdir()
    p = write_cfg(tmp_path, (
        f"source: {src.as_posix()}\n"
        f"recipient_public_key: {_block(recipient_pem)}"
    ))
    # Both legacy signing files exist and are even corrupted: no effect.
    (tmp_path / "signing_public.pem").write_text("not a key\n", encoding="utf-8")
    (tmp_path / "signing_private.pem").write_text("garbage\n", encoding="utf-8")

    cfg = load_config(p)
    assert cfg.encryption_enabled is True
    for attr in ("signing_public_pem", "signing_key_id"):
        assert not hasattr(cfg, attr)


def test_legacy_signing_files_without_recipient_stay_unencrypted(tmp_path):
    src = tmp_path / "data"
    src.mkdir()
    p = write_cfg(tmp_path, f"source: {src.as_posix()}\n")
    (tmp_path / "signing_public.pem").write_text("garbage\n", encoding="utf-8")
    cfg = load_config(p)
    assert cfg.encryption_enabled is False


def test_legacy_inline_signing_public_key_is_ignored(recipient_pem):
    text = (
        "source: C:/Data\n"
        "signing_public_key: |\n"
        "  -----BEGIN PUBLIC KEY-----\n"
        "  garbage\n"
        "  -----END PUBLIC KEY-----\n"
    )
    cfg = config_from_bytes(text.encode("utf-8"))
    assert cfg.encryption_enabled is False
    assert not hasattr(cfg, "signing_public_pem")

    with_recipient = text + f"recipient_public_key: {_block(recipient_pem)}"
    cfg2 = config_from_bytes(with_recipient.encode("utf-8"))
    assert cfg2.encryption_enabled is True


def test_other_unknown_keys_still_rejected():
    # legacy spelling is tolerated, but a near miss is not
    with pytest.raises(ConfigError) as ei:
        config_from_bytes(b"source: C:/Data\nsigning_private_key: x\n")
    assert "unknown key" in str(ei.value)
    with pytest.raises(ConfigError):
        config_from_bytes(b"source: C:/Data\nsigning_public_pem: x\n")


def test_non_rsa_recipient_key_is_rejected():
    private = ed25519.Ed25519PrivateKey.generate()
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    text = f"source: C:/Data\nrecipient_public_key: {_block(public_pem)}"
    with pytest.raises(ConfigError) as ei:
        config_from_bytes(text.encode("utf-8"))
    assert "recipient_public_key" in str(ei.value)


def test_semantic_key_ignores_pem_whitespace(recipient_pem):
    block_cfg = config_from_bytes(
        f"source: C:/Data\nrecipient_public_key: {_block(recipient_pem)}".encode())
    # Same key, JSON-style quoting: different raw whitespace, same semantics.
    inline_cfg = config_from_bytes(
        ("source: C:/Data\nrecipient_public_key: "
         + json.dumps(recipient_pem.decode("ascii")) + "\n").encode("utf-8"))

    key = semantic_key(block_cfg)
    assert len(key) == 7
    assert key == semantic_key(inline_cfg)
    assert key[-1] == block_cfg.recipient_key_id
    assert block_cfg.recipient_public_pem == inline_cfg.recipient_public_pem

    # a different key changes the tuple
    other_pem = generate_recipient_keypair()[1]
    other = config_from_bytes(
        f"source: C:/Data\nrecipient_public_key: {_block(other_pem)}".encode())
    assert semantic_key(other) != key

    # no key -> None in the tuple
    assert semantic_key(config_from_bytes(b"source: C:/Data\n"))[-1] is None


def test_private_key_path_only_accepts_recipient(tmp_path):
    assert private_key_path(tmp_path / "config.yaml", "recipient") == (
        tmp_path / "recipient_private.pem")
    for kind in ("signing", "other", ""):
        with pytest.raises(ValueError):
            private_key_path(tmp_path / "config.yaml", kind)


def test_rewrite_config_drops_legacy_signing_block(tmp_path, recipient_pem):
    legacy = (
        "source: C:/Data\n"
        "signing_public_key: |\n"
        "  -----BEGIN PUBLIC KEY-----\n"
        "  old\n"
        "  -----END PUBLIC KEY-----\n"
    )
    p = write_cfg(tmp_path, legacy)
    rewrite_config_with_public_keys(p, recipient_pem, force=False)

    cfg = load_config(p)
    assert cfg.encryption_enabled is True
    assert load_public_pem(cfg.recipient_public_pem.encode("ascii")) is not None

    # a second, DIFFERENT key is refused without force
    other_pem = generate_recipient_keypair()[1]
    with pytest.raises(ConfigError):
        rewrite_config_with_public_keys(p, other_pem, force=False)
    rewrite_config_with_public_keys(p, other_pem, force=True)
    assert load_config(p).recipient_public_pem is not None

