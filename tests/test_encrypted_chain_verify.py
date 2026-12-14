"""Encrypted chain/verify unit tests -- synthetic manifests, no Rar.exe.

Builds manifest JSON bytes via :mod:`backuper.models` and a real RSA
recipient pair, then exercises the verify-layer helpers
(:func:`backuper.verify.resolve_archive_password`). Everything here is
pure python; the module never needs Rar.exe.
"""

import json
import uuid

import pytest

from backuper import crypto
from backuper.errors import VerificationError
from backuper.models import ENCRYPTION_DATA, Manifest, json_bytes
from backuper.verify import ArchiveUnlockError, resolve_archive_password


@pytest.fixture(scope="module")
def recipient():
    """(private_pem, public_pem, key_id) of one RSA recipient pair."""
    return crypto.generate_recipient_keypair()


def _manifest(*, recipient=None, dek=None, extra_wrapped=None) -> Manifest:
    """A synthetic encrypted manifest wrapping ``dek`` for ``recipient``."""
    wrapped = None
    if recipient is not None:
        if dek is None:
            dek = crypto.generate_archive_password()
        wrapped = [crypto.wrap_key(recipient[1], dek).to_json()]
        if extra_wrapped is not None:
            wrapped += extra_wrapped
    return Manifest(
        manifest_id=str(uuid.uuid4()),
        filename="2026-01-01_000000_full.rar",
        archive_type="full",
        created_utc="2026-01-01T00:00:00.0000000Z",
        config_name="config.yaml",
        config_sha256="0" * 64,
        script_version="0.2.0",
        rar_version="7.22",
        sources=["C:/nonexistent-source"],
        base_full=None,
        previous_manifest_id=None,
        previous_filename=None,
        excludes={"extensions": [], "dirs": []},
        added_empty_dirs=[],
        counters={"files": 0, "empty_dirs": 0, "skipped": 0, "bytes": 0,
                  "deleted_files": 0, "deleted_dirs": 0, "added_empty_dirs": 0},
        encryption=ENCRYPTION_DATA if wrapped is not None else None,
        wrapped_keys=wrapped,
    )


def _member_bytes(manifest: Manifest) -> bytes:
    """The exact manifest.json member bytes (round-trip fixture)."""
    return json_bytes(manifest.to_json())


# ---------------------------------------------------------------------------
# resolve_archive_password (unwrap -> DEK -> RAR password)
# ---------------------------------------------------------------------------

def test_resolve_password_round_trip(recipient):
    dek = crypto.generate_archive_password()
    manifest = _manifest(recipient=recipient, dek=dek)
    password = resolve_archive_password(
        manifest, recipient[0], recipient[2])
    assert password == crypto.password_for_rar(dek)
    assert len(password) == 64


def test_resolve_password_prefers_matching_key_id(recipient):
    dek = crypto.generate_archive_password()
    # prepend a foreign wrapped key; the matching-id entry must win
    other = crypto.generate_recipient_keypair()
    other_wrapped = crypto.wrap_key(other[1], b"B" * crypto.DEK_SIZE).to_json()
    manifest = _manifest(recipient=recipient, dek=dek,
                         extra_wrapped=[other_wrapped])
    raw_wrapped = manifest.wrapped_keys
    manifest.wrapped_keys = [other_wrapped, raw_wrapped[0]]
    password = resolve_archive_password(manifest, recipient[0], recipient[2])
    assert password == crypto.password_for_rar(dek)


def test_resolve_password_falls_back_to_first_entry(recipient):
    dek = crypto.generate_archive_password()
    manifest = _manifest(recipient=recipient, dek=dek)
    password = resolve_archive_password(manifest, recipient[0], None)   # no pinned id
    assert password == crypto.password_for_rar(dek)


def test_resolve_password_wrong_recipient_key_is_wrapped_error(recipient):
    dek = crypto.generate_archive_password()
    manifest = _manifest(recipient=recipient, dek=dek)
    other = crypto.generate_recipient_keypair()
    with pytest.raises(ArchiveUnlockError) as ei:
        resolve_archive_password(manifest, other[0], recipient[2])
    assert ei.value.exit_code == 3
    assert isinstance(ei.value, VerificationError)
    # nothing secret in the message
    assert dek.hex() not in str(ei.value)


def test_resolve_password_no_wrapped_keys_is_wrapped_error():
    manifest = _manifest()
    manifest.wrapped_keys = None
    with pytest.raises(ArchiveUnlockError, match="wrapped_keys"):
        resolve_archive_password(manifest, b"unused")


def test_resolve_password_malformed_wrapped_key_is_wrapped_error(recipient):
    manifest = _manifest(recipient=recipient)
    manifest.wrapped_keys = [{"recipient_key_id": recipient[2],
                              "wrapped": b"{OOPS"}]   # invalid base64
    with pytest.raises(ArchiveUnlockError, match="wrapped key data is invalid"):
        resolve_archive_password(manifest, recipient[0], recipient[2])


def test_resolve_password_corrupted_ciphertext_is_wrapped_error(recipient):
    import base64
    dek = crypto.generate_archive_password()
    manifest = _manifest(recipient=recipient, dek=dek)
    wrapped = crypto.wrap_key(recipient[1], dek)
    raw = bytearray(base64.b64decode(wrapped.wrapped))
    raw[10] ^= 0xFF
    manifest.wrapped_keys = [dict(wrapped.to_json(),
                                  wrapped=base64.b64encode(bytes(raw)).decode("ascii"))]
    with pytest.raises(ArchiveUnlockError, match="unwrap"):
        resolve_archive_password(manifest, recipient[0], recipient[2])


def test_resolve_password_missing_private_pem_is_wrapped_error(recipient):
    dek = crypto.generate_archive_password()
    manifest = _manifest(recipient=recipient, dek=dek)
    with pytest.raises(ArchiveUnlockError, match="unwrap"):
        resolve_archive_password(manifest, b"not a pem", recipient[2])


def test_manifest_encryption_envelope_round_trips(recipient):
    """Manifest from/to_json keeps the additive envelope fields intact."""
    dek = crypto.generate_archive_password()
    manifest = _manifest(recipient=recipient, dek=dek)
    rebuilt = Manifest.from_json(json.loads(_member_bytes(manifest)))
    assert rebuilt.encryption == ENCRYPTION_DATA
    assert rebuilt.wrapped_keys == manifest.wrapped_keys
    # signing is gone: no signing_key_id is ever emitted
    assert "signing_key_id" not in rebuilt.to_json()
