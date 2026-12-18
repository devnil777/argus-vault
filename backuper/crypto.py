"""Crypto layer: per-archive DEK wrapping with the recipient's RSA key.

Scheme (user-approved design):

- Every archive gets a RANDOM per-archive password, the DEK
  (:func:`generate_archive_password`, 32 random bytes). The DEK is
  deterministic in value only at generation time -- each run rolls a fresh
  one, so identical contents never imply identical encryption.
- The DEK is wrapped (encrypted) with the recipient's RSA-3072 public key
  (:func:`wrap_key`, RSA-OAEP with SHA-256) and stored, as JSON, inside the
  archive's metadata.
- ``config.yaml`` holds the PUBLIC key only (PEM). The private key lives
  elsewhere (operator secrets) and is NEVER logged, never passed
  on the command line (argv is world-readable via process listings), and
  never embedded in archives. Only functions that explicitly take a
  private-PEM argument ever touch one, and none of them include it in an
  error message.

Key identifiers: a ``key_id`` is the first 16 bytes of SHA-256 over the
DER-encoded SubjectPublicKeyInfo, lowercased hex (32 chars) -- a short,
stable fingerprint used to match a wrapped key to the configured public
key without trusting its self-declared identity.

This module is encryption-only: manifest signing was removed. Only RSA
keys are accepted; anything else raises :class:`KeyFormatError`.

Exceptions: this module carries its own tiny hierarchy rooted at
:class:`CryptoError` (KeyFormatError, DecryptionError). It is deliberately
local to avoid an edit conflict with ``backuper.errors``; a later
integration wave may re-home the classes under the ``BackuperError`` tree
-- keep the names stable, they are exported at module level.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

__all__ = [
    "CryptoError",
    "KeyFormatError",
    "DecryptionError",
    "DEK_SIZE",
    "WRAP_ALGORITHM",
    "PublicKey",
    "PrivateKey",
    "generate_recipient_keypair",
    "load_public_pem",
    "load_private_pem",
    "key_id_for_public",
    "canonical_public_pem",
    "generate_archive_password",
    "password_for_archive",
    "password_for_rar",
    "wrap_key",
    "unwrap_key",
    "WrappedKey",
]

# 32 random bytes -> 64 lowercase hex characters, printable over stdin.
DEK_SIZE = 32

# Literal algorithm tag stored alongside wrapped keys so manifests are
# self-describing and forward-compatible.
WRAP_ALGORITHM = "RSA-OAEP-SHA256"

PublicKey = rsa.RSAPublicKey
PrivateKey = rsa.RSAPrivateKey


# ---------------------------------------------------------------------------
# Exceptions (local hierarchy; may be re-homed with backuper.errors later)
# ---------------------------------------------------------------------------

class CryptoError(Exception):
    """Base class for all crypto-layer errors."""


class KeyFormatError(CryptoError):
    """A key (PEM) could not be parsed or has the wrong type."""


class DecryptionError(CryptoError):
    """Unwrapping a DEK failed: wrong recipient key or corrupted data."""


# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------

def _serialize_pem(key: Any, *, private: bool) -> bytes:
    """PEM-encode a key, PKCS8 (private keys with no passphrase)."""
    if private:
        return key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    return key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def generate_recipient_keypair() -> tuple[bytes, bytes, str]:
    """Generate an RSA-3072 recipient keypair for DEK wrapping.

    Returns ``(private_pem, public_pem, key_id)``; PEM is PKCS8 / SPKI
    respectively. The private PEM is OAEP-capable by construction.
    """
    private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    private_pem = _serialize_pem(private, private=True)
    public_pem = _serialize_pem(private.public_key(), private=False)
    return private_pem, public_pem, key_id_for_public(private.public_key())


def key_id_for_public(public: Any) -> str:
    """Stable short fingerprint: SHA-256[:16] of the DER SPKI, lowercase hex."""
    der = public.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).digest()[:16].hex()


def canonical_public_pem(data: bytes) -> bytes:
    """Canonicalize a public-key PEM by loading and re-serializing it.

    YAML-stored keys may differ in trailing newline / spacing; the
    canonical form makes them byte-comparable. Non-RSA keys are rejected
    (via :func:`load_public_pem`).
    """
    return _serialize_pem(load_public_pem(data), private=False)


# ---------------------------------------------------------------------------
# Load / parse
# ---------------------------------------------------------------------------

def _parse_public(data: bytes) -> Any:
    """Parse PEM input (strip surrounding whitespace); raise on failure."""
    try:
        return serialization.load_pem_public_key(data.strip())
    except (ValueError, TypeError) as exc:
        raise KeyFormatError(f"invalid PEM public key: {exc.__class__.__name__}") from exc


def _parse_private(data: bytes) -> Any:
    """Parse unencrypted PEM input (strip surrounding whitespace)."""
    try:
        return serialization.load_pem_private_key(data.strip(), password=None)
    except (ValueError, TypeError) as exc:
        raise KeyFormatError(f"invalid PEM private key: {exc.__class__.__name__}") from exc


def load_public_pem(data: bytes) -> PublicKey:
    """Load a PEM RSA public key; tolerant to stray whitespace."""
    if isinstance(data, str):
        data = data.encode("ascii", errors="strict")
    key = _parse_public(data)
    if not isinstance(key, rsa.RSAPublicKey):
        raise KeyFormatError(
            f"recipient key must be RSA, got {key.__class__.__name__}"
        )
    return key


def load_private_pem(data: bytes) -> PrivateKey:
    """Load a PEM RSA private key; tolerant to stray whitespace."""
    if isinstance(data, str):
        data = data.encode("ascii", errors="strict")
    key = _parse_private(data)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise KeyFormatError(
            f"recipient private key must be RSA, got {key.__class__.__name__}"
        )
    return key


# ---------------------------------------------------------------------------
# DEK generation and archive password derivation
# ---------------------------------------------------------------------------

def generate_archive_password() -> bytes:
    """Generate a fresh random DEK for one archive (``secrets.token_bytes``)."""
    return secrets.token_bytes(DEK_SIZE)


def password_for_archive(dek: bytes) -> bytes:
    """Derive the archive password as 64 lowercase hexadecimal ASCII bytes.

    Injective and constant for a given DEK, so the ``(DEK, password)`` pair
    round-trips: whoever holds the unwrapped DEK reconstructs the same
    password deterministically.
    """
    if len(dek) != DEK_SIZE:
        raise KeyFormatError(f"expected a {DEK_SIZE}-byte DEK, got {len(dek)}")
    return dek.hex().encode("ascii")


password_for_rar = password_for_archive


# ---------------------------------------------------------------------------
# WrappedKey (dataclass)
# ---------------------------------------------------------------------------

@dataclass
class WrappedKey:
    """An archive DEK wrapped for one recipient, embeddable in a manifest."""

    algorithm: str = WRAP_ALGORITHM
    recipient_key_id: str = ""
    wrapped: str = ""  # base64 of the RSA-OAEP ciphertext

    def to_json(self) -> dict[str, str]:
        """Return a small plain dict (JSON-ready) for manifest metadata."""
        return {
            "algorithm": self.algorithm,
            "recipient_key_id": self.recipient_key_id,
            "wrapped": self.wrapped,
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any] | str) -> WrappedKey:
        """Build a :class:`WrappedKey` from a dict or its JSON string."""
        raw: Any = data
        if isinstance(raw, (str, bytes)):
            try:
                raw = json.loads(raw)
            except ValueError as exc:
                raise KeyFormatError("WrappedKey JSON is not valid JSON") from exc
        if not isinstance(raw, Mapping):
            raise KeyFormatError("WrappedKey must be a JSON object")
        algorithm = raw.get("algorithm")
        if algorithm != WRAP_ALGORITHM:
            raise KeyFormatError(f"unsupported wrap algorithm {algorithm!r}")
        wrapped = raw.get("wrapped")
        if not isinstance(wrapped, str):
            raise KeyFormatError("WrappedKey 'wrapped' must be a base64 string")
        try:
            base64.b64decode(wrapped, validate=True, altchars=None)
        except ValueError as exc:
            raise KeyFormatError("WrappedKey 'wrapped' is not valid base64") from exc
        return cls(
            algorithm=WRAP_ALGORITHM,
            recipient_key_id=str(raw.get("recipient_key_id", "")),
            wrapped=wrapped,
        )


def wrap_key(recipient_public_pem_bytes: bytes, dek: bytes) -> WrappedKey:
    """Wrap ``dek`` with an RSA-OAEP-SHA256 public key.

    The DEK is never stored in the clear anywhere; only the RSA-OAEP
    ciphertext ends up in the manifest metadata.
    """
    public = load_public_pem(recipient_public_pem_bytes)
    if not isinstance(public, rsa.RSAPublicKey):
        raise KeyFormatError(
            f"recipient key must be RSA, got {public.__class__.__name__}"
        )
    try:
        ct = public.encrypt(
            dek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except ValueError as exc:
        raise DecryptionError(f"cannot wrap key: {exc.__class__.__name__}") from exc
    return WrappedKey(
        algorithm=WRAP_ALGORITHM,
        recipient_key_id=key_id_for_public(public),
        wrapped=base64.b64encode(ct).decode("ascii"),
    )


def unwrap_key(private_pem: bytes, wrapped: WrappedKey) -> bytes:
    """Unwrap a DEK with the recipient's RSA private key.

    Raises :class:`DecryptionError` when the recipient key id does not
    match :attr:`WrappedKey.recipient_key_id` or decryption fails
    (wrong key, corrupted data). The error message never includes the
    private key material.
    """
    private = load_private_pem(private_pem)
    pub_id = key_id_for_public(private.public_key())
    if wrapped.recipient_key_id != pub_id:
        raise DecryptionError(
            f"wrapped key is for recipient {wrapped.recipient_key_id}, "
            f"not this key {pub_id}"
        )
    try:
        ct = base64.b64decode(wrapped.wrapped, validate=True)
    except ValueError as exc:
        raise DecryptionError("wrapped key payload is not valid base64") from exc
    try:
        return private.decrypt(
            ct,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except ValueError as exc:
        raise DecryptionError(f"cannot unwrap key: {exc.__class__.__name__}") from exc
