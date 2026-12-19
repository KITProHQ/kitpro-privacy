"""Authenticated field encryption with an operator-controlled external key."""

import base64
import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"KITPROE1"
VERIFIER = "KITPro Privacy encryption key v1"


def parse_key(value: str) -> bytes:
    try:
        key = base64.urlsafe_b64decode(value.strip().encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise RuntimeError("Invalid KITPRO_DATA_KEY encoding") from exc
    if len(key) != 32:
        raise RuntimeError("KITPRO_DATA_KEY must encode exactly 32 random bytes")
    return key


def secret_value(name: str) -> str:
    file_path = os.environ.get(name + "_FILE")
    if file_path:
        return Path(file_path).read_text(encoding="utf-8").strip()
    return os.environ.get(name, "")


def key() -> bytes:
    value = secret_value("KITPRO_DATA_KEY")
    if not value:
        raise RuntimeError("KITPRO_DATA_KEY or KITPRO_DATA_KEY_FILE is required")
    return parse_key(value)


def encrypt_with_key(value: str, secret: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    return MAGIC + nonce + AESGCM(secret).encrypt(nonce, value.encode("utf-8"), MAGIC)


def decrypt_with_key(value: bytes, secret: bytes) -> str:
    if not value.startswith(MAGIC):
        raise ValueError("Value is not KITPro ciphertext")
    nonce = value[len(MAGIC) : len(MAGIC) + 12]
    try:
        return (
            AESGCM(secret)
            .decrypt(nonce, value[len(MAGIC) + 12 :], MAGIC)
            .decode("utf-8")
        )
    except (InvalidTag, UnicodeDecodeError) as exc:
        raise RuntimeError(
            "Encrypted data cannot be decrypted with the configured key"
        ) from exc


def encrypt(value: str) -> bytes:
    return encrypt_with_key(value, key())


def decode(value):
    if isinstance(value, bytes) and value.startswith(MAGIC):
        return decrypt_with_key(value, key())
    return value
