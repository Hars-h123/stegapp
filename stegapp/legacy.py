"""Read-only support for images produced by StegApp 1.x.

The legacy format is *not* re-implemented for encoding - it is only parsed so
that people who already generated images before the upgrade can still recover
their content.  Legacy payloads used Fernet (AES-128-CBC + HMAC-SHA256) with a
key derived as ``base64url(sha256(password))`` and no per-payload salt.

Everything here is deliberately defensive: malformed legacy payloads raise
:class:`~stegapp.steg.StegError` rather than leaking tracebacks.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import struct

import numpy as np
from PIL import Image

from .steg import NoPayloadError, StegError, _pack_bits, load_image

LEGACY_MAGIC = b"STEGX"
LEGACY_VERSION = 1
LEGACY_FILE_MARKER = b"\x02"
LEGACY_MAX_SIDE = 12_000


def looks_like_legacy(steg_bytes: bytes) -> bool:
    """Cheap check: do the first 40 LSBs spell the legacy magic?"""
    try:
        img = load_image(steg_bytes)
    except StegError:
        return False
    arr = np.asarray(img, dtype=np.uint8)[:, :, :3].reshape(-1)
    if arr.size < 8 * 8:
        return False
    head = _pack_bits(arr[: 8 * 8] & 1)
    return head[:5] == LEGACY_MAGIC


def _fernet_key(password: str) -> bytes:
    return base64.urlsafe_b64encode(hashlib.sha256(password.encode("utf-8")).digest())


def _fernet_decrypt(token: bytes, password: str) -> bytes:
    from cryptography.fernet import Fernet, InvalidToken

    try:
        return Fernet(_fernet_key(password)).decrypt(token)
    except (InvalidToken, ValueError, binascii.Error) as exc:
        raise StegError(
            "Wrong password, or this legacy payload has been modified or corrupted."
        ) from exc


def decode_legacy(steg_bytes: bytes, password: str):
    """Return ``(kind, content, filename)`` for a 1.x image."""
    img = load_image(steg_bytes)
    arr = np.asarray(img, dtype=np.uint8)[:, :, :3].reshape(-1)
    if arr.size < 8 * 8:
        raise NoPayloadError("Image too small for a legacy payload.")

    lsbs = arr & 1
    total_bits = lsbs.size

    def read(pos: int, nbytes: int) -> bytes:
        end = pos + nbytes * 8
        if nbytes <= 0 or end > total_bits:
            raise NoPayloadError("Legacy payload is truncated.")
        return _pack_bits(lsbs[pos:end])

    head = read(0, 5 + 1 + 2)
    if head[:5] != LEGACY_MAGIC:
        raise NoPayloadError("Not a legacy StegApp image.")

    version = head[5]
    if version != LEGACY_VERSION:
        raise NoPayloadError(f"Unsupported legacy frame version {version}.")

    (name_len,) = struct.unpack(">H", head[6:8])
    if name_len > 4096:
        raise NoPayloadError("Legacy payload declares an absurd filename length.")

    pos = 8 * 8
    filename = read(pos, name_len).decode("utf-8", errors="replace")
    pos += name_len * 8

    (payload_len,) = struct.unpack(">I", read(pos, 4))
    pos += 32
    if payload_len > 64 * 1024 * 1024:
        raise NoPayloadError("Legacy payload declares an absurd length.")

    payload = read(pos, payload_len)

    if payload.startswith(LEGACY_FILE_MARKER) and not payload.startswith(b"gAAAAA"):
        if len(payload) < 3:
            raise StegError("Corrupted legacy file payload.")
        (inner_len,) = struct.unpack("<H", payload[1:3])
        inner_name = payload[3 : 3 + inner_len].decode("utf-8", errors="replace")
        content = _fernet_decrypt(payload[3 + inner_len :], password)
        return "file", content, inner_name or filename

    if payload.startswith(b"FILE:"):
        raw = _fernet_decrypt(payload, password).decode("utf-8", errors="replace")
        parts = raw.split(":", 2)
        if len(parts) != 3:
            raise StegError("Corrupted legacy file payload.")
        try:
            content = base64.b64decode(parts[2], validate=True)
        except (binascii.Error, ValueError) as exc:
            raise StegError("Corrupted legacy file payload.") from exc
        return "file", content, parts[1] or filename

    text = _fernet_decrypt(payload, password).decode("utf-8", errors="replace")
    return "text", text.encode("utf-8"), "message.txt"
