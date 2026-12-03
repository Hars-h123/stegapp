"""Password-based authenticated encryption for StegApp payloads.

Design
------
AES-256-GCM with a *fresh, randomly salted* key for every payload:

    salt  = 16 random bytes          (cryptographically secure RNG)
    key   = KDF(password, salt)       Argon2id (preferred) / scrypt / PBKDF2
    nonce = 12 random bytes           (cryptographically secure RNG)

Because the key is derived from a per-payload random salt, a key is used for
exactly one message, which structurally rules out nonce/key reuse.  GCM's
authentication tag (16 bytes) covers both the ciphertext and the header
(passed as AAD), so any tampering with the KDF parameters, the filename, the
content length or the bytes themselves is rejected before anything is
released to the caller.

Container layout (``b"SGX2"`` + JSON header + ciphertext||tag)::

    [4]  magic  b"SGX2"
    [2]  header length (big endian, uint16)
    [N]  header, UTF-8 JSON:
         {"v":2,"kdf":"argon2id","p":{...},"s":"<b64 salt>","n":"<b64 nonce>"}
    [..] AES-256-GCM ciphertext || 16-byte tag, AAD = magic + header

The *plaintext* is itself a small framed record so that the filename, MIME
type and kind never leak to someone who merely possesses the image::

    [1]  kind        1 = text message, 2 = file
    [1]  flags       bit0 = zlib-compressed body
    [2]  name length (big endian)
    [N]  name, UTF-8 (filename for files, empty for text)
    [2]  mime length (big endian)
    [N]  mime, UTF-8 (lower-case, for files)
    [8]  content length (big endian)
    [32] SHA-256 of the *uncompressed* content
    [..] content (possibly zlib-compressed)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
import zlib
from dataclasses import dataclass
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"SGX2"
VERSION = 2

KIND_TEXT = 1
KIND_FILE = 2

FLAG_COMPRESSED = 0x01

SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32

HEADER_UINT16_MAX = 0xFFFF

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class CryptoError(Exception):
    """Base class for all payload cryptography failures."""


class WrongPasswordError(CryptoError):
    """Authentication failed: wrong password or tampered payload."""


class MalformedPayloadError(CryptoError):
    """The container/frame could not be parsed."""


class PayloadTooLargeError(CryptoError):
    """Declared or decompressed payload exceeds the configured limit."""


# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------

_ARGON2 = None
_ARGON2_IMPORT_ERROR = None
try:  # pragma: no cover - depends on the host environment
    from argon2.low_level import Type as _Argon2Type
    from argon2.low_level import hash_secret_raw as _argon2_raw

    _ARGON2 = True
except Exception as exc:  # pragma: no cover
    _ARGON2 = False
    _ARGON2_IMPORT_ERROR = exc


def argon2_available() -> bool:
    return bool(_ARGON2)


def default_kdf() -> str:
    return "argon2id" if _ARGON2 else "scrypt"


@dataclass(frozen=True)
class KdfParams:
    """Resolved, fully-specified KDF parameters."""

    kind: str
    time_cost: int = 0
    memory_kib: int = 0
    parallelism: int = 0
    n: int = 0
    r: int = 0
    p: int = 0
    iterations: int = 0


def resolve_kdf_params(kind: Optional[str] = None, *, time_cost=None, memory_kib=None,
                       parallelism=None) -> KdfParams:
    """Return KDF parameters, reading defaults from the app config."""
    kind = kind or default_kdf()
    if kind == "argon2id":
        if not _ARGON2:
            raise CryptoError("Argon2id is not available on this server.")
        from .config import Config

        return KdfParams(
            kind="argon2id",
            time_cost=int(time_cost or Config.KDF_ARGON2_TIME_COST),
            memory_kib=int(memory_kib or Config.KDF_ARGON2_MEMORY_KIB),
            parallelism=int(parallelism or Config.KDF_ARGON2_PARALLELISM),
        )
    if kind == "scrypt":
        # N=2^15, r=8, p=1 -> ~32 MiB, ~50-100 ms on typical hardware.
        return KdfParams(kind="scrypt", n=1 << 15, r=8, p=1)
    if kind == "pbkdf2":
        return KdfParams(kind="pbkdf2", iterations=600_000)
    raise MalformedPayloadError(f"Unsupported key-derivation function: {kind!r}")


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str, expected_len: Optional[int] = None) -> bytes:
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise MalformedPayloadError("Invalid base64 in payload header.") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise MalformedPayloadError("Invalid field length in payload header.")
    return raw


def derive_key(password: str, salt: bytes, params: KdfParams) -> bytes:
    """Derive a 32-byte key.  Never logs the password or the key."""
    secret = password.encode("utf-8")
    try:
        if params.kind == "argon2id":
            return _argon2_raw(  # type: ignore[misc]
                secret=secret,
                salt=salt,
                time_cost=params.time_cost,
                memory_cost=params.memory_kib,
                parallelism=params.parallelism,
                hash_len=KEY_LEN,
                type=_Argon2Type.ID,
            )
        if params.kind == "scrypt":
            return hashlib.scrypt(
                secret,
                salt=salt,
                n=params.n,
                r=params.r,
                p=params.p,
                dklen=KEY_LEN,
                maxmem=64 * params.n * params.r * 2,
            )
        if params.kind == "pbkdf2":
            return hashlib.pbkdf2_hmac("sha256", secret, salt, params.iterations, dklen=KEY_LEN)
    except (MemoryError, OverflowError) as exc:  # pragma: no cover
        raise CryptoError("Not enough memory to derive the key with these parameters.") from exc
    raise MalformedPayloadError(f"Unsupported key-derivation function: {params.kind!r}")


# ---------------------------------------------------------------------------
# Inner (encrypted) record
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Secret:
    """The plaintext a StegApp image carries."""

    kind: int
    content: bytes
    filename: str = ""
    mime: str = "application/octet-stream"

    @property
    def is_text(self) -> bool:
        return self.kind == KIND_TEXT

    def text(self) -> str:
        return self.content.decode("utf-8", errors="strict")

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.content).hexdigest()


def _pack_secret(secret: Secret, compress: bool) -> bytes:
    body = secret.content
    flags = 0
    if compress and len(body) > 64:
        candidate = zlib.compress(body, 6)
        if len(candidate) < len(body) - 8:
            body = candidate
            flags |= FLAG_COMPRESSED

    name = secret.filename.encode("utf-8")
    mime = (secret.mime or "application/octet-stream").encode("utf-8")[:120]
    if len(name) > HEADER_UINT16_MAX:
        raise MalformedPayloadError("Filename is too long.")
    if len(mime) > HEADER_UINT16_MAX:  # pragma: no cover - truncated above
        raise MalformedPayloadError("MIME type is too long.")

    return b"".join(
        (
            struct.pack(">BB", secret.kind, flags),
            struct.pack(">H", len(name)),
            name,
            struct.pack(">H", len(mime)),
            mime,
            struct.pack(">Q", len(secret.content)),
            hashlib.sha256(secret.content).digest(),
            body,
        )
    )


def _unpack_secret(blob: bytes, max_size: int) -> Secret:
    if len(blob) < 1 + 1 + 2 + 2 + 8 + 32:
        raise MalformedPayloadError("Decrypted payload is too short.")

    pos = 0
    kind, flags = struct.unpack_from(">BB", blob, pos)
    pos += 2
    if kind not in (KIND_TEXT, KIND_FILE):
        raise MalformedPayloadError("Unknown payload kind.")

    (name_len,) = struct.unpack_from(">H", blob, pos)
    pos += 2
    name = blob[pos : pos + name_len]
    pos += name_len

    (mime_len,) = struct.unpack_from(">H", blob, pos)
    pos += 2
    mime = blob[pos : pos + mime_len]
    pos += mime_len

    (declared_len,) = struct.unpack_from(">Q", blob, pos)
    pos += 8
    digest = blob[pos : pos + 32]
    pos += 32

    if len(blob) < pos:
        raise MalformedPayloadError("Truncated payload header.")
    if declared_len > max_size:
        raise PayloadTooLargeError("Declared payload size exceeds the configured limit.")

    body = blob[pos:]
    if flags & FLAG_COMPRESSED:
        dec = zlib.decompressobj()
        try:
            body = dec.decompress(body, max_size)
            body += dec.flush()
        except zlib.error as exc:
            raise MalformedPayloadError("Corrupted compressed payload.") from exc
        if dec.unconsumed_tail:
            raise PayloadTooLargeError("Decompressed payload exceeds the configured limit.")

    if len(body) != declared_len:
        raise MalformedPayloadError(
            f"Payload length mismatch (expected {declared_len}, got {len(body)})."
        )
    if not hmac.compare_digest(hashlib.sha256(body).digest(), digest):
        raise MalformedPayloadError("Payload checksum mismatch: data is corrupted.")

    try:
        filename = name.decode("utf-8")
        mime_text = mime.decode("utf-8") or "application/octet-stream"
    except UnicodeDecodeError as exc:
        raise MalformedPayloadError("Corrupted filename metadata.") from exc

    return Secret(kind=kind, content=body, filename=filename, mime=mime_text)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def header_bytes(params: KdfParams) -> bytes:
    """Build the canonical JSON header (with correctly sized salt/nonce)."""
    payload = {
        "v": VERSION,
        "kdf": params.kind,
        "p": _params_dict(params),
        "s": _b64(bytes(SALT_LEN)),
        "n": _b64(bytes(NONCE_LEN)),
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _params_dict(params: KdfParams) -> dict:
    if params.kind == "argon2id":
        return {
            "t": params.time_cost,
            "m": params.memory_kib,
            "p": params.parallelism,
        }
    if params.kind == "scrypt":
        return {"n": params.n, "r": params.r, "p": params.p}
    return {"i": params.iterations}


def envelope_overhead(secret: Secret) -> int:
    """Exact number of bytes the crypto layer adds for this secret's *metadata*.

    Independent of the content length, which is what the UI needs to plan the
    fit of a file whose size is already known.
    """
    params = resolve_kdf_params()
    hdr = header_bytes(params)
    name_len = len(secret.filename.encode("utf-8"))
    mime_len = len((secret.mime or "application/octet-stream").encode("utf-8")[:120])
    inner = 1 + 1 + 2 + name_len + 2 + mime_len + 8 + 32
    return len(MAGIC) + 2 + len(hdr) + inner + TAG_LEN


def encrypt(secret: Secret, password: str) -> bytes:
    """Encrypt a :class:`Secret` into a self-describing container."""
    if not password:
        raise CryptoError("A password is required.")

    params = resolve_kdf_params()
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)

    key = derive_key(password, salt, params)

    header = json.dumps(
        {
            "v": VERSION,
            "kdf": params.kind,
            "p": _params_dict(params),
            "s": _b64(salt),
            "n": _b64(nonce),
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")

    if len(header) > HEADER_UINT16_MAX:
        raise MalformedPayloadError("Encryption header is too large.")

    prefix = MAGIC + struct.pack(">H", len(header)) + header
    plaintext = _pack_secret(secret, compress=True)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, prefix)
    return prefix + ciphertext


def decrypt(container: bytes, password: str, max_size: int) -> Secret:
    """Verify and decrypt a container produced by :func:`encrypt`."""
    if not password:
        raise WrongPasswordError("A password is required.")
    if len(container) < len(MAGIC) + 2 + TAG_LEN:
        raise MalformedPayloadError("Payload is too short to be a StegApp container.")
    if not container.startswith(MAGIC):
        raise MalformedPayloadError("Payload is not a StegApp v2 container.")

    (hdr_len,) = struct.unpack_from(">H", container, len(MAGIC))
    prefix_len = len(MAGIC) + 2 + hdr_len
    if len(container) <= prefix_len:
        raise MalformedPayloadError("Truncated payload header.")

    header = container[len(MAGIC) + 2 : prefix_len]
    try:
        meta = json.loads(header.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MalformedPayloadError("Corrupted payload header.") from exc

    if not isinstance(meta, dict) or meta.get("v") != VERSION:
        raise MalformedPayloadError("Unsupported payload version.")

    params = _params_from_header(meta)
    salt = _unb64(str(meta.get("s", "")), SALT_LEN)
    nonce = _unb64(str(meta.get("n", "")), NONCE_LEN)

    key = derive_key(password, salt, params)

    try:
        plaintext = AESGCM(key).decrypt(nonce, container[prefix_len:], container[:prefix_len])
    except InvalidTag as exc:
        # Deliberately indistinguishable from a corrupted payload.
        raise WrongPasswordError(
            "Wrong password, or the hidden data has been modified or corrupted."
        ) from exc

    return _unpack_secret(plaintext, max_size)


def _params_from_header(meta: dict) -> KdfParams:
    kind = meta.get("kdf")
    p = meta.get("p") or {}
    if not isinstance(p, dict):
        raise MalformedPayloadError("Corrupted KDF parameters.")

    try:
        if kind == "argon2id":
            params = KdfParams(
                kind="argon2id",
                time_cost=int(p["t"]),
                memory_kib=int(p["m"]),
                parallelism=int(p["p"]),
            )
            # Bounds keep a hostile header from demanding absurd resources.
            if not (1 <= params.time_cost <= 10):
                raise MalformedPayloadError("Unreasonable Argon2 time cost.")
            if not (8 <= params.memory_kib <= 1_048_576):
                raise MalformedPayloadError("Unreasonable Argon2 memory cost.")
            if not (1 <= params.parallelism <= 8):
                raise MalformedPayloadError("Unreasonable Argon2 parallelism.")
            return params
        if kind == "scrypt":
            params = KdfParams(kind="scrypt", n=int(p["n"]), r=int(p["r"]), p=int(p["p"]))
            if params.n < 1 << 10 or params.n > 1 << 20 or params.n & (params.n - 1):
                raise MalformedPayloadError("Unreasonable scrypt cost.")
            if not (1 <= params.r <= 32 and 1 <= params.p <= 8):
                raise MalformedPayloadError("Unreasonable scrypt parameters.")
            return params
        if kind == "pbkdf2":
            params = KdfParams(kind="pbkdf2", iterations=int(p["i"]))
            if not (10_000 <= params.iterations <= 5_000_000):
                raise MalformedPayloadError("Unreasonable PBKDF2 iteration count.")
            return params
    except (KeyError, TypeError, ValueError) as exc:
        raise MalformedPayloadError("Corrupted KDF parameters.") from exc

    raise MalformedPayloadError(f"Unsupported key-derivation function: {kind!r}")


def is_container(blob: bytes) -> bool:
    return blob.startswith(MAGIC)
