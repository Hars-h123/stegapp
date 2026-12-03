"""LSB steganography engine (frame version 2).

Frame layout embedded in the least-significant bits::

    [4]  magic       b"SGF2"
    [1]  version     2
    [1]  flags       reserved, must be 0
    [4]  length      big-endian uint32, length of the payload that follows
    [N]  payload     the AES-GCM container from :mod:`stegapp.crypto`

Bit placement
-------------
The 10-byte frame header is stored in the first 80 least-significant bits of
the image (channel order R,G,B, row by row).  The payload bits are *scattered*
with a seeded, coprime-stride walk over the remaining channels instead of
being written contiguously.  Scattering:

* avoids concentrating every modification in the top-left corner,
* makes naive "read the first N LSBs" extraction fail,
* keeps the walk O(1) memory and fully vectorised in NumPy.

The seed lives in the frame header, so decoding is fully deterministic.

Only RGB channels are touched.  For images with an alpha channel the alpha
plane is preserved byte-for-byte.

Output is always PNG because JPEG/WebP compression is lossy and destroys
least-significant-bit data.
"""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass
from typing import Optional

import numpy as np
from PIL import Image, UnidentifiedImageError

MAGIC = b"SGF2"
VERSION = 2
FRAME_HEADER_LEN = 4 + 1 + 1 + 4  # 10 bytes
FRAME_HEADER_FIELDS = ">4sBBI"

MAX_PAYLOAD_BYTES = 64 * 1024 * 1024  # hard ceiling for the decode path

# Modes we can preserve faithfully.  Everything else is converted to RGB(A).
_ALPHA_MODES = {"RGBA", "LA", "PA", "RGBa", "La"}


class StegError(Exception):
    """Base class for steganography failures."""


class NoPayloadError(StegError):
    """No StegApp frame was found in the image."""


class CapacityError(StegError):
    """The payload does not fit inside the cover image."""


class CorruptImageError(StegError):
    """The image bytes could not be decoded as an image."""


@dataclass(frozen=True)
class ImageInfo:
    width: int
    height: int
    mode: str
    format: str
    channels: int

    @property
    def pixels(self) -> int:
        return self.width * self.height

    @property
    def usable_bits(self) -> int:
        """Bits available after reserving room for the frame header."""
        return max(0, self.pixels * 3 - FRAME_HEADER_LEN * 8)

    @property
    def capacity_bytes(self) -> int:
        return self.usable_bits // 8


# ---------------------------------------------------------------------------
# Image helpers
# ---------------------------------------------------------------------------


def load_image(data: bytes) -> Image.Image:
    """Open image bytes defensively and convert to a safe mode."""
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError) as exc:
        raise CorruptImageError(
            "That file is not a readable image, or it is corrupt."
        ) from exc

    if img.mode in _ALPHA_MODES:
        return img.convert("RGBA")
    return img.convert("RGB")


def inspect_image(data: bytes) -> ImageInfo:
    """Return dimensions/format without keeping the whole bitmap around."""
    try:
        with Image.open(io.BytesIO(data)) as img:
            img_format = (img.format or "").upper()
            width, height = img.size
            mode = img.mode
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise CorruptImageError("That file is not a readable image.") from exc

    channels = 4 if mode in _ALPHA_MODES else 3
    return ImageInfo(width=width, height=height, mode=mode, format=img_format, channels=channels)


def _channel_array(img: Image.Image) -> tuple:
    """Return ``(arr, flat_rgb, has_alpha)``.

    ``arr`` is a writable HxWxC uint8 array that keeps the alpha plane intact;
    ``flat_rgb`` is a writable, contiguous copy of the RGB channels only.
    """
    arr = np.array(img, dtype=np.uint8, copy=True)
    if arr.ndim != 3 or arr.shape[2] not in (3, 4):
        raise CorruptImageError("Unsupported image layout.")
    has_alpha = arr.shape[2] == 4
    flat_rgb = np.ascontiguousarray(arr[:, :, :3]).reshape(-1)
    return arr, flat_rgb, has_alpha


def _walk_indices(seed: int, start: int, count: int, total: int) -> np.ndarray:
    """Seeded, coprime-stride permutation walk over ``[start, total)``.

    Returns ``count`` channel indices.  The stride is chosen coprime with the
    span so the walk visits every position exactly once before repeating.
    """
    span = total - start
    if span <= 0 or count <= 0:
        return np.empty(0, dtype=np.int64)
    if count > span:  # pragma: no cover - guarded by capacity checks
        raise CapacityError("Payload does not fit in this image.")

    rng = np.random.default_rng(seed)
    stride = int(rng.integers(1, max(2, span)))
    # Force an odd stride, then step forward until gcd(stride, span) == 1.
    stride |= 1
    for _ in range(4096):
        if np.gcd(stride, span) == 1:
            break
        stride += 2
        if stride >= span:
            stride = 1 if span % 2 else 3
    else:  # pragma: no cover - astronomically unlikely
        stride = 1

    offset = int(rng.integers(0, span))
    idx = (offset + np.arange(count, dtype=np.int64) * stride) % span
    return idx + start


def _bits_of(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def _pack_bits(bits: np.ndarray) -> bytes:
    return np.packbits(bits).tobytes()


@dataclass(frozen=True)
class EncodeResult:
    data: bytes
    width: int
    height: int
    payload_bytes: int
    capacity_bytes: int
    total_bits: int

    @property
    def utilization(self) -> float:
        return self.payload_bytes / self.capacity_bytes if self.capacity_bytes else 1.0


def encode(cover: bytes, payload: bytes) -> EncodeResult:
    """Embed ``payload`` into ``cover`` and return PNG bytes."""
    if not payload:
        raise StegError("Nothing to hide.")

    img = load_image(cover)
    arr, rgb, has_alpha = _channel_array(img)
    total = rgb.size

    usable_bits = total - FRAME_HEADER_LEN * 8
    if usable_bits <= 0:
        raise CapacityError("That image is too small to hold any hidden data.")
    if len(payload) * 8 > usable_bits:
        raise CapacityError(
            f"Payload of {len(payload):,} bytes exceeds this image's capacity of "
            f"{usable_bits // 8:,} bytes."
        )

    header = struct.pack(FRAME_HEADER_FIELDS, MAGIC, VERSION, 0, len(payload))
    header_bits = _bits_of(header)

    # The walk seed is derived from the header itself so the decoder can
    # recompute it without spending a single extra bit of capacity.
    seed32 = _seed_from_header(header)

    # Header bits occupy the first channels, in order (needed to bootstrap).
    rgb[: len(header_bits)] = (rgb[: len(header_bits)] & 0xFE) | header_bits

    # Payload bits go into the scattered positions.
    payload_bits = _bits_of(payload)
    positions = _walk_indices(seed32, FRAME_HEADER_LEN * 8, payload_bits.size, total)
    rgb[positions] = (rgb[positions] & 0xFE) | payload_bits

    # Write the modified RGB plane back into the image array (alpha untouched).
    arr[:, :, :3] = rgb.reshape(arr.shape[0], arr.shape[1], 3)

    out_img = _rebuild(arr, has_alpha)
    buf = io.BytesIO()
    out_img.save(buf, format="PNG", compress_level=6, optimize=False)
    return EncodeResult(
        data=buf.getvalue(),
        width=img.width,
        height=img.height,
        payload_bytes=len(payload),
        capacity_bytes=usable_bits // 8,
        total_bits=len(header_bits) + payload_bits.size,
    )


def _rebuild(arr: np.ndarray, has_alpha: bool) -> Image.Image:
    mode = "RGBA" if has_alpha else "RGB"
    return Image.fromarray(arr, mode)


# ---------------------------------------------------------------------------
# Decoding
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DecodeResult:
    payload: bytes
    width: int
    height: int
    seed: int
    version: int
    flags: int


def read_frame(steg_bytes: bytes) -> DecodeResult:
    """Extract the v2 payload.  Raises :class:`NoPayloadError` if absent."""
    img = load_image(steg_bytes)
    _arr, rgb, _has_alpha = _channel_array(img)
    total = rgb.size
    header_bits = FRAME_HEADER_LEN * 8

    if total < header_bits:
        raise NoPayloadError("This image is too small to contain a StegApp payload.")

    header = _pack_bits(rgb[:header_bits] & 1)
    magic, version, flags, length = struct.unpack(FRAME_HEADER_FIELDS, header)

    if magic != MAGIC:
        raise NoPayloadError(
            "No StegApp payload found in this image. Was it produced by StegApp?"
        )
    if version != VERSION:
        raise NoPayloadError(f"Unsupported steganography frame version {version}.")
    if flags != 0:
        raise NoPayloadError("Unsupported frame flags.")
    if length > MAX_PAYLOAD_BYTES:
        raise NoPayloadError("The image declares an impossibly large payload.")

    usable = total - header_bits
    if length * 8 > usable:
        raise NoPayloadError("The image declares more data than it can contain (truncated?).")

    # The seed is not stored in the header in v2.0 - it is derived from the
    # header bytes themselves, which the encoder does deterministically.
    seed = _seed_from_header(header)
    positions = _walk_indices(seed, header_bits, length * 8, total)
    payload = _pack_bits(rgb[positions] & 1)

    return DecodeResult(
        payload=payload,
        width=img.width,
        height=img.height,
        seed=seed,
        version=version,
        flags=flags,
    )


def _seed_from_header(header: bytes) -> int:
    """Deterministic 32-bit seed derived from the frame header.

    Including the payload length keeps two images with the same cover but
    different payload sizes from sharing a walk, and it costs zero bytes.
    """
    import zlib

    return zlib.crc32(header) & 0xFFFFFFFF


def capacity_for(info: ImageInfo) -> int:
    return info.capacity_bytes
