"""Validation of untrusted uploads.

The browser-supplied filename and ``Content-Type`` are never trusted.  Every
upload is checked against:

* a byte-size ceiling (streamed, so a lying ``Content-Length`` cannot help),
* a filename policy (no traversal, no control characters, length limits),
* a magic-byte signature,
* for images, real decoding + dimension limits.
"""

from __future__ import annotations

import io
import re
import unicodedata
from dataclasses import dataclass

from PIL import Image, UnidentifiedImageError

_WINDOWS_RESERVED = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}

_UNSAFE_CHARS = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*]')


class ValidationError(Exception):
    """Raised when an upload is unacceptable.  Message is user-facing."""


@dataclass(frozen=True)
class UploadedFile:
    filename: str          # sanitised display name
    data: bytes
    size: int
    mime: str


# ---------------------------------------------------------------------------
# Filenames
# ---------------------------------------------------------------------------


def sanitize_filename(name: str, *, max_length: int = 180, fallback: str = "file") -> str:
    """Return a safe basename with no directories, control chars or dotfiles."""
    if not name:
        return fallback

    # Normalise unicode so look-alike separators collapse, then take basename.
    name = unicodedata.normalize("NFKC", str(name))
    name = name.replace("\\", "/").split("/")[-1]
    name = _UNSAFE_CHARS.sub("_", name).strip(" .")

    # Drop any remaining ".." sequences and dotfiles.
    while ".." in name:
        name = name.replace("..", ".")
    name = name.lstrip(".")

    if not name:
        return fallback

    stem, dot, ext = name.rpartition(".")
    if dot and stem.lower() in _WINDOWS_RESERVED:
        stem = f"_{stem}"
        name = f"{stem}.{ext}"
    elif not dot and name.lower() in _WINDOWS_RESERVED:
        name = f"_{name}"

    if len(name) > max_length:
        if dot:
            keep = max_length - len(ext) - 1
            name = f"{stem[:max(1, keep)]}.{ext}"
        else:
            name = name[:max_length]
    return name or fallback


def extension_of(name: str) -> str:
    _, dot, ext = name.rpartition(".")
    return ext.lower() if dot else ""


# ---------------------------------------------------------------------------
# Signature sniffing
# ---------------------------------------------------------------------------

_IMAGE_SIGNATURES = (
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"GIF87a", "GIF"),
    (b"GIF89a", "GIF"),
    (b"BM", "BMP"),
)
_TIFF_LE = b"II*\x00"
_TIFF_BE = b"MM\x00*"


def sniff_image_format(data: bytes) -> str:
    """Return the real image format according to its magic bytes."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "GIF"
    if data.startswith(b"BM"):
        return "BMP"
    if data.startswith(_TIFF_LE) or data.startswith(_TIFF_BE):
        return "TIFF"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    if data[4:12] in (b"ftypavif", b"ftypavis"):
        return "AVIF"
    if data[4:8] == b"ftyp" and data[8:12] in (b"heic", b"heix", b"mif1"):
        return "HEIF"
    return ""


def _verify_decodable(data: bytes) -> Image.Image:
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
        return img
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError) as exc:
        raise ValidationError("That file is not a valid, readable image.") from exc


# ---------------------------------------------------------------------------
# Public validators
# ---------------------------------------------------------------------------


def validate_cover_image(upload: UploadedFile, config) -> dict:
    """Validate a cover image and return its real properties."""
    if upload.size == 0:
        raise ValidationError("The cover image is empty.")
    if upload.size > config["MAX_COVER_BYTES"]:
        raise ValidationError(
            f"Cover image is too large (max {config['MAX_COVER_BYTES'] // 1048576} MB)."
        )

    fmt = sniff_image_format(upload.data)
    if fmt not in config["COVER_FORMATS"]:
        raise ValidationError("Cover image must be a real PNG, JPEG or WebP file.")

    img = _verify_decodable(upload.data)
    width, height = img.size
    if width < config["MIN_IMAGE_SIDE"] or height < config["MIN_IMAGE_SIDE"]:
        raise ValidationError(
            f"Cover image must be at least {config['MIN_IMAGE_SIDE']}x{config['MIN_IMAGE_SIDE']} pixels."
        )
    if width > config["MAX_IMAGE_SIDE"] or height > config["MAX_IMAGE_SIDE"]:
        raise ValidationError(
            f"Cover image is too large ({width}x{height}); the limit is "
            f"{config['MAX_IMAGE_SIDE']} px per side."
        )
    if width * height > config["MAX_IMAGE_PIXELS"]:
        raise ValidationError(
            f"Cover image has too many pixels ({width * height:,}); "
            f"the limit is {config['MAX_IMAGE_PIXELS']:,}."
        )

    return {"format": fmt, "width": width, "height": height, "mode": img.mode}


def validate_secret_file(upload: UploadedFile, config) -> dict:
    """Validate a file the user wants to hide."""
    if upload.size == 0:
        raise ValidationError("The file you want to hide is empty.")

    name = sanitize_filename(upload.filename, max_length=config["MAX_SECRET_FILENAME"])
    ext = extension_of(name)
    if not ext:
        raise ValidationError("That file has no extension; please use a standard file type.")
    if ext in config["SECRET_BLOCKED_EXTENSIONS"]:
        raise ValidationError("For security reasons, executable files cannot be hidden.")
    if ext not in config["SECRET_EXTENSIONS"]:
        raise ValidationError(f"'.{ext}' files are not supported as secret content.")

    if upload.size > config["MAX_SECRET_BYTES"]:
        raise ValidationError(
            f"That file is too large (max {config['MAX_SECRET_BYTES'] // 1048576} MB)."
        )

    return {"filename": name, "extension": ext}


_TEXT_EXTENSIONS = {"txt", "md", "csv", "json", "xml", "yaml", "yml", "log", "py", "js", "html", "css"}


def guess_mime(filename: str) -> str:
    import mimetypes

    ext = extension_of(filename)
    if ext in _TEXT_EXTENSIONS:
        mime, _ = mimetypes.guess_type(f"x.{ext}")
        if mime:
            return mime
    mime, _ = mimetypes.guess_type(f"x.{ext}" if ext else "x.bin")
    return mime or "application/octet-stream"
