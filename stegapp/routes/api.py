"""JSON API: capacity probing, encoding and decoding.

Every response shape is stable and explicit so the front-end can drive a real
state machine instead of guessing:

    success -> {"ok": true, ...}
    failure -> {"ok": false, "error": "<human message>", "code": "<stable code>"}
"""

from __future__ import annotations

import hashlib

from flask import Blueprint, current_app, jsonify, request

from .. import crypto, steg
from ..legacy import decode_legacy, looks_like_legacy
from ..security import rate_limit
from ..storage import ArtifactStore
from ..validation import (
    UploadedFile,
    ValidationError,
    guess_mime,
    sanitize_filename,
    sniff_image_format,
    validate_cover_image,
    validate_secret_file,
)


api_bp = Blueprint("api", __name__, url_prefix="/api")

TEXT_MAX_CHARS = 200_000

UNREADABLE_MESSAGE = (
    "Wrong password, or this image's hidden data is damaged. "
    "Check the password and make sure the image was not re-saved or resized."
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _store() -> ArtifactStore:
    return current_app.extensions["artifact_store"]


def _read_upload(storage, limit: int, label: str) -> UploadedFile:
    """Read a FileStorage with a hard byte ceiling (never trusts Content-Length)."""
    if storage is None or not getattr(storage, "filename", ""):
        raise ValidationError(f"Please choose {label}.")

    stream = storage.stream
    chunks, total = [], 0
    while True:
        chunk = stream.read(1024 * 256)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ValidationError(
                f"{label.capitalize()} is larger than the {limit // 1048576} MB limit."
            )
        chunks.append(chunk)

    data = b"".join(chunks)
    if not data:
        raise ValidationError(f"{label.capitalize()} is empty.")

    return UploadedFile(
        filename=sanitize_filename(storage.filename or ""),
        data=data,
        size=len(data),
        mime=(storage.mimetype or "application/octet-stream"),
    )


def _config() -> dict:
    return current_app.config


def _sample_bytes(name: str) -> bytes:
    """Resolve a sample cover image from the server-side allow-list only."""
    samples = current_app.extensions.get("samples") or []
    allowed = {s["name"] for s in samples}
    if name not in allowed:
        raise ValidationError("Unknown sample image. Please pick one from the gallery.")

    from pathlib import Path

    path = Path(current_app.static_folder) / "sample_images" / name
    if not path.is_file():
        raise ValidationError("That sample image is unavailable right now.")
    return path.read_bytes()


def _resolve_cover() -> tuple:
    """Return (cover_bytes, source_label) for the current request."""
    source = (request.form.get("image_source") or "").strip()

    if source == "sample":
        name = (request.form.get("sample_img") or "").strip()
        if not name:
            raise ValidationError("Please select a sample cover image.")
        return _sample_bytes(name), name

    if source == "upload" or "image" in request.files:
        upload = _read_upload(
            request.files.get("image"),
            _config()["MAX_COVER_BYTES"],
            "a cover image",
        )
        if upload.size > _config()["MAX_COVER_BYTES"]:
            raise ValidationError("Cover image is too large.")
        return upload.data, upload.filename

    raise ValidationError("Choose a cover image first: upload one or pick a sample.")


def _capacity_payload(info: steg.ImageInfo, payload_hint: int = 0) -> dict:
    capacity = info.capacity_bytes
    remaining = capacity - payload_hint if payload_hint else capacity
    return {
        "width": info.width,
        "height": info.height,
        "pixels": info.pixels,
        "channels": info.channels,
        "capacity_bytes": capacity,
        "capacity_kb": round(capacity / 1024, 1),
        "capacity_mb": round(capacity / (1024 * 1024), 2),
        "payload_hint_bytes": payload_hint,
        "remaining_bytes": max(0, remaining),
        "utilization": round(min(1.0, payload_hint / capacity), 4) if capacity else 1.0,
        "fits": payload_hint <= capacity,
    }


# ---------------------------------------------------------------------------
# Meta
# ---------------------------------------------------------------------------


@api_bp.get("/health")
def health():
    store = _store()
    return jsonify(
        {
            "ok": True,
            "service": "stegapp",
            "version": current_app.config.get("_VERSION", "2.0.0"),
            "artifacts": store.count,
        }
    )


@api_bp.get("/config")
def config_info():
    cfg = _config()
    return jsonify(
        {
            "ok": True,
            "cipher": "AES-256-GCM",
            "kdf": crypto.default_kdf(),
            "argon2_available": crypto.argon2_available(),
            "cover_formats": sorted(cfg["COVER_FORMATS"]),
            "max_cover_bytes": cfg["MAX_COVER_BYTES"],
            "max_secret_bytes": cfg["MAX_SECRET_BYTES"],
            "max_request_bytes": cfg["MAX_CONTENT_LENGTH"],
            "max_image_pixels": cfg["MAX_IMAGE_PIXELS"],
            "password_min_length": cfg["PASSWORD_MIN_LENGTH"],
            "artifact_ttl_seconds": cfg["ARTIFACT_TTL_SECONDS"],
            "samples": current_app.extensions.get("samples", []),
        }
    )


# ---------------------------------------------------------------------------
# Capacity
# ---------------------------------------------------------------------------


@api_bp.post("/capacity")
def capacity():
    """Report a cover image's capacity and the projected size of a payload.

    The front-end calls this once per cover image and then recomputes locally
    as the user types, using the returned ``overhead_bytes`` constant.
    """
    cfg = _config()
    cover, label = _resolve_cover()

    fmt = sniff_image_format(cover)
    if fmt not in cfg["COVER_FORMATS"]:
        raise ValidationError("Cover image must be a real PNG, JPEG or WebP file.")

    validate_cover_image(
        UploadedFile(filename=label, data=cover, size=len(cover), mime="image/*"),
        cfg,
    )
    info = steg.inspect_image(cover)

    # Projected payload: exact crypto overhead for this metadata + content size.
    secret_type = (request.form.get("secret_type") or "file").strip().lower()
    name = sanitize_filename(
        request.form.get("secret_name") or ("message.txt" if secret_type == "text" else "file.bin"),
        max_length=cfg["MAX_SECRET_FILENAME"],
    )
    try:
        size_hint = int(request.form.get("secret_size") or 0)
    except (TypeError, ValueError):
        size_hint = 0
    size_hint = max(0, min(size_hint, cfg["MAX_SECRET_BYTES"]))

    meta_secret = crypto.Secret(
        kind=crypto.KIND_TEXT if secret_type == "text" else crypto.KIND_FILE,
        content=b"",
        filename=name,
        mime=guess_mime(name) if secret_type == "file" else "text/plain; charset=utf-8",
    )
    overhead = crypto.envelope_overhead(meta_secret)
    projected = overhead + size_hint

    payload = _capacity_payload(info, projected)
    payload.update(
        {
            "overhead_bytes": overhead,
            "content_bytes": size_hint,
            "frame_bytes": steg.FRAME_HEADER_LEN,
        }
    )
    return jsonify({"ok": True, "capacity": payload})


# ---------------------------------------------------------------------------
# Encode
# ---------------------------------------------------------------------------


@api_bp.post("/encode")
@rate_limit("RATE_LIMIT_ENCODE")
def encode():
    cfg = _config()

    password = request.form.get("password") or ""
    password_error = _check_password(password, cfg)
    if password_error:
        return _fail(password_error, 400, "weak_password")

    secret_type = (request.form.get("secret_type") or "text").strip().lower()
    if secret_type not in ("text", "file"):
        raise ValidationError("Unknown content type.")

    cover, cover_label = _resolve_cover()
    validate_cover_image(
        UploadedFile(
            filename=cover_label,
            data=cover,
            size=len(cover),
            mime="image/*",
        ),
        cfg,
    )

    # -- Build the plaintext secret -----------------------------------------
    if secret_type == "file":
        upload = _read_upload(
            request.files.get("secret_file"), cfg["MAX_SECRET_BYTES"], "a file to hide"
        )
        meta = validate_secret_file(upload, cfg)
        secret = crypto.Secret(
            kind=crypto.KIND_FILE,
            content=upload.data,
            filename=meta["filename"],
            mime=guess_mime(meta["filename"]),
        )
        source_sha = hashlib.sha256(upload.data).hexdigest()
    else:
        message = request.form.get("message") or ""
        if not message.strip():
            raise ValidationError("Please type the message you want to hide.")
        if len(message) > TEXT_MAX_CHARS:
            raise ValidationError("That message is very long. Please hide it as a .txt file instead.")
        try:
            encoded = message.encode("utf-8")
        except UnicodeEncodeError:  # pragma: no cover - Python strings always encode to utf-8
            raise ValidationError("That message contains unsupported characters.")
        secret = crypto.Secret(
            kind=crypto.KIND_TEXT,
            content=encoded,
            filename="message.txt",
            mime="text/plain; charset=utf-8",
        )
        source_sha = hashlib.sha256(encoded).hexdigest()

    # -- Encrypt -------------------------------------------------------------
    container = crypto.encrypt(secret, password)

    # -- Capacity check before doing the pixel work --------------------------
    info = steg.inspect_image(cover)
    if len(container) > info.capacity_bytes:
        return jsonify(
            {
                "ok": False,
                "code": "capacity_exceeded",
                "error": (
                    f"This content needs {len(container):,} bytes but the cover image "
                    f"can hide only {info.capacity_bytes:,}. Pick a larger image."
                ),
                "capacity": _capacity_payload(info, len(container)),
            }
        ), 400

    # -- Embed ---------------------------------------------------------------
    result = steg.encode(cover, container)

    artifact = _store().put(
        kind="steg",
        filename="stegapp-image.png",
        mime="image/png",
        data=result.data,
    )

    base = _public_base()
    download_url = f"{base}/download/{artifact.token}"
    share_url = f"{base}/s/{artifact.token}"

    return jsonify(
        {
            "ok": True,
            "download_url": download_url,
            "share_url": share_url,
            "qr_url": f"/qr/{artifact.token}.svg",
            "preview_url": download_url,
            "filename": artifact.filename,
            "expires_in": cfg["ARTIFACT_TTL_SECONDS"],
            "output_bytes": len(result.data),
            "output_sha256": hashlib.sha256(result.data).hexdigest(),
            "payload_sha256": source_sha,
            "encrypted_bytes": len(container),
            "capacity": _capacity_payload(info, len(container)),
            "kind": "text" if secret.is_text else "file",
            "crypto": {"cipher": "AES-256-GCM", "kdf": crypto.default_kdf()},
        }
    )


def _check_password(password: str, cfg) -> str | None:
    """Encoding-side password policy.  Returns an error string or ``None``."""
    if not password:
        return "A password is required."
    if len(password) < cfg["PASSWORD_MIN_LENGTH"]:
        return f"Use at least {cfg['PASSWORD_MIN_LENGTH']} characters."
    if len(password) > cfg["PASSWORD_MAX_LENGTH"]:
        return "That password is too long."
    if password.strip() != password:
        return "Your password starts or ends with whitespace, which is easy to lose."
    if not any(c.islower() for c in password):
        return "Add at least one lowercase letter."
    if not any(c.isupper() for c in password):
        return "Add at least one uppercase letter."
    if not any(c.isdigit() for c in password):
        return "Add at least one number to strengthen the password."
    return None


# ---------------------------------------------------------------------------
# Decode
# ---------------------------------------------------------------------------


@api_bp.post("/decode")
@rate_limit("RATE_LIMIT_DECODE")
def decode():
    cfg = _config()

    password = request.form.get("password") or ""
    if not password:
        raise ValidationError("Enter the password used when encoding.")
    if len(password) > cfg["PASSWORD_MAX_LENGTH"]:
        raise ValidationError("That password is too long.")

    upload = _read_upload(
        request.files.get("image"), cfg["MAX_COVER_BYTES"], "a StegApp image"
    )

    try:
        frame = steg.read_frame(upload.data)
    except steg.NoPayloadError as exc:
        # Fall back to the 1.x format so old images remain readable.
        if looks_like_legacy(upload.data):
            return _decode_legacy(upload.data, password, cfg)
        return _fail(str(exc), 400, "no_payload")

    try:
        secret = crypto.decrypt(frame.payload, password, cfg["MAX_SECRET_BYTES"])
    except crypto.PayloadTooLargeError:
        return _fail(
            "The hidden content is larger than this server accepts.", 413, "payload_too_large"
        )
    except crypto.CryptoError:
        # One message for every failure: a wrong password and a tampered or
        # truncated payload must be indistinguishable to the caller.
        return _fail(UNREADABLE_MESSAGE, 400, "unreadable_payload")

    return _secret_response(secret, frame.seed, "v2", cfg)


def _decode_legacy(data: bytes, password: str, cfg) -> tuple:
    try:
        kind, content, filename = decode_legacy(data, password)
    except steg.StegError:
        return _fail(UNREADABLE_MESSAGE, 400, "unreadable_payload")

    if kind == "file":
        name = sanitize_filename(filename or "recovered.bin")
        artifact = _store().put(
            kind="file", filename=name, mime=guess_mime(name), data=content
        )
        return jsonify(
            {
                "ok": True,
                "type": "file",
                "format": "legacy-v1",
                "filename": name,
                "mime": artifact.mime,
                "size": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
                "download_url": f"/download/{artifact.token}",
                "expires_in": cfg["ARTIFACT_TTL_SECONDS"],
                "notice": "This image uses the older StegApp 1.x format.",
            }
        )

    text = content.decode("utf-8", errors="replace")
    return jsonify(
        {
            "ok": True,
            "type": "text",
            "format": "legacy-v1",
            "message": text,
            "size": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "notice": "This image uses the older StegApp 1.x format.",
        }
    )


def _secret_response(secret: crypto.Secret, seed: int, fmt: str, cfg) -> tuple:
    if secret.is_text:
        try:
            text = secret.text()
        except UnicodeDecodeError:
            return _fail("The recovered text is not valid UTF-8.", 400, "bad_text")
        return jsonify(
            {
                "ok": True,
                "type": "text",
                "format": fmt,
                "message": text,
                "size": len(secret.content),
                "sha256": secret.sha256,
                "verified": True,
            }
        )

    name = sanitize_filename(secret.filename or "recovered.bin")
    artifact = _store().put(
        kind="file",
        filename=name,
        mime=secret.mime or guess_mime(name),
        data=secret.content,
    )
    return jsonify(
        {
            "ok": True,
            "type": "file",
            "format": fmt,
            "filename": name,
            "mime": artifact.mime,
            "size": len(secret.content),
            "sha256": secret.sha256,
            "verified": True,
            "download_url": f"/download/{artifact.token}",
            "expires_in": cfg["ARTIFACT_TTL_SECONDS"],
        }
    )


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------


def _fail(message: str, status: int, code: str):
    return jsonify({"ok": False, "error": message, "code": code}), status


def _public_base() -> str:
    configured = current_app.config.get("PUBLIC_BASE_URL") or ""
    if configured:
        return configured
    return request.host_url.rstrip("/")


@api_bp.post("/report")
def report_bug():  # pragma: no cover - convenience endpoint, not advertised
    """It is a bug if the front-end ever needs this; kept as a safe no-op."""
    return jsonify({"ok": True})
