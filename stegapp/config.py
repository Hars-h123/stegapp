"""Runtime configuration.

Everything deployment specific is read from environment variables so the same
code runs locally, in CI and on Render.  Defaults are safe for production.
"""

from __future__ import annotations

import os
import secrets
import tempfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_list(name: str, default: tuple) -> tuple:
    raw = os.environ.get(name)
    if not raw:
        return default
    return tuple(item.strip() for item in raw.split(",") if item.strip())


MB = 1024 * 1024


class Config:
    """Base configuration shared by development and production."""

    # ── Flask core ───────────────────────────────────────────────────────────
    SECRET_KEY = os.environ.get("STEGAPP_SECRET_KEY") or secrets.token_hex(32)
    DEBUG = _env_bool("STEGAPP_DEBUG", False)
    TESTING = False
    ENV = os.environ.get("STEGAPP_ENV", "production")

    SESSION_COOKIE_NAME = "stegapp_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("STEGAPP_SECURE_COOKIES", False)
    PERMANENT_SESSION_LIFETIME = 3600
    MAX_CONTENT_LENGTH = _env_int("STEGAPP_MAX_REQUEST_BYTES", 48 * MB)
    JSON_SORT_KEYS = False
    TRUSTED_HOSTS = None  # set below from the environment

    # ── Upload policy ────────────────────────────────────────────────────────
    MAX_COVER_BYTES = _env_int("STEGAPP_MAX_COVER_BYTES", 20 * MB)
    MAX_SECRET_BYTES = _env_int("STEGAPP_MAX_SECRET_BYTES", 32 * MB)
    MAX_IMAGE_PIXELS = _env_int("STEGAPP_MAX_IMAGE_PIXELS", 40_000_000)
    MIN_IMAGE_SIDE = 32
    MAX_IMAGE_SIDE = 8_000
    MAX_SECRET_FILENAME = 180

    COVER_FORMATS = {"PNG", "JPEG", "WEBP"}
    COVER_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

    SECRET_EXTENSIONS = frozenset(
        {
            # documents
            "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp",
            "rtf", "txt", "csv", "md", "json", "xml", "yaml", "yml", "log",
            # images
            "jpg", "jpeg", "png", "gif", "bmp", "webp", "tif", "tiff", "heic", "avif",
            # audio
            "mp3", "wav", "aac", "flac", "ogg", "m4a", "opus", "wma",
            # video
            "mp4", "mov", "avi", "mkv", "webm", "m4v", "mpg", "mpeg",
            # archives
            "zip", "rar", "7z", "tar", "gz", "bz2", "xz", "tgz",
            # code / text
            "py", "js", "ts", "html", "css", "php", "java", "c", "h", "cpp", "cs",
            "go", "rs", "rb", "sql", "sh", "bat", "ps1",
            # misc
            "key", "pem", "crt", "asc", "gpg", "sqlite", "db", "bin", "dat", "apk",
        }
    )
    # Executables are refused: StegApp must not become a malware courier.
    SECRET_BLOCKED_EXTENSIONS = frozenset(
        {"exe", "dll", "scr", "com", "msi", "cpl", "vbs", "jar", "app", "dmg", "pkg"}
    )

    # ── Artifact store (downloads / share links) ────────────────────────────
    STORAGE_DIR = os.environ.get(
        "STEGAPP_STORAGE_DIR", str(Path(tempfile.gettempdir()) / "stegapp-artifacts")
    )
    ARTIFACT_TTL_SECONDS = _env_int("STEGAPP_ARTIFACT_TTL", 60 * 60)  # 1 hour
    MAX_ARTIFACTS = _env_int("STEGAPP_MAX_ARTIFACTS", 400)

    # ── Rate limiting (per client IP) ────────────────────────────────────────
    RATE_LIMIT_ENCODE = os.environ.get("STEGAPP_RATE_ENCODE", "12 per minute")
    RATE_LIMIT_DECODE = os.environ.get("STEGAPP_RATE_DECODE", "30 per minute")
    RATE_LIMIT_DEFAULT = os.environ.get("STEGAPP_RATE_DEFAULT", "120 per minute")
    RATE_LIMIT_ENABLED = _env_bool("STEGAPP_RATE_LIMIT", True)

    # ── Password policy (encoding only; decoding must accept legacy values) ──
    PASSWORD_MIN_LENGTH = _env_int("STEGAPP_PASSWORD_MIN_LENGTH", 8)
    PASSWORD_MAX_LENGTH = 1024

    # ── Key derivation ───────────────────────────────────────────────────────
    # Argon2id parameters.  Lower them via env only if your host is tiny; the
    # decoder always reads the parameters from the payload, so changing them
    # never breaks existing images.
    KDF_ARGON2_TIME_COST = _env_int("STEGAPP_ARGON2_TIME_COST", 3)
    KDF_ARGON2_MEMORY_KIB = _env_int("STEGAPP_ARGON2_MEMORY_KIB", 32 * 1024)
    KDF_ARGON2_PARALLELISM = _env_int("STEGAPP_ARGON2_PARALLELISM", 1)

    # ── Misc ─────────────────────────────────────────────────────────────────
    LOG_LEVEL = os.environ.get("STEGAPP_LOG_LEVEL", "INFO")
    PUBLIC_BASE_URL = os.environ.get("STEGAPP_PUBLIC_BASE_URL", "").rstrip("/")
    SHOW_LEGACY_NOTICE = True

    @classmethod
    def init_app(cls, app) -> None:  # pragma: no cover - optional hook
        pass


class DevelopmentConfig(Config):
    DEBUG = True
    LOG_LEVEL = "DEBUG"


class TestingConfig(Config):
    TESTING = True
    DEBUG = False
    # Fast, deterministic parameters so the suite does not spend minutes on KDF.
    KDF_ARGON2_TIME_COST = 1
    KDF_ARGON2_MEMORY_KIB = 1024
    KDF_ARGON2_PARALLELISM = 1
    RATE_LIMIT_ENABLED = False
    ARTIFACT_TTL_SECONDS = 600
    MAX_ARTIFACTS = 100
    SECRET_KEY = "testing-key-not-for-production"
    SECRET_BLOCKED_EXTENSIONS = Config.SECRET_BLOCKED_EXTENSIONS
