"""
StegApp application package.

Public entry point: :func:`create_app`.

The package is deliberately split into small, single-responsibility modules:

``config``      deployment / runtime configuration
``crypto``      password-based authenticated encryption (AES-256-GCM)
``steg``        LSB steganography engine (frame v2 + legacy frame v1 reader)
``legacy``      read-only support for images produced by the pre-2.0 app
``validation``  untrusted-upload validation (signature, size, dimensions)
``storage``     short-lived artifact store behind unguessable identifiers
``security``    security headers, same-origin enforcement, rate limiting
``routes``      HTTP endpoints (pages, JSON API, downloads)
"""

from __future__ import annotations

import logging
import os

from flask import Flask

from .config import Config

__version__ = "2.0.0"

_log = logging.getLogger(__name__)


def create_app(config_object: type = Config, **overrides) -> Flask:
    """Build and configure the Flask application."""
    app = Flask(
        __name__,
        template_folder="../templates",
        static_folder="../static",
        instance_relative_config=True,
    )
    app.config.from_object(config_object)
    if overrides:
        app.config.update(overrides)

    _configure_logging(app)
    _configure_limits(app)

    # Imported lazily so that configuration is in place first.
    from .errors import register_error_handlers
    from .routes.api import api_bp
    from .routes.files import files_bp
    from .routes.pages import pages_bp
    from .security import init_security

    # Make the artifact store reachable from the routes / templates.
    from .storage import ArtifactStore

    store_root = app.config["STORAGE_DIR"]
    os.makedirs(store_root, exist_ok=True)
    app.extensions["artifact_store"] = ArtifactStore(
        root=store_root,
        ttl_seconds=app.config["ARTIFACT_TTL_SECONDS"],
        max_items=app.config["MAX_ARTIFACTS"],
    )
    app.extensions["samples"] = _load_samples(app)

    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(files_bp)

    init_security(app)
    register_error_handlers(app)

    @app.context_processor
    def _inject_globals():
        return {
            "app_version": __version__,
            "max_cover_mb": round(app.config["MAX_COVER_BYTES"] / (1024 * 1024), 0),
            "max_secret_mb": round(app.config["MAX_SECRET_BYTES"] / (1024 * 1024), 0),
            "max_request_mb": round(app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024), 0),
            "max_pixels_mp": round(app.config["MAX_IMAGE_PIXELS"] / 1_000_000, 0),
        }

    _log.info("StegApp %s initialised (debug=%s)", __version__, app.debug)
    return app


def _configure_logging(app: Flask) -> None:
    level = app.config.get("LOG_LEVEL", "INFO")
    logging.basicConfig(
        level=getattr(logging, str(level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    app.logger.setLevel(getattr(logging, str(level).upper(), logging.INFO))


def _configure_limits(app: Flask) -> None:
    """Guard Pillow against decompression bombs and enforce upload limits."""
    from PIL import Image

    Image.MAX_IMAGE_PIXELS = app.config["MAX_IMAGE_PIXELS"]
    # Disable Flask's implicit dotfile / static file surprises on the store.
    app.config.setdefault("SEND_FILE_MAX_AGE_DEFAULT", 0)


def _load_samples(app: Flask) -> list:
    """Describe the bundled sample cover images (computed once at startup)."""
    from pathlib import Path

    from .steg import inspect_image

    folder = Path(app.static_folder) / "sample_images"
    samples = []
    if not folder.is_dir():
        return samples

    for path in sorted(folder.glob("*.png")) + sorted(folder.glob("*.jpg")):
        try:
            info = inspect_image(path.read_bytes())
        except Exception:  # pragma: no cover - a broken sample must not kill startup
            _log.warning("Skipping unusable sample image %s", path.name)
            continue
        samples.append(
            {
                "name": path.name,
                "label": path.stem.replace("sample", "Sample ").replace("-", " "),
                "url": f"/static/sample_images/{path.name}",
                "width": info.width,
                "height": info.height,
                "capacity_bytes": info.capacity_bytes,
            }
        )
    return samples
