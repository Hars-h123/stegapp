"""Shared pytest fixtures."""

from __future__ import annotations

import io
import os
import sys
import tempfile
from pathlib import Path

import pytest
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from stegapp import create_app  # noqa: E402
from stegapp.config import TestingConfig  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _isolate_storage():
    """Never touch a real artifact directory during tests."""
    tmp = tempfile.mkdtemp(prefix="stegapp-test-")
    os.environ["STEGAPP_STORAGE_DIR"] = tmp
    yield tmp


@pytest.fixture()
def app(tmp_path):
    application = create_app(
        TestingConfig,
        STORAGE_DIR=str(tmp_path / "artifacts"),
        RATE_LIMIT_ENABLED=False,
    )
    application.config["SERVER_NAME"] = "stegapp.test"
    yield application


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def strong_password():
    return "CorrectHorseBattery42!"


# ---------------------------------------------------------------------------
# Image builders
# ---------------------------------------------------------------------------


def make_image(width=240, height=240, mode="RGB", colour=(96, 128, 160), fmt="PNG", **kwargs):
    if mode == "RGB":
        image = Image.new("RGB", (width, height), colour)
    elif mode == "RGBA":
        image = Image.new("RGBA", (width, height), colour)
    elif mode == "L":
        image = Image.new("L", (width, height), colour[0])
    elif mode == "P":
        image = Image.new("RGB", (width, height), colour).convert("P")
    else:
        raise ValueError(mode)
    buffer = io.BytesIO()
    image.save(buffer, format=fmt, **kwargs)
    return buffer.getvalue()


@pytest.fixture()
def cover_png():
    return make_image(320, 320)


def noisy_image(width=320, height=320, seed=7):
    """A photo-like image: random noise compresses badly, real capacity is used."""
    import numpy as np

    rng = np.random.default_rng(seed)
    data = rng.integers(0, 256, (height, width, 3), dtype=np.uint8)
    buffer = io.BytesIO()
    Image.fromarray(data, "RGB").save(buffer, format="PNG")
    return buffer.getvalue()


@pytest.fixture()
def noisy_cover():
    return noisy_image()


# ---------------------------------------------------------------------------
# Request helpers
# ---------------------------------------------------------------------------


def encode(client, *, cover=None, password="CorrectHorse42!", message="hello",
           secret_file=None, secret_type="text", sample=None, filename="cover.png"):
    data = {
        "secret_type": secret_type,
        "password": password,
    }
    if sample:
        data["image_source"] = "sample"
        data["sample_img"] = sample
    else:
        data["image_source"] = "upload"
        data["image"] = (io.BytesIO(cover or make_image()), filename)

    if secret_type == "file" and secret_file is not None:
        name, blob = secret_file
        data["secret_file"] = (io.BytesIO(blob), name)
    else:
        data["message"] = message

    return client.post(
        "/api/encode", data=data, content_type="multipart/form-data"
    )


def decode(client, image_bytes, password="CorrectHorse42!", filename="steg.png"):
    return client.post(
        "/api/decode",
        data={"password": password, "image": (io.BytesIO(image_bytes), filename)},
        content_type="multipart/form-data",
    )


def roundtrip(client, payload_bytes, filename, password="CorrectHorse42!", cover=None):
    """Encode a file payload and return (steg_image_bytes, decode_json)."""
    response = encode(
        client,
        cover=cover or noisy_image(400, 400),
        password=password,
        secret_type="file",
        secret_file=(filename, payload_bytes),
    )
    assert response.status_code == 200, response.get_json()
    steg_image = client.get(response.get_json()["download_url"]).data
    decoded = decode(client, steg_image, password=password)
    return steg_image, decoded
