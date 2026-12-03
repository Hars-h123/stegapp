"""End-to-end API tests through the Flask test client."""

from __future__ import annotations

import hashlib
import io
import json
import os

import pytest
from PIL import Image

from tests.conftest import decode, encode, make_image, noisy_image, roundtrip


class TestMeta:
    def test_health(self, client):
        response = client.get("/api/health")
        assert response.status_code == 200
        body = response.get_json()
        assert body["ok"] is True
        assert body["service"] == "stegapp"

    def test_config_reports_real_cipher(self, client):
        body = client.get("/api/config").get_json()
        assert body["ok"] is True
        assert body["cipher"] == "AES-256-GCM"
        assert body["kdf"] in ("argon2id", "scrypt")
        assert body["samples"], "bundled samples must be advertised"
        assert all("capacity_bytes" in sample for sample in body["samples"])


class TestTextEncoding:
    def test_short_message(self, client):
        response = encode(client, message="Meet me at 8pm.", cover=make_image(300, 300))
        assert response.status_code == 200
        body = response.get_json()
        assert body["ok"] is True
        assert body["kind"] == "text"
        assert body["download_url"].startswith("http")

    @pytest.mark.parametrize(
        "message",
        [
            "ASCII only",
            "Unicode: café, naïve, Grüße",
            "CJK: 日本語のテキスト",
            "Emoji: 🔐🖼️🔑",
            "Symbols: <>&\"'`$/\\{}[]",
            "Newlines\nand\ttabs\nincluded",
            "a" * 2000,
        ],
    )
    def test_various_text(self, client, strong_password, message):
        response = encode(client, message=message, password=strong_password,
                          cover=make_image(340, 340))
        assert response.status_code == 200, response.get_json()
        image = client.get(response.get_json()["download_url"]).data
        result = decode(client, image, password=strong_password)
        assert result.status_code == 200
        assert result.get_json()["message"] == message

    def test_sha256_matches_source(self, client, strong_password):
        message = "digest check ✓"
        response = encode(client, message=message, password=strong_password,
                          cover=make_image(320, 320))
        image = client.get(response.get_json()["download_url"]).data
        body = decode(client, image, password=strong_password).get_json()
        assert body["sha256"] == hashlib.sha256(message.encode()).hexdigest()
        assert body["verified"] is True

    def test_empty_message_rejected(self, client):
        response = encode(client, message="   ", cover=make_image())
        assert response.status_code == 400
        assert response.get_json()["code"] == "invalid_upload"

    def test_sample_cover(self, client, strong_password):
        response = encode(client, sample="sample2.png", password=strong_password,
                          message="via sample")
        assert response.status_code == 200, response.get_json()
        body = response.get_json()
        assert body["capacity"]["width"] > 0


class TestFileIntegrity:
    """The headline requirement: files must survive byte-for-byte."""

    @pytest.mark.parametrize(
        "filename,blob",
        [
            ("report.pdf", b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n%%EOF"),
            ("photo.jpg", bytes(range(256)) * 6),
            ("image.png", b"\x89PNG\r\n\x1a\n" + bytes(range(200)) * 3),
            ("audio.mp3", b"ID3\x03\x00\x00\x00" + bytes(range(256)) * 5),
            ("clip.mp4", b"\x00\x00\x00\x18ftypmp42" + bytes(range(256)) * 8),
            ("archive.zip", b"PK\x03\x04" + bytes(range(256)) * 7),
            ("notes.txt", b"plain text with \xc3\xa9 accents\n"),
            ("data.bin", b"\x00" * 4096),
            ("one-byte.dat", b"\x7f"),
        ],
    )
    def test_file_hash_survives_roundtrip(self, client, strong_password, filename, blob):
        _steg, decoded = roundtrip(
            client, blob, filename, password=strong_password, cover=noisy_image(420, 420)
        )
        assert decoded.status_code == 200, decoded.get_json()
        body = decoded.get_json()
        assert body["type"] == "file"
        assert body["filename"] == filename
        assert body["size"] == len(blob)
        assert body["sha256"] == hashlib.sha256(blob).hexdigest()

        downloaded = client.get(body["download_url"])
        assert downloaded.status_code == 200
        assert downloaded.data == blob, "recovered file is not byte-identical"
        assert hashlib.sha256(downloaded.data).hexdigest() == hashlib.sha256(blob).hexdigest()

    def test_download_headers(self, client, strong_password):
        _steg, decoded = roundtrip(
            client, b"PK\x03\x04payload", "bundle.zip", password=strong_password,
            cover=noisy_image(400, 400),
        )
        body = decoded.get_json()
        downloaded = client.get(body["download_url"])
        disposition = downloaded.headers["Content-Disposition"]
        assert "attachment" in disposition
        assert "bundle.zip" in disposition
        assert downloaded.headers["Content-Type"].startswith("application/zip")
        assert downloaded.headers["Cache-Control"] == "no-store, max-age=0"

    def test_mime_is_detected_from_extension(self, client, strong_password):
        cases = {"doc.pdf": "application/pdf", "clip.mp4": "video/mp4", "song.mp3": "audio/mpeg"}
        for filename, expected in cases.items():
            _steg, decoded = roundtrip(
                client, bytes(range(200)) * 3, filename, password=strong_password,
                cover=noisy_image(420, 420),
            )
            assert decoded.get_json()["mime"] == expected

    def test_large_payload(self, client, strong_password):
        blob = bytes(range(256)) * 600  # ~150 KB
        _steg, decoded = roundtrip(
            client, blob, "large.bin", password=strong_password, cover=noisy_image(900, 900)
        )
        body = decoded.get_json()
        assert body["sha256"] == hashlib.sha256(blob).hexdigest()
        assert client.get(body["download_url"]).data == blob


class TestDecodeFailures:
    def test_wrong_password(self, client, strong_password):
        response = encode(client, cover=make_image(300, 300), password=strong_password)
        image = client.get(response.get_json()["download_url"]).data
        result = decode(client, image, password="TotallyWrong99!")
        assert result.status_code == 400
        body = result.get_json()
        assert body["ok"] is False
        assert body["code"] == "unreadable_payload"
        assert "message" not in body, "no plaintext may leak on failure"

    def test_image_without_payload(self, client):
        result = decode(client, noisy_image(200, 200))
        assert result.status_code == 400
        assert result.get_json()["code"] == "no_payload"

    def test_corrupt_image(self, client):
        result = decode(client, b"not an image at all")
        assert result.status_code in (400, 415)
        assert result.get_json()["ok"] is False

    def test_tiny_image(self, client):
        result = decode(client, make_image(8, 8))
        assert result.status_code == 400

    def test_missing_password(self, client):
        result = client.post(
            "/api/decode",
            data={"image": (io.BytesIO(noisy_image()), "x.png")},
            content_type="multipart/form-data",
        )
        assert result.status_code == 400
        assert result.get_json()["code"] == "invalid_upload"

    def test_missing_file(self, client):
        result = client.post("/api/decode", data={"password": "Passw0rd!x"})
        assert result.status_code == 400

    def test_truncated_payload_in_image(self, client, strong_password):
        response = encode(client, cover=make_image(320, 320), password=strong_password)
        image = client.get(response.get_json()["download_url"]).data
        # Cut the PNG structurally, then re-save a crop (a common "optimisation").
        cropped = Image.open(io.BytesIO(image)).crop((0, 0, 200, 200))
        buffer = io.BytesIO()
        cropped.save(buffer, "PNG")
        result = decode(client, buffer.getvalue(), password=strong_password)
        assert result.status_code == 400
        assert result.get_json()["ok"] is False


class TestCapacityEndpoint:
    def test_reports_dimensions_and_capacity(self, client):
        response = client.post(
            "/api/capacity",
            data={"image_source": "upload", "image": (io.BytesIO(noisy_image(300, 200)), "c.png")},
            content_type="multipart/form-data",
        )
        assert response.status_code == 200
        capacity = response.get_json()["capacity"]
        assert capacity["width"] == 300
        assert capacity["height"] == 200
        expected = (300 * 200 * 3 - 80) // 8
        assert capacity["capacity_bytes"] == expected
        assert capacity["overhead_bytes"] > 0

    def test_projection_includes_overhead(self, client):
        response = client.post(
            "/api/capacity",
            data={
                "image_source": "upload",
                "image": (io.BytesIO(noisy_image(300, 300)), "c.png"),
                "secret_type": "file",
                "secret_name": "document.pdf",
                "secret_size": "1000",
            },
            content_type="multipart/form-data",
        )
        capacity = response.get_json()["capacity"]
        assert capacity["content_bytes"] == 1000
        assert capacity["payload_hint_bytes"] == capacity["overhead_bytes"] + 1000

    def test_sample_capacity(self, client):
        response = client.post(
            "/api/capacity", data={"image_source": "sample", "sample_img": "sample2.png"}
        )
        assert response.status_code == 200
        assert response.get_json()["capacity"]["fits"] is True

    def test_unknown_sample_rejected(self, client):
        response = client.post(
            "/api/capacity", data={"image_source": "sample", "sample_img": "nope.png"}
        )
        assert response.status_code == 400

    def test_capacity_exceeded_is_reported_not_truncated(self, client, strong_password):
        # Incompressible content: a run of "x" would legitimately fit after zlib.
        blob = os.urandom(60_000)
        response = encode(
            client,
            cover=make_image(60, 60),
            password=strong_password,
            secret_type="file",
            secret_file=("random.bin", blob),
        )
        assert response.status_code == 400
        body = response.get_json()
        assert body["code"] == "capacity_exceeded"
        assert body["capacity"]["fits"] is False
        assert "capacity_bytes" in body["capacity"]

    def test_compressible_payload_may_fit_smaller_cover(self, client, strong_password):
        """Compression is real: capacity is measured on the encrypted size."""
        response = encode(
            client, cover=make_image(80, 80), password=strong_password, message="x" * 20_000
        )
        assert response.status_code == 200


class TestDownloadTokens:
    def test_unknown_token_404(self, client):
        assert client.get("/download/" + "a" * 64).status_code == 404

    def test_malformed_token_404(self, client):
        assert client.get("/download/short").status_code == 404
        assert client.get("/download/../../app.py").status_code == 404

    def test_share_page_renders(self, client, strong_password):
        response = encode(client, cover=make_image(300, 300), password=strong_password)
        share_url = response.get_json()["share_url"]
        page = client.get(share_url.replace("http://stegapp.test", ""))
        assert page.status_code == 200
        assert b"/download/" in page.data

    def test_qr_svg_is_generated_server_side(self, client, strong_password):
        response = encode(client, cover=make_image(300, 300), password=strong_password)
        qr_url = response.get_json()["qr_url"]
        svg = client.get(qr_url)
        assert svg.status_code == 200
        assert svg.headers["Content-Type"].startswith("image/svg+xml")
        assert b"<svg" in svg.data

    def test_inline_preview_mode(self, client, strong_password):
        response = encode(client, cover=make_image(300, 300), password=strong_password)
        url = response.get_json()["download_url"].replace("http://stegapp.test", "")
        inline = client.get(url + "?inline=1")
        assert inline.status_code == 200
        assert "attachment" not in inline.headers.get("Content-Disposition", "")
        assert "inline" in inline.headers.get("Content-Disposition", "")

    def test_share_links_do_not_expose_password(self, client, strong_password):
        response = encode(client, cover=make_image(300, 300), password=strong_password)
        body = response.get_json()
        assert strong_password not in json.dumps(body)
        assert strong_password not in body["download_url"]
        assert strong_password not in body["share_url"]

    def test_expired_artifact_is_removed(self, app, client, strong_password):
        import json
        import time

        response = encode(client, cover=make_image(300, 300), password=strong_password)
        token = response.get_json()["download_url"].rsplit("/", 1)[1]

        store = app.extensions["artifact_store"]
        meta_path = store.root / "meta" / f"{token}.json"
        record = json.loads(meta_path.read_text())
        record["expires_at"] = time.time() - 1  # force expiry
        meta_path.write_text(json.dumps(record))

        assert client.get("/download/" + token).status_code == 404
        assert not (store.root / "blobs" / token).exists(), "expired blob must be swept"


class TestLegacyCompatibility:
    def _legacy_image(self, text: str, password: str):
        """Build an image in the 1.x format: Fernet token in contiguous LSBs."""
        import base64
        import hashlib
        import struct

        import numpy as np
        from cryptography.fernet import Fernet

        key = base64.urlsafe_b64encode(hashlib.sha256(password.encode()).digest())
        token = Fernet(key).encrypt(text.encode())

        name = b"message.txt"
        header = b"STEGX" + struct.pack("B", 1) + struct.pack(">H", len(name)) + name
        header += struct.pack(">I", len(token))
        payload = header + token

        bits = np.unpackbits(np.frombuffer(payload, dtype=np.uint8))
        arr = np.full((200, 200, 3), 128, dtype=np.uint8).reshape(-1)
        arr[: len(bits)] = (arr[: len(bits)] & 0xFE) | bits
        buffer = io.BytesIO()
        Image.fromarray(arr.reshape(200, 200, 3), "RGB").save(buffer, "PNG")
        return buffer.getvalue()

    def test_legacy_text_image_still_decodes(self, client):
        image = self._legacy_image("legacy hello", "Password1!")
        result = decode(client, image, password="Password1!")
        assert result.status_code == 200
        body = result.get_json()
        assert body["type"] == "text"
        assert body["message"] == "legacy hello"
        assert body["format"] == "legacy-v1"

    def test_legacy_wrong_password(self, client):
        image = self._legacy_image("legacy hello", "Password1!")
        result = decode(client, image, password="WrongPass1!")
        assert result.status_code == 400
        assert result.get_json()["ok"] is False
