"""Security tests: upload validation, traversal, headers, CSRF, rate limiting."""

from __future__ import annotations

import io

import pytest
from PIL import Image

from stegapp import validation
from stegapp.validation import ValidationError, sanitize_filename, sniff_image_format
from tests.conftest import decode, encode, make_image, noisy_image


class TestFilenameSanitisation:
    @pytest.mark.parametrize(
        "hostile,expected_safe",
        [
            ("../../etc/passwd", "passwd"),
            ("..\\..\\windows\\system32\\cmd.exe", "cmd.exe"),
            ("/absolute/path/file.txt", "file.txt"),
            ("normal file.pdf", "normal file.pdf"),
            ("....//....//x.png", "x.png"),
            ("file\x00.txt", "file_.txt"),
            ("con.txt", "_con.txt"),
            ("a" * 400 + ".txt", None),
        ],
    )
    def test_traversal_and_control_chars_removed(self, hostile, expected_safe):
        result = sanitize_filename(hostile)
        assert "/" not in result
        assert "\\" not in result
        assert ".." not in result
        assert "\x00" not in result
        assert len(result) <= 180
        if expected_safe is not None:
            assert result == expected_safe

    def test_empty_becomes_fallback(self):
        assert sanitize_filename("") == "file"
        assert sanitize_filename("///") == "file"

    def test_long_name_is_truncated_keeping_extension(self):
        result = sanitize_filename("x" * 500 + ".pdf")
        assert result.endswith(".pdf")
        assert len(result) <= 180


class TestSignatureSniffing:
    def test_png(self):
        assert sniff_image_format(make_image()) == "PNG"

    def test_jpeg(self):
        assert sniff_image_format(make_image(fmt="JPEG")) == "JPEG"

    def test_html_is_not_an_image(self):
        assert sniff_image_format(b"<html><body>hi</body></html>") == ""

    def test_png_extension_with_wrong_content_is_rejected(self, client, strong_password):
        response = client.post(
            "/api/encode",
            data={
                "image_source": "upload",
                "secret_type": "text",
                "password": strong_password,
                "message": "hello",
                "image": (io.BytesIO(b"#!/bin/sh\nrm -rf /\n"), "innocent.png"),
            },
            content_type="multipart/form-data",
        )
        assert response.status_code == 400
        assert response.get_json()["ok"] is False


class TestUploadLimits:
    def test_oversized_secret_rejected(self, app, strong_password):
        # Lower the ceiling instead of allocating 40 MB inside the test.
        app.config["MAX_SECRET_BYTES"] = 4096
        client = app.test_client()
        response = encode(
            client,
            cover=make_image(300, 300),
            password=strong_password,
            secret_type="file",
            secret_file=("big.bin", b"\x00" * 9000),
        )
        assert response.status_code in (400, 413)
        body = response.get_json()
        assert body["ok"] is False
        assert "larger" in body["error"].lower() or "too large" in body["error"].lower()

    def test_oversized_cover_rejected(self, app, strong_password):
        app.config["MAX_COVER_BYTES"] = 2048
        client = app.test_client()
        cover = noisy_image(200, 200)  # noise compresses badly, so this is well above 2 KB
        assert len(cover) > 2048
        response = client.post(
            "/api/encode",
            data={
                "image_source": "upload",
                "secret_type": "text",
                "password": strong_password,
                "message": "hi",
                "image": (io.BytesIO(cover), "huge.png"),
            },
            content_type="multipart/form-data",
        )
        assert response.status_code == 400
        assert response.get_json()["ok"] is False

    def test_pixel_ceiling_enforced(self, app, strong_password):
        app.config["MAX_IMAGE_PIXELS"] = 10_000
        client = app.test_client()
        response = client.post(
            "/api/encode",
            data={
                "image_source": "upload",
                "secret_type": "text",
                "password": strong_password,
                "message": "hi",
                "image": (io.BytesIO(make_image(300, 300)), "big.png"),
            },
            content_type="multipart/form-data",
        )
        assert response.status_code == 400
        assert "pixels" in response.get_json()["error"].lower()

    def test_side_length_ceiling_enforced(self, app, strong_password):
        app.config["MAX_IMAGE_SIDE"] = 200
        client = app.test_client()
        response = client.post(
            "/api/encode",
            data={
                "image_source": "upload",
                "secret_type": "text",
                "password": strong_password,
                "message": "hi",
                "image": (io.BytesIO(make_image(300, 300)), "wide.png"),
            },
            content_type="multipart/form-data",
        )
        assert response.status_code == 400


    def test_executable_secret_rejected(self, client, strong_password):
        response = encode(
            client,
            cover=make_image(300, 300),
            password=strong_password,
            secret_type="file",
            secret_file=("malware.exe", b"MZ\x90\x00"),
        )
        assert response.status_code == 400
        assert "executable" in response.get_json()["error"].lower()

    def test_unsupported_extension_rejected(self, client, strong_password):
        response = encode(
            client,
            cover=make_image(300, 300),
            password=strong_password,
            secret_type="file",
            secret_file=("script.php7", b"<?php ?>"),
        )
        assert response.status_code == 400

    def test_file_without_extension_rejected(self, client, strong_password):
        response = encode(
            client,
            cover=make_image(300, 300),
            password=strong_password,
            secret_type="file",
            secret_file=("noextension", b"data"),
        )
        assert response.status_code == 400

    def test_tiny_cover_rejected(self, client, strong_password):
        response = encode(client, cover=make_image(10, 10), password=strong_password)
        assert response.status_code == 400


class TestPathTraversal:
    def test_sample_image_traversal(self, client, strong_password):
        for hostile in ["../app.py", "../../etc/passwd", "/etc/passwd", "sample1.png/../../x"]:
            response = client.post(
                "/api/encode",
                data={
                    "image_source": "sample",
                    "sample_img": hostile,
                    "secret_type": "text",
                    "password": strong_password,
                    "message": "hi",
                },
            )
            assert response.status_code == 400, hostile

    def test_download_traversal(self, client):
        for hostile in ["../app.py", "..%2fapp.py", "%2e%2e%2fapp.py", "....//app.py"]:
            assert client.get(f"/download/{hostile}").status_code == 404

    def test_share_traversal(self, client):
        assert client.get("/s/..%2f..%2fetc%2fpasswd").status_code == 404


class TestPasswordPolicy:
    @pytest.mark.parametrize(
        "weak",
        ["short1!", "alllowercase1", "ALLUPPERCASE1", "NoDigitsHere!", "1234567890", "      x1!A"],
    )
    def test_weak_passwords_rejected(self, client, weak):
        response = encode(client, cover=make_image(240, 240), password=weak)
        assert response.status_code == 400
        assert response.get_json()["code"] == "weak_password"

    def test_strong_password_accepted(self, client):
        response = encode(client, cover=make_image(240, 240), password="Tr0ub4dor&3")
        assert response.status_code == 200

    def test_decode_accepts_any_password_length(self, client, strong_password):
        """Legacy images may have short passwords: decoding must not impose a policy."""
        response = encode(client, cover=make_image(300, 300), password=strong_password)
        image = client.get(response.get_json()["download_url"]).data
        result = decode(client, image, password="a")  # wrong, but must be evaluated
        assert result.status_code == 400
        assert result.get_json()["code"] == "unreadable_payload"


class TestSecurityHeaders:
    @pytest.fixture()
    def headers(self, client):
        return client.get("/").headers

    def test_csp_is_strict(self, headers):
        csp = headers["Content-Security-Policy"]
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "'unsafe-eval'" not in csp
        assert "object-src 'none'" in csp
        assert "frame-ancestors 'none'" in csp

    def test_no_inline_scripts_needed(self, client):
        """The CSP forbids inline scripts, so templates must not rely on any."""
        for url in ["/", "/encode", "/decode", "/how-it-works", "/security"]:
            html = client.get(url).data.decode()
            # Allow JSON-LD-free pages only: no <script> without src.
            import re

            inline = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", html)
            assert not inline, f"{url} contains inline script tags"

    def test_clickjacking_and_sniffing(self, headers):
        assert headers["X-Frame-Options"] == "DENY"
        assert headers["X-Content-Type-Options"] == "nosniff"

    def test_referrer_policy(self, headers):
        assert headers["Referrer-Policy"] == "no-referrer"

    def test_no_caching_of_api_and_downloads(self, client, strong_password):
        response = encode(client, cover=make_image(300, 300), password=strong_password)
        url = response.get_json()["download_url"].replace("http://stegapp.test", "")
        assert client.get(url).headers["Cache-Control"] == "no-store, max-age=0"
        assert client.get("/api/health").headers["Cache-Control"].startswith("no-store")

    def test_downloads_are_attachment_not_inline(self, client, strong_password):
        response = encode(
            client, cover=make_image(300, 300), password=strong_password,
            secret_type="file", secret_file=("x.html", b"<script>alert(1)</script>"),
        )
        image = client.get(response.get_json()["download_url"]).data
        body = decode(client, image, password=strong_password).get_json()
        downloaded = client.get(body["download_url"])
        assert "attachment" in downloaded.headers["Content-Disposition"]
        assert downloaded.headers["Content-Security-Policy"] == "default-src 'none'; sandbox"


class TestCsrfGuard:
    def test_cross_origin_post_is_refused(self, client, strong_password):
        response = client.post(
            "/api/encode",
            data={
                "image_source": "upload",
                "secret_type": "text",
                "password": strong_password,
                "message": "hi",
                "image": (io.BytesIO(make_image(240, 240)), "c.png"),
            },
            content_type="multipart/form-data",
            headers={"Origin": "https://evil.example"},
        )
        assert response.status_code == 403

    def test_same_origin_post_is_allowed(self, client, strong_password):
        response = client.post(
            "/api/encode",
            data={
                "image_source": "upload",
                "secret_type": "text",
                "password": strong_password,
                "message": "hi",
                "image": (io.BytesIO(make_image(240, 240)), "c.png"),
            },
            content_type="multipart/form-data",
            headers={"Origin": "http://stegapp.test"},
        )
        assert response.status_code == 200


class TestRateLimiting:
    def test_decoder_is_rate_limited(self, app):
        from stegapp.config import TestingConfig

        app.config["RATE_LIMIT_ENABLED"] = True
        app.config["RATE_LIMIT_DECODE"] = "2 per minute"
        from stegapp.security import RateLimiter

        app.extensions["rate_limiter"] = RateLimiter()
        client = app.test_client()

        image = make_image(200, 200)
        statuses = []
        for _ in range(4):
            statuses.append(
                client.post(
                    "/api/decode",
                    data={"password": "Passw0rd!x", "image": (io.BytesIO(image), "x.png")},
                    content_type="multipart/form-data",
                ).status_code
            )
        assert 429 in statuses


class TestErrorHandling:
    def test_404_returns_friendly_page(self, client):
        response = client.get("/definitely-not-a-page")
        assert response.status_code == 404
        assert b"404" in response.data

    def test_api_404_returns_json(self, client):
        response = client.get("/api/nope")
        assert response.status_code == 404
        assert response.get_json()["ok"] is False

    def test_405_on_wrong_method(self, client):
        assert client.get("/api/encode").status_code == 405

    def test_unhandled_errors_do_not_leak_tracebacks(self, app):
        @app.get("/boom")
        def boom():
            raise RuntimeError("internal detail that must not leak")

        response = app.test_client().get("/boom")
        assert response.status_code == 500
        assert b"internal detail" not in response.data
        assert b"Traceback" not in response.data

    def test_no_stack_trace_on_bad_image(self, client):
        response = client.post(
            "/api/decode",
            data={"password": "x", "image": (io.BytesIO(b"\x00" * 100), "x.png")},
            content_type="multipart/form-data",
        )
        assert response.status_code in (400, 415)
        assert b"Traceback" not in response.data
