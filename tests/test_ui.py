"""Front-end contract tests.

These do not replace a browser, but they lock in the behaviours that caused the
original bugs: success panels rendering on a fresh load, buttons that never call
the backend, and templates that drift from the API's response shape.
"""

from __future__ import annotations

import re

import pytest

from tests.conftest import make_image


class TestFreshPageState:
    def test_encode_page_hides_success_panel(self, client):
        html = client.get("/encode").data.decode()
        # The success screen must exist but be hidden and inert on a fresh load.
        match = re.search(r'<section id="result-screen"([^>]*)>', html)
        assert match, "result screen is missing from the template"
        attributes = match.group(1)
        assert "hidden" in attributes
        assert "class=" in attributes and "hidden" in re.search(r'class="([^"]*)"', attributes).group(1)

    def test_encode_page_shows_form(self, client):
        html = client.get("/encode").data.decode()
        form = re.search(r'<section id="encode-form-card"([^>]*)>', html)
        assert form and "hidden" not in form.group(1)

    def test_decode_page_hides_all_result_panels(self, client):
        html = client.get("/decode").data.decode()
        for element_id in ("decode-result", "decode-error"):
            match = re.search(rf'<section id="{element_id}"([^>]*)>', html)
            assert match, element_id
            assert "hidden" in match.group(1), f"{element_id} is visible on a fresh load"

    def test_no_success_text_outside_hidden_panels(self, client):
        html = client.get("/encode").data.decode()
        # "Your image is ready" may only appear inside the hidden result screen.
        panel = re.search(
            r'<section id="result-screen".*?</section>', html, re.DOTALL
        ).group(0)
        assert "Your image is ready" in panel
        outside = html.replace(panel, "")
        assert "Your image is ready" not in outside

    def test_no_fake_share_link_on_load(self, client):
        html = client.get("/encode").data.decode()
        link = re.search(r'<input class="link-box__input" id="result-share-link"[^>]*>', html)
        assert link and 'value=""' in link.group(0)

    def test_pages_render_without_server_errors(self, client):
        for url in ["/", "/encode", "/decode", "/how-it-works", "/security"]:
            response = client.get(url)
            assert response.status_code == 200, url
            assert len(response.data) > 1000, url


class TestTemplateContract:
    def test_encode_form_posts_to_real_api(self, client):
        html = client.get("/encode").data.decode()
        assert 'id="encode-form"' in html
        # The form must never submit natively to a dead endpoint.
        assert 'action="/api/encode"' not in html

    def test_decode_form_fields_match_api(self, client):
        html = client.get("/decode").data.decode()
        assert 'name="image"' in html
        assert 'name="password"' in html

    def test_encode_form_fields_match_api(self, client):
        html = client.get("/encode").data.decode()
        for field in ('name="message"', 'name="secret_file"', 'name="sample_img"',
                      'name="password"', 'name="image"'):
            assert field in html, field

    def test_javascript_references_existing_endpoints(self, client):
        script = client.get("/static/js/encode.js").data.decode()
        assert "/api/encode" in script
        assert "/api/capacity" in script

    def test_decode_script_references_existing_endpoint(self, client):
        script = client.get("/static/js/decode.js").data.decode()
        assert "/api/decode" in script

    def test_no_third_party_scripts(self, client):
        """Everything must load from this origin: no CDN, no external QR API."""
        for url in ["/", "/encode", "/decode", "/how-it-works", "/security"]:
            html = client.get(url).data.decode()
            for match in re.findall(r'<(?:script|img)[^>]+src="([^"]+)"', html):
                assert match.startswith("/static/") or match.startswith("/qr/") or match.startswith(
                    "/download/"
                ) or match.startswith("/favicon"), f"external asset in {url}: {match}"

    def test_assets_are_served(self, client):
        for path in [
            "/static/css/app.css",
            "/static/js/theme.js",
            "/static/js/common.js",
            "/static/js/encode.js",
            "/static/js/decode.js",
        ]:
            assert client.get(path).status_code == 200, path


class TestCapacityUiWiring:
    def test_meter_elements_exist(self, client):
        html = client.get("/encode").data.decode()
        for element_id in ("meter-fill", "meter-usage", "meter-capacity", "meter-overhead"):
            assert f'id="{element_id}"' in html

    def test_capacity_endpoint_matches_ui_expectations(self, client):
        response = client.post(
            "/api/capacity",
            data={
                "image_source": "upload",
                "image": (__import__("io").BytesIO(make_image(300, 300)), "c.png"),
                "secret_type": "file",
                "secret_name": "a.pdf",
                "secret_size": "500",
            },
            content_type="multipart/form-data",
        )
        capacity = response.get_json()["capacity"]
        for key in ("capacity_bytes", "overhead_bytes", "content_bytes", "width", "height"):
            assert key in capacity, key


class TestAccessibility:
    def test_skip_link_present(self, client):
        assert 'class="skip-link"' in client.get("/").data.decode()

    def test_labels_are_associated(self, client):
        html = client.get("/encode").data.decode()
        for input_id in ("encode-password", "message-input", "encode-password-confirm"):
            assert f'for="{input_id}"' in html, input_id

    def test_language_is_declared(self, client):
        assert '<html lang="en"' in client.get("/").data.decode()

    def test_buttons_have_type(self, client):
        html = client.get("/encode").data.decode()
        for match in re.findall(r"<button([^>]*)>", html):
            assert "type=" in match, f"button without type: {match}"

    def test_viewport_meta_present(self, client):
        for url in ["/", "/encode", "/decode"]:
            assert "width=device-width" in client.get(url).data.decode(), url

    def test_reduced_motion_is_respected(self, client):
        css = client.get("/static/css/app.css").data.decode()
        assert "prefers-reduced-motion" in css

    def test_focus_visible_styles_exist(self, client):
        css = client.get("/static/css/app.css").data.decode()
        assert ":focus-visible" in css


class TestResponsiveCss:
    def test_breakpoints_present(self, client):
        css = client.get("/static/css/app.css").data.decode()
        assert "@media (max-width: 820px)" in css
        assert "@media (max-width: 620px)" in css
        assert "@media (max-width: 980px)" in css

    def test_light_and_dark_themes_defined(self, client):
        css = client.get("/static/css/app.css").data.decode()
        assert '[data-theme="light"]' in css
        assert "--bg:" in css


class TestJavascriptContracts:
    """Regressions found by driving the real UI with a headless browser."""

    def test_password_strength_returns_a_callable(self, client):
        """bindPasswordStrength must return the update function.

        It previously returned the *result object*, so submit-time validation
        threw `updateStrength is not a function` and the form silently did
        nothing. That is exactly the "button does nothing" class of bug.
        """
        script = client.get("/static/js/common.js").data.decode()
        assert "return update;     // the caller can re-evaluate on demand" in script
        assert "update();          // paint the initial state" in script

    def test_encode_validation_mirrors_displayed_rules(self, client):
        script = client.get("/static/js/encode.js").data.decode()
        for rule in ("score.passed.length", "score.passed.upper",
                     "score.passed.lower", "score.passed.number"):
            assert rule in script, rule

    def test_every_referenced_element_id_exists(self, client):
        """A missing id means a listener silently never attaches."""
        import re

        page = client.get("/encode").data.decode()
        script = client.get("/static/js/encode.js").data.decode()
        for element_id in set(re.findall(r'\$\("#([a-z0-9-]+)"\)', script)):
            assert f'id="{element_id}"' in page, f"encode.js uses #{element_id} which is absent"

    def test_decode_script_ids_exist(self, client):
        import re

        page = client.get("/decode").data.decode()
        script = client.get("/static/js/decode.js").data.decode()
        for element_id in set(re.findall(r'\$\("#([a-z0-9-]+)"\)', script)):
            assert f'id="{element_id}"' in page, f"decode.js uses #{element_id} which is absent"

    def test_scripts_are_valid_javascript(self, client):
        """Cheap structural check: balanced braces and no obvious truncation."""
        for path in ("/static/js/common.js", "/static/js/encode.js",
                     "/static/js/decode.js", "/static/js/theme.js"):
            source = client.get(path).data.decode()
            assert source.count("{") == source.count("}"), path
            assert source.count("(") == source.count(")"), path
            assert source.rstrip().endswith(("})();", "}));", "};")), path
