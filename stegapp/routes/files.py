"""Downloads, share landing pages and QR codes."""

from __future__ import annotations

import html
import io

from flask import Blueprint, Response, current_app, render_template, request, send_file

from ..storage import ArtifactNotFound

files_bp = Blueprint("files", __name__)


@files_bp.get("/download/<token>")
def download(token: str):
    store = current_app.extensions["artifact_store"]
    try:
        artifact = store.get(token)
        blob = store.read_bytes(token)
    except ArtifactNotFound:
        return render_template("expired.html"), 404

    # Images are previewed inline so the browser can display them; files are
    # always forced to download so nothing executes in the page's origin.
    inline = request.args.get("inline") == "1" and artifact.kind == "steg"
    as_attachment = not inline

    response = send_file(
        io.BytesIO(blob),
        mimetype=(
    "application/zip"
    if (artifact.mime or "").lower() in (
        "application/x-zip-compressed",
        "application/zip",
    )
    else artifact.mime or "application/octet-stream"
),
        as_attachment=as_attachment,
        download_name=artifact.filename,
        max_age=0,
    )
    response.headers["Content-Length"] = str(len(blob))
    response.headers["Cache-Control"] = "no-store, max-age=0"
    response.headers["X-Content-Digest"] = str(len(blob))
    if as_attachment:
        response.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    return response


@files_bp.get("/s/<token>")
def share(token: str):
    store = current_app.extensions["artifact_store"]
    try:
        artifact = store.get(token)
    except ArtifactNotFound:
        return render_template("expired.html"), 404

    return render_template(
        "share.html",
        token=token,
        artifact=artifact,
        expires_in=max(0, int(artifact.expires_at - __import__("time").time())),
    )


@files_bp.get("/qr/<token>.svg")
def qr(token: str):
    """Server-rendered QR code for a share link (no third-party requests)."""
    store = current_app.extensions["artifact_store"]
    try:
        store.get(token)
    except ArtifactNotFound:
        return Response("Not found", status=404, mimetype="text/plain")

    base = current_app.config.get("PUBLIC_BASE_URL") or request.host_url.rstrip("/")
    target = f"{base}/s/{token}"

    svg_bytes = _render_qr_svg(target)
    if svg_bytes is None:  # pragma: no cover - both libraries are declared deps
        return Response("QR generation unavailable", status=503, mimetype="text/plain")

    response = Response(svg_bytes, mimetype="image/svg+xml")
    response.headers["Cache-Control"] = "no-store, max-age=0"
    return response


def _render_qr_svg(target: str):
    """Render a QR code as SVG using segno, falling back to qrcode.

    Both render locally: no third-party QR service ever sees the share link.
    """
    try:  # preferred: segno is pure-Python and emits compact SVG
        import segno

        return segno.make(target, error="m").svg_inline(scale=5, border=2).encode()
    except Exception:  # noqa: BLE001 - fall through to the alternative renderer
        pass

    try:
        import qrcode
        import qrcode.image.svg as svg

        img = qrcode.make(target, image_factory=svg.SvgPathImage, box_size=10, border=2)
        buf = io.BytesIO()
        img.save(buf)
        return buf.getvalue()
    except Exception:  # noqa: BLE001
        return None


@files_bp.get("/robots.txt")
def robots():
    body = "User-agent: *\nDisallow: /download/\nDisallow: /s/\nDisallow: /api/\n"
    return Response(body, mimetype="text/plain")


@files_bp.get("/favicon.ico")
def favicon():
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
        '<rect width="64" height="64" rx="14" fill="#0b1220"/>'
        '<path d="M32 12l16 6v12c0 11-7 18-16 22-9-4-16-11-16-22V18z" fill="none" '
        'stroke="#22d3ee" stroke-width="3.5"/>'
        '<circle cx="32" cy="30" r="4" fill="#22d3ee"/>'
        '<path d="M32 34v8" stroke="#22d3ee" stroke-width="3.5" stroke-linecap="round"/>'
        "</svg>"
    )
    return Response(svg, mimetype="image/svg+xml")


# Unused import guard: html is handy for tests that inspect escaping.
__all__ = ["files_bp", "download", "share", "qr", "html"]
