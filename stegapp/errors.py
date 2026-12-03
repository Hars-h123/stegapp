"""Uniform error handling: JSON for the API, friendly pages elsewhere."""

from __future__ import annotations

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

from .crypto import CryptoError
from .steg import StegError
from .validation import ValidationError


def wants_json() -> bool:
    if request.path.startswith("/api/"):
        return True
    best = request.accept_mimetypes.best_match(["application/json", "text/html"])
    return best == "application/json" and request.accept_mimetypes[best] > 0


def error_response(message: str, status: int, code: str = "error"):
    if wants_json():
        response = jsonify({"ok": False, "error": message, "code": code})
        response.status_code = status
        return response
    return render_template("error.html", message=message, status=status, code=code), status


def register_error_handlers(app: Flask) -> None:
    @app.errorhandler(ValidationError)
    def _validation(exc: ValidationError):
        return error_response(str(exc), 400, "invalid_upload")

    @app.errorhandler(StegError)
    def _steg(exc: StegError):
        return error_response(str(exc), 400, "steg_error")

    @app.errorhandler(CryptoError)
    def _crypto(exc: CryptoError):
        return error_response(str(exc), 400, "crypto_error")

    @app.errorhandler(413)
    def _too_large(_exc):
        limit = round(app.config["MAX_CONTENT_LENGTH"] / 1048576, 0)
        return error_response(
            f"That upload is too large. The limit is {limit:.0f} MB per request.",
            413,
            "request_too_large",
        )

    @app.errorhandler(404)
    def _not_found(_exc):
        return error_response("We could not find that page.", 404, "not_found")

    @app.errorhandler(405)
    def _method(_exc):
        return error_response("That method is not allowed here.", 405, "method_not_allowed")

    @app.errorhandler(HTTPException)
    def _http(exc: HTTPException):
        if exc.code == 403:
            return error_response(
                exc.description or "That request was refused.", 403, "forbidden"
            )
        return error_response(
            exc.description or exc.name, exc.code or 500, "http_error"
        )

    @app.errorhandler(Exception)
    def _unhandled(exc: Exception):  # pragma: no cover - safety net
        app.logger.exception("Unhandled error on %s", request.path)
        return error_response(
            "Something went wrong on our side. Please try again.", 500, "internal_error"
        )
