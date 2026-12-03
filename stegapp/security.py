"""Cross-cutting HTTP security: headers, same-origin enforcement, rate limits."""

from __future__ import annotations

import json
import threading
import time
from collections import deque
from functools import wraps

from flask import Response, abort, current_app, request


# ---------------------------------------------------------------------------
# Security headers
# ---------------------------------------------------------------------------

_CSP = (
    "default-src 'self'; "
    "img-src 'self' data: blob:; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "media-src 'self' blob:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def init_security(app) -> None:
    app.after_request(_add_security_headers)
    app.before_request(_origin_guard)

    if app.config.get("RATE_LIMIT_ENABLED", True):
        app.extensions["rate_limiter"] = RateLimiter()


def _add_security_headers(response: Response) -> Response:
    headers = response.headers
    headers.setdefault("Content-Security-Policy", _CSP)
    headers.setdefault("X-Content-Type-Options", "nosniff")
    headers.setdefault("X-Frame-Options", "DENY")
    headers.setdefault("Referrer-Policy", "no-referrer")
    headers.setdefault(
        "Permissions-Policy",
        "camera=(), geolocation=(), microphone=(), payment=(), usb=()",
    )
    headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")

    # Recovered files and generated images must never be cached by a proxy.
    if request.path.startswith(("/download/", "/s/", "/api/", "/qr/")):
        headers.setdefault("Cache-Control", "no-store, max-age=0")
        headers.setdefault("X-Robots-Tag", "noindex, nofollow")
    else:
        headers.setdefault("Cache-Control", "no-cache")

    if request.is_secure:
        headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


def _origin_guard():
    """Reject state-changing requests that are not same-origin (CSRF defence)."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None

    host = request.headers.get("Host", "")
    origin = request.headers.get("Origin")
    if origin:
        if origin not in (f"https://{host}", f"http://{host}"):
            abort(403, description="Cross-origin request refused.")
        return None

    referer = request.headers.get("Referer")
    if referer:
        if not (referer.startswith(f"https://{host}/") or referer.startswith(f"http://{host}/")
                or referer in (f"https://{host}", f"http://{host}")):
            abort(403, description="Cross-origin request refused.")
        return None

    # No Origin and no Referer: typical of curl/scripts.  Allowed, because the
    # endpoints are stateless and authenticated by the payload password rather
    # than by an ambient session cookie.
    return None


# ---------------------------------------------------------------------------
# Rate limiting (in-process token bucket per client IP)
# ---------------------------------------------------------------------------


class RateLimiter:
    """Simple sliding-window limiter.  Honours ``X-Forwarded-For`` behind a proxy."""

    def __init__(self) -> None:
        self._hits: dict = {}
        self._lock = threading.Lock()

    @staticmethod
    def client_ip() -> str:
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return request.remote_addr or "unknown"

    def allow(self, bucket: str, limit: int, window: float) -> bool:
        now = time.monotonic()
        key = (bucket, self.client_ip())
        with self._lock:
            timestamps = self._hits.setdefault(key, deque())
            while timestamps and now - timestamps[0] > window:
                timestamps.popleft()
            if len(timestamps) >= limit:
                return False
            timestamps.append(now)
            # Opportunistic cleanup so the dict cannot grow forever.
            if len(self._hits) > 5000:
                for stale in [k for k, v in self._hits.items() if not v][:1000]:
                    self._hits.pop(stale, None)
            return True


def parse_limit(spec: str) -> tuple:
    """Parse ``"12 per minute"`` into ``(12, 60.0)``."""
    parts = str(spec).split()
    try:
        count = int(parts[0])
    except (IndexError, ValueError):
        count = 60
    unit = parts[-1].lower() if parts else "minute"
    window = {"second": 1.0, "minute": 60.0, "hour": 3600.0, "day": 86400.0}.get(unit, 60.0)
    return count, window


def limiter_enabled(app=None) -> bool:
    app = app or current_app
    return bool(app.config.get("RATE_LIMIT_ENABLED", True))


def rate_limit(spec_key: str):
    """Decorator enforcing the limit named by ``spec_key`` in the app config."""

    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            app = current_app
            if app.config.get("RATE_LIMIT_ENABLED", True):
                limiter = app.extensions.get("rate_limiter")
                if limiter is not None:
                    limit, window = parse_limit(app.config.get(spec_key, "60 per minute"))
                    if not limiter.allow(spec_key, limit, window):
                        retry = max(1, int(window))
                        payload = json.dumps(
                            {
                                "ok": False,
                                "error": "Too many requests. Please wait a moment and try again.",
                                "code": "rate_limited",
                            }
                        )
                        response = current_app.response_class(
                            payload, status=429, mimetype="application/json"
                        )
                        response.headers["Retry-After"] = str(retry)
                        return response
            return view(*args, **kwargs)

        return wrapper

    return decorator
