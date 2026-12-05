"""HTTP security helpers: response headers and scan rate limiting.

Kept dependency-free (apart from Flask itself) so the behaviour is easy to
audit and test:

* :func:`apply_security_headers` adds conservative headers that do not break
  the bundled CSS/JS or the Google Fonts stylesheet used by ``base.html``.
  An inline ``<script>`` block exists on the analysis-result page and inline
  ``style`` attributes are used in templates, so ``unsafe-inline`` is allowed
  for script/style only -- ``default-src 'self'`` still blocks foreign
  origins. HSTS is emitted only for requests that actually arrived over
  HTTPS, so plain-HTTP local demos are unaffected.
* :func:`apply_rate_limit` is a small in-process fixed-window limiter for
  ``POST /scan`` and ``POST /api/scan``. It lives in ``app.extensions`` so a
  fresh application instance (each test, each process start) starts with an
  empty budget. It is intentionally *not* distributed: this is a
  single-process local application, and that limitation is documented in
  the README.
"""

from __future__ import annotations

import threading
import time

from flask import Flask, jsonify, request

_RATE_LIMITED_PATHS = {"/scan", "/api/scan"}

_CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def apply_security_headers(app: Flask) -> None:
    @app.after_request
    def _set_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Referrer-Policy", "strict-origin-when-cross-origin"
        )
        response.headers.setdefault(
            "Content-Security-Policy", _CONTENT_SECURITY_POLICY
        )
        # Only advertise HSTS when this request really used HTTPS.
        if request.is_secure:
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
        return response


def _rate_limited_response():
    message = {
        "error_code": "rate_limited",
        "error_message": (
            "Terlalu banyak permintaan pemindaian. Tunggu sebentar lalu coba lagi."
        ),
    }
    if request.path.startswith("/api/"):
        response = jsonify(message)
    else:
        from flask import Response

        response = Response(
            "Terlalu banyak permintaan pemindaian. "
            "Tunggu sebentar lalu coba lagi.",
            status=429,
            mimetype="text/plain; charset=utf-8",
        )
        return response
    response.status_code = 429
    return response


class _RateLimiter:
    """Fixed-window per-IP limiter backed by plain process memory."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, list[float]] = {}

    def allow(self, key: str, limit: int, window_seconds: int, now: float) -> bool:
        cutoff = now - window_seconds
        with self._lock:
            hits = [t for t in self._hits.get(key, []) if t > cutoff]
            if len(hits) >= limit:
                self._hits[key] = hits
                return False
            hits.append(now)
            self._hits[key] = hits
            return True


def apply_rate_limit(app: Flask) -> None:
    limiter = _RateLimiter()
    app.extensions["scamcheck_rate_limiter"] = limiter

    @app.before_request
    def _check_rate_limit():
        if request.method != "POST" or request.path not in _RATE_LIMITED_PATHS:
            return None
        if not app.config.get("RATE_LIMIT_ENABLED", True):
            return None
        try:
            limit = int(app.config.get("RATE_LIMIT_MAX_REQUESTS", 30))
            window = int(app.config.get("RATE_LIMIT_WINDOW_SECONDS", 60))
        except (TypeError, ValueError):
            limit, window = 30, 60
        if limit <= 0 or window <= 0:
            return None
        key = f"{request.path}:{request.remote_addr or 'unknown'}"
        if limiter.allow(key, limit, window, time.monotonic()):
            return None
        return _rate_limited_response()


def apply_request_too_large_handler(app: Flask) -> None:
    @app.errorhandler(413)
    def _too_large(_error):
        if request.path.startswith("/api/"):
            response = jsonify(
                {
                    "error_code": "request_too_large",
                    "error_message": "Ukuran permintaan melebihi batas yang diizinkan.",
                }
            )
            response.status_code = 413
            return response
        from flask import Response

        return Response(
            "Ukuran permintaan melebihi batas yang diizinkan.",
            status=413,
            mimetype="text/plain; charset=utf-8",
        )
