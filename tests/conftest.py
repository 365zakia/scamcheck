"""Shared pytest fixtures for ScamCheck tests."""

from __future__ import annotations

import re
import socket

import pytest
from flask.testing import FlaskClient

from app import create_app


_CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


class CsrfTestClient(FlaskClient):
    """Test client that behaves like the browser scanner form.

    CSRF protection stays **enabled** in tests. For form posts to ``/scan``
    this client first visits ``/scanner`` (as a browser would), extracts the
    rendered ``csrf_token`` and submits it. Tests that specifically verify
    CSRF rejection instantiate a plain :class:`FlaskClient` instead.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._cached_csrf_token: str | None = None

    def _fetch_csrf_token(self) -> str | None:
        if self._cached_csrf_token:
            return self._cached_csrf_token
        response = self.get("/scanner")
        match = _CSRF_RE.search(response.get_data(as_text=True))
        if match:
            self._cached_csrf_token = match.group(1)
        return self._cached_csrf_token

    def post(self, path, *args, **kwargs):  # noqa: D102 - thin wrapper
        path_str = str(path).split("?", 1)[0]
        data = kwargs.get("data")
        if (
            path_str.rstrip("/") == "/scan"
            and isinstance(data, dict)
            and "csrf_token" not in data
            and "json" not in kwargs
        ):
            token = self._fetch_csrf_token()
            if token:
                data = {**data, "csrf_token": token}
                kwargs["data"] = data
        return super().post(path, *args, **kwargs)


def fetch_csrf_token(client) -> str:
    """Return a CSRF token obtained from the scanner page (browser flow)."""

    response = client.get("/scanner")
    match = _CSRF_RE.search(response.get_data(as_text=True))
    assert match, "scanner page did not render a csrf_token"
    return match.group(1)


@pytest.fixture()
def app():
    application = create_app("config.TestingConfig")
    application.config.update(TESTING=True, SECRET_KEY="test-secret")
    application.test_client_class = CsrfTestClient
    return application


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def raw_client(app):
    """A plain Flask test client with no automatic CSRF token injection."""

    return FlaskClient(app)


@pytest.fixture(autouse=True)
def block_network(monkeypatch):
    """Fail the test if any code attempts a network connection."""

    def blocked(*args, **kwargs):
        raise AssertionError("Network access is not allowed during tests")

    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
