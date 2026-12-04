"""Shared pytest fixtures for ScamCheck tests."""

import socket

import pytest

from app import create_app


@pytest.fixture()
def app():
    application = create_app("config.TestingConfig")
    application.config.update(TESTING=True, SECRET_KEY="test-secret")
    return application


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture(autouse=True)
def block_network(monkeypatch):
    """Fail the test if any code attempts a network connection."""

    def blocked(*args, **kwargs):
        raise AssertionError("Network access is not allowed during tests")

    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
