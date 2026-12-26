"""Shared fixtures for Lab 04 tests."""

import pytest


@pytest.fixture(autouse=True)
def block_network(monkeypatch):
    """Prevent tests from making real network requests."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)

    def blocked_request(*args, **kwargs):
        raise AssertionError("Real network access is forbidden in tests.")

    monkeypatch.setattr(
        "requests.sessions.Session.request",
        blocked_request,
    )
