"""Tests for the NVD API client."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client


def test_fetch_cve_success(monkeypatch):
    response = Mock()
    response.json.return_value = {"vulnerabilities": []}
    response.raise_for_status.return_value = None

    def fake_get(url, **kwargs):
        assert url == api_client.NVD_API_URL
        assert kwargs["params"] == {"cveId": "CVE-2021-44228"}
        assert kwargs["timeout"] == (3.05, 10)
        assert kwargs["allow_redirects"] is False
        return response

    monkeypatch.setattr(api_client.requests, "get", fake_get)

    result = api_client.fetch_cve("CVE-2021-44228")

    assert result == {"vulnerabilities": []}


def test_fetch_cve_with_api_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "fake-test-key")

    response = Mock()
    response.json.return_value = {"vulnerabilities": []}
    response.raise_for_status.return_value = None

    def fake_get(url, **kwargs):
        assert kwargs["headers"] == {"apiKey": "fake-test-key"}
        return response

    monkeypatch.setattr(api_client.requests, "get", fake_get)

    api_client.fetch_cve("CVE-2021-44228")


def test_fetch_cve_without_api_key(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)

    response = Mock()
    response.json.return_value = {"vulnerabilities": []}
    response.raise_for_status.return_value = None

    def fake_get(url, **kwargs):
        assert kwargs["headers"] == {}
        return response

    monkeypatch.setattr(api_client.requests, "get", fake_get)

    api_client.fetch_cve("CVE-2021-44228")


def test_fetch_cve_http_error(monkeypatch):
    def fake_get(url, **kwargs):
        response = Mock()
        response.status_code = 404
        raise requests.exceptions.HTTPError("404 Not Found")

    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(api_client.NVDAPIError):
        api_client.fetch_cve("CVE-2021-44228")


def test_fetch_cve_timeout(monkeypatch):
    def fake_get(url, **kwargs):
        raise requests.exceptions.Timeout("Request timed out")

    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(api_client.NVDAPIError):
        api_client.fetch_cve("CVE-2021-44228")


def test_fetch_cve_invalid_json(monkeypatch):
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.side_effect = ValueError("Invalid JSON")

    monkeypatch.setattr(
        api_client.requests,
        "get",
        lambda url, **kwargs: response,
    )

    with pytest.raises(api_client.NVDAPIError):
        api_client.fetch_cve("CVE-2021-44228")
