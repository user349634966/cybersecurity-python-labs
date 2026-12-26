"""Client for the NVD CVE API."""

import os

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TIMEOUT = (3.05, 10)


class NVDAPIError(Exception):
    """Raised when the NVD API request fails."""


def fetch_cve(cve_id: str) -> dict:
    """Fetch one CVE record from the NVD API."""
    headers = {}

    api_key = os.getenv("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key

    try:
        response = requests.get(
            NVD_API_URL,
            params={"cveId": cve_id},
            headers=headers,
            timeout=TIMEOUT,
            allow_redirects=False,
        )
        response.raise_for_status()
        return response.json()

    except requests.exceptions.RequestException as exc:
        raise NVDAPIError(f"NVD API request failed: {exc}") from exc

    except ValueError as exc:
        raise NVDAPIError("NVD API returned invalid JSON.") from exc
