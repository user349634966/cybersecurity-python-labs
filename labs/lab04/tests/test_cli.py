"""Tests for the Lab 04 command-line interface."""

import json

from labs.lab04.main import main

CVE_ID = "CVE-2099-10001"


def make_sample():
    """Create a synthetic NVD response."""
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": CVE_ID,
                    "descriptions": [{"lang": "en", "value": "Test vulnerability."}],
                    "vulnStatus": "Analyzed",
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "cvssData": {
                                    "version": "3.1",
                                    "baseScore": 9.8,
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    "privilegesRequired": "NONE",
                                },
                            }
                        ]
                    },
                }
            }
        ]
    }


def test_cli_local_input_success(tmp_path, capsys):
    input_file = tmp_path / "sample.json"
    input_file.write_text(
        json.dumps(make_sample()),
        encoding="utf-8",
    )

    result = main(["--cve", CVE_ID, "--input", str(input_file)])

    captured = capsys.readouterr()
    report = json.loads(captured.out)

    assert result == 0
    assert report["decision"] == "review"
    assert report["variant"] == 3
    assert report["score"] == 9.8
    assert report["observed"] == "NONE"
    assert captured.err == ""


def test_cli_missing_file(tmp_path, capsys):
    missing_file = tmp_path / "missing.json"

    result = main(["--cve", CVE_ID, "--input", str(missing_file)])

    captured = capsys.readouterr()

    assert result == 1
    assert captured.out == ""
    assert "Error:" in captured.err


def test_cli_invalid_json(tmp_path, capsys):
    input_file = tmp_path / "invalid.json"
    input_file.write_text("{invalid json", encoding="utf-8")

    result = main(["--cve", CVE_ID, "--input", str(input_file)])

    captured = capsys.readouterr()

    assert result == 1
    assert captured.out == ""
    assert "Error:" in captured.err


def test_cli_invalid_cve(capsys):
    result = main(["--cve", "INVALID-ID"])

    captured = capsys.readouterr()

    assert result == 2
    assert captured.out == ""


def test_cli_missing_cve(capsys):
    result = main([])

    captured = capsys.readouterr()

    assert result == 2
    assert captured.out == ""
