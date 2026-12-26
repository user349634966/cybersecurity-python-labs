"""Tests for vulnerability data validation and analysis."""

import pytest

from labs.lab04.analysis import build_report, extract_record

CVE_ID = "CVE-2099-10001"


def make_record(score=9.8, privileges="NONE", status="Analyzed"):
    """Create a synthetic CVE record."""
    return {
        "id": CVE_ID,
        "descriptions": [{"lang": "en", "value": "Test vulnerability."}],
        "vulnStatus": status,
        "metrics": {
            "cvssMetricV31": [
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "baseScore": score,
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "privilegesRequired": privileges,
                    },
                }
            ]
        },
    }


def make_payload(record):
    return {"vulnerabilities": [{"cve": record}]}


def test_extract_record_success():
    record = make_record()
    extracted = extract_record(make_payload(record), CVE_ID)

    assert extracted["cve"] == record
    assert extracted["description"] == "Test vulnerability."
    assert extracted["vuln_status"] == "Analyzed"


def test_extract_record_not_found():
    assert extract_record({"vulnerabilities": []}, CVE_ID) is None


def test_extract_record_invalid_structure():
    with pytest.raises(ValueError):
        extract_record({}, CVE_ID)


def test_extract_record_wrong_id():
    record = make_record()
    record["id"] = "CVE-2020-1234"

    with pytest.raises(ValueError):
        extract_record(make_payload(record), CVE_ID)


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (6.9, "other"),
        (7.0, "review"),
        (7.1, "review"),
    ],
)
def test_variant_three_score_boundary(score, expected):
    record = extract_record(
        make_payload(make_record(score=score)),
        CVE_ID,
    )
    report = build_report(record, CVE_ID, 3)

    assert report["decision"] == expected
    assert report["rule"]["threshold"] == 7.0


def test_variant_three_requires_privileges_none():
    record = extract_record(
        make_payload(make_record(score=9.8, privileges="LOW")),
        CVE_ID,
    )
    report = build_report(record, CVE_ID, 3)

    assert report["decision"] == "other"


def test_missing_cvss_data():
    cve = make_record()
    cve.pop("metrics")
    record = extract_record(make_payload(cve), CVE_ID)

    report = build_report(record, CVE_ID, 3)

    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


def test_missing_privileges_data():
    cve = make_record()
    del cve["metrics"]["cvssMetricV31"][0]["cvssData"]["privilegesRequired"]
    record = extract_record(make_payload(cve), CVE_ID)

    report = build_report(record, CVE_ID, 3)

    assert report["decision"] == "insufficient_data"


def test_invalid_privileges_value():
    cve = make_record(privileges="INVALID")
    record = extract_record(make_payload(cve), CVE_ID)

    with pytest.raises(ValueError):
        build_report(record, CVE_ID, 3)


def test_invalid_cvss_score():
    cve = make_record(score=10.5)
    record = extract_record(make_payload(cve), CVE_ID)

    with pytest.raises(ValueError):
        build_report(record, CVE_ID, 3)


def test_not_found_report():
    report = build_report(None, CVE_ID, 3)

    assert report["decision"] == "not_found"
    assert report["score"] is None
    assert report["description"] is None


def test_invalid_variant():
    record = extract_record(make_payload(make_record()), CVE_ID)

    with pytest.raises(ValueError):
        build_report(record, CVE_ID, 16)


def test_rejected_record():
    cve = make_record(status="Rejected")
    record = extract_record(make_payload(cve), CVE_ID)

    report = build_report(record, CVE_ID, 3)

    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["score"] is None


def test_missing_status():
    cve = make_record()
    del cve["vulnStatus"]
    record = extract_record(make_payload(cve), CVE_ID)

    report = build_report(record, CVE_ID, 3)

    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


def test_primary_metric_is_selected():
    cve = make_record()
    metrics = cve["metrics"]["cvssMetricV31"]
    secondary = {
        "source": "secondary@example.com",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "baseScore": 5.0,
            "vectorString": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L",
            "privilegesRequired": "LOW",
        },
    }
    cve["metrics"]["cvssMetricV31"] = [secondary, metrics[0]]

    record = extract_record(make_payload(cve), CVE_ID)
    report = build_report(record, CVE_ID, 3)

    assert report["score"] == 9.8
    assert report["observed"] == "NONE"
    assert report["decision"] == "review"


def test_first_metric_used_without_primary():
    cve = make_record()
    metric = cve["metrics"]["cvssMetricV31"][0]
    metric["type"] = "Secondary"
    metric["cvssData"]["baseScore"] = 6.0

    record = extract_record(make_payload(cve), CVE_ID)
    report = build_report(record, CVE_ID, 3)

    assert report["score"] == 6.0
    assert report["decision"] == "other"


def test_invalid_null_cvss_metrics():
    cve = make_record()
    cve["metrics"] = None

    record = extract_record(make_payload(cve), CVE_ID)

    with pytest.raises(TypeError):
        build_report(record, CVE_ID, 3)
