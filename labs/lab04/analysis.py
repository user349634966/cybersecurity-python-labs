"""Validation and analysis of NVD vulnerability data."""

import math

VARIANT_RULES = {
    1: (
        7.0,
        "attackVector",
        "NETWORK",
        {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    ),
    2: (8.0, "attackComplexity", "LOW", {"LOW", "HIGH"}),
    3: (7.0, "privilegesRequired", "NONE", {"NONE", "LOW", "HIGH"}),
    4: (8.0, "userInteraction", "NONE", {"NONE", "REQUIRED"}),
    5: (7.0, "confidentialityImpact", "HIGH", {"NONE", "LOW", "HIGH"}),
    6: (7.0, "integrityImpact", "HIGH", {"NONE", "LOW", "HIGH"}),
    7: (7.0, "availabilityImpact", "HIGH", {"NONE", "LOW", "HIGH"}),
    8: (9.0, "scope", "CHANGED", {"UNCHANGED", "CHANGED"}),
    9: (
        5.0,
        "attackVector",
        "LOCAL",
        {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    ),
    10: (6.0, "privilegesRequired", "LOW", {"NONE", "LOW", "HIGH"}),
    11: (6.0, "userInteraction", "REQUIRED", {"NONE", "REQUIRED"}),
    12: (6.0, "confidentialityImpact", "LOW", {"NONE", "LOW", "HIGH"}),
    13: (6.0, "integrityImpact", "LOW", {"NONE", "LOW", "HIGH"}),
    14: (6.0, "availabilityImpact", "LOW", {"NONE", "LOW", "HIGH"}),
    15: (8.0, "attackComplexity", "HIGH", {"LOW", "HIGH"}),
}


def extract_record(payload: dict, cve_id: str) -> dict | None:
    """Validate an NVD response and return a normalized CVE record."""
    if not isinstance(payload, dict):
        raise TypeError("Response must be a JSON object.")

    if "vulnerabilities" not in payload:
        raise ValueError("Missing field 'vulnerabilities'.")

    vulnerabilities = payload["vulnerabilities"]
    if not isinstance(vulnerabilities, list):
        raise TypeError("Field 'vulnerabilities' must be a list.")

    if len(vulnerabilities) > 1:
        raise ValueError("Expected zero or one vulnerability.")

    if not vulnerabilities:
        return None

    item = vulnerabilities[0]
    if not isinstance(item, dict):
        raise TypeError("Vulnerability entry must be an object.")

    cve = item.get("cve")
    if not isinstance(cve, dict):
        raise TypeError("Field 'cve' must be an object.")

    if cve.get("id") != cve_id:
        raise ValueError("Returned CVE ID does not match the requested ID.")

    status = cve.get("vulnStatus")
    if status is not None and not isinstance(status, str):
        raise TypeError("Field 'vulnStatus' must be a string.")

    if status is not None and not status.strip():
        raise ValueError("Invalid vulnStatus value.")

    descriptions = cve.get("descriptions", [])
    if not isinstance(descriptions, list):
        raise TypeError("Field 'descriptions' must be a list.")

    description = None

    for entry in descriptions:
        if not isinstance(entry, dict):
            raise TypeError("Description entry must be an object.")

        if not isinstance(entry.get("lang"), str):
            raise TypeError("Description language must be a string.")

        if not isinstance(entry.get("value"), str):
            raise TypeError("Description value must be a string.")

        if entry["lang"] == "en" and entry["value"].strip() and description is None:
            description = entry["value"]

    return {
        "cve_id": cve_id,
        "description": description,
        "vuln_status": status,
        "cve": cve,
    }


def _optional_string(data: dict, field: str) -> str | None:
    """Validate an optional non-empty string field."""
    value = data.get(field)

    if value is None and field not in data:
        return None

    if not isinstance(value, str):
        raise TypeError(f"Field '{field}' must be a string.")

    if not value.strip():
        raise ValueError(f"Field '{field}' must not be empty.")

    return value


def _get_cvss(cve: dict, rule_field: str) -> dict | None:
    """Select and validate the CVSS v3.1 metric."""
    if "metrics" not in cve:
        return None

    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise TypeError("Field 'metrics' must be an object.")

    if "cvssMetricV31" not in metrics:
        return None

    entries = metrics["cvssMetricV31"]
    if not isinstance(entries, list):
        raise TypeError("Field 'cvssMetricV31' must be a list.")

    if not entries:
        return None

    if any(not isinstance(entry, dict) for entry in entries):
        raise TypeError("Every CVSS metric entry must be an object.")

    primary = next(
        (entry for entry in entries if entry.get("type") == "Primary"),
        entries[0],
    )

    data = primary.get("cvssData")
    if not isinstance(data, dict):
        raise TypeError("CVSS metric must contain a cvssData object.")

    score = data.get("baseScore")

    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise TypeError("CVSS baseScore must be numeric.")

    if not math.isfinite(score) or not 0 <= score <= 10:
        raise ValueError("CVSS baseScore must be between 0 and 10.")

    version = _optional_string(data, "version")
    if version is not None and version != "3.1":
        raise ValueError("Only CVSS version 3.1 is supported.")

    vector = _optional_string(data, "vectorString")
    source = _optional_string(primary, "source")

    if rule_field not in data:
        observed = None
    else:
        observed = data[rule_field]

        if not isinstance(observed, str):
            raise TypeError(f"Field '{rule_field}' must be a string.")

        allowed_values = VARIANT_RULES[
            next(
                variant
                for variant, rule in VARIANT_RULES.items()
                if rule[1] == rule_field
            )
        ][3]

        if observed not in allowed_values:
            raise ValueError(f"Invalid value for '{rule_field}'.")

    return {
        "score": float(score),
        "version": version,
        "vector": vector,
        "source": source,
        "observed": observed,
    }


def build_report(record: dict | None, cve_id: str, variant: int) -> dict:
    """Apply the selected variant rule and build a JSON-ready report."""
    if isinstance(variant, bool) or not isinstance(variant, int):
        raise TypeError("Variant must be an integer.")

    if variant not in VARIANT_RULES:
        raise ValueError("Variant must be between 1 and 15.")

    threshold, field, expected, _ = VARIANT_RULES[variant]

    rule = {
        "threshold": threshold,
        "field": field,
        "expected": expected,
    }

    if record is None:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": None,
            "vuln_status": None,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule,
            "observed": None,
            "decision": "not_found",
        }

    if not isinstance(record, dict):
        raise TypeError("CVE record must be an object.")

    if not isinstance(record.get("cve"), dict):
        raise TypeError("CVE record must contain a CVE object.")

    status = record["vuln_status"]
    description = record["description"]

    report = {
        "cve_id": cve_id,
        "variant": variant,
        "description": description,
        "vuln_status": status,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule,
        "observed": None,
        "decision": None,
    }

    if status == "Rejected":
        report["decision"] = "rejected"
        return report

    if status is None:
        report["decision"] = "insufficient_data"
        return report

    cvss = _get_cvss(record["cve"], field)

    if cvss is None or cvss["observed"] is None:
        report["decision"] = "insufficient_data"
        return report

    report.update(
        {
            "cvss_version": cvss["version"],
            "score": cvss["score"],
            "score_source": cvss["source"],
            "vector": cvss["vector"],
            "observed": cvss["observed"],
            "decision": (
                "review"
                if cvss["score"] >= threshold and cvss["observed"] == expected
                else "other"
            ),
        }
    )

    return report
