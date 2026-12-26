"""Command-line interface for Lab 04."""

import argparse
import json
import re
import sys
from pathlib import Path

from shared.student import VARIANT_NUMBER

from .analysis import build_report, extract_record
from .api_client import NVDAPIError, fetch_cve


def valid_cve(value: str) -> str:
    """Validate CVE identifier format."""
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", value):
        raise argparse.ArgumentTypeError("Invalid CVE ID format.")
    return value


def main(argv: list[str] | None = None) -> int:
    """Run the Lab 04 command-line application."""
    parser = argparse.ArgumentParser(
        description="Analyze one CVE record using the NVD API."
    )
    parser.add_argument(
        "--cve",
        required=True,
        type=valid_cve,
        help="CVE identifier, for example CVE-2021-44228",
    )
    parser.add_argument(
        "--input",
        type=Path,
        help="Read a local JSON file instead of requesting the NVD API.",
    )

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code)

    try:
        if args.input:
            with args.input.open(encoding="utf-8") as file:
                payload = json.load(file)
        else:
            payload = fetch_cve(args.cve)

        record = extract_record(payload, args.cve)
        report = build_report(record, args.cve, VARIANT_NUMBER)

        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    except (OSError, json.JSONDecodeError, NVDAPIError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
