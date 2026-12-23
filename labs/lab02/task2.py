import csv
import json
import re
from collections import defaultdict
from ipaddress import ip_address, ip_network
from pathlib import Path


def normalize_rule(rule: dict) -> dict:
    """Нормалізує назви полів правила."""
    aliases = {
        "id": ("id", "rule_id"),
        "source": ("source", "source_ip", "source_ip/subnet"),
        "destination": ("destination", "destination_ip", "dest_ip"),
        "port": ("port", "destination_port"),
        "action": ("action",),
    }

    normalized = {}
    lowered = {str(k).strip().lower(): v for k, v in rule.items()}

    for target, names in aliases.items():
        for name in names:
            if name in lowered:
                normalized[target] = str(lowered[name]).strip()
                break

    return normalized


def load_rules(file_path: Path) -> list[dict]:
    """Зчитує правила з JSON або CSV."""
    if not file_path.exists():
        raise FileNotFoundError(f"Файл не знайдено: {file_path}")

    suffix = file_path.suffix.lower()

    if suffix == ".json":
        with file_path.open("r", encoding="utf-8") as file:
            data = json.load(file)

        if isinstance(data, dict):
            data = data.get("rules", [])

        if not isinstance(data, list):
            raise ValueError("JSON повинен містити список правил.")

        return [normalize_rule(item) for item in data if isinstance(item, dict)]

    if suffix == ".csv":
        with file_path.open("r", encoding="utf-8-sig", newline="") as file:
            reader = csv.DictReader(file)
            return [normalize_rule(row) for row in reader]

    raise ValueError("Підтримуються тільки файли JSON та CSV.")


def valid_ip_or_subnet(value: str) -> bool:
    """Перевіряє IP-адресу або підмережу."""
    if not isinstance(value, str):
        return False

    value = value.strip()

    if value.lower() in {"any", "*"}:
        return True

    # Перевірка синтаксису регулярним виразом.
    pattern = r"^[0-9a-fA-F:.]+(?:/\d{1,3})?$"
    if not re.fullmatch(pattern, value):
        return False

    try:
        if "/" in value:
            ip_network(value, strict=False)
        else:
            ip_address(value)
        return True
    except ValueError:
        return False


def validate_rule(rule: dict) -> tuple[bool, list[str]]:
    """Перевіряє окреме правило."""
    errors = []

    required = ("id", "source", "destination", "port", "action")
    for field in required:
        if not rule.get(field):
            errors.append(f"Відсутнє поле: {field}")

    if errors:
        return False, errors

    if not valid_ip_or_subnet(rule["source"]):
        errors.append("Некоректна Source IP/Subnet.")

    if not valid_ip_or_subnet(rule["destination"]):
        errors.append("Некоректна Destination IP.")

    port = rule["port"].upper()
    if port != "ANY":
        try:
            port_number = int(port)
            if not 1 <= port_number <= 65535:
                raise ValueError
        except ValueError:
            errors.append("Port повинен бути ANY або числом від 1 до 65535.")

    if rule["action"].upper() not in {"ALLOW", "DENY"}:
        errors.append("Action повинен бути ALLOW або DENY.")

    return not errors, errors


def analyze_rules(rules: list[dict], check_conflicts: bool = True) -> dict:
    """Аналізує правила фаєрвола."""
    valid_rules = []
    invalid_rules = []
    dangerous_rules = []

    grouped = defaultdict(list)
    duplicates = []
    conflicts = []

    for rule in rules:
        is_valid, errors = validate_rule(rule)

        if not is_valid:
            invalid_rules.append({"rule": rule, "errors": errors})
            continue

        clean_rule = {
            "id": rule["id"],
            "source": rule["source"],
            "destination": rule["destination"],
            "port": rule["port"].upper(),
            "action": rule["action"].upper(),
        }
        valid_rules.append(clean_rule)

        key = (
            clean_rule["source"].lower(),
            clean_rule["destination"].lower(),
            clean_rule["port"].lower(),
        )
        grouped[key].append(clean_rule)

        if clean_rule["action"] == "ALLOW" and (
            clean_rule["port"] == "ANY" or clean_rule["source"] == "0.0.0.0/0"
        ):
            dangerous_rules.append(clean_rule)

    for key, group in grouped.items():
        actions = defaultdict(list)

        for rule in group:
            actions[rule["action"]].append(rule)

        if len(group) > 1:
            same_action = defaultdict(list)
            for rule in group:
                same_action[rule["action"]].append(rule)

            for action_rules in same_action.values():
                if len(action_rules) > 1:
                    duplicates.append(action_rules)

        if check_conflicts and "ALLOW" in actions and "DENY" in actions:
            conflicts.append(
                {
                    "key": key,
                    "allow_rules": actions["ALLOW"],
                    "deny_rules": actions["DENY"],
                }
            )

    return {
        "total_rules": len(rules),
        "valid_rules": valid_rules,
        "invalid_rules": invalid_rules,
        "duplicates": duplicates,
        "conflicts": conflicts,
        "dangerous_rules": dangerous_rules,
    }


def save_report(report: dict, output_path: Path) -> None:
    """Зберігає очищені правила та результати аудиту в JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    result = {
        "summary": {
            "total_rules": report["total_rules"],
            "valid_rules": len(report["valid_rules"]),
            "invalid_rules": len(report["invalid_rules"]),
            "duplicates": len(report["duplicates"]),
            "conflicts": len(report["conflicts"]),
            "dangerous_rules": len(report["dangerous_rules"]),
        },
        "cleaned_rules": report["valid_rules"],
        "invalid_rules": report["invalid_rules"],
        "duplicates": report["duplicates"],
        "conflicts": report["conflicts"],
        "dangerous_rules": report["dangerous_rules"],
    }

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(result, file, ensure_ascii=False, indent=4)


def print_report(report: dict) -> None:
    """Виводить підсумок аналізу."""
    print("\n=== Firewall Configuration Audit Report ===")
    print(f"Total Rules       : {report['total_rules']}")
    print(f"Invalid Rules     : {len(report['invalid_rules'])}")
    print(f"Conflicting Rules : {len(report['conflicts'])}")
    print(f"Duplicate Rules   : {len(report['duplicates'])}")
    print(f"High-Risk Rules   : {len(report['dangerous_rules'])}")

    if report["invalid_rules"]:
        print("\n=== Invalid Rules ===")
        for item in report["invalid_rules"]:
            print(f"Rule {item['rule'].get('id', '?')}: {', '.join(item['errors'])}")

    if report["conflicts"]:
        print("\n=== Conflicting Rules ===")
        for conflict in report["conflicts"]:
            allow = conflict["allow_rules"]
            deny = conflict["deny_rules"]
            print(
                f"[CONFLICT] ALLOW Rule {allow[0]['id']} "
                f"conflicts with DENY Rule {deny[0]['id']}"
            )

    if report["duplicates"]:
        print("\n=== Duplicate Rules ===")
        for group in report["duplicates"]:
            ids = [rule["id"] for rule in group]
            print(f"[DUPLICATE] Rules: {', '.join(ids)}")

    if report["dangerous_rules"]:
        print("\n=== High-Risk Rules ===")
        for rule in report["dangerous_rules"]:
            print(
                f"[HIGH-RISK] Rule {rule['id']}: "
                f"ALLOW {rule['source']} -> "
                f"{rule['destination']}:{rule['port']}"
            )
