"""Завдання 2: багаторівнева система контролю доступу."""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[2]))

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

USERS = {
    "security_chief": {
        "role": "security_officer",
        "clearance": 4,
        "department": "Security",
        "active": True,
    },
    "network_admin": {
        "role": "network_admin",
        "clearance": 3,
        "department": "Network",
        "active": True,
    },
    "help_desk": {
        "role": "support",
        "clearance": 1,
        "department": "Support",
        "active": True,
    },
    "auditor_ext": {
        "role": "auditor",
        "clearance": 3,
        "department": "Audit",
        "active": True,
    },
    "temp_worker": {
        "role": "temporary",
        "clearance": 1,
        "department": "Temp",
        "active": False,
    },
}
RESOURCES = [
    ("incident_reports", 4),
    ("network_topology", 3),
    ("user_manual", 1),
    ("vulnerability_scans", 3),
    ("root_access", 4),
    ("help_tickets", 1),
    ("penetration_tests", 4),
    ("firewall_rules", 3),
    ("software_licenses", 2),
    ("faq_docs", 1),
]
SECURITY_LEVELS = ("Unrestricted", "Limited", "Sensitive", "Classified")
BLOCKED_USERS = {"temp_worker", "fired_employee", "compromised_acc"}


def get_level_name(level, levels):
    """Повертає текстову назву рівня безпеки за його числом."""
    return levels[level - 1]


def print_resources(resources, levels):
    """Виводить список ресурсів з текстовими рівнями безпеки."""
    print("Ресурси системи:")
    for name, level in resources:
        print(f"  {name:<22} -> {get_level_name(level, levels)}")


def check_access(username, resource_level, users, blocked):
    """Перевіряє доступ. Повертає пару (дозволено, причина відмови)."""
    if username not in users:
        return False, "User not found"
    if username in blocked:
        return False, "User is blocked"
    user = users[username]
    if not user["active"]:
        return False, "Account inactive"
    if user["clearance"] >= resource_level:
        return True, ""
    return False, "Insufficient clearance"


def print_access_results(users, resources, blocked):
    """Перевіряє доступ кожного користувача до кожного ресурсу."""
    names = list(users) + sorted(blocked - set(users))
    for username in names:
        for resource_name, level in resources:
            allowed, reason = check_access(username, level, users, blocked)
            if allowed:
                result = "ALLOW"
            else:
                result = f"DENY ({reason})"
            print(f"user={username} resource={resource_name} -> {result}")
        print()


def run_task2():
    """Запускає завдання 2."""
    print(f"Студент: {STUDENT_NAME}, група {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print("\n=== Завдання 2: система контролю доступу ===\n")
    print_resources(RESOURCES, SECURITY_LEVELS)
    print("\nРезультати перевірки доступу:\n")
    print_access_results(USERS, RESOURCES, BLOCKED_USERS)


if __name__ == "__main__":
    run_task2()
