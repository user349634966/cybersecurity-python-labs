import argparse
import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path

from labs.lab02.task1 import Admin, User, UserAccount
from labs.lab02.task2 import analyze_rules, load_rules, print_report, save_report

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent


def run_demo() -> None:
    """Демонстрація можливостей моделі користувачів."""
    print("=== User Account Demonstration ===")

    user = User("student", "student_user@example.com")
    user.set_password("SecurePass123")

    account = UserAccount(user)

    print("\n1. Успішний вхід:")
    print(account.login("student", "SecurePass123", "192.168.1.10"))
    print("Authenticated:", account.is_authenticated())

    print("\n2. Невдалий вхід:")
    print(account.login("student", "WrongPassword", "192.168.1.10"))

    print("\n3. Перевірка email:")
    try:
        user.email = "invalid-email"
    except ValueError as error:
        print("Email validation:", error)

    user.email = "new_student@example.com"
    print("New email:", user.email)

    print("\n4. Адміністратор:")
    admin = Admin("admin", "admin_user@example.com")
    admin.grant_permission("manage_users")
    admin.grant_permission("view_logs")
    print(admin)
    print("Can manage users:", admin.has_permission("manage_users"))
    admin.revoke_permission("view_logs")

    print("\n5. Перевірка тайм-ауту сесії:")
    if account.session is not None:
        account.session.last_activity = datetime.now(UTC) - timedelta(seconds=901)
    print("Authenticated after timeout:", account.is_authenticated())

    print("\n6. Вихід із системи:")
    account.login("student", "SecurePass123", "192.168.1.10")
    account.logout()
    print("Authenticated after logout:", account.is_authenticated())

    print("\n7. Спеціальні методи:")
    print("Username through account['user']:", account["user"].username)

    print("\n8. Журнал аудиту:")
    account.audit_log.show_all()


def run_analysis(args: argparse.Namespace) -> None:
    """Запускає аудит конфігурації фаєрвола."""
    rules_path = Path(args.rules_file)
    output_path = Path(args.output)

    if not rules_path.is_absolute():
        rules_path = BASE_DIR / rules_path

    if not output_path.is_absolute():
        output_path = BASE_DIR / output_path

    logger.info("Parsing firewall rules from %s...", rules_path)

    rules = load_rules(rules_path)
    logger.info("Total rules parsed: %s", len(rules))

    report = analyze_rules(
        rules,
        check_conflicts=args.check_conflicts,
    )

    print_report(report)
    save_report(report, output_path)

    logger.info("Security report saved to %s", output_path)


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Laboratory work 2 - Cybersecurity utilities"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("demo", help="Run OOP demonstration")

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Analyze firewall rules",
    )
    analyze_parser.add_argument(
        "--rules-file",
        default="data/data_v03/firewall_rules.json",
        help="Path to JSON or CSV rules file",
    )
    analyze_parser.add_argument(
        "--output",
        default="data/fw_audit_report.json",
        help="Path to output JSON report",
    )
    analyze_parser.add_argument(
        "--check-conflicts",
        action="store_true",
        help="Check conflicting firewall rules",
    )
    analyze_parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        default="INFO",
        help="Logging level",
    )

    return parser


def main() -> None:
    parser = create_parser()
    args = parser.parse_args()

    log_level = getattr(logging, getattr(args, "log_level", "INFO"))
    logging.basicConfig(
        level=log_level,
        format="[%(levelname)s] %(message)s",
    )

    try:
        if args.command == "demo":
            run_demo()
        elif args.command == "analyze":
            run_analysis(args)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        logger.error("%s", error)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
