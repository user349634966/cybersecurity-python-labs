"""Завдання 3: хешування, CSV-база користувачів та JSON-логування."""

import csv
import functools
import hashlib
import hmac
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[2]))

from shared.student import (
    GROUP_NAME,
    STUDENT_NAME,
    VARIANT_NUMBER,
)

HASH_ALGORITHM = "sha1"
MIN_PASSWORD_LENGTH = 8
PERSONAL_SALT = str(VARIANT_NUMBER).zfill(5)

DATA_DIR = Path(__file__).resolve().parent / "data"
USERS_FILE = DATA_DIR / "users.csv"
LOG_FILE = DATA_DIR / "log.json"

USERS_TO_REGISTER = (
    ("admin_root", "Adm1n#Secure"),
    ("analyst_01", "An@lyst2026!"),
    ("developer_02", "D3v$Pass2026"),
    ("auditor_03", "Aud1t@Logs#9"),
    ("operator_04", "Oper@tor_2026"),
    ("guest_05", "Gu3st!Access7"),
    ("manager_06", "M@nager#2026x"),
    ("tester_07", "T3st3r$Pass88"),
    ("support_08", "Supp0rt@Desk1"),
    ("intern_09", "Int3rn#Welcome9"),
)


class ValidationError(Exception):
    """Помилка валідації пароля."""


def generate_hash(password: str, salt: str = "00000") -> str:
    """Повертає hex-хеш від конкатенації пароля та солі."""
    if not password or not salt:
        raise ValueError("Пароль і сіль не можуть бути порожніми")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(f"Пароль коротший за {MIN_PASSWORD_LENGTH} символів")
    data = (password + salt).encode("utf-8")
    return hashlib.new(HASH_ALGORITHM, data).hexdigest()


def create_user(username, password):
    """Створює запис користувача: (логін, хеш пароля)."""
    return username, generate_hash(password, PERSONAL_SALT)


def create_users(users_list):
    """Створює базу користувачів і записує її у users.csv."""
    rows = []
    for username, password in users_list:
        try:
            rows.append(create_user(username, password))
        except (ValueError, ValidationError) as error:
            print(f"Пропущено {username!r}: {error}")
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with open(USERS_FILE, "w", newline="", encoding="utf-8") as file:
            csv.writer(file).writerows(rows)
    except PermissionError:
        print("Немає прав на запис у users.csv")
    except OSError as error:
        print(f"Помилка запису users.csv: {error}")
    return rows


def read_users():
    """Зчитує users.csv у список users_db."""
    users_db = []
    try:
        with open(USERS_FILE, newline="", encoding="utf-8") as file:
            for row in csv.reader(file):
                if row:
                    users_db.append((row[0], row[1]))
    except FileNotFoundError:
        print("Файл users.csv не знайдено")
    except PermissionError:
        print("Немає прав на читання users.csv")
    except OSError as error:
        print(f"Помилка читання users.csv: {error}")
    return users_db


def print_users_table(users_db):
    """Виводить базу користувачів у вигляді таблиці."""
    header = f"{'№':<4}{'Логін':<16}{'Хеш пароля (sha1 + сіль)'}"
    print(header)
    print("-" * 62)
    for number, (username, hash_value) in enumerate(users_db, start=1):
        print(f"{number:<4}{username:<16}{hash_value}")


def write_log(record):
    """Додає запис до журналу log.json."""
    records = []
    try:
        with open(LOG_FILE, encoding="utf-8") as file:
            records = json.load(file)
    except (FileNotFoundError, json.JSONDecodeError):
        records = []
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        records.append(record)
        with open(LOG_FILE, "w", encoding="utf-8") as file:
            json.dump(records, file, ensure_ascii=False, indent=4)
    except PermissionError:
        print("Немає прав на запис у log.json")
    except OSError as error:
        print(f"Помилка запису журналу: {error}")


def log_event(func):
    """Декоратор: записує кожну спробу входу у log.json.

    Пароль у журнал навмисно не потрапляє (args і kwargs порожні).
    """

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        username = args[0] if args else kwargs.get("username", "")
        result = "failure"
        try:
            success = func(*args, **kwargs)
            if success:
                result = "success"
            return success
        finally:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            write_log(
                {
                    "event": "login",
                    "user": username,
                    "result": result,
                    "timestamp": timestamp,
                    "args": [],
                    "kwargs": {},
                }
            )

    return wrapper


@log_event
def login(username: str, password: str) -> bool:
    """Перевіряє логін і пароль за базою users.csv."""
    if not username or not password:
        raise ValueError("Логін і пароль не можуть бути порожніми")
    password_hash = generate_hash(password, PERSONAL_SALT)
    for stored_username, stored_hash in read_users():
        if stored_username == username:
            return hmac.compare_digest(stored_hash, password_hash)
    return False


def try_login(username, password):
    """Виконує вхід та обробляє винятки."""
    try:
        success = login(username, password)
    except ValidationError as error:
        print(f"[ValidationError] {username!r}: {error}")
    except ValueError as error:
        print(f"[ValueError] {error}")
    else:
        status = "УСПІШНО" if success else "ВІДМОВА"
        print(f"Вхід {username!r}: {status}")


def demo_exceptions():
    """Демонструє роботу generate_hash з некоректними даними."""
    cases = (
        ("порожній пароль", "", PERSONAL_SALT),
        ("порожня сіль", "Valid#Pass1", ""),
        ("короткий пароль", "abc123", PERSONAL_SALT),
    )
    for title, password, salt in cases:
        try:
            generate_hash(password, salt)
        except ValidationError as error:
            print(f"ValidationError ({title}): {error}")
        except ValueError as error:
            print(f"ValueError ({title}): {error}")


def main():
    """Головна функція завдання 3."""
    print(f"Студент: {STUDENT_NAME}, група {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print("\n=== Завдання 3: хешування, CSV та логування ===\n")
    print(
        f"Алгоритм: {HASH_ALGORITHM}, "
        f"мін. довжина: {MIN_PASSWORD_LENGTH}, сіль: {PERSONAL_SALT}"
    )

    print("\n1. Реєстрація користувачів\n")
    rows = create_users(USERS_TO_REGISTER)
    print(f"Створено записів: {len(rows)}")

    print("\n2. База користувачів (users.csv)\n")
    print_users_table(read_users())

    print("\n3. Перевірка винятків\n")
    demo_exceptions()

    print("\n4. Автентифікація\n")
    try_login("admin_root", "Adm1n#Secure")
    try_login("admin_root", "Wrong#Pass123")
    try_login("unknown_user", "Some#Pass123")
    try_login("analyst_01", "")
    try_login("", "Adm1n#Secure")
    try_login("guest_05", "short")

    print(f"\nЖурнал подій: {LOG_FILE}")


if __name__ == "__main__":
    main()
