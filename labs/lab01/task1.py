"""Завдання 1: комплексний аналізатор надійності паролів."""

import random
import string
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[2]))

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

PASSWORDS = [
    "UserPass1!",
    "temp",
    "Cyber$ecur1ty",
    "guest",
    "P0w3rful@Pass",
    "login",
    "Defens3#2023",
    "abc123",
    "Elit3@Secur",
    "demo",
]
CRITERIA = {
    "min_length": 9,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}
FORBIDDEN_PASSWORDS = {"temp", "guest", "login", "demo", "abc123", "user"}
DUPLICATES_COUNT = 3


def add_duplicates(passwords, count=DUPLICATES_COUNT):
    """Додає дублікати випадкових паролів у кінець списку."""
    result = list(passwords)
    indexes = random.sample(range(len(passwords)), count)
    for index in indexes:
        result.append(passwords[index])
    return result


def get_char_groups(password):
    """Визначає, які групи символів містить пароль."""
    return {
        "digit": any(char.isdigit() for char in password),
        "upper": any(char.isupper() for char in password),
        "lower": any(char.islower() for char in password),
        "special": any(char in string.punctuation for char in password),
    }


def evaluate_password(password, criteria, forbidden, all_passwords):
    """Повертає рівень надійності пароля."""
    min_length = criteria["min_length"]
    if password.lower() in forbidden or len(password) < min_length:
        return "Заборонений"

    groups = get_char_groups(password)
    required = []
    if criteria["require_digits"]:
        required.append(groups["digit"])
    if criteria["require_upper"]:
        required.append(groups["upper"])
    if criteria["require_special"]:
        required.append(groups["special"])

    if all(required):
        is_long = len(password) >= min_length + 4
        is_unique = all_passwords.count(password) == 1
        if is_long and is_unique:
            return "Дуже сильний"
        return "Сильний"
    if sum(groups.values()) >= 2:
        return "Середній"
    return "Слабкий"


def print_table(passwords, criteria, forbidden):
    """Виводить результати аналізу у вигляді таблиці."""
    header = f"{'№':<4}{'Пароль':<22}{'Довжина':<10}{'Рівень надійності'}"
    print(header)
    print("-" * 56)
    for number, password in enumerate(passwords, start=1):
        level = evaluate_password(password, criteria, forbidden, passwords)
        print(f"{number:<4}{password:<22}{len(password):<10}{level}")


def run_task1():
    """Запускає завдання 1."""
    print(f"Студент: {STUDENT_NAME}, група {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print("\n=== Завдання 1: аналізатор надійності паролів ===\n")
    passwords = add_duplicates(PASSWORDS)
    print_table(passwords, CRITERIA, FORBIDDEN_PASSWORDS)


if __name__ == "__main__":
    run_task1()
