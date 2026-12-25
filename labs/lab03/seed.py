import json
import logging
import sqlite3

from labs.lab03.config import SEED_PATH
from labs.lab03.database import get_connection, initialize_database

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s: %(message)s",
)

logger = logging.getLogger(__name__)


def seed_database() -> None:
    """Заповнює базу початковими даними з JSON."""
    initialize_database()

    with SEED_PATH.open("r", encoding="utf-8") as file:
        data = json.load(file)

    try:
        with get_connection() as connection:
            existing = connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]

            if existing:
                logger.info("База вже містить дані. Повторне заповнення пропущено.")
                return

            connection.executemany(
                "INSERT INTO categories (id, name) VALUES (?, ?)",
                [(item["id"], item["name"]) for item in data["categories"]],
            )

            connection.executemany(
                """
                INSERT INTO records
                    (code, title, category_id, value, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (
                        item["code"],
                        item["title"],
                        item["category_id"],
                        item["value"],
                        item["status"],
                    )
                    for item in data["records"]
                ],
            )

        logger.info("Початкові дані успішно завантажено.")
        logger.info("Категорій: %s", len(data["categories"]))
        logger.info("Записів: %s", len(data["records"]))

    except (sqlite3.Error, KeyError, TypeError, ValueError):
        logger.exception("Помилка заповнення бази")
        raise


if __name__ == "__main__":
    seed_database()
