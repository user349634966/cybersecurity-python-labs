from typing import Any

from labs.lab03.database import get_connection


def get_categories() -> list[dict[str, Any]]:
    """Повертає всі категорії."""
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id"
        ).fetchall()
        return [dict(row) for row in rows]


def create_category(name: str) -> dict[str, Any]:
    """Створює нову категорію."""
    with get_connection() as connection:
        cursor = connection.execute(
            "INSERT INTO categories (name) VALUES (?)",
            (name,),
        )
        row = connection.execute(
            "SELECT id, name FROM categories WHERE id = ?",
            (cursor.lastrowid,),
        ).fetchone()
        return dict(row)


def delete_category(category_id: int) -> bool:
    """Видаляє порожню категорію."""
    with get_connection() as connection:
        cursor = connection.execute(
            "DELETE FROM categories WHERE id = ?",
            (category_id,),
        )
        return cursor.rowcount > 0


def get_record(record_id: int) -> dict[str, Any] | None:
    """Повертає запис за ідентифікатором."""
    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT records.*, categories.name AS category_name
            FROM records
            JOIN categories ON records.category_id = categories.id
            WHERE records.id = ?
            """,
            (record_id,),
        ).fetchone()
        return dict(row) if row else None


def get_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Повертає записи з фільтрами та пагінацією."""
    conditions = []
    parameters = []

    if category_id is not None:
        conditions.append("records.category_id = ?")
        parameters.append(category_id)

    if status is not None:
        conditions.append("records.status = ?")
        parameters.append(status)

    if min_value is not None:
        conditions.append("records.value >= ?")
        parameters.append(min_value)

    if q is not None:
        conditions.append("instr(records.title, ?) > 0")
        parameters.append(q)

    sql = """
        SELECT records.*, categories.name AS category_name
        FROM records
        JOIN categories ON records.category_id = categories.id
    """

    if conditions:
        sql += " WHERE " + " AND ".join(conditions)

    sql += " ORDER BY records.id LIMIT ? OFFSET ?"
    parameters.extend([limit, offset])

    with get_connection() as connection:
        rows = connection.execute(sql, parameters).fetchall()
        return [dict(row) for row in rows]


def create_record(
    code: str,
    title: str,
    category_id: int,
    value: float,
    status: str,
) -> dict[str, Any]:
    with get_connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO records (code, title, category_id, value, status)
            VALUES (?, ?, ?, ?, ?)
            """,
            (code, title, category_id, value, status),
        )

        record_id = cursor.lastrowid

        row = connection.execute(
            """
            SELECT
                r.id,
                r.code,
                r.title,
                r.category_id,
                r.value,
                r.status,
                c.name AS category_name
            FROM records r
            JOIN categories c ON c.id = r.category_id
            WHERE r.id = ?
            """,
            (record_id,),
        ).fetchone()

        return dict(row)

def update_record(
    record_id: int,
    code: str,
    title: str,
    category_id: int,
    value: float,
    status: str,
) -> dict[str, Any] | None:
    with get_connection() as connection:
        cursor = connection.execute(
            """
            UPDATE records
            SET code = ?, title = ?, category_id = ?, value = ?, status = ?
            WHERE id = ?
            """,
            (code, title, category_id, value, status, record_id),
        )

        if cursor.rowcount == 0:
            return None

        row = connection.execute(
            """
            SELECT
                r.id,
                r.code,
                r.title,
                r.category_id,
                r.value,
                r.status,
                c.name AS category_name
            FROM records r
            JOIN categories c ON c.id = r.category_id
            WHERE r.id = ?
            """,
            (record_id,),
        ).fetchone()

        return dict(row) if row else None


def delete_record(record_id: int) -> bool:
    """Видаляє запис за ідентифікатором."""
    with get_connection() as connection:
        cursor = connection.execute(
            "DELETE FROM records WHERE id = ?",
            (record_id,),
        )
        return cursor.rowcount > 0


def bulk_create_records(
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Атомарно створює пакет записів."""
    created_ids = []

    with get_connection() as connection:
        for data in records:
            cursor = connection.execute(
                """
                INSERT INTO records
                    (code, title, category_id, value, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    data["code"],
                    data["title"],
                    data["category_id"],
                    data["value"],
                    data["status"],
                ),
            )
            created_ids.append(cursor.lastrowid)

    return [get_record(record_id) for record_id in created_ids]
