"""scan_result 数据访问（第 3.3 节）。

表里只存脱敏后的展示值 masked_preview 与位置、类别，不存完整敏感明文，
所以“展示必脱敏（SC-04）”在写入这一层就已经成立，接口再怎么查也拿不到原文。
"""
from __future__ import annotations

import sqlite3

from ..core.utils import now_text

_COLUMNS = "id, task_id, file_path, category, position, rule_id, masked_preview, created_at"


def insert_hits(conn: sqlite3.Connection, task_id: int, hits: list[dict]) -> None:
    if not hits:
        return
    created_at = now_text()
    conn.executemany(
        """
        INSERT INTO scan_result (task_id, file_path, category, position, rule_id,
                                 masked_preview, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                task_id,
                hit["file_path"],
                hit["category"],
                hit.get("position"),
                hit.get("rule_id"),
                hit["masked_preview"],
                created_at,
            )
            for hit in hits
        ],
    )


def stats_by_category(conn: sqlite3.Connection, task_id: int) -> dict[str, int]:
    rows = conn.execute(
        "SELECT category, COUNT(*) AS n FROM scan_result WHERE task_id = ? GROUP BY category",
        (task_id,),
    ).fetchall()
    return {row["category"]: int(row["n"]) for row in rows}


def count(conn: sqlite3.Connection, task_id: int) -> int:
    return int(
        conn.execute(
            "SELECT COUNT(*) AS n FROM scan_result WHERE task_id = ?", (task_id,)
        ).fetchone()["n"]
    )


def list_page(
    conn: sqlite3.Connection, task_id: int, offset: int, limit: int
) -> list[dict]:
    rows = conn.execute(
        "SELECT %s FROM scan_result WHERE task_id = ? ORDER BY id LIMIT ? OFFSET ?"
        % _COLUMNS,
        (task_id, limit, offset),
    ).fetchall()
    return [dict(row) for row in rows]


def delete_by_task(conn: sqlite3.Connection, task_id: int) -> int:
    cursor = conn.execute("DELETE FROM scan_result WHERE task_id = ?", (task_id,))
    return int(cursor.rowcount)


def delete_by_tasks(conn: sqlite3.Connection, task_ids: list[int]) -> int:
    if not task_ids:
        return 0
    placeholders = ",".join("?" * len(task_ids))
    cursor = conn.execute(
        "DELETE FROM scan_result WHERE task_id IN (%s)" % placeholders, task_ids
    )
    return int(cursor.rowcount)
