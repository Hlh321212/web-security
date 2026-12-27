"""看板统计（FR-08：安全管理员汇总看板，第 6.2 节接口 17）。

全部用聚合 SQL 直接算，不把明细捞回内存；过滤条件统一下推到 WHERE，
看板本身只出统计值，天然不含原文（SC-04）。
已删除任务（status = 'deleted'）不计入统计——它的命中记录已被清除。
"""
from __future__ import annotations

import sqlite3


def _filters(
    start_date: str | None,
    end_date: str | None,
    category: str | None,
    user_id: int | None,
    date_column: str,
) -> tuple[str, list[object]]:
    clauses: list[str] = ["t.status <> 'deleted'"]
    params: list[object] = []
    if start_date:
        clauses.append("substr(%s, 1, 10) >= ?" % date_column)
        params.append(start_date)
    if end_date:
        clauses.append("substr(%s, 1, 10) <= ?" % date_column)
        params.append(end_date)
    if category:
        clauses.append("r.category = ?")
        params.append(category)
    if user_id is not None:
        clauses.append("t.user_id = ?")
        params.append(user_id)
    return " AND ".join(clauses), params


def task_totals(
    conn: sqlite3.Connection,
    start_date: str | None,
    end_date: str | None,
    user_id: int | None,
) -> dict:
    clauses = ["status <> 'deleted'"]
    params: list[object] = []
    if start_date:
        clauses.append("substr(created_at, 1, 10) >= ?")
        params.append(start_date)
    if end_date:
        clauses.append("substr(created_at, 1, 10) <= ?")
        params.append(end_date)
    if user_id is not None:
        clauses.append("user_id = ?")
        params.append(user_id)
    where = " AND ".join(clauses)

    row = conn.execute(
        """
        SELECT COUNT(*) AS task_count,
               SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_tasks,
               SUM(CASE WHEN verify_status = 'passed' THEN 1 ELSE 0 END) AS verify_passed,
               SUM(CASE WHEN verify_status IN ('passed', 'failed') THEN 1 ELSE 0 END) AS verify_decided
        FROM scan_task WHERE %s
        """ % where,
        params,
    ).fetchone()
    return {
        "task_count": int(row["task_count"] or 0),
        "completed_tasks": int(row["completed_tasks"] or 0),
        "verify_passed": int(row["verify_passed"] or 0),
        "verify_decided": int(row["verify_decided"] or 0),
    }


def hit_totals(
    conn: sqlite3.Connection,
    start_date: str | None,
    end_date: str | None,
    category: str | None,
    user_id: int | None,
) -> dict:
    where, params = _filters(start_date, end_date, category, user_id, "r.created_at")
    row = conn.execute(
        """
        SELECT COUNT(*) AS hit_total, COUNT(DISTINCT r.category) AS category_count
        FROM scan_result r JOIN scan_task t ON t.id = r.task_id
        WHERE %s
        """ % where,
        params,
    ).fetchone()
    return {
        "hit_total": int(row["hit_total"] or 0),
        "category_count": int(row["category_count"] or 0),
    }


def by_category(
    conn: sqlite3.Connection,
    start_date: str | None,
    end_date: str | None,
    category: str | None,
    user_id: int | None,
) -> list[dict]:
    where, params = _filters(start_date, end_date, category, user_id, "r.created_at")
    rows = conn.execute(
        """
        SELECT r.category AS category, COUNT(*) AS hit_count,
               COUNT(DISTINCT r.task_id) AS task_count
        FROM scan_result r JOIN scan_task t ON t.id = r.task_id
        WHERE %s
        GROUP BY r.category
        ORDER BY hit_count DESC
        """ % where,
        params,
    ).fetchall()
    return [dict(row) for row in rows]


def by_date(
    conn: sqlite3.Connection,
    start_date: str | None,
    end_date: str | None,
    category: str | None,
    user_id: int | None,
) -> list[dict]:
    where, params = _filters(start_date, end_date, category, user_id, "r.created_at")
    rows = conn.execute(
        """
        SELECT substr(r.created_at, 1, 10) AS date, COUNT(*) AS hit_count,
               COUNT(DISTINCT r.task_id) AS task_count
        FROM scan_result r JOIN scan_task t ON t.id = r.task_id
        WHERE %s
        GROUP BY date
        ORDER BY date
        """ % where,
        params,
    ).fetchall()
    return [dict(row) for row in rows]


def by_user(
    conn: sqlite3.Connection,
    start_date: str | None,
    end_date: str | None,
    category: str | None,
    user_id: int | None,
    top: int = 10,
) -> list[dict]:
    """按用户维度：任务数用 scan_task 计，命中数用 scan_result 计，缺失记为 0。"""
    clauses = ["t.status <> 'deleted'"]
    params: list[object] = []
    if start_date:
        clauses.append("substr(t.created_at, 1, 10) >= ?")
        params.append(start_date)
    if end_date:
        clauses.append("substr(t.created_at, 1, 10) <= ?")
        params.append(end_date)
    if category:
        clauses.append("(r.category = ? OR r.id IS NULL)")
        params.append(category)
    if user_id is not None:
        clauses.append("t.user_id = ?")
        params.append(user_id)
    where = " AND ".join(clauses)

    rows = conn.execute(
        """
        SELECT t.user_id AS user_id, u.username AS username,
               COUNT(DISTINCT t.id) AS task_count, COUNT(r.id) AS hit_count
        FROM scan_task t
        JOIN sys_user u ON u.id = t.user_id
        LEFT JOIN scan_result r ON r.task_id = t.id
        WHERE %s
        GROUP BY t.user_id
        ORDER BY hit_count DESC, task_count DESC
        LIMIT ?
        """ % where,
        params + [top],
    ).fetchall()
    return [dict(row) for row in rows]
