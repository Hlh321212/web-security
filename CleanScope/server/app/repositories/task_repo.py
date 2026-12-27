"""scan_task 数据访问（第 3.2 节）。状态迁移的合法性判断在 services 层。"""
from __future__ import annotations

import sqlite3

from ..core.utils import now_text

_COLUMNS = (
    "id, user_id, root_path, status, file_count, depth, progress, "
    "checkpoint, exception_files, verify_status, created_at, finished_at"
)

# 允许通过 update() 修改的字段白名单，避免把主键/归属改掉
_UPDATABLE = {
    "status",
    "file_count",
    "depth",
    "progress",
    "checkpoint",
    "exception_files",
    "verify_status",
    "finished_at",
}


def create(
    conn: sqlite3.Connection,
    user_id: int,
    root_path: str,
    file_count: int,
    depth: int,
) -> dict:
    created_at = now_text()
    cursor = conn.execute(
        """
        INSERT INTO scan_task (user_id, root_path, status, file_count, depth, progress,
                               verify_status, created_at)
        VALUES (?, ?, 'pending', ?, ?, 0, 'pending', ?)
        """,
        (user_id, root_path, file_count, depth, created_at),
    )
    task = get(conn, int(cursor.lastrowid))
    assert task is not None
    return task


def get(conn: sqlite3.Connection, task_id: int) -> dict | None:
    row = conn.execute(
        "SELECT %s FROM scan_task WHERE id = ?" % _COLUMNS, (task_id,)
    ).fetchone()
    return dict(row) if row else None


def list_by_user(
    conn: sqlite3.Connection,
    user_id: int,
    status: str | None = None,
    offset: int = 0,
    limit: int = 20,
) -> tuple[list[dict], int]:
    where = "WHERE user_id = ?"
    params: list[object] = [user_id]
    if status:
        where += " AND status = ?"
        params.append(status)

    total = conn.execute(
        "SELECT COUNT(*) AS n FROM scan_task %s" % where, params
    ).fetchone()["n"]
    rows = conn.execute(
        "SELECT %s FROM scan_task %s ORDER BY id DESC LIMIT ? OFFSET ?" % (_COLUMNS, where),
        params + [limit, offset],
    ).fetchall()
    return [dict(row) for row in rows], int(total)


def find_unfinished(conn: sqlite3.Connection, user_id: int, root_path: str) -> dict | None:
    """同根目录仍有未结束任务时，创建接口按幂等返回已有编号（第 6.2 节接口 4）。"""
    row = conn.execute(
        """
        SELECT %s FROM scan_task
        WHERE user_id = ? AND root_path = ? AND status IN ('pending', 'scanning', 'stopped')
        ORDER BY id DESC LIMIT 1
        """ % _COLUMNS,
        (user_id, root_path),
    ).fetchone()
    return dict(row) if row else None


def count_active(conn: sqlite3.Connection, user_id: int) -> int:
    return int(
        conn.execute(
            "SELECT COUNT(*) AS n FROM scan_task "
            "WHERE user_id = ? AND status IN ('pending', 'scanning')",
            (user_id,),
        ).fetchone()["n"]
    )


def update(conn: sqlite3.Connection, task_id: int, **fields: object) -> None:
    unknown = set(fields) - _UPDATABLE
    if unknown:
        raise ValueError("不允许更新字段：%s" % ", ".join(sorted(unknown)))
    if not fields:
        return
    assignments = ", ".join("%s = ?" % name for name in fields)
    conn.execute(
        "UPDATE scan_task SET %s WHERE id = ?" % assignments,
        list(fields.values()) + [task_id],
    )


def mark_deleted(conn: sqlite3.Connection, task_id: int) -> None:
    """终态：只保留不可还原的统计计数，断点与异常清单一并清空（SC-06）。"""
    conn.execute(
        """
        UPDATE scan_task
        SET status = 'deleted', checkpoint = NULL, exception_files = NULL, finished_at = ?
        WHERE id = ?
        """,
        (now_text(), task_id),
    )


def list_ids_by_user(conn: sqlite3.Connection, user_id: int) -> list[int]:
    rows = conn.execute("SELECT id FROM scan_task WHERE user_id = ?", (user_id,)).fetchall()
    return [int(row["id"]) for row in rows]


def delete_by_ids(conn: sqlite3.Connection, task_ids: list[int]) -> None:
    if not task_ids:
        return
    placeholders = ",".join("?" * len(task_ids))
    conn.execute("DELETE FROM scan_task WHERE id IN (%s)" % placeholders, task_ids)
