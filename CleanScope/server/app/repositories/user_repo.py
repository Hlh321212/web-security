"""sys_user 数据访问（第 3.1 节）。

只放 SQL，不放业务判断；业务规则在 app/services 层。
"""
from __future__ import annotations

import sqlite3

from ..core.utils import now_text

_PUBLIC_COLUMNS = "id, username, role, status, created_at, updated_at"


def get_by_id(conn: sqlite3.Connection, user_id: int) -> dict | None:
    row = conn.execute(
        "SELECT %s FROM sys_user WHERE id = ?" % _PUBLIC_COLUMNS, (user_id,)
    ).fetchone()
    return dict(row) if row else None


def get_by_username(conn: sqlite3.Connection, username: str) -> dict | None:
    """含 password_hash，仅供认证流程内部使用，出参前必须剔除。"""
    row = conn.execute(
        "SELECT id, username, password_hash, role, status, created_at, updated_at "
        "FROM sys_user WHERE username = ?",
        (username,),
    ).fetchone()
    return dict(row) if row else None


def exists_username(conn: sqlite3.Connection, username: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sys_user WHERE username = ? LIMIT 1", (username,)
    ).fetchone()
    return row is not None


def create_user(
    conn: sqlite3.Connection,
    username: str,
    password_hash: str,
    role: str = "ordinary",
    status: str = "normal",
) -> dict:
    created_at = now_text()
    cursor = conn.execute(
        """
        INSERT INTO sys_user (username, password_hash, role, status, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (username, password_hash, role, status, created_at, created_at),
    )
    user = get_by_id(conn, int(cursor.lastrowid))
    assert user is not None
    return user


def set_status(conn: sqlite3.Connection, user_id: int, status: str) -> None:
    """账号启用/禁用（FR-08）。"""
    conn.execute(
        "UPDATE sys_user SET status = ?, updated_at = ? WHERE id = ?",
        (status, now_text(), user_id),
    )


def set_password(conn: sqlite3.Connection, user_id: int, password_hash: str) -> None:
    conn.execute(
        "UPDATE sys_user SET password_hash = ?, updated_at = ? WHERE id = ?",
        (password_hash, now_text(), user_id),
    )


def list_users(
    conn: sqlite3.Connection,
    role: str | None = None,
    status: str | None = None,
    offset: int = 0,
    limit: int = 20,
) -> tuple[list[dict], int]:
    where = "WHERE 1 = 1"
    params: list[object] = []
    if role:
        where += " AND role = ?"
        params.append(role)
    if status:
        where += " AND status = ?"
        params.append(status)

    total = conn.execute(
        "SELECT COUNT(*) AS n FROM sys_user %s" % where, params
    ).fetchone()["n"]
    rows = conn.execute(
        "SELECT %s FROM sys_user %s ORDER BY id LIMIT ? OFFSET ?" % (_PUBLIC_COLUMNS, where),
        params + [limit, offset],
    ).fetchall()
    return [dict(row) for row in rows], int(total)


def count_active_role(conn: sqlite3.Connection, role: str, exclude_id: int | None = None) -> int:
    sql = "SELECT COUNT(*) AS n FROM sys_user WHERE role = ? AND status = 'normal'"
    params: list[object] = [role]
    if exclude_id is not None:
        sql += " AND id <> ?"
        params.append(exclude_id)
    return int(conn.execute(sql, params).fetchone()["n"])


def delete(conn: sqlite3.Connection, user_id: int) -> None:
    conn.execute("DELETE FROM sys_user WHERE id = ?", (user_id,))
