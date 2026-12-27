"""rule 数据访问（第 3.4 节）。

第 3 章没给 rule 表留删除标记列，逻辑删除（接口 16）落地为：
名称加 `【已删除】` 前缀 + `enabled = 0`，行保留 —— 这样 scan_result.rule_id
的外键与历史命中可追溯性都不破，也不用改动表结构。
"""
from __future__ import annotations

import sqlite3

from ..core.utils import now_text

_COLUMNS = "id, name, category, pattern, mask_policy, enabled, updated_by, updated_at"
DELETED_PREFIX = "【已删除】"


def is_deleted(row: dict) -> bool:
    return str(row.get("name", "")).startswith(DELETED_PREFIX)


def get(conn: sqlite3.Connection, rule_id: int) -> dict | None:
    row = conn.execute(
        "SELECT %s FROM rule WHERE id = ?" % _COLUMNS, (rule_id,)
    ).fetchone()
    return dict(row) if row else None


def list_rules(
    conn: sqlite3.Connection,
    category: str | None = None,
    include_deleted: bool = False,
    offset: int = 0,
    limit: int = 20,
) -> tuple[list[dict], int]:
    where = "WHERE 1 = 1"
    params: list[object] = []
    if category:
        where += " AND category = ?"
        params.append(category)
    if not include_deleted:
        where += " AND name NOT LIKE ?"
        params.append(DELETED_PREFIX + "%")

    total = conn.execute("SELECT COUNT(*) AS n FROM rule %s" % where, params).fetchone()["n"]
    rows = conn.execute(
        "SELECT %s FROM rule %s ORDER BY id LIMIT ? OFFSET ?" % (_COLUMNS, where),
        params + [limit, offset],
    ).fetchall()
    return [dict(row) for row in rows], int(total)


def list_enabled(conn: sqlite3.Connection) -> list[dict]:
    """扫描时取的规则集：启用且未逻辑删除（接口 16 删除后立即退出匹配）。"""
    rows = conn.execute(
        "SELECT %s FROM rule WHERE enabled = 1 AND name NOT LIKE ? ORDER BY id"
        % _COLUMNS,
        (DELETED_PREFIX + "%",),
    ).fetchall()
    return [dict(row) for row in rows]


def list_all(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT %s FROM rule WHERE name NOT LIKE ? ORDER BY id" % _COLUMNS,
        (DELETED_PREFIX + "%",),
    ).fetchall()
    return [dict(row) for row in rows]


def find_by_name(conn: sqlite3.Connection, name: str) -> dict | None:
    row = conn.execute(
        "SELECT %s FROM rule WHERE name = ? AND name NOT LIKE ?" % _COLUMNS,
        (name, DELETED_PREFIX + "%"),
    ).fetchone()
    return dict(row) if row else None


def count_alive(conn: sqlite3.Connection) -> int:
    """未逻辑删除的规则数，用于第 6.2 节接口 14 的规则数上限。"""
    return int(
        conn.execute(
            "SELECT COUNT(*) AS n FROM rule WHERE name NOT LIKE ?",
            (DELETED_PREFIX + "%",),
        ).fetchone()["n"]
    )


def create(
    conn: sqlite3.Connection,
    name: str,
    category: str,
    pattern: str,
    mask_policy: str,
    updated_by: int | None,
) -> dict:
    cursor = conn.execute(
        """
        INSERT INTO rule (name, category, pattern, mask_policy, enabled, updated_by, updated_at)
        VALUES (?, ?, ?, ?, 0, ?, ?)
        """,
        (name, category, pattern, mask_policy, updated_by, now_text()),
    )
    rule = get(conn, int(cursor.lastrowid))
    assert rule is not None
    return rule


def set_enabled(
    conn: sqlite3.Connection, rule_id: int, enabled: bool, updated_by: int | None
) -> None:
    conn.execute(
        "UPDATE rule SET enabled = ?, updated_by = ?, updated_at = ? WHERE id = ?",
        (1 if enabled else 0, updated_by, now_text(), rule_id),
    )


def mark_deleted(conn: sqlite3.Connection, rule_id: int, updated_by: int | None) -> None:
    conn.execute(
        """
        UPDATE rule
        SET name = ? || name, enabled = 0, updated_by = ?, updated_at = ?
        WHERE id = ?
        """,
        (DELETED_PREFIX, updated_by, now_text(), rule_id),
    )


def clear_updater(conn: sqlite3.Connection, user_id: int) -> None:
    """删除账号前把规则上的更新人置空，避免外键挡住账号删除。"""
    conn.execute("UPDATE rule SET updated_by = NULL WHERE updated_by = ?", (user_id,))
