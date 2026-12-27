"""规则库业务规则（FR-07，第 6.2 节接口 13-16）。

要点：
- 新增规则默认禁用（enabled = 0），确认后由接口 15 启用；
- 匹配模式必须能编译，否则后续扫描会遇到坏正则；
- 规则数受第 8.3 节上限约束（默认 500，N+1 直接拒绝）；
- 删除是逻辑删除：停用 + 名称打【已删除】标记，行保留，历史命中仍可追溯。
"""
from __future__ import annotations

import re
import sqlite3

from ..core import audit
from ..core.config import settings
from ..core.errors import ApiError
from ..models import tables
from ..repositories import rule_repo

DEFAULT_MASK_POLICY = {
    tables.CATEGORY_ID_CARD: "keep_prefix=3;keep_suffix=4",
    tables.CATEGORY_PHONE: "keep_prefix=3;keep_suffix=4",
    tables.CATEGORY_BANK_CARD: "keep_prefix=4;keep_suffix=4",
    tables.CATEGORY_SECRET_KEY: "keep_prefix=0;keep_suffix=0",
}

_NAME_MAX = 50
_PATTERN_MAX = 500
_POLICY_KEYS = {"keep_prefix", "keep_suffix", "char"}


def rule_view(row: dict) -> dict:
    return {
        "id": row["id"],
        "name": row["name"],
        "category": row["category"],
        "pattern": row["pattern"],
        "mask_policy": row["mask_policy"],
        "enabled": bool(row["enabled"]),
        "updated_by": row["updated_by"],
        "updated_at": row["updated_at"],
        "deleted": rule_repo.is_deleted(row),
    }


def list_rules(
    conn: sqlite3.Connection,
    category: str | None,
    include_deleted: bool,
    page: int,
    page_size: int,
) -> tuple[list[dict], int]:
    if category is not None and category not in tables.CATEGORIES:
        raise ApiError(400, "category 仅支持 %s" % " / ".join(tables.CATEGORIES))
    rows, total = rule_repo.list_rules(
        conn, category, include_deleted, (page - 1) * page_size, page_size
    )
    return [rule_view(row) for row in rows], total


def _check_name(name: str) -> str:
    name = (name or "").strip()
    if not name:
        raise ApiError(400, "规则名称不能为空")
    if len(name) > _NAME_MAX:
        raise ApiError(400, "规则名称不能超过 %d 个字符" % _NAME_MAX)
    if name.startswith(rule_repo.DELETED_PREFIX):
        raise ApiError(400, "规则名称不能以“%s”开头" % rule_repo.DELETED_PREFIX)
    return name


def _check_category(category: str) -> str:
    if category not in tables.CATEGORIES:
        raise ApiError(400, "category 仅支持 %s" % " / ".join(tables.CATEGORIES))
    return category


def _check_pattern(pattern: str) -> str:
    pattern = (pattern or "").strip()
    if not pattern:
        raise ApiError(400, "匹配模式不能为空")
    if len(pattern) > _PATTERN_MAX:
        raise ApiError(400, "匹配模式不能超过 %d 个字符" % _PATTERN_MAX)
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ApiError(400, "匹配模式无法编译：%s" % exc) from exc
    return pattern


def _check_policy(policy: str | None, category: str) -> str:
    policy = (policy or "").strip()
    if not policy:
        return DEFAULT_MASK_POLICY[category]
    for part in policy.split(";"):
        key, sep, value = part.partition("=")
        if not sep or key.strip().lower() not in _POLICY_KEYS or not value.strip():
            raise ApiError(400, "掩码策略格式应为 keep_prefix=3;keep_suffix=4")
    return policy


def create_rule(
    conn: sqlite3.Connection,
    user: dict,
    name: str,
    category: str,
    pattern: str,
    mask_policy: str | None,
) -> dict:
    name = _check_name(name)
    category = _check_category(category)
    pattern = _check_pattern(pattern)
    policy = _check_policy(mask_policy, category)

    if rule_repo.find_by_name(conn, name) is not None:
        raise ApiError(409, "规则名称已存在")

    alive = rule_repo.count_alive(conn)
    if alive >= settings.max_rules:
        raise ApiError(400, "规则数已达上限 %d，拒绝新增" % settings.max_rules)

    rule = rule_repo.create(conn, name, category, pattern, policy, user["id"])
    audit.record("新增规则", username=user["username"], rule_id=rule["id"], name=name)
    return rule_view(rule)


def _alive_rule(conn: sqlite3.Connection, rule_id: int) -> dict:
    rule = rule_repo.get(conn, rule_id)
    if rule is None:
        raise ApiError(404, "规则不存在")
    if rule_repo.is_deleted(rule):
        raise ApiError(409, "规则已删除")
    return rule


def set_rule_status(
    conn: sqlite3.Connection, user: dict, rule_id: int, enabled: bool
) -> dict:
    rule = _alive_rule(conn, rule_id)
    rule_repo.set_enabled(conn, rule_id, enabled, user["id"])
    audit.record(
        "启用规则" if enabled else "禁用规则",
        username=user["username"],
        rule_id=rule_id,
        name=rule["name"],
    )
    return rule_view(rule_repo.get(conn, rule_id) or rule)


def delete_rule(conn: sqlite3.Connection, user: dict, rule_id: int) -> dict:
    rule = _alive_rule(conn, rule_id)
    rule_repo.mark_deleted(conn, rule_id, user["id"])
    audit.record("逻辑删除规则", username=user["username"], rule_id=rule_id, name=rule["name"])
    return {
        "rule_id": rule_id,
        "status": "deleted",
        "message": "规则已逻辑删除：不再参与后续匹配，历史命中记录保留类别说明",
    }
