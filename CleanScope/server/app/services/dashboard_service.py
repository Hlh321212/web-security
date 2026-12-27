"""汇总看板业务规则（FR-08，第 6.2 节接口 17）。

看板只输出统计量：条数、类别、日期、用户维度，不含任何命中原文；
区间参数按自然日闭区间比较，起止颠倒或格式错误在进入 SQL 前拦下。
"""
from __future__ import annotations

import sqlite3
from datetime import datetime

from ..core.errors import ApiError
from ..models import tables
from ..repositories import stats_repo


def _check_date(value: str | None, field: str) -> str | None:
    if value is None or value == "":
        return None
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError as exc:
        raise ApiError(400, "%s 需为 YYYY-MM-DD" % field) from exc
    return value


def summary(
    conn: sqlite3.Connection,
    start_date: str | None,
    end_date: str | None,
    category: str | None,
    user_id: int | None,
    top: int = 10,
) -> dict:
    start_date = _check_date(start_date, "start_date")
    end_date = _check_date(end_date, "end_date")
    if start_date and end_date and start_date > end_date:
        raise ApiError(400, "start_date 不能晚于 end_date")
    if category is not None and category not in tables.CATEGORIES:
        raise ApiError(400, "category 仅支持 %s" % " / ".join(tables.CATEGORIES))

    task = stats_repo.task_totals(conn, start_date, end_date, user_id)
    hit = stats_repo.hit_totals(conn, start_date, end_date, category, user_id)

    decided = task["verify_decided"]
    pass_rate = round(task["verify_passed"] * 100.0 / decided, 1) if decided else None

    by_category = stats_repo.by_category(conn, start_date, end_date, category, user_id)
    by_date = stats_repo.by_date(conn, start_date, end_date, category, user_id)
    by_user = stats_repo.by_user(conn, start_date, end_date, category, user_id, top=top)

    empty = task["task_count"] == 0 and hit["hit_total"] == 0
    return {
        "range": {"start_date": start_date, "end_date": end_date},
        "totals": {
            "task_count": task["task_count"],
            "completed_tasks": task["completed_tasks"],
            "hit_total": hit["hit_total"],
            "category_count": hit["category_count"],
            "verify_pass_rate": pass_rate,
        },
        "by_category": by_category,
        "by_date": by_date,
        "by_user": by_user,
        "message": "暂无数据" if empty else "统计完成",
    }
