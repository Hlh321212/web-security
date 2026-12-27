"""FR-08 汇总看板接口（第 6.2 节接口 17）。

| 编号 | 方法 | 路径                    | 权限       |
| 17   | GET  | /api/dashboard/summary  | 安全管理员 |

只出统计量（条数、类别、日期、用户维度），不返回任何命中原文；
区间按自然日闭区间，无数据时 data.message 为“暂无数据”。
"""
from __future__ import annotations

import sqlite3
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from ..core.deps import AuthContext, get_db, require_roles
from ..models import tables
from ..models.schemas import DashboardOut, Result
from ..services import dashboard_service

router = APIRouter(prefix="/dashboard", tags=["汇总看板（FR-08）"])

DbDep = Annotated[sqlite3.Connection, Depends(get_db)]
SecAdminDep = Annotated[AuthContext, Depends(require_roles(tables.ROLE_SEC_ADMIN))]


@router.get(
    "/summary",
    response_model=Result[DashboardOut],
    summary="17. 安全数据汇总看板（按区间/类别/用户过滤）",
    responses={400: {"description": "日期格式错误、起止颠倒或类别非法"}},
)
def summary(
    db: DbDep,
    ctx: SecAdminDep,
    start_date: Annotated[str | None, Query(description="起始日期 YYYY-MM-DD（含）")] = None,
    end_date: Annotated[str | None, Query(description="结束日期 YYYY-MM-DD（含）")] = None,
    category: Annotated[str | None, Query(description="id_card/phone/bank_card/secret_key")] = None,
    user_id: Annotated[int | None, Query(ge=1, description="只看某个用户")] = None,
):
    data = dashboard_service.summary(db, start_date, end_date, category, user_id)
    return Result[DashboardOut](message=data["message"], data=DashboardOut(**data))
