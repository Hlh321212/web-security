"""FR-07 规则库接口（第 6.2 节接口 13-16）。

| 编号 | 方法   | 路径                     | 权限         |
| 13   | GET    | /api/rules               | 安全管理员   |
| 14   | POST   | /api/rules               | 安全管理员   |
| 15   | PUT    | /api/rules/{id}/status   | 安全管理员   |
| 16   | DELETE | /api/rules/{id}          | 安全管理员   |

规则决定“扫什么”，普通用户不可见、不可改；新增默认禁用，避免未经确认的模式
立刻影响生产扫描。
"""
from __future__ import annotations

import sqlite3
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status

from ..core.deps import AuthContext, get_db, require_roles
from ..models import tables
from ..models.schemas import (
    CreateRuleRequest,
    DeleteRuleOut,
    Result,
    RuleOut,
    RulePageOut,
    RuleStatusRequest,
)
from ..services import rule_service

router = APIRouter(prefix="/rules", tags=["规则库（FR-07）"])

DbDep = Annotated[sqlite3.Connection, Depends(get_db)]
SecAdminDep = Annotated[AuthContext, Depends(require_roles(tables.ROLE_SEC_ADMIN))]
PageQuery = Annotated[int, Query(ge=1, description="页码，从 1 开始")]
PageSizeQuery = Annotated[int, Query(ge=1, le=200, description="每页条数，1-200")]


@router.get("", response_model=Result[RulePageOut], summary="13. 规则列表（默认不含已删除）")
def list_rules(
    db: DbDep,
    ctx: SecAdminDep,
    category: Annotated[str | None, Query(description="按类别过滤")] = None,
    include_deleted: Annotated[bool, Query(description="是否包含逻辑删除的规则")] = False,
    page: PageQuery = 1,
    page_size: PageSizeQuery = 20,
):
    items, total = rule_service.list_rules(db, category, include_deleted, page, page_size)
    return Result[RulePageOut](
        data=RulePageOut(
            total=total,
            page=page,
            page_size=page_size,
            items=[RuleOut(**item) for item in items],
        )
    )


@router.post(
    "",
    response_model=Result[RuleOut],
    status_code=status.HTTP_201_CREATED,
    summary="14. 新增规则（默认禁用，需再启用）",
    responses={
        400: {"description": "正则不可编译 / 类别非法 / 规则数超上限"},
        409: {"description": "规则名称重复"},
    },
)
def create_rule(payload: CreateRuleRequest, db: DbDep, ctx: SecAdminDep):
    rule = rule_service.create_rule(
        db, ctx.user, payload.name, payload.category, payload.pattern, payload.mask_policy
    )
    return Result[RuleOut](message="规则已创建，默认禁用，请确认后启用", data=RuleOut(**rule))


@router.put(
    "/{rule_id}/status",
    response_model=Result[RuleOut],
    summary="15. 启用/禁用规则",
    responses={404: {"description": "规则不存在"}, 409: {"description": "规则已删除"}},
)
def set_rule_status(rule_id: int, payload: RuleStatusRequest, db: DbDep, ctx: SecAdminDep):
    rule = rule_service.set_rule_status(db, ctx.user, rule_id, payload.enabled)
    return Result[RuleOut](
        message="规则已启用" if payload.enabled else "规则已禁用", data=RuleOut(**rule)
    )


@router.delete(
    "/{rule_id}",
    response_model=Result[DeleteRuleOut],
    summary="16. 逻辑删除规则（历史命中保留）",
    responses={404: {"description": "规则不存在"}, 409: {"description": "规则已删除"}},
)
def delete_rule(rule_id: int, db: DbDep, ctx: SecAdminDep):
    result = rule_service.delete_rule(db, ctx.user, rule_id)
    return Result[DeleteRuleOut](message=result["message"], data=DeleteRuleOut(**result))
