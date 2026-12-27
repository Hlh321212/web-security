"""FR-08 账号管理接口（第 6.2 节接口 18-21），仅系统管理员可用。

| 编号 | 方法   | 路径                              | 权限       |
| 18   | GET    | /api/admin/users                  | 系统管理员 |
| 19   | PUT    | /api/admin/users/{id}/status      | 系统管理员 |
| 20   | POST   | /api/admin/users/{id}/reset-password | 系统管理员 |
| 21   | DELETE | /api/admin/users/{id}             | 系统管理员 |

三条保护：不能删/禁自己，不能删掉最后一个可用系统管理员，禁用或重置口令后
该账号已签发的凭证立即失效（由 service 层推进令牌纪元实现）。
"""
from __future__ import annotations

import sqlite3
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from ..core.deps import AuthContext, get_db, require_roles
from ..models import tables
from ..models.schemas import (
    DeleteUserOut,
    ResetPasswordOut,
    ResetPasswordRequest,
    Result,
    UserOut,
    UserPageOut,
    UserStatusOut,
    UserStatusRequest,
)
from ..services import admin_service

router = APIRouter(prefix="/admin", tags=["账号管理（FR-08）"])

DbDep = Annotated[sqlite3.Connection, Depends(get_db)]
SysAdminDep = Annotated[AuthContext, Depends(require_roles(tables.ROLE_SYS_ADMIN))]
PageQuery = Annotated[int, Query(ge=1, description="页码，从 1 开始")]
PageSizeQuery = Annotated[int, Query(ge=1, le=200, description="每页条数，1-200")]


@router.get("/users", response_model=Result[UserPageOut], summary="18. 账号列表（按角色/状态过滤）")
def list_users(
    db: DbDep,
    ctx: SysAdminDep,
    role: Annotated[str | None, Query(description="ordinary / sec_admin / sys_admin")] = None,
    status: Annotated[str | None, Query(description="normal / disabled")] = None,
    page: PageQuery = 1,
    page_size: PageSizeQuery = 20,
):
    items, total = admin_service.list_users(db, role, status, page, page_size)
    return Result[UserPageOut](
        data=UserPageOut(
            total=total,
            page=page,
            page_size=page_size,
            items=[UserOut(**item) for item in items],
        )
    )


@router.put(
    "/users/{user_id}/status",
    response_model=Result[UserStatusOut],
    summary="19. 启用/禁用账号（禁用后旧凭证立即失效）",
    responses={400: {"description": "不能禁用自己 / 不能禁用最后一个系统管理员"}, 404: {"description": "账号不存在"}},
)
def set_user_status(user_id: int, payload: UserStatusRequest, db: DbDep, ctx: SysAdminDep):
    data = admin_service.set_user_status(db, ctx.user, user_id, payload.status)
    return Result[UserStatusOut](message=data["message"], data=UserStatusOut(**data))


@router.post(
    "/users/{user_id}/reset-password",
    response_model=Result[ResetPasswordOut],
    summary="20. 重置账号口令（不改角色，旧凭证立即失效）",
    responses={400: {"description": "口令强度不足"}, 404: {"description": "账号不存在"}},
)
def reset_password(
    user_id: int, payload: ResetPasswordRequest, db: DbDep, ctx: SysAdminDep
):
    data = admin_service.reset_user_password(db, ctx.user, user_id, payload.new_password)
    return Result[ResetPasswordOut](message=data["message"], data=ResetPasswordOut(**data))


@router.delete(
    "/users/{user_id}",
    response_model=Result[DeleteUserOut],
    summary="21. 注销账号（级联清除其任务、命中与副本）",
    responses={
        400: {"description": "不能删除自己 / 不能删除最后一个系统管理员"},
        404: {"description": "账号不存在"},
    },
)
def delete_user(user_id: int, db: DbDep, ctx: SysAdminDep):
    data = admin_service.delete_user(db, ctx.user, user_id)
    return Result[DeleteUserOut](message=data["message"], data=DeleteUserOut(**data))
