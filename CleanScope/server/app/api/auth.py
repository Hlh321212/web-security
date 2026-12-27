"""FR-01 认证与账号接口（第 6.2 节接口清单的第 1-3 号）。

| 编号 | 方法 | 路径                 | 权限   |
| 1    | POST | /api/auth/register   | 未登录 |
| 2    | POST | /api/auth/login      | 未登录 |
| 3    | POST | /api/auth/logout     | 登录   |
"""
from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, status

from ..core.deps import AuthContext, get_auth_context, get_db
from ..models.schemas import LoginOut, LoginRequest, MessageOut, RegisterRequest, Result, UserOut
from ..services import auth_service

router = APIRouter(prefix="/auth", tags=["认证与账号（FR-01）"])


@router.post(
    "/register",
    response_model=Result[UserOut],
    status_code=status.HTTP_201_CREATED,
    summary="自助注册（仅普通用户）",
    responses={400: {"description": "账号格式或口令强度不合法"}, 409: {"description": "账号已存在"}},
)
def register(payload: RegisterRequest, db: sqlite3.Connection = Depends(get_db)) -> Result[UserOut]:
    user = auth_service.register(db, payload.username, payload.password)
    return Result[UserOut](data=UserOut(**user))


@router.post(
    "/login",
    response_model=Result[LoginOut],
    summary="登录并签发 JWT 凭证",
    responses={401: {"description": "账号或口令错误"}, 403: {"description": "账号已被禁用"}},
)
def login(payload: LoginRequest, db: sqlite3.Connection = Depends(get_db)) -> Result[LoginOut]:
    result = auth_service.login(db, payload.username, payload.password)
    return Result[LoginOut](data=LoginOut(**result))


@router.post(
    "/logout",
    response_model=Result[MessageOut],
    summary="退出登录（当前凭证立即失效）",
    responses={401: {"description": "凭证缺失、无效或已失效"}},
)
def logout(context: AuthContext = Depends(get_auth_context)) -> Result[MessageOut]:
    return Result[MessageOut](data=MessageOut(**auth_service.logout(context)))
