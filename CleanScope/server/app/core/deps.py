"""请求级依赖：数据库连接、凭证解析、角色校验（第 2.2 节接入层职责）。

三类角色：普通用户 ordinary、安全管理员 sec_admin、系统管理员 sys_admin。
凭证缺失/过期按 401；角色不符或访问他人资源按 403，并写入留痕。
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Iterator

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from ..repositories import user_repo
from . import audit
from .database import connect
from .errors import ApiError
from .security import TokenError, decode_access_token, is_revoked, is_stale

_bearer = HTTPBearer(auto_error=False, description="登录接口签发的 JWT 凭证")


@dataclass
class AuthContext:
    """一次请求的认证结果：当前用户 + 本次凭证的 claims（退出登录要用 jti）。"""

    user: dict
    claims: dict


def get_db() -> Iterator[sqlite3.Connection]:
    """一次请求一条连接：正常结束提交，抛异常回滚，最后关闭。

    提交放在这里而不是各 repository 里，避免“接口调了两次仓储就要提交两次”的漏提交。
    """
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "-"


def get_auth_context(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: sqlite3.Connection = Depends(get_db),
) -> AuthContext:
    if credentials is None:
        audit.record(
            "未认证访问",
            ip=_client_ip(request),
            method=request.method,
            path=request.url.path,
            reason="缺少凭证",
        )
        raise ApiError(401, "未提供认证凭证")

    try:
        claims = decode_access_token(credentials.credentials)
    except TokenError as exc:
        audit.record(
            "未认证访问",
            ip=_client_ip(request),
            method=request.method,
            path=request.url.path,
            reason=str(exc),
        )
        raise ApiError(401, "凭证无效或已过期，请重新登录") from exc

    if is_revoked(claims["jti"]):
        audit.record(
            "未认证访问",
            ip=_client_ip(request),
            method=request.method,
            path=request.url.path,
            reason="凭证已退出",
        )
        raise ApiError(401, "凭证已失效，请重新登录")

    if is_stale(int(claims["sub"]), int(claims["iat"])):
        audit.record(
            "未认证访问",
            ip=_client_ip(request),
            method=request.method,
            path=request.url.path,
            reason="禁用或重置口令后凭证作废",
        )
        raise ApiError(401, "凭证已失效，请重新登录")

    user = user_repo.get_by_id(db, int(claims["sub"]))
    if user is None:
        raise ApiError(401, "凭证对应的账号不存在")

    # 账号状态以库为准：禁用/删除后会话立即失效（第 5.3 节）
    if user["status"] != "normal":
        audit.record(
            "登录态失效",
            ip=_client_ip(request),
            username=user["username"],
            reason="账号已禁用",
        )
        raise ApiError(403, "账号已被禁用")

    return AuthContext(user=user, claims=claims)


def get_current_user(context: AuthContext = Depends(get_auth_context)) -> dict:
    """只关心“是谁”的场景用这个，少写一层解包。"""
    return context.user


def require_roles(*roles: str):
    """角色依赖工厂：@router.get(..., dependencies=[Depends(require_roles("sec_admin"))])"""

    allowed = set(roles)

    def checker(
        request: Request, context: AuthContext = Depends(get_auth_context)
    ) -> AuthContext:
        if context.user["role"] not in allowed:
            audit.record(
                "越权访问",
                ip=_client_ip(request),
                method=request.method,
                path=request.url.path,
                username=context.user["username"],
                role=context.user["role"],
                required="/".join(sorted(allowed)),
            )
            raise ApiError(403, "无权访问该资源")
        return context

    return checker
