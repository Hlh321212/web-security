"""认证与账号业务规则（第 4 章 M1、第 5.1 节注册与登录流程）。

接口只做参数解析与响应封装，判断都在这里：
- 注册：账号格式、口令强度、账号唯一（幂等，重复注册返回 409 且不产生第二条记录）
- 登录：口令校验、账号状态、签发 JWT
- 退出：把当前凭证的 jti 拉黑，立即失效
"""
from __future__ import annotations

import re
import sqlite3

from ..core import audit
from ..core.deps import AuthContext
from ..core.errors import ApiError
from ..core.security import create_access_token, hash_password, revoke_token, verify_password
from ..repositories import user_repo

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{4,32}$")
PASSWORD_MIN_LENGTH = 8
PASSWORD_MAX_LENGTH = 64


def _check_username(username: str) -> str:
    username = username.strip()
    if not USERNAME_PATTERN.match(username):
        raise ApiError(400, "账号名需为 4-32 位字母、数字或下划线")
    return username


def check_password_strength(password: str) -> None:
    """口令强度为设计补充项：第 6.2 节接口 1 只写了“校验口令强度”，未给具体阈值。

    注册与管理员重置口令共用同一套阈值，避免两条路径松紧不一。
    """
    if not PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH:
        raise ApiError(400, "口令长度需为 8-64 位")
    if any(char.isspace() for char in password):
        raise ApiError(400, "口令不能包含空白字符")
    if re.search(r"[A-Za-z]", password) is None or re.search(r"\d", password) is None:
        raise ApiError(400, "口令需同时包含字母与数字")


def public_user(row: dict) -> dict:
    """剔除 password_hash：口令不出现在界面、日志与接口返回中（第 3.1 节）。"""
    return {key: row[key] for key in ("id", "username", "role", "status", "created_at")}


def register(conn: sqlite3.Connection, username: str, password: str) -> dict:
    username = _check_username(username)
    check_password_strength(password)

    if user_repo.exists_username(conn, username):
        raise ApiError(409, "账号已存在")

    try:
        # 角色固定为普通用户：注册请求里不接受 role，防止自助提权（第 2.3 节）
        user = user_repo.create_user(conn, username, hash_password(password), role="ordinary")
    except sqlite3.IntegrityError as exc:  # 并发下唯一索引兜底
        raise ApiError(409, "账号已存在") from exc

    audit.record("注册成功", username=user["username"], user_id=user["id"])
    return public_user(user)


def login(conn: sqlite3.Connection, username: str, password: str) -> dict:
    row = user_repo.get_by_username(conn, username.strip())
    # 账号不存在与口令错误返回同一句话，避免账号枚举
    if row is None or not verify_password(password, row["password_hash"]):
        audit.record("登录失败", username=username, reason="账号或口令错误")
        raise ApiError(401, "账号或口令错误")

    if row["status"] != "normal":
        audit.record("登录被拒", username=username, reason="账号已禁用")
        raise ApiError(403, "账号已被禁用，请联系系统管理员")

    token, claims = create_access_token(row)
    audit.record("登录成功", username=row["username"], role=row["role"])
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": claims["exp"] - claims["iat"],
        "user": public_user(row),
    }


def logout(context: AuthContext) -> dict:
    revoke_token(context.claims["jti"], int(context.claims["exp"]))
    audit.record("退出登录", username=context.user["username"])
    return {"message": "已退出登录"}
