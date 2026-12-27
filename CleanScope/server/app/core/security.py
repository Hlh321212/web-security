"""口令哈希与 JWT 凭证（对应第 2.3 节认证与授权设计）。

口令只以 PBKDF2-HMAC-SHA256 加盐哈希落库，不存明文（第 3.1 节 password_hash）。
凭证采用 JWT：无状态、前后端分离、接口测试好做（第 1.2 节选型理由）。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from jwt import ExpiredSignatureError, InvalidTokenError

from .config import settings

PBKDF2_ITERATIONS = 200_000
_ALGORITHM = "HS256"


# --------------------------------------------------------------------------- 口令


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hash_password(password: str) -> str:
    """返回 pbkdf2_sha256$迭代次数$盐$摘要，自带参数便于以后平滑升级迭代次数。"""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return "pbkdf2_sha256$%d$%s$%s" % (PBKDF2_ITERATIONS, _b64e(salt), _b64e(digest))


def verify_password(password: str, stored: str) -> bool:
    """恒定时间比较，避免通过响应时间侧信道猜口令。"""
    try:
        algorithm, iterations, salt, digest = stored.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        calculated = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), _b64d(salt), int(iterations)
        )
        return hmac.compare_digest(calculated, _b64d(digest))
    except (ValueError, TypeError):
        return False


# --------------------------------------------------------------------------- JWT


class TokenError(Exception):
    """凭证不可用（签名错误、格式错误、已过期），由依赖层翻译成 401。"""


def create_access_token(user: dict) -> tuple[str, dict]:
    """签发凭证，返回 (token, claims)。claims 里的 jti 供退出登录时拉黑。

    签发时间要保证晚于该账号的令牌纪元：纪元按秒记，重置口令后立刻重新登录
    可能与纪元落在同一秒，这里把 iat 抬到纪元之后，避免新凭证被自己误判为过期。
    """
    issued_at = datetime.now(timezone.utc)
    with _lock:
        epoch = _epochs.get(int(user["id"]))
    if epoch is not None and int(issued_at.timestamp()) <= epoch:
        issued_at = datetime.fromtimestamp(epoch + 1, timezone.utc)
    expires_at = issued_at + timedelta(minutes=settings.token_expire_minutes)
    claims = {
        "sub": str(user["id"]),
        "username": user["username"],
        "role": user["role"],
        "jti": uuid.uuid4().hex,
        "iss": settings.token_issuer,
        "iat": int(issued_at.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(claims, settings.secret_key, algorithm=_ALGORITHM)
    return token, claims


def decode_access_token(token: str) -> dict:
    try:
        return jwt.decode(
            token,
            settings.secret_key,
            algorithms=[_ALGORITHM],
            issuer=settings.token_issuer,
            options={"require": ["exp", "iat", "sub", "jti"]},
        )
    except ExpiredSignatureError as exc:
        raise TokenError("凭证已过期") from exc
    except InvalidTokenError as exc:
        raise TokenError("凭证无效") from exc


# --------------------------------------------------------------- 退出登录黑名单
# 凭证是无状态的，退出登录靠 jti 黑名单让当前凭证立即失效（第 6.2 节接口 3）。
# 单机演示用进程内字典即可；若要跨进程/重启后仍生效，需要新增一张凭证表，
# 这会突破第 3 章“4 张表”的设计，故留作后续演进项，README 已说明。
_revoked: dict[str, int] = {}
_lock = threading.Lock()


def revoke_token(jti: str, expires_at: int) -> None:
    with _lock:
        _revoked[jti] = int(expires_at)


def is_revoked(jti: str) -> bool:
    now = int(datetime.now(timezone.utc).timestamp())
    with _lock:
        expires_at = _revoked.get(jti)
        if expires_at is None:
            return False
        if expires_at < now:  # 已自然过期，顺手清理
            _revoked.pop(jti, None)
            return False
        return True


# ------------------------------------------------------------- 用户令牌纪元
# 禁用账号 / 重置口令后，该账号此前签发的凭证必须立刻作废（FR-08）。
# 逐条拉黑要枚举所有 jti，代价高；改为按用户记一个“纪元时间戳”：
# 令牌 iat 早于纪元即视为过期。同样只放进程内存，与 jti 黑名单同口径。
_epochs: dict[int, int] = {}


def bump_epoch(user_id: int) -> None:
    """让某账号截至此刻签发的所有凭证失效。"""
    with _lock:
        _epochs[int(user_id)] = int(datetime.now(timezone.utc).timestamp())


def is_stale(user_id: int, issued_at: int) -> bool:
    with _lock:
        epoch = _epochs.get(int(user_id))
    # 纪元按秒记，同一秒内签发的旧凭证也要作废，故用 <=（新凭证的 iat 已被抬到纪元之后）
    return epoch is not None and int(issued_at) <= epoch
