"""FR-01 接口测试（第 8.2 节：接口测试覆盖正常流程、边界值、幂等与异常返回）。

运行：cd CleanScope\\server && python -m pytest -q
"""
from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from app.core.database import session
from app.main import create_app


@pytest.fixture()
def client():
    with TestClient(create_app()) as test_client:
        yield test_client


def _username(prefix: str = "user") -> str:
    """每次测试用独立账号名，避免共享数据库时互相干扰。"""
    return "%s_%s" % (prefix, uuid.uuid4().hex[:8])


def _register(client: TestClient, username: str, password: str = "Passw0rd123"):
    return client.post(
        "/api/auth/register", json={"username": username, "password": password}
    )


def _login(client: TestClient, username: str, password: str = "Passw0rd123"):
    return client.post(
        "/api/auth/login", json={"username": username, "password": password}
    )


def _auth(token: str) -> dict:
    return {"Authorization": "Bearer %s" % token}


def test_register_login_logout_roundtrip(client: TestClient) -> None:
    username = _username()

    created = _register(client, username)
    assert created.status_code == 201
    body = created.json()
    assert body["code"] == 0
    assert body["data"]["username"] == username
    assert body["data"]["role"] == "ordinary"
    assert body["data"]["status"] == "normal"
    assert "password_hash" not in body["data"]

    logged_in = _login(client, username)
    assert logged_in.status_code == 200
    token = logged_in.json()["data"]["access_token"]
    assert logged_in.json()["data"]["user"]["username"] == username

    logged_out = client.post("/api/auth/logout", headers=_auth(token))
    assert logged_out.status_code == 200
    assert logged_out.json()["data"]["message"] == "已退出登录"

    # 已退出的凭证立即失效（不依赖服务端会话）
    again = client.post("/api/auth/logout", headers=_auth(token))
    assert again.status_code == 401
    assert again.json()["code"] == 401


def test_duplicate_register_returns_409_without_second_record(client: TestClient) -> None:
    username = _username()
    assert _register(client, username).status_code == 201

    duplicate = _register(client, username)
    assert duplicate.status_code == 409
    assert duplicate.json()["message"] == "账号已存在"

    with session() as conn:
        count = conn.execute(
            "SELECT COUNT(*) AS n FROM sys_user WHERE username = ?", (username,)
        ).fetchone()["n"]
    assert count == 1


@pytest.mark.parametrize(
    "username,password,expected",
    [
        ("abc", "Passw0rd123", 400),      # 账号名 3 位，低于下限
        ("a" * 33, "Passw0rd123", 400),   # 账号名 33 位，超过上限
        ("user-ok", "Passw0rd123", 400),  # 含非法字符 '-'
    ],
)
def test_register_username_boundaries(client: TestClient, username: str, password: str, expected: int) -> None:
    response = _register(client, username, password)
    assert response.status_code == expected, response.text


def test_register_username_lower_bound_accepted(client: TestClient) -> None:
    assert _register(client, "u" + uuid.uuid4().hex[:3], "Passw0rd123").status_code == 201


@pytest.mark.parametrize(
    "password,expected",
    [
        ("Passw0r", 400),        # 7 位，低于下限
        ("12345678", 400),       # 纯数字
        ("abcdefgh", 400),       # 纯字母
        ("Pass 0rd123", 400),    # 含空白
        ("A1" * 32 + "b", 400),  # 65 位，超过上限
        ("Abcde123", 201),       # 8 位，恰为下限
        ("A1" * 32, 201),        # 64 位，恰为上限
    ],
)
def test_register_password_strength(client: TestClient, password: str, expected: int) -> None:
    response = _register(client, _username("pwd"), password)
    assert response.status_code == expected, response.text


def test_register_ignores_role_in_payload(client: TestClient) -> None:
    """自助注册不能提权：请求里带 role 也不生效（第 2.3 节）。"""
    username = _username()
    response = client.post(
        "/api/auth/register",
        json={"username": username, "password": "Passw0rd123", "role": "sys_admin"},
    )
    assert response.status_code == 201
    assert response.json()["data"]["role"] == "ordinary"


def test_login_wrong_password_returns_401(client: TestClient) -> None:
    username = _username()
    assert _register(client, username).status_code == 201

    wrong = _login(client, username, "Wrong0Pass")
    assert wrong.status_code == 401
    assert wrong.json()["message"] == "账号或口令错误"

    missing = _login(client, _username("nobody"), "Passw0rd123")
    assert missing.status_code == 401
    # 账号不存在与口令错误文案一致，避免账号枚举
    assert missing.json()["message"] == wrong.json()["message"]


def test_login_missing_field_returns_400(client: TestClient) -> None:
    response = client.post("/api/auth/login", json={"username": _username()})
    assert response.status_code == 400
    assert response.json()["code"] == 400
    assert response.json()["detail"][0]["field"] == "password"


def test_logout_without_token_returns_401(client: TestClient) -> None:
    response = client.post("/api/auth/logout")
    assert response.status_code == 401
    assert response.json()["code"] == 401


def test_invalid_token_returns_401(client: TestClient) -> None:
    response = client.post("/api/auth/logout", headers=_auth("not-a-jwt"))
    assert response.status_code == 401


def test_disabled_account_cannot_login_and_session_drops(client: TestClient) -> None:
    username = _username()
    assert _register(client, username).status_code == 201
    token = _login(client, username).json()["data"]["access_token"]

    with session() as conn:
        conn.execute(
            "UPDATE sys_user SET status = 'disabled' WHERE username = ?", (username,)
        )

    blocked = _login(client, username)
    assert blocked.status_code == 403
    assert blocked.json()["message"].startswith("账号已被禁用")

    # 账号状态变更对已签发的会话立即生效
    stale = client.post("/api/auth/logout", headers=_auth(token))
    assert stale.status_code == 403
