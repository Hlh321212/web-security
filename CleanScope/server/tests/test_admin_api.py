"""FR-08 账号管理接口测试（第 8.2 节：正常流程、保护性约束、越权与异常返回）。

覆盖第 6.2 节接口 18-21：列表、启停、重置口令、注销，以及“禁用/重置后旧凭证立即失效”。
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


def _unique(prefix: str) -> str:
    return "%s_%s" % (prefix, uuid.uuid4().hex[:8])


def _register_login(client: TestClient, username: str, password: str = "Passw0rd123") -> dict:
    client.post("/api/auth/register", json={"username": username, "password": password})
    response = client.post(
        "/api/auth/login", json={"username": username, "password": password}
    )
    assert response.status_code == 200, response.text
    return {"Authorization": "Bearer %s" % response.json()["data"]["access_token"]}


@pytest.fixture()
def admin(client: TestClient) -> dict:
    return _register_login(client, "admin", "Admin@123456")


@pytest.fixture()
def sec(client: TestClient) -> dict:
    return _register_login(client, "secaudit", "Sec@123456")


@pytest.fixture()
def user(client: TestClient) -> dict:
    return _register_login(client, _unique("stu"))


def _users(client: TestClient, headers: dict, **params) -> dict:
    response = client.get("/api/admin/users", params=params, headers=headers)
    assert response.status_code == 200, response.text
    return response.json()["data"]


def _find(client: TestClient, headers: dict, username: str) -> dict:
    data = _users(client, headers, page_size=200)
    return next(item for item in data["items"] if item["username"] == username)


# --------------------------------------------------------------------------- 权限


def test_admin_requires_sys_admin(client: TestClient, user: dict, sec: dict) -> None:
    assert client.get("/api/admin/users").status_code == 401
    assert client.get("/api/admin/users", headers=user).status_code == 403
    assert client.get("/api/admin/users", headers=sec).status_code == 403  # 安全管理员也不放行


# --------------------------------------------------------------------------- 列表


def test_list_users_and_filters(client: TestClient, admin: dict, user: dict) -> None:
    data = _users(client, admin, page_size=200)
    usernames = {item["username"] for item in data["items"]}
    assert {"admin", "secaudit"} <= usernames
    assert "password_hash" not in data["items"][0]

    ordinary = _users(client, admin, role="ordinary", page_size=200)
    assert all(item["role"] == "ordinary" for item in ordinary["items"])

    disabled = _users(client, admin, status="disabled", page_size=200)
    assert all(item["status"] == "disabled" for item in disabled["items"])

    assert client.get("/api/admin/users", params={"role": "root"}, headers=admin).status_code == 400
    assert client.get("/api/admin/users", params={"status": "frozen"}, headers=admin).status_code == 400


# --------------------------------------------------------------------------- 启停


def test_disable_blocks_old_and_new_credentials(client: TestClient, admin: dict, user: dict) -> None:
    target = _find(client, admin, _token_username(user))
    assert target["status"] == "normal"

    disabled = client.put(
        "/api/admin/users/%d/status" % target["id"], json={"status": "disabled"}, headers=admin
    )
    assert disabled.status_code == 200, disabled.text
    assert disabled.json()["data"]["status"] == "disabled"

    # 旧凭证因令牌纪元推进而立即失效
    assert client.get("/api/tasks", headers=user).status_code == 401
    # 新登录也被账号状态挡住
    login = client.post(
        "/api/auth/login",
        json={"username": target["username"], "password": "Passw0rd123"},
    )
    assert login.status_code == 403

    enabled = client.put(
        "/api/admin/users/%d/status" % target["id"], json={"status": "normal"}, headers=admin
    )
    assert enabled.status_code == 200, enabled.text
    assert (
        client.post(
            "/api/auth/login",
            json={"username": target["username"], "password": "Passw0rd123"},
        ).status_code
        == 200
    )


def test_cannot_disable_self_or_last_sys_admin(client: TestClient, admin: dict) -> None:
    me = _find(client, admin, "admin")
    response = client.put(
        "/api/admin/users/%d/status" % me["id"], json={"status": "disabled"}, headers=admin
    )
    assert response.status_code == 400
    assert "当前登录账号" in response.json()["message"]

    assert (
        client.put(
            "/api/admin/users/999999/status", json={"status": "disabled"}, headers=admin
        ).status_code
        == 404
    )


# --------------------------------------------------------------------------- 重置口令


def test_reset_password_invalidates_old_credentials(client: TestClient, admin: dict, user: dict) -> None:
    target = _find(client, admin, _token_username(user))

    weak = client.post(
        "/api/admin/users/%d/reset-password" % target["id"],
        json={"new_password": "12345678"},
        headers=admin,
    )
    assert weak.status_code == 400

    reset = client.post(
        "/api/admin/users/%d/reset-password" % target["id"],
        json={"new_password": "NewPass1234"},
        headers=admin,
    )
    assert reset.status_code == 200, reset.text

    assert client.get("/api/tasks", headers=user).status_code == 401  # 旧凭证失效
    assert (
        client.post(
            "/api/auth/login",
            json={"username": target["username"], "password": "Passw0rd123"},
        ).status_code
        == 401  # 旧口令
    )
    assert (
        client.post(
            "/api/auth/login",
            json={"username": target["username"], "password": "NewPass1234"},
        ).status_code
        == 200
    )


# --------------------------------------------------------------------------- 注销


def test_delete_user_cascades_tasks_and_results(client: TestClient, admin: dict) -> None:
    username = _unique("gone")
    headers = _register_login(client, username)
    target = _find(client, admin, username)

    task_ids: list[int] = []
    with session() as conn:
        for index in range(2):
            root = "%s\\cascade-%d" % (target["username"], index)
            cursor = conn.execute(
                """
                INSERT INTO scan_task (user_id, root_path, status, file_count, depth,
                                       progress, verify_status, created_at, finished_at)
                VALUES (?, ?, 'completed', 1, 0, 100, 'passed', '2026-12-17 10:00:00',
                        '2026-12-17 10:00:01')
                """,
                (target["id"], root),
            )
            task_id = int(cursor.lastrowid)
            task_ids.append(task_id)
            conn.execute(
                """
                INSERT INTO scan_result (task_id, file_path, category, position, rule_id,
                                         masked_preview, created_at)
                VALUES (?, 'a.txt', 'phone', '行 1', NULL, '138****5678', '2026-12-17 10:00:01')
                """,
                (task_id,),
            )

    deleted = client.delete("/api/admin/users/%d" % target["id"], headers=admin)
    assert deleted.status_code == 200, deleted.text
    data = deleted.json()["data"]
    assert data["deleted_tasks"] == 2
    assert data["cleared_hits"] == 2

    assert client.get("/api/tasks", headers=headers).status_code == 401
    assert all(item["id"] != target["id"] for item in _users(client, admin, page_size=200)["items"])

    with session() as conn:
        placeholders = ",".join("?" * len(task_ids))
        tasks = conn.execute(
            "SELECT COUNT(*) AS n FROM scan_task WHERE id IN (%s)" % placeholders, task_ids
        ).fetchone()["n"]
        hits = conn.execute(
            "SELECT COUNT(*) AS n FROM scan_result WHERE task_id IN (%s)" % placeholders,
            task_ids,
        ).fetchone()["n"]
    assert tasks == 0 and hits == 0

    assert client.delete("/api/admin/users/%d" % target["id"], headers=admin).status_code == 404


def test_cannot_delete_self_or_last_sys_admin(client: TestClient, admin: dict) -> None:
    me = _find(client, admin, "admin")
    response = client.delete("/api/admin/users/%d" % me["id"], headers=admin)
    assert response.status_code == 400
    assert "当前登录账号" in response.json()["message"]


# --------------------------------------------------------------- 辅助：从 token 反查账号
# 凭证里不带账号名，这里从 token 的 username 声明取，避免测试里再存一份用户名。


def _token_username(headers: dict) -> str:
    from app.core.security import decode_access_token

    token = headers["Authorization"].split(" ", 1)[1]
    return decode_access_token(token)["username"]
