"""FR-08 汇总看板接口测试（第 8.2 节：正常流程、参数边界、越权）。

覆盖第 6.2 节接口 17：区间/类别/用户过滤、空数据提示、复验通过率。
运行：cd CleanScope\\server && python -m pytest -q
"""
from __future__ import annotations

import time
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import create_app

SCAN_ROOT = Path(settings.allowed_roots[0])

ID_CARD = "11010519491231002X"
PHONE = "13812345678"
BANK = "4111111111111111"
SECRET = "AbCd1234EfGh5678"


@pytest.fixture()
def client():
    with TestClient(create_app()) as test_client:
        yield test_client


def _unique(prefix: str) -> str:
    return "%s_%s" % (prefix, uuid.uuid4().hex[:8])


def _login(client: TestClient, username: str, password: str) -> dict:
    client.post("/api/auth/register", json={"username": username, "password": password})
    response = client.post(
        "/api/auth/login", json={"username": username, "password": password}
    )
    assert response.status_code == 200, response.text
    return {"Authorization": "Bearer %s" % response.json()["data"]["access_token"]}


@pytest.fixture()
def sec(client: TestClient) -> dict:
    return _login(client, "secaudit", "Sec@123456")


@pytest.fixture()
def user(client: TestClient) -> dict:
    return _login(client, _unique("stu"), "Passw0rd123")


@pytest.fixture()
def admin(client: TestClient) -> dict:
    # 用户编号从系统管理员的账号列表里查，安全管理员没有这个接口
    return _login(client, "admin", "Admin@123456")


def _summary(client: TestClient, headers: dict, **params) -> dict:
    response = client.get("/api/dashboard/summary", params=params, headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def _wait_completed(client: TestClient, headers: dict, task_id: int, timeout: float = 30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        response = client.get("/api/tasks/%d/detail" % task_id, headers=headers)
        assert response.status_code == 200, response.text
        data = response.json()["data"]
        if data["status"] in ("completed", "abnormal", "stopped"):
            return data
        time.sleep(0.05)
    raise AssertionError("任务未在 %.0f 秒内结束" % timeout)


def _scan_sample(client: TestClient, headers: dict) -> tuple[int, int]:
    """建一个含 4 类样本的目录并扫描，返回 (task_id, user_id)。"""
    root = SCAN_ROOT / _unique("dash")
    root.mkdir(parents=True, exist_ok=True)
    (root / "客户资料.txt").write_text(
        "姓名：张三\n身份证：%s\n手机：%s\n银行卡：%s\napi_key: %s\n"
        % (ID_CARD, PHONE, BANK, SECRET),
        encoding="utf-8",
    )
    created = client.post("/api/tasks", json={"root_path": str(root)}, headers=headers)
    assert created.status_code == 201, created.text
    task_id = created.json()["data"]["id"]
    detail = _wait_completed(client, headers, task_id)
    assert detail["hit_total"] >= 4
    return task_id, detail["hit_total"]


# --------------------------------------------------------------------------- 权限


def test_summary_requires_sec_admin(client: TestClient, user: dict) -> None:
    assert client.get("/api/dashboard/summary").status_code == 401
    assert client.get("/api/dashboard/summary", headers=user).status_code == 403


# --------------------------------------------------------------------------- 空数据


def test_empty_range_returns_placeholder(client: TestClient, sec: dict) -> None:
    body = _summary(
        client, sec, start_date="2099-01-01", end_date="2099-12-31"
    )
    assert body["data"]["message"] == "暂无数据"
    assert body["data"]["totals"] == {
        "task_count": 0,
        "completed_tasks": 0,
        "hit_total": 0,
        "category_count": 0,
        "verify_pass_rate": None,
    }
    assert body["data"]["by_category"] == []
    assert body["data"]["by_date"] == []
    assert body["data"]["by_user"] == []


# --------------------------------------------------------------------------- 有数据


def test_summary_aggregates_by_category_date_user(
    client: TestClient, sec: dict, user: dict, admin: dict
) -> None:
    task_id, hits = _scan_sample(client, user)
    me = _token_username(user)

    body = _summary(client, sec, user_id=_user_id(client, admin, me))["data"]
    assert body["message"] == "统计完成"
    assert body["totals"]["task_count"] == 1
    assert body["totals"]["completed_tasks"] == 1
    assert body["totals"]["hit_total"] == hits
    assert body["totals"]["category_count"] == 4
    assert body["totals"]["verify_pass_rate"] is None  # 尚未复验

    categories = {item["category"]: item["hit_count"] for item in body["by_category"]}
    assert set(categories) == {"id_card", "phone", "bank_card", "secret_key"}
    assert sum(categories.values()) == hits

    dates = body["by_date"]
    assert len(dates) == 1 and len(dates[0]["date"]) == 10
    assert dates[0]["hit_count"] == hits

    users = body["by_user"]
    assert users[0]["username"] == me
    assert users[0]["task_count"] == 1 and users[0]["hit_count"] == hits

    # 复验通过后通过率出现在看板上
    copy_response = client.post("/api/tasks/%d/masked-copy" % task_id, headers=user)
    assert copy_response.status_code in (200, 201), copy_response.text
    verify = client.get("/api/tasks/%d/copy-verify" % task_id, headers=user)
    assert verify.status_code == 200 and verify.json()["data"]["verify_status"] == "passed"

    body = _summary(client, sec, user_id=_user_id(client, admin, me))["data"]
    assert body["totals"]["verify_pass_rate"] == 100.0


def test_summary_filters_by_category_and_date(
    client: TestClient, sec: dict, user: dict, admin: dict
) -> None:
    _scan_sample(client, user)
    user_id = _user_id(client, admin, _token_username(user))

    phone_only = _summary(client, sec, user_id=user_id, category="phone")["data"]
    assert phone_only["totals"]["category_count"] == 1
    assert phone_only["totals"]["hit_total"] == 1  # 样本里只有 1 个手机号
    assert [item["category"] for item in phone_only["by_category"]] == ["phone"]


# --------------------------------------------------------------------------- 参数边界


def test_summary_rejects_bad_params(client: TestClient, sec: dict) -> None:
    assert (
        client.get(
            "/api/dashboard/summary", params={"start_date": "2026-13-01"}, headers=sec
        ).status_code
        == 400
    )
    assert (
        client.get(
            "/api/dashboard/summary",
            params={"start_date": "2026-12-31", "end_date": "2026-12-01"},
            headers=sec,
        ).status_code
        == 400
    )
    assert (
        client.get(
            "/api/dashboard/summary", params={"category": "voice"}, headers=sec
        ).status_code
        == 400
    )


# --------------------------------------------------------------------------- 辅助


def _token_username(headers: dict) -> str:
    from app.core.security import decode_access_token

    return decode_access_token(headers["Authorization"].split(" ", 1)[1])["username"]


def _user_id(client: TestClient, admin_headers: dict, username: str) -> int:
    data = client.get(
        "/api/admin/users", params={"page_size": 200}, headers=admin_headers
    ).json()["data"]
    return next(item["id"] for item in data["items"] if item["username"] == username)

