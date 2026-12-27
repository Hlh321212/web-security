"""FR-07 规则库接口测试（第 8.2 节：正常流程、边界值、越权与异常返回）。

覆盖第 6.2 节接口 13-16：列表/新增/启停/逻辑删除，以及“新增默认禁用 → 启用后才参与匹配”。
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
DEFAULT_RULE_COUNT = 4  # init_db 写入的默认规则数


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


def _create_rule(client: TestClient, headers: dict, **overrides):
    payload = {
        "name": _unique("规则"),
        # 用 secret_key 类别：该类别没有校验位检查，自定义模式能直接命中，
        # 便于验证“新增默认禁用 → 启用后才参与匹配”
        "category": "secret_key",
        "pattern": r"EMP-\d{5}",
        "mask_policy": "keep_prefix=4;keep_suffix=2",
    }
    payload.update(overrides)
    return client.post("/api/rules", json=payload, headers=headers)


def _list_rules(client: TestClient, headers: dict, **params) -> dict:
    response = client.get("/api/rules", params=params, headers=headers)
    assert response.status_code == 200, response.text
    return response.json()["data"]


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


# --------------------------------------------------------------------------- 权限


def test_rules_require_auth_and_sec_admin(client: TestClient, user: dict) -> None:
    assert client.get("/api/rules").status_code == 401
    assert client.get("/api/rules", headers=user).status_code == 403
    assert client.post("/api/rules", json={}, headers=user).status_code == 403


# --------------------------------------------------------------------------- 列表


def test_list_returns_seeded_rules(client: TestClient, sec: dict) -> None:
    data = _list_rules(client, sec)
    assert data["total"] >= DEFAULT_RULE_COUNT
    first = data["items"][0]
    assert {"id", "name", "category", "pattern", "mask_policy", "enabled", "deleted"} <= set(first)


def test_list_filters_by_category_and_pagination(client: TestClient, sec: dict) -> None:
    data = _list_rules(client, sec, category="secret_key", page_size=50)
    assert data["total"] >= 1
    assert all(item["category"] == "secret_key" for item in data["items"])

    paged = _list_rules(client, sec, page=1, page_size=2)
    assert paged["page_size"] == 2
    assert len(paged["items"]) <= 2

    assert client.get("/api/rules", params={"category": "unknown"}, headers=sec).status_code == 400


# --------------------------------------------------------------------------- 新增


def test_create_rule_disabled_by_default(client: TestClient, sec: dict) -> None:
    created = _create_rule(client, sec)
    assert created.status_code == 201, created.text
    rule = created.json()["data"]
    assert rule["enabled"] is False  # 设计口径：新增默认禁用
    assert rule["deleted"] is False
    assert rule["updated_by"] is not None


def test_create_rule_ignores_enabled_field(client: TestClient, sec: dict) -> None:
    # 请求里夹带 enabled=true 也不该绕过“先禁用再启用”的流程
    created = _create_rule(client, sec, enabled=True)
    assert created.status_code == 201, created.text
    assert created.json()["data"]["enabled"] is False


def test_create_rule_validations(client: TestClient, sec: dict) -> None:
    bad_regex = _create_rule(client, sec, pattern="([0-9")
    assert bad_regex.status_code == 400
    assert "无法编译" in bad_regex.json()["message"]

    bad_category = _create_rule(client, sec, category="voice")
    assert bad_category.status_code == 400

    bad_policy = _create_rule(client, sec, mask_policy="keep=3")
    assert bad_policy.status_code == 400

    reserved_name = _create_rule(client, sec, name="【已删除】手工规则")
    assert reserved_name.status_code == 400

    empty_name = _create_rule(client, sec, name="   ")
    assert empty_name.status_code == 400


def test_create_rule_duplicate_name_conflicts(client: TestClient, sec: dict) -> None:
    name = _unique("重名")
    assert _create_rule(client, sec, name=name).status_code == 201
    again = _create_rule(client, sec, name=name)
    assert again.status_code == 409


def test_create_rule_limit(client: TestClient, sec: dict, monkeypatch) -> None:
    from types import SimpleNamespace

    from app.services import rule_service

    current = _list_rules(client, sec)["total"]
    # Settings 是冻结 dataclass，这里用同名字段的替身把上限压到“刚好已满”
    monkeypatch.setattr(rule_service, "settings", SimpleNamespace(max_rules=current))
    response = _create_rule(client, sec)
    assert response.status_code == 400
    assert "上限" in response.json()["message"]


# --------------------------------------------------------------------------- 启停与删除


def test_enable_rule_then_scans_and_status_404(client: TestClient, sec: dict, user: dict) -> None:
    rule = _create_rule(client, sec, pattern=r"EMP-\d{5}").json()["data"]

    root = SCAN_ROOT / _unique("rule-enable")
    root.mkdir(parents=True, exist_ok=True)
    (root / "staff.txt").write_text("工号 EMP-12345\n", encoding="utf-8")

    # 未启用：工号不该被识别
    before = client.post("/api/tasks", json={"root_path": str(root)}, headers=user)
    assert before.status_code == 201, before.text
    before_detail = _wait_completed(client, user, before.json()["data"]["id"])
    assert before_detail["hit_total"] == 0

    enabled = client.put(
        "/api/rules/%d/status" % rule["id"], json={"enabled": True}, headers=sec
    )
    assert enabled.status_code == 200, enabled.text
    assert enabled.json()["data"]["enabled"] is True
    assert enabled.json()["data"]["updated_by"] is not None

    # 启用后重建任务（同根目录上一任务已结束，不会再幂等合并）
    after = client.post("/api/tasks", json={"root_path": str(root)}, headers=user)
    assert after.status_code == 201, after.text
    after_detail = _wait_completed(client, user, after.json()["data"]["id"])
    assert after_detail["hit_total"] >= 1

    missing = client.put("/api/rules/999999/status", json={"enabled": True}, headers=sec)
    assert missing.status_code == 404


def test_delete_rule_is_logical_and_keeps_history(
    client: TestClient, sec: dict, user: dict
) -> None:
    # 用自建规则做删除验证，不动 4 条默认规则（后续任务测试仍依赖它们）
    rule = _create_rule(client, sec, pattern=r"GON-\d{6}").json()["data"]
    client.put("/api/rules/%d/status" % rule["id"], json={"enabled": True}, headers=sec)

    root = SCAN_ROOT / _unique("rule-delete")
    root.mkdir(parents=True, exist_ok=True)
    (root / "staff.txt").write_text("工号 GON-123456\n", encoding="utf-8")
    created = client.post("/api/tasks", json={"root_path": str(root)}, headers=user)
    task_id = created.json()["data"]["id"]
    history_hits = _wait_completed(client, user, task_id)["hit_total"]
    assert history_hits >= 1

    deleted = client.delete("/api/rules/%d" % rule["id"], headers=sec)
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["data"]["status"] == "deleted"

    # 默认列表看不到；显式 include_deleted 才出现，且标记 deleted
    assert all(
        item["id"] != rule["id"] for item in _list_rules(client, sec, page_size=200)["items"]
    )
    with_deleted = _list_rules(client, sec, include_deleted=True, page_size=200)
    flagged = next(item for item in with_deleted["items"] if item["id"] == rule["id"])
    assert flagged["deleted"] is True
    assert flagged["enabled"] is False

    # 历史命中保留，仍可追溯类别
    detail = client.get("/api/tasks/%d/detail" % task_id, headers=user).json()["data"]
    assert detail["hit_total"] == history_hits

    # 删除后不再参与匹配：同目录重建任务，命中归零
    again = client.post("/api/tasks", json={"root_path": str(root)}, headers=user)
    assert again.status_code == 201, again.text
    assert _wait_completed(client, user, again.json()["data"]["id"])["hit_total"] == 0

    # 重复删除 / 再启停都是 409
    assert client.delete("/api/rules/%d" % rule["id"], headers=sec).status_code == 409
    assert (
        client.put(
            "/api/rules/%d/status" % rule["id"], json={"enabled": True}, headers=sec
        ).status_code
        == 409
    )


