"""FR-02 ~ FR-06 接口测试（第 8.2 节：正常流程、边界值、幂等、越权与异常返回）。

运行：cd CleanScope\\server && python -m pytest -q
"""
from __future__ import annotations

import time
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.database import session
from app.main import create_app
from app.services import scanner

SCAN_ROOT = Path(settings.allowed_roots[0])
OUTSIDE_ROOT = SCAN_ROOT.parent / "outside-whitelist"

ID_CARD = "11010519491231002X"   # 校验位合法的 18 位样例
PHONE = "13812345678"
BANK = "4111111111111111"        # Luhn 校验通过的样例
SECRET = "AbCd1234EfGh5678"


def _sample_text() -> str:
    return (
        "姓名：张三\n"
        "身份证：%s\n"
        "手机：%s\n"
        "银行卡：%s\n"
        "api_key: %s\n" % (ID_CARD, PHONE, BANK, SECRET)
    )


@pytest.fixture()
def client():
    with TestClient(create_app()) as test_client:
        yield test_client


def _unique(prefix: str) -> str:
    return "%s_%s" % (prefix, uuid.uuid4().hex[:8])


def _login(client: TestClient, username: str, password: str = "Passw0rd123") -> dict:
    client.post("/api/auth/register", json={"username": username, "password": password})
    response = client.post(
        "/api/auth/login", json={"username": username, "password": password}
    )
    assert response.status_code == 200, response.text
    token = response.json()["data"]["access_token"]
    return {"Authorization": "Bearer %s" % token}


@pytest.fixture()
def user(client: TestClient) -> dict:
    return _login(client, _unique("stu"))


def _make_tree(name: str, files: dict[str, str | bytes]) -> Path:
    root = SCAN_ROOT / _unique(name)
    root.mkdir(parents=True, exist_ok=True)
    for relative, content in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
    return root


def _create(client: TestClient, headers: dict, root: Path):
    return client.post("/api/tasks", json={"root_path": str(root)}, headers=headers)


def _wait_status(client, headers, task_id, targets=("completed", "abnormal", "stopped"), timeout=30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        response = client.get("/api/tasks/%d/detail" % task_id, headers=headers)
        assert response.status_code == 200, response.text
        data = response.json()["data"]
        if data["status"] in targets:
            return data
        time.sleep(0.05)
    raise AssertionError("任务未在 %.0f 秒内到达状态 %s" % (timeout, targets))


# --------------------------------------------------------------------------- 正常流程


def test_create_task_scans_and_returns_masked_hits(client: TestClient, user: dict) -> None:
    root = _make_tree("basic", {"a.txt": _sample_text(), "sub/b.txt": "手机号 %s\n" % PHONE, "bin.dat": b"\xff\xfe\x00\x80"})

    created = _create(client, user, root)
    assert created.status_code == 201, created.text
    task_id = created.json()["data"]["id"]
    assert created.json()["data"]["status"] in ("pending", "scanning")

    detail = _wait_status(client, user, task_id)
    assert detail["status"] == "completed"
    assert detail["file_count"] == 3
    assert detail["progress"] == 100
    assert detail["exception_count"] == 1  # bin.dat 无法按文本解码
    assert detail["category_count"] == 4
    assert detail["hit_total"] >= 5
    assert detail["category_stats"]["phone"] >= 2

    hits = client.get("/api/tasks/%d/hits" % task_id, headers=user)
    assert hits.status_code == 200
    body = hits.json()["data"]
    assert body["total"] == detail["hit_total"]

    previews = {item["category"]: item["masked_preview"] for item in body["items"]}
    assert previews["phone"] == "138****5678"
    assert previews["id_card"] == "110***********002X"
    assert previews["bank_card"] == "4111********1111"
    assert previews["secret_key"] == "*" * len(SECRET)

    # SC-04：返回体里不能出现任何明文片段
    raw = hits.text
    for plain in (ID_CARD, PHONE, BANK, SECRET):
        assert plain not in raw
    assert all(item["file_path"] and not item["file_path"].startswith(str(SCAN_ROOT.parent)) for item in body["items"])

    listed = client.get("/api/tasks", headers=user)
    assert listed.status_code == 200
    assert any(item["id"] == task_id for item in listed.json()["data"]["items"])


def test_list_filter_and_pagination_validation(client: TestClient, user: dict) -> None:
    assert client.get("/api/tasks?page=0", headers=user).status_code == 400
    assert client.get("/api/tasks?page_size=201", headers=user).status_code == 400
    assert client.get("/api/tasks?status=running", headers=user).status_code == 400
    ok = client.get("/api/tasks?status=completed", headers=user)
    assert ok.status_code == 200


# --------------------------------------------------------------------------- 路径与上限


def test_path_guard_rejects_out_of_whitelist_and_bad_paths(client: TestClient, user: dict) -> None:
    outside = OUTSIDE_ROOT / _unique("outside")
    outside.mkdir(parents=True, exist_ok=True)
    assert _create(client, user, outside).status_code == 400

    escape = SCAN_ROOT / ".." / outside.name
    assert _create(client, user, escape).status_code == 400

    missing = SCAN_ROOT / ("not-exists-%s" % uuid.uuid4().hex[:6])
    assert _create(client, user, missing).status_code == 400

    a_file = SCAN_ROOT / ("file-%s.txt" % uuid.uuid4().hex[:6])
    a_file.write_text("x", encoding="utf-8")
    assert _create(client, user, a_file).status_code == 400

    relative = client.post("/api/tasks", json={"root_path": "some/relative"}, headers=user)
    assert relative.status_code == 400
    assert "绝对路径" in relative.json()["message"]


def test_file_count_and_depth_limits(client: TestClient, user: dict) -> None:
    too_many = _make_tree("many", {"f%02d.txt" % i: "手机 %s\n" % PHONE for i in range(51)})
    rejected = _create(client, user, too_many)
    assert rejected.status_code == 400
    assert "文件数超过上限" in rejected.json()["message"]

    deep = _make_tree("deep", {"a/b/c/d/e/leaf.txt": "x"})
    assert _create(client, user, deep).status_code == 400


# --------------------------------------------------------------------------- 幂等与状态机


def test_idempotent_create_stop_and_resume(client: TestClient, user: dict, monkeypatch) -> None:
    files = {"f%02d.txt" % i: "手机 %s\n" % ("1381234%04d" % i) for i in range(30)}
    root = _make_tree("slow", files)

    original = scanner.read_text_file

    def slow_read(path, max_bytes):
        time.sleep(0.08)
        return original(path, max_bytes)

    monkeypatch.setattr(scanner, "read_text_file", slow_read)

    first = _create(client, user, root)
    assert first.status_code == 201
    task_id = first.json()["data"]["id"]

    second = _create(client, user, root)  # 同根目录未结束 → 幂等返回已有编号
    assert second.status_code == 200
    assert second.json()["data"]["id"] == task_id

    _wait_status(client, user, task_id, targets=("scanning",))
    stopped = client.post("/api/tasks/%d/stop" % task_id, headers=user)
    assert stopped.status_code == 200
    stopped_data = stopped.json()["data"]
    assert stopped_data["status"] == "stopped"
    assert stopped_data["progress"] < 100

    detail = client.get("/api/tasks/%d/detail" % task_id, headers=user).json()["data"]
    assert detail["checkpoint_index"] is not None

    monkeypatch.setattr(scanner, "read_text_file", original)  # 续扫不再人为放慢
    resumed = client.post("/api/tasks/%d/resume" % task_id, headers=user)
    assert resumed.status_code == 200

    final = _wait_status(client, user, task_id)
    assert final["status"] == "completed"
    assert final["file_count"] == 30
    assert final["hit_total"] == 30  # 续扫只补未完成部分，不重复记录


def test_state_conflicts_return_409(client: TestClient, user: dict) -> None:
    root = _make_tree("conflict", {"a.txt": "手机 %s\n" % PHONE})
    task_id = _create(client, user, root).json()["data"]["id"]
    _wait_status(client, user, task_id)

    assert client.post("/api/tasks/%d/stop" % task_id, headers=user).status_code == 409
    assert client.post("/api/tasks/%d/resume" % task_id, headers=user).status_code == 409


# --------------------------------------------------------------------------- 越权与鉴权


def test_ownership_and_role_checks(client: TestClient, user: dict) -> None:
    root = _make_tree("owner", {"a.txt": "手机 %s\n" % PHONE})
    task_id = _create(client, user, root).json()["data"]["id"]
    _wait_status(client, user, task_id)

    other = _login(client, _unique("other"))
    for method, path in (
        ("get", "/api/tasks/%d/detail" % task_id),
        ("get", "/api/tasks/%d/hits" % task_id),
        ("delete", "/api/tasks/%d" % task_id),
        ("post", "/api/tasks/%d/stop" % task_id),
    ):
        response = getattr(client, method)(path, headers=other)
        assert response.status_code == 403, "%s %s -> %s" % (method, path, response.status_code)

    assert client.get("/api/tasks/999999/detail", headers=user).status_code == 404
    assert client.get("/api/tasks", headers={}).status_code == 401

    admin = _login(client, "admin", "Admin@123456")
    assert client.get("/api/tasks", headers=admin).status_code == 403
    assert _create(client, admin, root).status_code == 403


# --------------------------------------------------------------------------- 副本与删除


def test_masked_copy_and_verify_passes(client: TestClient, user: dict) -> None:
    root = _make_tree("copy", {"a.txt": _sample_text(), "bin.dat": b"\xff\xfe\x00\x80"})
    task_id = _create(client, user, root).json()["data"]["id"]
    _wait_status(client, user, task_id)

    copy = client.post("/api/tasks/%d/masked-copy" % task_id, headers=user)
    assert copy.status_code == 200, copy.text
    payload = copy.json()["data"]
    assert payload["file_count"] == 1
    assert payload["skipped"] == 1
    assert payload["verify_status"] == "pending"

    copied_text = (Path(payload["copy_dir"]) / "a.txt").read_text(encoding="utf-8")
    for plain in (ID_CARD, PHONE, BANK, SECRET):
        assert plain not in copied_text
    assert "138****5678" in copied_text

    verify = client.get("/api/tasks/%d/copy-verify" % task_id, headers=user)
    assert verify.status_code == 200
    conclusion = verify.json()["data"]
    assert conclusion["verify_status"] == "passed"
    assert conclusion["hit_count"] == 0

    # 副本界面复用结论：再次查询不重算，hit_count 为 null
    again = client.get("/api/tasks/%d/copy-verify" % task_id, headers=user)
    assert again.json()["data"]["hit_count"] is None


def test_masked_copy_requires_completed_task(client: TestClient, user: dict, monkeypatch) -> None:
    original = scanner.read_text_file
    monkeypatch.setattr(scanner, "read_text_file", lambda p, m: (time.sleep(0.05), original(p, m))[1])

    root = _make_tree("notdone", {"f%02d.txt" % i: "手机 %s\n" % PHONE for i in range(10)})
    task_id = _create(client, user, root).json()["data"]["id"]
    _wait_status(client, user, task_id, targets=("scanning",))
    response = client.post("/api/tasks/%d/masked-copy" % task_id, headers=user)
    assert response.status_code == 409
    client.post("/api/tasks/%d/stop" % task_id, headers=user)


def test_copy_verify_without_copy_returns_404(client: TestClient, user: dict) -> None:
    root = _make_tree("nocopy", {"a.txt": "手机 %s\n" % PHONE})
    task_id = _create(client, user, root).json()["data"]["id"]
    _wait_status(client, user, task_id)
    assert client.get("/api/tasks/%d/copy-verify" % task_id, headers=user).status_code == 404


def test_delete_clears_results_and_keeps_counters(client: TestClient, user: dict) -> None:
    root = _make_tree("delete", {"a.txt": _sample_text()})
    task_id = _create(client, user, root).json()["data"]["id"]
    detail = _wait_status(client, user, task_id)
    assert detail["hit_total"] >= 4

    deleted = client.delete("/api/tasks/%d" % task_id, headers=user)
    assert deleted.status_code == 200
    assert deleted.json()["data"]["cleared_hits"] == detail["hit_total"]

    with session() as conn:
        remaining = conn.execute(
            "SELECT COUNT(*) AS n FROM scan_result WHERE task_id = ?", (task_id,)
        ).fetchone()["n"]
        row = conn.execute(
            "SELECT status, file_count, checkpoint, exception_files FROM scan_task WHERE id = ?",
            (task_id,),
        ).fetchone()
    assert remaining == 0
    assert row["status"] == "deleted"
    assert row["checkpoint"] is None and row["exception_files"] is None
    assert row["file_count"] == 1  # 不可还原的统计计数保留

    assert client.get("/api/tasks/%d/hits" % task_id, headers=user).status_code == 409
    assert client.delete("/api/tasks/%d" % task_id, headers=user).status_code == 409
    detail_after = client.get("/api/tasks/%d/detail" % task_id, headers=user).json()["data"]
    assert detail_after["status"] == "deleted"
