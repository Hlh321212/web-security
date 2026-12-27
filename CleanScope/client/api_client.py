"""CleanScope 客户端 HTTP 封装（仅用标准库 urllib，不引入第三方 HTTP 依赖）。

对接服务端统一响应包裹 ``{"code": 0, "message": "ok", "data": ...}``；
认证头 ``Authorization: Bearer <access_token>``。
服务端接口前缀 ``/api``，见 CleanScope/server/app/api/{auth,tasks}.py。
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class ApiError(Exception):
    """服务端返回的业务/HTTP 错误，或本机网络不可达。"""

    def __init__(self, status: int, message: str):
        self.status = status
        self.message = message
        super().__init__(message)


class ApiClient:
    """与 FastAPI 服务端通信的轻量客户端。"""

    def __init__(self, base_url: str = "http://127.0.0.1:8000"):
        self.base_url = base_url.rstrip("/")
        self.token: str | None = None
        self.user: dict[str, Any] | None = None

    # ------------------------------------------------------------------ 内部
    def _request(
        self,
        method: str,
        path: str,
        body: Any = None,
        query: dict[str, str] | None = None,
    ) -> Any:
        url = self.base_url + "/api" + path
        if query:
            qs = urllib.parse.urlencode(
                {k: v for k, v in query.items() if v is not None}
            )
            if qs:
                url = f"{url}?{qs}"

        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")

        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                payload = json.loads(exc.read().decode("utf-8"))
                msg = payload.get("message") or payload.get("detail") or str(exc)
            except Exception:
                msg = str(exc)
            raise ApiError(exc.code, msg) from exc
        except urllib.error.URLError as exc:
            raise ApiError(0, f"无法连接服务端：{exc.reason}") from exc

        if payload.get("code", 0) != 0:
            raise ApiError(payload.get("code", 500), payload.get("message", "请求失败"))
        return payload.get("data")

    # ------------------------------------------------------------------ 认证
    def register(self, username: str, password: str) -> dict:
        """自助注册（仅普通用户）。"""
        return self._request(
            "POST", "/auth/register", {"username": username, "password": password}
        )

    def login(self, username: str, password: str) -> dict:
        """登录并保存凭证，返回 data（含 access_token 与 user）。"""
        data = self._request(
            "POST", "/auth/login", {"username": username, "password": password}
        )
        self.token = data["access_token"]
        self.user = data["user"]
        return data

    def logout(self) -> dict:
        """退出登录并清空本地凭证。"""
        try:
            return self._request("POST", "/auth/logout")
        finally:
            self.token = None
            self.user = None

    # ------------------------------------------------------------------ 任务
    def list_tasks(
        self, status: str | None = None, page: int = 1, page_size: int = 50
    ) -> dict:
        """本人任务列表，返回 {total, page, page_size, items}。"""
        return self._request(
            "GET",
            "/tasks",
            query={"status": status, "page": str(page), "page_size": str(page_size)},
        )

    def create_task(self, root_path: str) -> dict:
        """创建扫描任务；同根目录未结束任务幂等返回已有任务。"""
        return self._request("POST", "/tasks", {"root_path": root_path})

    def stop_task(self, task_id: int) -> dict:
        """停止扫描并记录断点（仅 scanning 可停）。"""
        return self._request("POST", f"/tasks/{task_id}/stop")

    def resume_task(self, task_id: int) -> dict:
        """断点续扫（仅 stopped / abnormal 可续）。"""
        return self._request("POST", f"/tasks/{task_id}/resume")

    def task_detail(self, task_id: int) -> dict:
        """任务详情与统计概要。"""
        return self._request("GET", f"/tasks/{task_id}/detail")

    def task_hits(self, task_id: int, page: int = 1, page_size: int = 50) -> dict:
        """脱敏后的命中清单。"""
        return self._request(
            "GET",
            f"/tasks/{task_id}/hits",
            query={"page": str(page), "page_size": str(page_size)},
        )

    def delete_task(self, task_id: int) -> dict:
        """删除任务并清除命中记录与中间结果。"""
        return self._request("DELETE", f"/tasks/{task_id}")

    def masked_copy(self, task_id: int) -> dict:
        """生成脱敏副本（仅 completed 可生成）。"""
        return self._request("POST", f"/tasks/{task_id}/masked-copy")

    def verify_copy(self, task_id: int) -> dict:
        """副本复验结论。"""
        return self._request("GET", f"/tasks/{task_id}/copy-verify")
