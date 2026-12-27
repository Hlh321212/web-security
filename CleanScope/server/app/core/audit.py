"""安全事件留痕（第 2.3 节“记录非法访问尝试”）。

只记安全相关事件：登录失败、账号禁用、未认证访问、越权访问、退出登录。
写入 logs/audit.log，格式为 “时间 | 事件 | 字段=值”，方便答辩时直接翻给老师看。
"""
from __future__ import annotations

import logging

from .config import settings

_logger = logging.getLogger("cleanscope.audit")
_configured = False


def setup() -> None:
    global _configured
    if _configured:
        return
    settings.log_dir.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(settings.log_dir / "audit.log", encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s | %(message)s"))
    _logger.addHandler(handler)
    _logger.setLevel(logging.INFO)
    _logger.propagate = False
    _configured = True


def record(event: str, **fields: object) -> None:
    setup()
    payload = " ".join("%s=%s" % (key, value) for key, value in fields.items())
    _logger.warning("%s | %s", event, payload)
