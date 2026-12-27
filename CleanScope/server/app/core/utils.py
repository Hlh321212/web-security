"""极小的通用工具，避免各层各自实现一遍。"""
from __future__ import annotations

from datetime import datetime


def now_text() -> str:
    """库里统一用 TEXT 存时间（第 3 章所有 *_at 字段），格式与界面展示一致。"""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
