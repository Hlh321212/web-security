"""路径边界校验（第 8.1 节 SC-02：路径不越界）。

校验顺序：非空 → 绝对路径 → 存在且是目录 → 可读 → 规范化后落在白名单目录内。
解析用 Path.resolve(strict=True)：它会一并解掉 `..` 与符号链接，
所以 “../ 逃逸” 与 “指向目录外的符号链接” 都会在最后一步被白名单拒绝。
"""
from __future__ import annotations

import os
from pathlib import Path

from .config import settings
from .errors import ApiError


def resolve_scan_root(raw_path: str) -> Path:
    """把用户输入的目录校验成可用于扫描的绝对路径，失败抛 400。"""
    if not raw_path or not raw_path.strip():
        raise ApiError(400, "扫描目录不能为空")

    candidate = Path(raw_path.strip()).expanduser()
    if not candidate.is_absolute():
        raise ApiError(400, "扫描目录必须是绝对路径")

    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise ApiError(400, "扫描目录不存在") from exc
    except OSError as exc:
        raise ApiError(400, "扫描目录无法访问") from exc

    if not resolved.is_dir():
        raise ApiError(400, "扫描路径必须是目录")
    if not os.access(resolved, os.R_OK | os.X_OK):
        raise ApiError(400, "扫描目录不可读")

    if not is_in_allowed_roots(resolved):
        raise ApiError(400, "扫描目录不在白名单内（允许的根目录：%s）" % allowed_roots_text())

    return resolved


def is_in_allowed_roots(path: Path) -> bool:
    for root in settings.allowed_roots:
        try:
            allowed = Path(root).expanduser().resolve(strict=False)
        except OSError:
            continue
        if path == allowed or allowed in path.parents:
            return True
    return False


def allowed_roots_text() -> str:
    """给报错提示用的白名单展示。"""
    return "、".join(str(Path(root).expanduser()) for root in settings.allowed_roots)
