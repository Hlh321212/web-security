# -*- coding: utf-8 -*-
"""
净界 CleanScope · 本地扫描引擎（修复后版本）
对应课件第 4 站·实现：第一版 scanner.py 五处缺失的修复落点。

五处修复（绿）与缺失（红）一一对应：
  1. 路径遍历校验：目录前缀白名单 + 符号链接目标解析检查（SC-02）
  2. 单文件大小限制：超限文件跳过，防止超大文件导致内存溢出
  3. 异常捕获：逐文件 try/except，畸形文件跳过并入异常清单，任务不中断（SC-03）
  4. 文本长度上限：读取内容截断到上限，防止异常输入消耗过多内存
  5. 进度回调：每处理一个文件回调一次进度，避免大目录扫描卡死界面

说明：本模块只做本地处理，原始文件内容不出本机；detect() 为规则匹配占位，
真实工程接 FR-04 规则库（身份证号/手机号/银行卡号/密钥）。
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator, Optional

# ---- 可配置阈值（与需求/设计文档一致；阈值可在配置中调整）----
MAX_FILE_BYTES = 50 * 1024 * 1024      # 单文件上限 50MB（N）
MAX_TEXT_CHARS = 1_000_000             # 单文件解析后文本长度上限（字符）
MAX_DEPTH = 20                          # 目录深度上限（N）
ALLOWED_SUFFIX = {".txt", ".log", ".md", ".csv", ".json", ".ini"}

# 规则匹配占位：手机号、身份证号、银行卡号、密钥特征串
_PATTERNS = {
    "phone": re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
    "id_card": re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)"),
    "bank_card": re.compile(r"(?<!\d)\d{16,19}(?!\d)"),
}


@dataclass
class Hit:
    """一条敏感命中记录。"""
    file_path: str
    category: str
    position: str
    rule_id: Optional[int] = None


@dataclass
class ScanResult:
    """扫描结果：命中清单 + 异常文件清单 + 计数。"""
    hits: list[Hit] = field(default_factory=list)
    exception_files: list[dict] = field(default_factory=list)
    scanned_count: int = 0
    skipped_count: int = 0

    @property
    def hit_count(self) -> int:
        return len(self.hits)


def _resolve(root: Path, target: Path) -> Path:
    """把目标路径归一化为绝对路径（解析符号链接）。"""
    return target.expanduser().resolve(strict=False)


def is_within_scope(root: Path, target: Path) -> bool:
    """
    修复 1：路径白名单 + 符号链接检查。
    规范化后要求 target 解析结果落在 root 目录及其子目录内；
    指向目录外的符号链接 / ../ 逃逸一律判为越界。
    """
    root_resolved = _resolve(root, root)
    target_resolved = _resolve(root, target)
    # 共同前缀比较，避免前缀误判（如 /demo 误匹配 /demo-evil）
    try:
        target_resolved.relative_to(root_resolved)
    except ValueError:
        return False
    return True


def _exceeds_size(path: Path, limit_bytes: Optional[int] = None) -> bool:
    """修复 2：判断文件是否超过单文件大小上限。"""
    if limit_bytes is None:
        limit_bytes = MAX_FILE_BYTES
    try:
        return path.stat().st_size > limit_bytes
    except OSError:
        # 无法取大小按可疑处理，交给上层记异常，不默认放行
        return True


def _read_capped_text(path: Path, limit_chars: Optional[int] = None) -> str:
    """
    修复 4：读取文本并截断到长度上限。
    读取阶段限制字符数，避免超长输入一次性占满内存。
    """
    if limit_chars is None:
        limit_chars = MAX_TEXT_CHARS
    with open(path, "r", encoding="utf-8", errors="strict") as f:
        return f.read(limit_chars)


def detect(text: str) -> list[tuple[str, str]]:
    """规则匹配占位：返回 (类别, 命中片段位置) 列表。真实工程接规则库。"""
    found: list[tuple[str, str]] = []
    for category, pattern in _PATTERNS.items():
        for m in pattern.finditer(text):
            found.append((category, f"offset {m.start()}"))
    return found


def _iter_files(root: Path, max_depth: int = MAX_DEPTH) -> Iterator[Path]:
    """受控遍历：深度受限，且每个候选路径先过白名单校验。"""
    root_depth = len(root.parts)
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if len(path.parts) - root_depth > max_depth:
            continue
        if not is_within_scope(root, path):
            # 越界路径（含指向目录外的符号链接）跳过
            continue
        yield path


def scan(
    root: str | os.PathLike,
    on_progress: Optional[Callable[[int, int], None]] = None,
) -> ScanResult:
    """
    执行本地扫描。

    :param root: 待扫描根目录
    :param on_progress: 修复 5：进度回调 (已处理文件数, 总文件数未知)，
                        每处理一个文件回调一次，避免大目录扫描界面卡死。
    :return: ScanResult
    """
    root_path = Path(root)
    result = ScanResult()

    if not root_path.exists() or not root_path.is_dir():
        raise FileNotFoundError(f"扫描目录不存在或不可读: {root}")

    files = list(_iter_files(root_path))

    for index, path in enumerate(files, start=1):
        # 修复 5：每处理一个文件回调进度
        if on_progress is not None:
            on_progress(index, len(files))

        # 修复 2：大小限制
        if _exceeds_size(path):
            result.skipped_count += 1
            result.exception_files.append(
                {"path": str(path), "reason": "文件超出大小上限"}
            )
            continue

        # 修复 3：逐文件异常捕获，畸形文件不崩、入异常清单
        try:
            if path.suffix.lower() not in ALLOWED_SUFFIX:
                result.skipped_count += 1
                continue
            text = _read_capped_text(path)  # 修复 4：长度上限
            for category, position in detect(text):
                result.hits.append(
                    Hit(file_path=str(path), category=category, position=position)
                )
            result.scanned_count += 1
        except (UnicodeDecodeError, OSError, ValueError, MemoryError) as exc:
            result.exception_files.append(
                {"path": str(path), "reason": f"{type(exc).__name__}: {exc}"}
            )
            continue

    return result
