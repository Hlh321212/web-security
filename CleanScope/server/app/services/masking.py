"""掩码脱敏（第 3.4 节 mask_policy、第 8.1 节 SC-04）。

策略写成 `keep_prefix=3;keep_suffix=4` 这样的小串存在 rule.mask_policy 里：
保留前 3 位与后 4 位，中间整体替换为 *。密钥类策略为 keep_prefix=0;keep_suffix=0，
即整段掩掉，不复现任何原字符。
"""
from __future__ import annotations

import re
from typing import Callable

from .validators import value_ok

MASK_CHAR = "*"


def parse_policy(policy: str | None) -> tuple[int, int]:
    """解析策略串，非法或缺失时退回“整段掩码”。"""
    prefix, suffix = 0, 0
    for part in (policy or "").split(";"):
        key, _, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if key == "keep_prefix" and value.isdigit():
            prefix = int(value)
        elif key == "keep_suffix" and value.isdigit():
            suffix = int(value)
    return prefix, suffix


def mask_value(value: str, policy: str | None) -> str:
    prefix, suffix = parse_policy(policy)
    if len(value) <= prefix + suffix:
        return MASK_CHAR * len(value)
    middle = len(value) - prefix - suffix
    return "%s%s%s" % (value[:prefix], MASK_CHAR * middle, value[len(value) - suffix:])


def _make_replacer(category: str, policy: str | None) -> Callable[[re.Match], str]:
    """有的规则（如密钥赋值）只把捕获组当敏感值，掩码时保留前后的 “api_key: ” 这类上下文。"""

    def replacer(match: re.Match) -> str:
        if match.lastindex:
            raw = match.group(match.lastindex)
            if not value_ok(category, raw):
                return match.group(0)
            whole = match.group(0)
            base = match.start(0)
            start, end = match.span(match.lastindex)
            return whole[: start - base] + mask_value(raw, policy) + whole[end - base:]

        raw = match.group(0)
        if not value_ok(category, raw):
            return raw
        return mask_value(raw, policy)

    return replacer


def mask_text(text: str, rules: list[dict]) -> str:
    """把整篇文本里所有命中的敏感片段替换成掩码后的值（生成脱敏副本用）。"""
    masked = text
    for rule in rules:
        pattern = rule.get("compiled")
        if pattern is None:
            continue
        masked = pattern.sub(_make_replacer(rule["category"], rule.get("mask_policy")), masked)
    return masked
