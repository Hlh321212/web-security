"""本地扫描引擎：目录遍历、规则匹配、掩码、断点与逐文件容错。

对应第 2.2 节“扫描引擎层”和第 8.1 节：
- SC-01 原始文件不上传：扫描在本地进程内完成，库里与报文里都只有统计与脱敏值；
- SC-02 路径不越界：入口路径由 core/path_guard 校验，遍历时一律跳过符号链接；
- SC-03 畸形文件不崩：逐个文件 try/except，失败文件记入 exception_files，任务不中断。

单机演示口径：服务端与待扫描目录在同一台电脑上。真实双端部署时，这段逻辑平移到
客户端 client/scanner（第 7 章目录结构），服务端只接收统计结果。
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
from dataclasses import dataclass, field
from pathlib import Path

from ..core.config import settings
from ..core.database import connect
from ..core.utils import now_text
from ..repositories import result_repo, rule_repo, task_repo
from .masking import mask_value
from .validators import value_ok

logger = logging.getLogger("cleanscope.scanner")

PROGRESS_STEP = 25          # 每处理多少个文件落一次进度，避免逐文件提交拖慢扫描
HITS_PER_FILE_LIMIT = 200   # 单文件命中外挂上限，防止超大日志把结果表写爆
MAX_EXCEPTIONS_KEPT = 200   # 异常清单最多留 200 条，避免 JSON 字段无限膨胀


class ScanLimitError(Exception):
    """文件数或目录深度超限，创建任务时翻译成 400。"""


class FileSkipError(Exception):
    """单个文件不可解析（过大、二进制、编码不识别），记入异常清单后继续。"""


# --------------------------------------------------------------------------- 遍历


def collect_files(root: Path, max_files: int, max_depth: int) -> tuple[list[Path], int]:
    """返回 (排序后的文件列表, 目录最大深度)。超限抛 ScanLimitError。

    排序保证同一目录两次遍历顺序一致，断点续扫才能靠下标“跳过已处理文件”。
    """
    files: list[Path] = []
    deepest = 0
    stack: list[tuple[Path, int]] = [(root, 0)]

    while stack:
        current, depth = stack.pop()
        deepest = max(deepest, depth)
        if depth > max_depth:
            raise ScanLimitError("目录深度超过上限 %d" % max_depth)
        try:
            entries = sorted(current.iterdir(), key=lambda item: item.name)
        except OSError as exc:  # 权限不足的目录跳过，不中断整个任务
            logger.warning("目录不可读，已跳过：%s（%s）", current, exc)
            continue

        for entry in entries:
            try:
                if entry.is_symlink():
                    continue  # 符号链接一律跳过，避免顺着链接跑到白名单外
                if entry.is_dir():
                    stack.append((entry, depth + 1))
                elif entry.is_file():
                    files.append(entry)
                    if len(files) > max_files:
                        raise ScanLimitError("文件数超过上限 %d" % max_files)
            except OSError:
                continue

    return files, deepest


def read_text_file(path: Path, max_bytes: int) -> str:
    """只按文本处理；二进制、超大、无法解码的文件都记异常而不是让任务失败。"""
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise FileSkipError("无法读取文件属性：%s" % exc) from exc
    if size > max_bytes:
        raise FileSkipError("文件超过 %d 字节，已跳过" % max_bytes)

    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise FileSkipError("读取失败：%s" % exc) from exc

    for encoding in ("utf-8", "gbk"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise FileSkipError("无法按 utf-8/gbk 解码，按二进制跳过")


# --------------------------------------------------------------------------- 匹配


def load_rules(conn: sqlite3.Connection, only_enabled: bool = True) -> list[dict]:
    rows = rule_repo.list_enabled(conn) if only_enabled else rule_repo.list_all(conn)
    rules: list[dict] = []
    for row in rows:
        try:
            row["compiled"] = re.compile(row["pattern"])
        except re.error as exc:  # 规则库里存了坏正则也不该让扫描崩
            logger.warning("规则 %s 的匹配模式无法编译，已跳过：%s", row["id"], exc)
            row["compiled"] = None
        rules.append(row)
    return rules


def match_text(text: str, rules: list[dict], file_path: Path, root: Path) -> list[dict]:
    """在一段文本里跑全部规则，返回待入库的命中记录（预览值已脱敏）。"""
    hits: list[dict] = []
    for rule in rules:
        pattern = rule.get("compiled")
        if pattern is None:
            continue
        for match in pattern.finditer(text):
            if match.lastindex:
                raw = match.group(match.lastindex)
                offset = match.start(match.lastindex)
            else:
                raw = match.group(0)
                offset = match.start(0)
            if not value_ok(rule["category"], raw):
                continue
            hits.append(
                {
                    "file_path": str(file_path),
                    "category": rule["category"],
                    "position": "第%d行" % (text.count("\n", 0, offset) + 1),
                    "rule_id": rule["id"],
                    "masked_preview": mask_value(raw, rule["mask_policy"]),
                }
            )
            if len(hits) >= HITS_PER_FILE_LIMIT:
                return hits
    return hits


# --------------------------------------------------------------------------- 任务作业


@dataclass
class _Job:
    task_id: int
    root: Path
    stop_event: threading.Event = field(default_factory=threading.Event)
    thread: threading.Thread | None = None


_jobs: dict[int, _Job] = {}
_jobs_lock = threading.Lock()


def start_scan(task_id: int, root: Path, start_index: int = 0) -> bool:
    """启动（或续扫）一个任务的后台线程；同一任务不会重复起线程。"""
    with _jobs_lock:
        existing = _jobs.get(task_id)
        if existing is not None and existing.thread and existing.thread.is_alive():
            return False
        job = _Job(task_id=task_id, root=root)
        job.thread = threading.Thread(
            target=_run_job, args=(job, start_index), name="scan-%d" % task_id, daemon=True
        )
        _jobs[task_id] = job
        job.thread.start()
        return True


def request_stop(task_id: int) -> bool:
    """置停止标记，由扫描线程在文件边界处自行收尾（记录断点）。"""
    with _jobs_lock:
        job = _jobs.get(task_id)
    if job is None:
        return False
    job.stop_event.set()
    return True


def join(task_id: int, timeout: float = 10.0) -> None:
    with _jobs_lock:
        job = _jobs.get(task_id)
    if job is not None and job.thread is not None:
        job.thread.join(timeout)


def is_running(task_id: int) -> bool:
    with _jobs_lock:
        job = _jobs.get(task_id)
    return bool(job and job.thread and job.thread.is_alive())


def _load_exceptions(task: dict | None) -> list[dict]:
    if not task or not task.get("exception_files"):
        return []
    try:
        loaded = json.loads(task["exception_files"])
        return loaded if isinstance(loaded, list) else []
    except (TypeError, ValueError):
        return []


def _dump_exceptions(items: list[dict]) -> str | None:
    if not items:
        return None
    return json.dumps(items[-MAX_EXCEPTIONS_KEPT:], ensure_ascii=False)


def _run_job(job: _Job, start_index: int) -> None:
    conn = connect()
    try:
        task = task_repo.get(conn, job.task_id)
        exceptions = _load_exceptions(task)
        files, _ = collect_files(job.root, settings.max_files_per_task, settings.max_dir_depth)
        total = max(len(files), 1)
        rules = load_rules(conn)

        task_repo.update(
            conn,
            job.task_id,
            status="scanning",
            progress=int(min(start_index, len(files)) * 100 / total),
            file_count=min(start_index, len(files)),
        )
        conn.commit()

        pending_hits: list[dict] = []
        for index in range(min(start_index, len(files)), len(files)):
            if job.stop_event.is_set():
                result_repo.insert_hits(conn, job.task_id, pending_hits)
                task_repo.update(
                    conn,
                    job.task_id,
                    status="stopped",
                    file_count=index,
                    progress=int(index * 100 / total),
                    checkpoint=json.dumps({"index": index, "total": len(files)}),
                    exception_files=_dump_exceptions(exceptions),
                )
                conn.commit()
                return

            path = files[index]
            try:
                text = read_text_file(path, settings.max_file_size_bytes)
                pending_hits.extend(match_text(text, rules, path, job.root))
            except FileSkipError as exc:
                exceptions.append({"file": _relative(path, job.root), "reason": str(exc)})
            except OSError as exc:
                exceptions.append({"file": _relative(path, job.root), "reason": "读取失败：%s" % exc})

            processed = index + 1
            if processed % PROGRESS_STEP == 0 or processed == len(files):
                result_repo.insert_hits(conn, job.task_id, pending_hits)
                pending_hits = []
                task_repo.update(
                    conn,
                    job.task_id,
                    file_count=processed,
                    progress=int(processed * 100 / total),
                    checkpoint=json.dumps({"index": processed, "total": len(files)}),
                    exception_files=_dump_exceptions(exceptions),
                )
                conn.commit()

        result_repo.insert_hits(conn, job.task_id, pending_hits)
        task_repo.update(
            conn,
            job.task_id,
            status="completed",
            file_count=len(files),
            progress=100,
            checkpoint=None,
            exception_files=_dump_exceptions(exceptions),
            finished_at=now_text(),
        )
        conn.commit()
    except Exception as exc:  # 任务级异常：保留已得结果，状态置异常可续扫
        logger.exception("任务 %s 扫描异常", job.task_id)
        try:
            conn.rollback()
            task = task_repo.get(conn, job.task_id)
            exceptions = _load_exceptions(task)
            exceptions.append({"file": "-", "reason": "任务异常中断：%s" % exc})
            task_repo.update(
                conn,
                job.task_id,
                status="abnormal",
                exception_files=_dump_exceptions(exceptions),
                finished_at=now_text(),
            )
            conn.commit()
        except Exception:
            logger.exception("任务 %s 异常状态回写失败", job.task_id)
    finally:
        conn.close()
        with _jobs_lock:
            _jobs.pop(job.task_id, None)


def _relative(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)
