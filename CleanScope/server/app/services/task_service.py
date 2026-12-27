"""任务与结果业务规则（第 4 章 M2/M3/M4、第 5.5 节状态机、第 6.2 节接口 4-12）。

状态机只认设计里的六个状态：
pending → scanning →（stopped / completed / abnormal）→ deleted，
其中 deleted 是唯一终态；非法迁移一律 409 资源冲突。
"""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

from ..core import audit
from ..core.config import settings
from ..core.errors import ApiError
from ..core.path_guard import resolve_scan_root
from ..core.utils import now_text
from ..repositories import result_repo, task_repo
from . import masking, scanner

STATUS_LABELS = {
    "pending": "待扫描",
    "scanning": "扫描中",
    "stopped": "已停止（断点）",
    "completed": "已完成",
    "abnormal": "异常",
    "deleted": "已删除",
}


def status_label(status: str) -> str:
    return STATUS_LABELS.get(status, status)


# --------------------------------------------------------------------------- 归属


def owned_task(
    conn: sqlite3.Connection, user: dict, task_id: int, action: str = "访问"
) -> dict:
    """任务归属校验：越权一律 403 并留痕（第 8.1 节 SC-05）。"""
    task = task_repo.get(conn, task_id)
    if task is None:
        raise ApiError(404, "任务不存在")
    if task["user_id"] != user["id"]:
        audit.record(
            "越权访问",
            username=user["username"],
            action=action,
            task_id=task_id,
            owner_id=task["user_id"],
        )
        raise ApiError(403, "无权操作他人任务")
    return task


# --------------------------------------------------------------------------- 视图


def task_brief(task: dict) -> dict:
    """列表与创建返回的概要：不带完整路径（本机内部记录不外发）。"""
    return {
        "id": task["id"],
        "root_name": Path(task["root_path"]).name or task["root_path"],
        "status": task["status"],
        "status_label": status_label(task["status"]),
        "file_count": task["file_count"],
        "depth": task["depth"],
        "progress": task["progress"],
        "verify_status": task["verify_status"],
        "created_at": task["created_at"],
        "finished_at": task["finished_at"],
    }


def _checkpoint_index(task: dict) -> int | None:
    if not task.get("checkpoint"):
        return None
    try:
        return int(json.loads(task["checkpoint"]).get("index"))
    except (TypeError, ValueError):
        return None


def _exception_list(task: dict) -> list[dict]:
    if not task.get("exception_files"):
        return []
    try:
        loaded = json.loads(task["exception_files"])
        return loaded if isinstance(loaded, list) else []
    except (TypeError, ValueError):
        return []


def _relative(file_path: str, root_path: str) -> str:
    try:
        return str(Path(file_path).relative_to(Path(root_path)))
    except ValueError:
        return file_path


def copy_dir_of(task_id: int) -> Path:
    return settings.copy_root / ("task_%d" % task_id)


# --------------------------------------------------------------------------- 任务


def create_task(
    conn: sqlite3.Connection, user: dict, raw_path: str
) -> tuple[dict, bool]:
    """返回 (任务, 是否新建)。同根目录已有未结束任务时幂等返回旧编号。"""
    root = resolve_scan_root(raw_path)  # 越界、非目录、不可读都在这里挡掉

    existing = task_repo.find_unfinished(conn, user["id"], str(root))
    if existing is not None:
        return existing, False

    if task_repo.count_active(conn, user["id"]) >= settings.max_active_tasks_per_user:
        raise ApiError(
            400,
            "同时进行的任务数已达上限 %d，请等待当前任务结束或先停止"
            % settings.max_active_tasks_per_user,
        )

    try:
        files, depth = scanner.collect_files(
            root, settings.max_files_per_task, settings.max_dir_depth
        )
    except scanner.ScanLimitError as exc:
        raise ApiError(400, "超过数量上限：%s" % exc) from exc

    task = task_repo.create(conn, user["id"], str(root), len(files), depth)
    conn.commit()

    audit.record(
        "创建任务", username=user["username"], task_id=task["id"], files=len(files), depth=depth
    )
    # 第 6.2 节没有独立的“开始扫描”接口，创建即触发本地扫描（待扫描 → 扫描中）
    scanner.start_scan(task["id"], root, 0)
    return task_repo.get(conn, task["id"]) or task, True


def list_tasks(
    conn: sqlite3.Connection,
    user: dict,
    status: str | None,
    page: int,
    page_size: int,
) -> tuple[list[dict], int]:
    if status is not None and status not in STATUS_LABELS:
        raise ApiError(400, "status 仅支持 %s" % " / ".join(STATUS_LABELS))
    rows, total = task_repo.list_by_user(
        conn, user["id"], status, offset=(page - 1) * page_size, limit=page_size
    )
    return [task_brief(row) for row in rows], total


def stop_task(conn: sqlite3.Connection, user: dict, task_id: int) -> dict:
    task = owned_task(conn, user, task_id, action="停止")
    if task["status"] != "scanning":
        raise ApiError(409, "当前状态为“%s”，不能停止" % status_label(task["status"]))

    scanner.request_stop(task_id)
    scanner.join(task_id, timeout=10.0)
    refreshed = task_repo.get(conn, task_id) or task

    if refreshed["status"] == "scanning":  # 线程收尾超时的兜底：由接口落断点
        task_repo.update(
            conn,
            task_id,
            status="stopped",
            checkpoint=refreshed["checkpoint"]
            or json.dumps({"index": refreshed["file_count"]}),
        )
        conn.commit()
        refreshed = task_repo.get(conn, task_id) or refreshed

    audit.record("停止任务", username=user["username"], task_id=task_id,
                 processed=refreshed["file_count"])
    return task_brief(refreshed)


def resume_task(conn: sqlite3.Connection, user: dict, task_id: int) -> dict:
    task = owned_task(conn, user, task_id, action="续扫")
    if task["status"] not in ("stopped", "abnormal"):
        raise ApiError(
            409, "当前状态为“%s”，只有已停止或异常的任务可以续扫" % status_label(task["status"])
        )

    root = Path(task["root_path"])
    if not root.is_dir():
        raise ApiError(400, "原扫描目录已不可访问，无法续扫")

    index = _checkpoint_index(task)
    if index is None:
        index = int(task["file_count"])

    task_repo.update(conn, task_id, status="scanning", finished_at=None)
    conn.commit()
    scanner.start_scan(task_id, root, index)
    audit.record("断点续扫", username=user["username"], task_id=task_id, from_index=index)
    return task_brief(task_repo.get(conn, task_id) or task)


def task_detail(conn: sqlite3.Connection, user: dict, task_id: int) -> dict:
    task = owned_task(conn, user, task_id, action="查看详情")
    stats = result_repo.stats_by_category(conn, task_id)
    brief = task_brief(task)
    brief.update(
        {
            "hit_total": sum(stats.values()),
            "category_count": len(stats),
            "category_stats": stats,
            "exception_count": len(_exception_list(task)),
            "checkpoint_index": _checkpoint_index(task),
            "copy_available": copy_dir_of(task_id).is_dir(),
        }
    )
    return brief


def task_hits(
    conn: sqlite3.Connection, user: dict, task_id: int, page: int, page_size: int
) -> dict:
    task = owned_task(conn, user, task_id, action="查看命中清单")
    if task["status"] == "deleted":
        raise ApiError(409, "任务已删除，命中清单已清除")

    total = result_repo.count(conn, task_id)
    rows = result_repo.list_page(conn, task_id, (page - 1) * page_size, page_size)
    items = [
        {
            "id": row["id"],
            "category": row["category"],
            "file_path": _relative(row["file_path"], task["root_path"]),
            "position": row["position"],
            "masked_preview": row["masked_preview"],  # 只有脱敏值，明文从未入库
            "rule_id": row["rule_id"],
            "created_at": row["created_at"],
        }
        for row in rows
    ]
    return {"total": total, "page": page, "page_size": page_size, "items": items}


def delete_task(conn: sqlite3.Connection, user: dict, task_id: int) -> dict:
    task = owned_task(conn, user, task_id, action="删除")
    if task["status"] == "deleted":
        raise ApiError(409, "任务已删除")

    if task["status"] == "scanning":
        # 进行中任务先停止再清理（第 6.2 节接口 10）
        scanner.request_stop(task_id)
        scanner.join(task_id, timeout=10.0)

    cleared = result_repo.delete_by_task(conn, task_id)  # 同一事务内清结果
    task_repo.mark_deleted(conn, task_id)
    conn.commit()

    remove_copy_dirs(task_id)

    audit.record("删除任务", username=user["username"], task_id=task_id, cleared_hits=cleared)
    return {
        "task_id": task_id,
        "status": "deleted",
        "cleared_hits": cleared,
        "message": "已删除任务并清除命中记录与中间结果",
    }


def remove_copy_dirs(task_id: int) -> None:
    """清掉任务的服务端副本与隔离区文件；删除任务、注销账号都复用它。"""
    shutil.rmtree(copy_dir_of(task_id), ignore_errors=True)
    if settings.quarantine_root.is_dir():
        for path in settings.quarantine_root.glob("task_%d_*" % task_id):
            shutil.rmtree(path, ignore_errors=True)


# --------------------------------------------------------------------------- 脱敏副本


def create_masked_copy(conn: sqlite3.Connection, user: dict, task_id: int) -> dict:
    task = owned_task(conn, user, task_id, action="生成脱敏副本")
    if task["status"] != "completed":
        raise ApiError(
            409, "任务状态为“%s”，只有已完成的任务可以生成脱敏副本" % status_label(task["status"])
        )

    root = Path(task["root_path"])
    if not root.is_dir():
        raise ApiError(400, "扫描目录已不可访问，无法生成副本")

    rules = scanner.load_rules(conn)
    try:
        files, _ = scanner.collect_files(
            root, settings.max_files_per_task, settings.max_dir_depth
        )
    except scanner.ScanLimitError as exc:
        raise ApiError(400, "超过数量上限：%s" % exc) from exc

    copy_dir = copy_dir_of(task_id)
    if copy_dir.exists():
        shutil.rmtree(copy_dir)  # 重复生成以最新副本为准，不叠加旧副本（接口 11）
    copy_dir.mkdir(parents=True, exist_ok=True)

    written = 0
    skipped = 0
    for path in files:
        try:
            text = scanner.read_text_file(path, settings.max_file_size_bytes)
        except (scanner.FileSkipError, OSError):
            skipped += 1  # 不可解析文件不进入副本，避免把原文带出去
            continue
        target = copy_dir / path.relative_to(root)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(masking.mask_text(text, rules), encoding="utf-8")
        written += 1

    task_repo.update(conn, task_id, verify_status="pending")
    conn.commit()
    audit.record(
        "生成脱敏副本", username=user["username"], task_id=task_id, files=written, skipped=skipped
    )
    return {
        "task_id": task_id,
        "copy_dir": str(copy_dir),
        "file_count": written,
        "skipped": skipped,
        "verify_status": "pending",
    }


def verify_copy(conn: sqlite3.Connection, user: dict, task_id: int) -> dict:
    """复验：对副本再扫一遍，检出数 > 0 判不通过并把副本隔离（接口 12）。"""
    task = owned_task(conn, user, task_id, action="副本复验")
    if task["status"] == "deleted":
        raise ApiError(409, "任务已删除，副本已清除")

    copy_dir = copy_dir_of(task_id)
    status = task["verify_status"]

    if status == "pending" and copy_dir.is_dir():
        rules = scanner.load_rules(conn)
        hit_count = _count_hits(copy_dir, rules, settings.max_files_per_task)
        if hit_count > 0:
            _quarantine(task_id, copy_dir)
            status = "failed"
        else:
            status = "passed"
        task_repo.update(conn, task_id, verify_status=status)
        conn.commit()
        audit.record(
            "副本复验", username=user["username"], task_id=task_id,
            result=status, hits=hit_count,
        )
        return {
            "task_id": task_id,
            "verify_status": status,
            "hit_count": hit_count,
            "message": "复验通过，副本可留存使用"
            if status == "passed"
            else "复验检出 %d 条敏感信息，副本已隔离，不得外发" % hit_count,
        }

    if status == "pending":
        raise ApiError(404, "尚未生成脱敏副本，请先生成副本")

    return {
        "task_id": task_id,
        "verify_status": status,
        "hit_count": None,
        "message": "复验通过，副本可留存使用"
        if status == "passed"
        else "复验不通过，副本已隔离，不得外发",
    }


def _count_hits(root: Path, rules: list[dict], max_files: int) -> int:
    files, _ = scanner.collect_files(root, max_files, settings.max_dir_depth)
    total = 0
    for path in files:
        try:
            text = scanner.read_text_file(path, settings.max_file_size_bytes)
        except (scanner.FileSkipError, OSError):
            continue
        total += len(scanner.match_text(text, rules, path, root))
    return total


def _quarantine(task_id: int, copy_dir: Path) -> None:
    settings.quarantine_root.mkdir(parents=True, exist_ok=True)
    stamp = now_text().replace("-", "").replace(":", "").replace(" ", "_")
    target = settings.quarantine_root / ("task_%d_%s" % (task_id, stamp))
    shutil.move(str(copy_dir), str(target))
