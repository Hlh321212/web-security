"""账号管理业务规则（FR-08，第 6.2 节接口 18-21）。

安全边界：
- 禁用/重置口令都推进“令牌纪元”，该账号已签发的凭证立即作废；
- 不能删除自己，也不能删掉最后一个可用的系统管理员（防止把自己锁在门外）；
- 注销账号时同事务级联清掉其任务与命中，再删副本目录，不留孤儿文件。
"""
from __future__ import annotations

import sqlite3

from ..core import audit
from ..core.errors import ApiError
from ..core.security import bump_epoch, hash_password
from ..models import tables
from ..repositories import result_repo, rule_repo, task_repo, user_repo
from . import task_service
from .auth_service import check_password_strength


def list_users(
    conn: sqlite3.Connection,
    role: str | None,
    status: str | None,
    page: int,
    page_size: int,
) -> tuple[list[dict], int]:
    if role is not None and role not in tables.ROLES:
        raise ApiError(400, "role 仅支持 %s" % " / ".join(tables.ROLES))
    if status is not None and status not in tables.USER_STATUSES:
        raise ApiError(400, "status 仅支持 %s" % " / ".join(tables.USER_STATUSES))
    return user_repo.list_users(
        conn, role, status, (page - 1) * page_size, page_size
    )


def _target(conn: sqlite3.Connection, user_id: int) -> dict:
    row = user_repo.get_by_id(conn, user_id)
    if row is None:
        raise ApiError(404, "账号不存在")
    return row


def set_user_status(
    conn: sqlite3.Connection, operator: dict, user_id: int, status: str
) -> dict:
    if status not in tables.USER_STATUSES:
        raise ApiError(400, "status 仅支持 %s" % " / ".join(tables.USER_STATUSES))
    target = _target(conn, user_id)

    if status == tables.USER_STATUS_DISABLED:
        if target["id"] == operator["id"]:
            raise ApiError(400, "不能禁用当前登录账号")
        if (
            target["role"] == tables.ROLE_SYS_ADMIN
            and user_repo.count_active_role(conn, tables.ROLE_SYS_ADMIN) <= 1
        ):
            raise ApiError(400, "至少保留一个可用的系统管理员")

    user_repo.set_status(conn, user_id, status)
    if status == tables.USER_STATUS_DISABLED:
        bump_epoch(user_id)
    audit.record(
        "启用账号" if status == tables.USER_STATUS_NORMAL else "禁用账号",
        username=operator["username"],
        target_user=target["username"],
    )
    return {
        "user_id": user_id,
        "status": status,
        "message": "账号已启用" if status == tables.USER_STATUS_NORMAL else "账号已禁用，其已有凭证立即失效",
    }


def reset_user_password(
    conn: sqlite3.Connection, operator: dict, user_id: int, new_password: str
) -> dict:
    target = _target(conn, user_id)
    check_password_strength(new_password)

    user_repo.set_password(conn, user_id, hash_password(new_password))
    bump_epoch(user_id)
    audit.record("重置口令", username=operator["username"], target_user=target["username"])
    return {
        "user_id": user_id,
        "username": target["username"],
        "message": "口令已重置，对方已有凭证立即失效，请当面告知新口令",
    }


def delete_user(conn: sqlite3.Connection, operator: dict, user_id: int) -> dict:
    if user_id == operator["id"]:
        raise ApiError(400, "不能删除当前登录账号")
    target = _target(conn, user_id)

    if (
        target["role"] == tables.ROLE_SYS_ADMIN
        and user_repo.count_active_role(conn, tables.ROLE_SYS_ADMIN, exclude_id=user_id) == 0
    ):
        raise ApiError(400, "至少保留一个可用的系统管理员")

    task_ids = task_repo.list_ids_by_user(conn, user_id)
    hits = result_repo.delete_by_tasks(conn, task_ids)
    task_repo.delete_by_ids(conn, task_ids)
    # rule.updated_by 有外键指向 sys_user，先解绑再删账号
    rule_repo.clear_updater(conn, user_id)
    user_repo.delete(conn, user_id)
    conn.commit()

    for task_id in task_ids:
        task_service.remove_copy_dirs(task_id)
    bump_epoch(user_id)

    audit.record(
        "注销账号",
        username=operator["username"],
        target_user=target["username"],
        deleted_tasks=len(task_ids),
        cleared_hits=hits,
    )
    return {
        "user_id": user_id,
        "username": target["username"],
        "deleted_tasks": len(task_ids),
        "cleared_hits": hits,
        "message": "账号及其任务、命中记录与副本已清除",
    }
