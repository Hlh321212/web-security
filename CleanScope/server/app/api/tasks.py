"""FR-02 ~ FR-06 任务与结果接口（第 6.2 节接口清单的第 4-12 号）。

| 编号 | 方法   | 路径                            | 权限       |
| 4    | POST   | /api/tasks                      | 普通用户   |
| 5    | GET    | /api/tasks                      | 普通用户   |
| 6    | POST   | /api/tasks/{id}/stop            | 任务所属人 |
| 7    | POST   | /api/tasks/{id}/resume          | 任务所属人 |
| 8    | GET    | /api/tasks/{id}/detail          | 任务所属人 |
| 9    | GET    | /api/tasks/{id}/hits            | 任务所属人 |
| 10   | DELETE | /api/tasks/{id}                 | 任务所属人 |
| 11   | POST   | /api/tasks/{id}/masked-copy     | 任务所属人 |
| 12   | GET    | /api/tasks/{id}/copy-verify     | 任务所属人 |

角色用 require_roles("ordinary") 卡住：安全管理员与系统管理员不参与扫描业务（第 5.2/5.3 节），
调用任务接口按越权 403 并留痕；“任务所属人”再由 service 层按 user_id 校验。
"""
from __future__ import annotations

import sqlite3
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response, status

from ..core.deps import AuthContext, get_db, require_roles
from ..models import tables
from ..models.schemas import (
    CopyVerifyOut,
    CreateTaskRequest,
    DeleteTaskOut,
    HitPageOut,
    MaskedCopyOut,
    Result,
    TaskBriefOut,
    TaskDetailOut,
    TaskPageOut,
)
from ..services import task_service

router = APIRouter(prefix="/tasks", tags=["扫描任务与结果（FR-02 ~ FR-06）"])

DbDep = Annotated[sqlite3.Connection, Depends(get_db)]
TaskUserDep = Annotated[AuthContext, Depends(require_roles(tables.ROLE_ORDINARY))]
PageQuery = Annotated[int, Query(ge=1, description="页码，从 1 开始")]
PageSizeQuery = Annotated[int, Query(ge=1, le=200, description="每页条数，1-200")]


@router.post(
    "",
    response_model=Result[TaskBriefOut],
    status_code=status.HTTP_201_CREATED,
    summary="4. 创建扫描任务（同根目录未结束任务幂等返回已有编号）",
    responses={
        200: {"description": "同根目录存在未结束任务，直接返回已有任务（幂等）"},
        400: {"description": "路径越界 / 不可读 / 超出文件数或深度上限 / 并发上限"},
    },
)
def create_task(
    payload: CreateTaskRequest, response: Response, db: DbDep, ctx: TaskUserDep
):
    task, created = task_service.create_task(db, ctx.user, payload.root_path)
    if not created:
        response.status_code = status.HTTP_200_OK  # 幂等：不新建，返回已有编号
    return Result[TaskBriefOut](
        message="已创建任务" if created else "同根目录已有未结束任务，返回已有任务",
        data=TaskBriefOut(**task_service.task_brief(task)),
    )


@router.get("", response_model=Result[TaskPageOut], summary="5. 本人任务列表")
def list_tasks(
    db: DbDep,
    ctx: TaskUserDep,
    status_filter: Annotated[
        str | None, Query(alias="status", description="按任务状态过滤")
    ] = None,
    page: PageQuery = 1,
    page_size: PageSizeQuery = 20,
):
    items, total = task_service.list_tasks(db, ctx.user, status_filter, page, page_size)
    return Result[TaskPageOut](
        data=TaskPageOut(total=total, page=page, page_size=page_size, items=items)
    )


@router.post(
    "/{task_id}/stop",
    response_model=Result[TaskBriefOut],
    summary="6. 停止扫描并记录断点",
    responses={
        403: {"description": "越权"},
        404: {"description": "任务不存在"},
        409: {"description": "当前状态不支持停止"},
    },
)
def stop_task(task_id: int, db: DbDep, ctx: TaskUserDep):
    return Result[TaskBriefOut](
        data=TaskBriefOut(**task_service.stop_task(db, ctx.user, task_id))
    )


@router.post(
    "/{task_id}/resume",
    response_model=Result[TaskBriefOut],
    summary="7. 断点续扫（仅推进未完成部分，不产生重复记录）",
    responses={
        403: {"description": "越权"},
        404: {"description": "任务不存在"},
        409: {"description": "当前状态不支持续扫"},
    },
)
def resume_task(task_id: int, db: DbDep, ctx: TaskUserDep):
    return Result[TaskBriefOut](
        data=TaskBriefOut(**task_service.resume_task(db, ctx.user, task_id))
    )


@router.get(
    "/{task_id}/detail",
    response_model=Result[TaskDetailOut],
    summary="8. 任务详情与统计概要（出参全部脱敏）",
)
def task_detail(task_id: int, db: DbDep, ctx: TaskUserDep):
    return Result[TaskDetailOut](
        data=TaskDetailOut(**task_service.task_detail(db, ctx.user, task_id))
    )


@router.get(
    "/{task_id}/hits",
    response_model=Result[HitPageOut],
    summary="9. 脱敏后的命中清单（不返回明文片段）",
)
def task_hits(
    task_id: int,
    db: DbDep,
    ctx: TaskUserDep,
    page: PageQuery = 1,
    page_size: PageSizeQuery = 20,
):
    payload = task_service.task_hits(db, ctx.user, task_id, page, page_size)
    return Result[HitPageOut](data=HitPageOut(**payload))


@router.delete(
    "/{task_id}",
    response_model=Result[DeleteTaskOut],
    summary="10. 删除任务并清除命中记录与中间结果",
)
def delete_task(task_id: int, db: DbDep, ctx: TaskUserDep):
    payload = task_service.delete_task(db, ctx.user, task_id)
    return Result[DeleteTaskOut](data=DeleteTaskOut(**payload))


@router.post(
    "/{task_id}/masked-copy",
    response_model=Result[MaskedCopyOut],
    summary="11. 生成脱敏副本（重复生成以最新副本为准）",
    responses={
        400: {"description": "根目录不可访问或超出上限"},
        409: {"description": "任务未完成"},
    },
)
def create_masked_copy(task_id: int, db: DbDep, ctx: TaskUserDep):
    payload = task_service.create_masked_copy(db, ctx.user, task_id)
    return Result[MaskedCopyOut](data=MaskedCopyOut(**payload))


@router.get(
    "/{task_id}/copy-verify",
    response_model=Result[CopyVerifyOut],
    summary="12. 副本复验结论（检出数 > 0 判不通过并隔离副本）",
    responses={404: {"description": "尚未生成副本"}},
)
def verify_copy(task_id: int, db: DbDep, ctx: TaskUserDep):
    payload = task_service.verify_copy(db, ctx.user, task_id)
    return Result[CopyVerifyOut](data=CopyVerifyOut(**payload))
