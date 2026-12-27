"""请求/响应模型（第 6.2 节接口清单的参数与返回）。

约定：成功返回 {"code": 0, "message": "ok", "data": ...}；
失败由 core/errors.py 统一返回 {"code": 4xx, "message": "..."}。
"""
from __future__ import annotations

from typing import Generic, TypeVar

from pydantic import BaseModel, Field

T = TypeVar("T")


class Result(BaseModel, Generic[T]):
    """统一成功响应包裹。"""

    code: int = 0
    message: str = "ok"
    data: T | None = None


class RegisterRequest(BaseModel):
    username: str = Field(..., description="4-32 位字母、数字或下划线", examples=["zhangsan"])
    password: str = Field(
        ..., description="8-64 位，需同时包含字母与数字", examples=["Passw0rd123"]
    )


class LoginRequest(BaseModel):
    username: str = Field(..., examples=["zhangsan"])
    password: str = Field(..., examples=["Passw0rd123"])


class UserOut(BaseModel):
    """用户公开信息，不含 password_hash。"""

    id: int
    username: str
    role: str = Field(..., description="ordinary / sec_admin / sys_admin")
    status: str = Field(..., description="normal / disabled")
    created_at: str


class LoginOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = Field(..., description="凭证有效期（秒）")
    user: UserOut


class MessageOut(BaseModel):
    message: str


# --------------------------------------------------------------- 第 6.2 节接口 4-12


class CreateTaskRequest(BaseModel):
    root_path: str = Field(
        ...,
        description="待扫描目录的绝对路径，必须位于服务端白名单目录内",
        examples=[r"C:\Users\demo\Desktop\demo-data"],
    )


class TaskBriefOut(BaseModel):
    id: int
    root_name: str = Field(..., description="根目录名，完整路径属本机内部记录不外发")
    status: str = Field(..., description="pending/scanning/stopped/completed/abnormal/deleted")
    status_label: str
    file_count: int
    depth: int
    progress: int = Field(..., description="扫描进度百分比 0-100")
    verify_status: str = Field(..., description="pending/passed/failed")
    created_at: str
    finished_at: str | None = None


class TaskPageOut(BaseModel):
    total: int
    page: int
    page_size: int
    items: list[TaskBriefOut]


class TaskDetailOut(TaskBriefOut):
    hit_total: int
    category_count: int = Field(..., description="命中类别数")
    category_stats: dict[str, int] = Field(default_factory=dict)
    exception_count: int
    checkpoint_index: int | None = Field(None, description="断点位置（已处理文件数）")
    copy_available: bool


class HitOut(BaseModel):
    id: int
    category: str = Field(..., description="id_card/phone/bank_card/secret_key")
    file_path: str = Field(..., description="相对扫描根目录的路径")
    position: str = Field(..., description="命中行号")
    masked_preview: str = Field(..., description="脱敏后展示值，接口不返回明文片段")
    rule_id: int | None = None
    created_at: str


class HitPageOut(BaseModel):
    total: int
    page: int
    page_size: int
    items: list[HitOut]


class DeleteTaskOut(BaseModel):
    task_id: int
    status: str
    cleared_hits: int
    message: str


class MaskedCopyOut(BaseModel):
    task_id: int
    copy_dir: str
    file_count: int
    skipped: int = Field(..., description="不可解析而未进入副本的文件数")
    verify_status: str


class CopyVerifyOut(BaseModel):
    task_id: int
    verify_status: str = Field(..., description="passed/failed")
    hit_count: int | None = Field(None, description="本次复验检出数，复用历史结论时为 null")
    message: str


# -------------------------------------------------------------- 第 6.2 节接口 13-21


class CreateRuleRequest(BaseModel):
    name: str = Field(..., examples=["手机号 11 位"])
    category: str = Field(..., description="id_card / phone / bank_card / secret_key")
    pattern: str = Field(..., description="Python 正则，需可编译", examples=[r"1[3-9]\d{9}"])
    mask_policy: str | None = Field(
        None,
        description="掩码策略，留空取类别默认值",
        examples=["keep_prefix=3;keep_suffix=4"],
    )


class RuleOut(BaseModel):
    id: int
    name: str
    category: str
    pattern: str
    mask_policy: str
    enabled: bool = Field(..., description="新增默认 false，需接口 15 启用")
    updated_by: int | None = None
    updated_at: str
    deleted: bool = False


class RulePageOut(BaseModel):
    total: int
    page: int
    page_size: int
    items: list[RuleOut]


class RuleStatusRequest(BaseModel):
    enabled: bool


class RuleStatusOut(BaseModel):
    rule_id: int
    enabled: bool
    message: str


class DeleteRuleOut(BaseModel):
    rule_id: int
    status: str
    message: str


class DashboardTotalsOut(BaseModel):
    task_count: int
    completed_tasks: int
    hit_total: int
    category_count: int
    verify_pass_rate: float | None = Field(None, description="无已复验任务时为 null")


class CategoryStatOut(BaseModel):
    category: str
    hit_count: int
    task_count: int


class DateStatOut(BaseModel):
    date: str
    hit_count: int
    task_count: int


class UserStatOut(BaseModel):
    user_id: int
    username: str
    task_count: int
    hit_count: int


class DashboardOut(BaseModel):
    range: dict[str, str | None]
    totals: DashboardTotalsOut
    by_category: list[CategoryStatOut]
    by_date: list[DateStatOut]
    by_user: list[UserStatOut]
    message: str = Field(..., description="无数据时为“暂无数据”")


class UserPageOut(BaseModel):
    total: int
    page: int
    page_size: int
    items: list[UserOut]


class UserStatusRequest(BaseModel):
    status: str = Field(..., description="normal / disabled")


class UserStatusOut(BaseModel):
    user_id: int
    status: str
    message: str


class ResetPasswordRequest(BaseModel):
    new_password: str = Field(..., description="8-64 位，需同时包含字母与数字")


class ResetPasswordOut(BaseModel):
    user_id: int
    username: str
    message: str


class DeleteUserOut(BaseModel):
    user_id: int
    username: str
    deleted_tasks: int
    cleared_hits: int
    message: str
