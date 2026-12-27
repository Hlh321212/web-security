"""第 3 章表结构与枚举取值的唯一来源，避免各层散落魔法字符串。"""
from __future__ import annotations

# 角色（第 2.3 节）
ROLE_ORDINARY = "ordinary"
ROLE_SEC_ADMIN = "sec_admin"
ROLE_SYS_ADMIN = "sys_admin"
ROLES: tuple[str, ...] = (ROLE_ORDINARY, ROLE_SEC_ADMIN, ROLE_SYS_ADMIN)

# 账号状态
USER_STATUS_NORMAL = "normal"
USER_STATUS_DISABLED = "disabled"
USER_STATUSES: tuple[str, ...] = (USER_STATUS_NORMAL, USER_STATUS_DISABLED)

# 任务状态机（第 5.5 节）：已删除为唯一终态
TASK_PENDING = "pending"
TASK_SCANNING = "scanning"
TASK_STOPPED = "stopped"
TASK_COMPLETED = "completed"
TASK_ABNORMAL = "abnormal"
TASK_DELETED = "deleted"
TASK_STATUSES: tuple[str, ...] = (
    TASK_PENDING,
    TASK_SCANNING,
    TASK_STOPPED,
    TASK_COMPLETED,
    TASK_ABNORMAL,
    TASK_DELETED,
)

# 副本复验结论
VERIFY_PENDING = "pending"
VERIFY_PASSED = "passed"
VERIFY_FAILED = "failed"
VERIFY_STATUSES: tuple[str, ...] = (VERIFY_PENDING, VERIFY_PASSED, VERIFY_FAILED)

# 命中类别
CATEGORY_ID_CARD = "id_card"
CATEGORY_PHONE = "phone"
CATEGORY_BANK_CARD = "bank_card"
CATEGORY_SECRET_KEY = "secret_key"
CATEGORIES: tuple[str, ...] = (
    CATEGORY_ID_CARD,
    CATEGORY_PHONE,
    CATEGORY_BANK_CARD,
    CATEGORY_SECRET_KEY,
)

# 表名
TABLE_USER = "sys_user"
TABLE_TASK = "scan_task"
TABLE_RESULT = "scan_result"
TABLE_RULE = "rule"
