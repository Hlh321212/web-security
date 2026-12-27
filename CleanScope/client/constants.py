"""展示用常量：与服务端 models/schemas、services/task_service 中的取值保持一致。"""
from __future__ import annotations

# 命中类别（schemas.HitOut.category）
CATEGORY_LABELS: dict[str, str] = {
    "id_card": "身份证",
    "phone": "手机号",
    "bank_card": "银行卡",
    "secret_key": "密钥",
}

# 任务状态（TaskBriefOut.status）
STATUS_LABELS: dict[str, str] = {
    "pending": "待扫描",
    "scanning": "扫描中",
    "stopped": "已停止",
    "completed": "已完成",
    "abnormal": "异常",
    "deleted": "已删除",
}

# 副本复验状态（TaskBriefOut.verify_status）
VERIFY_LABELS: dict[str, str] = {
    "pending": "未复验",
    "passed": "通过",
    "failed": "不通过",
}

# 角色中文名
ROLE_LABELS: dict[str, str] = {
    "ordinary": "普通用户",
    "sec_admin": "安全管理员",
    "sys_admin": "系统管理员",
}
