"""运行期配置：全部来自环境变量（前缀 CS_），未设置时使用单机演示的默认值。

对应设计说明书：第 1 章选型结论（SQLite 单文件、FastAPI）、第 8.3 节数量上限。
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

# app/core/config.py -> app/core -> app -> server
SERVER_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    """服务端可调参数。默认值面向教室单机演示：不依赖任何外部服务。"""

    api_prefix: str = "/api"
    db_path: Path = SERVER_ROOT / "data" / "cleanscope.db"
    log_dir: Path = SERVER_ROOT / "logs"

    # 认证（第 2.3 节）：HS256 对称签名，单机演示够用；正式部署必须换成随机密钥
    secret_key: str = "cleanscope-dev-secret-key-change-me-32bytes"
    token_expire_minutes: int = 120
    token_issuer: str = "cleanscope"

    # 第 8.3 节边界值，后续任务/规则模块直接引用，避免魔法数字
    max_files_per_task: int = 10000
    max_dir_depth: int = 20
    max_rules: int = 500

    # 创建任务时的并发上限：同一用户同时处于“待扫描/扫描中”的任务数
    max_active_tasks_per_user: int = 2

    # 扫描白名单：只有这些目录（含子目录）允许被扫描，越界一律拒绝（SC-02）
    allowed_roots: tuple[Path, ...] = (Path.home(),)

    # 单个文件只按文本读取前 5 MB，超过记入异常清单，避免演示时被大文件卡住
    max_file_size_bytes: int = 5 * 1024 * 1024

    # 脱敏副本与复验不通过的隔离区
    copy_root: Path = SERVER_ROOT / "data" / "copies"
    quarantine_root: Path = SERVER_ROOT / "data" / "quarantine"

    # 第一个系统管理员的引导账号：管理员不开放自助注册，首次启动时自动创建
    bootstrap_admin_username: str = "admin"
    bootstrap_admin_password: str = "Admin@123456"

    # 第一个安全管理员的引导账号：第 6.2 节没有“改角色”的接口，若不引导，
    # 规则库与看板（接口 13-17）首次启动将无人可调，记为设计待定项（README）。
    bootstrap_sec_admin_username: str = "secaudit"
    bootstrap_sec_admin_password: str = "Sec@123456"


def _load_allowed_roots() -> tuple[Path, ...]:
    raw = os.getenv("CS_ALLOWED_ROOTS", "")
    if raw.strip():
        return tuple(Path(part).expanduser() for part in raw.split(os.pathsep) if part.strip())
    return (Path.home(),)


def load_settings() -> Settings:
    return Settings(
        api_prefix=os.getenv("CS_API_PREFIX", "/api"),
        db_path=Path(os.getenv("CS_DB_PATH", str(SERVER_ROOT / "data" / "cleanscope.db"))),
        log_dir=Path(os.getenv("CS_LOG_DIR", str(SERVER_ROOT / "logs"))),
        secret_key=os.getenv("CS_SECRET_KEY", "cleanscope-dev-secret-key-change-me-32bytes"),
        token_expire_minutes=int(os.getenv("CS_TOKEN_EXPIRE_MINUTES", "120")),
        token_issuer=os.getenv("CS_TOKEN_ISSUER", "cleanscope"),
        max_files_per_task=int(os.getenv("CS_MAX_FILES_PER_TASK", "10000")),
        max_dir_depth=int(os.getenv("CS_MAX_DIR_DEPTH", "20")),
        max_active_tasks_per_user=int(os.getenv("CS_MAX_ACTIVE_TASKS", "2")),
        allowed_roots=_load_allowed_roots(),
        copy_root=Path(os.getenv("CS_COPY_ROOT", str(SERVER_ROOT / "data" / "copies"))),
        quarantine_root=Path(
            os.getenv("CS_QUARANTINE_ROOT", str(SERVER_ROOT / "data" / "quarantine"))
        ),
        bootstrap_admin_username=os.getenv("CS_BOOTSTRAP_ADMIN_USERNAME", "admin"),
        bootstrap_admin_password=os.getenv("CS_BOOTSTRAP_ADMIN_PASSWORD", "Admin@123456"),
        bootstrap_sec_admin_username=os.getenv("CS_BOOTSTRAP_SEC_ADMIN_USERNAME", "secaudit"),
        bootstrap_sec_admin_password=os.getenv(
            "CS_BOOTSTRAP_SEC_ADMIN_PASSWORD", "Sec@123456"
        ),
    )


settings = load_settings()
