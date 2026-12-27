"""SQLite 访问层：连接、建表与初始化（第 3 章的 4 张表、索引与关系）。

选型理由（第 1.2 节）：单文件、零安装、拷走就能演示；代价是数据库层的测试
只能在集成测试中完成，单元测试覆盖不到 SQL 语句本身。
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .config import settings
from .security import hash_password
from .utils import now_text

# 建表顺序即外键依赖顺序：sys_user -> rule -> scan_task -> scan_result
DDL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS sys_user (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        username      TEXT    NOT NULL,
        password_hash TEXT    NOT NULL,
        role          TEXT    NOT NULL DEFAULT 'ordinary'
                      CHECK (role IN ('ordinary', 'sec_admin', 'sys_admin')),
        status        TEXT    NOT NULL DEFAULT 'normal'
                      CHECK (status IN ('normal', 'disabled')),
        created_at    TEXT    NOT NULL,
        updated_at    TEXT
    )
    """,
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_user_username ON sys_user (username)",
    """
    CREATE TABLE IF NOT EXISTS rule (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        name        TEXT    NOT NULL,
        category    TEXT    NOT NULL,
        pattern     TEXT    NOT NULL,
        mask_policy TEXT    NOT NULL,
        enabled     INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
        updated_by  INTEGER REFERENCES sys_user (id),
        updated_at  TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_rule_category ON rule (category)",
    "CREATE INDEX IF NOT EXISTS idx_rule_enabled ON rule (enabled)",
    """
    CREATE TABLE IF NOT EXISTS scan_task (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id         INTEGER NOT NULL REFERENCES sys_user (id),
        root_path       TEXT    NOT NULL,
        status          TEXT    NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'scanning', 'stopped',
                                          'completed', 'abnormal', 'deleted')),
        file_count      INTEGER NOT NULL DEFAULT 0,
        depth           INTEGER NOT NULL DEFAULT 0,
        progress        INTEGER NOT NULL DEFAULT 0,
        checkpoint      TEXT,
        exception_files TEXT,
        verify_status   TEXT    NOT NULL DEFAULT 'pending'
                        CHECK (verify_status IN ('pending', 'passed', 'failed')),
        created_at      TEXT    NOT NULL,
        finished_at     TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_task_user ON scan_task (user_id)",
    "CREATE INDEX IF NOT EXISTS idx_task_status ON scan_task (status)",
    """
    CREATE TABLE IF NOT EXISTS scan_result (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id        INTEGER NOT NULL REFERENCES scan_task (id),
        file_path      TEXT    NOT NULL,
        category       TEXT    NOT NULL
                       CHECK (category IN ('id_card', 'phone', 'bank_card', 'secret_key')),
        position       TEXT,
        rule_id        INTEGER REFERENCES rule (id),
        masked_preview TEXT,
        created_at     TEXT    NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_result_task ON scan_result (task_id)",
)


def connect(db_path: Path | str | None = None) -> sqlite3.Connection:
    """每次请求一条连接（单机演示量级下比连接池更简单，也没有线程复用问题）。"""
    path = Path(db_path or settings.db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def session(db_path: Path | str | None = None) -> Iterator[sqlite3.Connection]:
    """写操作统一走这里：正常提交、异常回滚、最后关闭。"""
    conn = connect(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | str | None = None) -> None:
    """幂等建表 + 引导管理员 + 写入 4 条默认识别规则。"""
    with session(db_path) as conn:
        for statement in DDL_STATEMENTS:
            conn.execute(statement)
        _bootstrap_admin(conn)
        _bootstrap_sec_admin(conn)
        _bootstrap_rules(conn)


def _bootstrap_admin(conn: sqlite3.Connection) -> None:
    exists = conn.execute(
        "SELECT id FROM sys_user WHERE role = 'sys_admin' LIMIT 1"
    ).fetchone()
    if exists is not None:
        return
    created_at = now_text()
    conn.execute(
        """
        INSERT INTO sys_user (username, password_hash, role, status, created_at, updated_at)
        VALUES (?, ?, 'sys_admin', 'normal', ?, ?)
        """,
        (
            settings.bootstrap_admin_username,
            hash_password(settings.bootstrap_admin_password),
            created_at,
            created_at,
        ),
    )


def _bootstrap_sec_admin(conn: sqlite3.Connection) -> None:
    """引导一个安全管理员：接口 13-17 只对 sec_admin 开放，注册接口又固定发 ordinary。"""
    exists = conn.execute(
        "SELECT id FROM sys_user WHERE role = 'sec_admin' LIMIT 1"
    ).fetchone()
    if exists is not None:
        return
    created_at = now_text()
    conn.execute(
        """
        INSERT INTO sys_user (username, password_hash, role, status, created_at, updated_at)
        VALUES (?, ?, 'sec_admin', 'normal', ?, ?)
        """,
        (
            settings.bootstrap_sec_admin_username,
            hash_password(settings.bootstrap_sec_admin_password),
            created_at,
            created_at,
        ),
    )


# 4 条默认规则：规则库接口（FR-07）之后由安全管理员维护，这里只保证首次启动
# 就能演示“识别—脱敏—复验”闭环。新增规则仍按设计默认禁用（enabled=0）。
DEFAULT_RULE_SEEDS: tuple[tuple[str, str, str, str], ...] = (
    (
        "身份证号（18 位）",
        "id_card",
        r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)",
        "keep_prefix=3;keep_suffix=4",
    ),
    (
        "手机号（11 位）",
        "phone",
        r"(?<!\d)1[3-9]\d{9}(?!\d)",
        "keep_prefix=3;keep_suffix=4",
    ),
    (
        "银行卡号（16-19 位）",
        "bank_card",
        r"(?<!\d)\d{16,19}(?!\d)",
        "keep_prefix=4;keep_suffix=4",
    ),
    (
        "密钥或令牌赋值",
        "secret_key",
        r"(?i)(?:api[_-]?key|secret|token|password|passwd)\s*[:=]\s*[\"']?([A-Za-z0-9_\-]{12,})[\"']?",
        "keep_prefix=0;keep_suffix=0",
    ),
)


def _bootstrap_rules(conn: sqlite3.Connection) -> None:
    exists = conn.execute("SELECT id FROM rule LIMIT 1").fetchone()
    if exists is not None:
        return
    updated_at = now_text()
    conn.executemany(
        """
        INSERT INTO rule (name, category, pattern, mask_policy, enabled, updated_by, updated_at)
        VALUES (?, ?, ?, ?, 1, NULL, ?)
        """,
        [(name, category, pattern, policy, updated_at)
         for name, category, pattern, policy in DEFAULT_RULE_SEEDS],
    )
