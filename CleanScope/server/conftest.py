"""pytest 引导：在导入 app 之前把库、日志、扫描白名单与副本目录指向临时目录，
避免污染 server/data；同时把数量上限调小，让边界值用例跑得快。
"""
from __future__ import annotations

import os
import pathlib
import sys
import tempfile

_SERVER_ROOT = pathlib.Path(__file__).resolve().parent
if str(_SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(_SERVER_ROOT))

_TMP = pathlib.Path(tempfile.mkdtemp(prefix="cleanscope_test_"))

os.environ.setdefault("CS_DB_PATH", str(_TMP / "cleanscope.db"))
os.environ.setdefault("CS_LOG_DIR", str(_TMP / "logs"))
os.environ.setdefault("CS_COPY_ROOT", str(_TMP / "copies"))
os.environ.setdefault("CS_QUARANTINE_ROOT", str(_TMP / "quarantine"))
os.environ.setdefault("CS_ALLOWED_ROOTS", str(_TMP / "scan-root"))
os.environ.setdefault("CS_MAX_FILES_PER_TASK", "50")
os.environ.setdefault("CS_MAX_DIR_DEPTH", "3")
os.environ.setdefault("CS_SECRET_KEY", "test-secret-key-for-cleanscope-tests-32b")
os.environ.setdefault("CS_BOOTSTRAP_ADMIN_PASSWORD", "Admin@123456")
os.environ.setdefault("CS_BOOTSTRAP_SEC_ADMIN_PASSWORD", "Sec@123456")
