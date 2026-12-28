"""FastAPI 应用装配：生命周期、统一异常、路由挂载（第 2.1 节服务端结构）。"""
from __future__ import annotations

import sys
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from .api import api_router
from .core import audit
from .core.config import settings
from .core.database import init_db
from .core.errors import register_exception_handlers


def _resolve_web_dir() -> Path:
    """定位网页端静态目录：源码运行取仓库 CleanScope/web；打包后按候选目录查找。"""
    source = Path(__file__).resolve().parents[2] / "web"
    candidates = [source]
    if getattr(sys, "frozen", False):
        exe_parent = Path(sys.executable).resolve().parent
        meipass = Path(getattr(sys, "_MEIPASS", exe_parent))
        candidates = [meipass / "web", exe_parent / "web", exe_parent / "server" / "web"] + candidates
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return source


WEB_DIR = _resolve_web_dir()


@asynccontextmanager
async def lifespan(app: FastAPI):
    # 启动即建表并准备引导管理员；SQLite 单文件，无需迁移工具
    init_db()
    audit.setup()
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="CleanScope 服务端 API",
        version="1.0.0",
        description=(
            "净界 CleanScope —— 本地敏感文件扫描与脱敏系统的服务端。\n\n"
            "统一约定：前缀 /api；除注册、登录外均需在请求头携带 Bearer 凭证；"
            "错误码 400/401/403/404/409。服务端只收发统计字段，不接收文件内容。"
        ),
        lifespan=lifespan,
    )
    register_exception_handlers(app)
    app.include_router(api_router, prefix=settings.api_prefix)

    # 网页端：静态页面挂在 /web，根路径重定向到网页端
    if WEB_DIR.is_dir():
        app.mount("/web", StaticFiles(directory=str(WEB_DIR), html=True), name="web")

    @app.get("/", include_in_schema=False)
    async def _root():
        return RedirectResponse(url="/web/")

    return app


app = create_app()
