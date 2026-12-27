"""路由汇总（第 7 章 server/app/api 目录）。

已接入：
    auth      —— /api/auth        FR-01（接口 1-3）
    tasks     —— /api/tasks       FR-02 ~ FR-06（接口 4-12）
    rules     —— /api/rules       FR-07（接口 13-16）
    dashboard —— /api/dashboard   FR-08（接口 17）
    admin     —— /api/admin       FR-08（接口 18-21）
"""
from __future__ import annotations

from fastapi import APIRouter

from . import admin, auth, dashboard, rules, tasks

api_router = APIRouter()
api_router.include_router(auth.router)
api_router.include_router(tasks.router)
api_router.include_router(rules.router)
api_router.include_router(dashboard.router)
api_router.include_router(admin.router)
