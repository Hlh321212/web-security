"""服务端入口（第 7 章 server/main.py）。

    cd CleanScope\\server
    python main.py

默认监听 http://127.0.0.1:8000 ，接口文档 http://127.0.0.1:8000/docs 。
"""
from __future__ import annotations

import os

import uvicorn

from app.main import app

if __name__ == "__main__":
    uvicorn.run(
        app,
        host=os.getenv("CS_HOST", "127.0.0.1"),
        port=int(os.getenv("CS_PORT", "8000")),
        log_level="info",
    )
