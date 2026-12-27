"""净界 CleanScope PyQt6 客户端入口。

运行前提：先启动服务端（CleanScope/server，默认 http://127.0.0.1:8000）。

    cd CleanScope\\client
    python main.py
"""
from __future__ import annotations

import sys

from PyQt6.QtWidgets import QApplication

from api_client import ApiClient
from login_dialog import LoginDialog
from main_window import MainWindow


def main() -> int:
    app = QApplication(sys.argv)
    client = ApiClient()

    login = LoginDialog(client)
    if not login.exec():
        return 0

    window = MainWindow(client)
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
