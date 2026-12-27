"""登录对话框：填写服务端地址、账号、口令，支持自助注册。"""
from __future__ import annotations

from PyQt6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
)

from api_client import ApiClient, ApiError


class LoginDialog(QDialog):
    """登录 / 注册窗口。登录成功后 client.token 已写入，accept() 返回主窗口。"""

    def __init__(self, client: ApiClient, parent=None):
        super().__init__(parent)
        self._client = client
        self.setWindowTitle("净界 CleanScope — 登录")
        self.setMinimumWidth(380)

        self._url_edit = QLineEdit("http://127.0.0.1:8000")
        self._user_edit = QLineEdit()
        self._pwd_edit = QLineEdit()
        self._pwd_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._user_edit.setPlaceholderText("4-32 位字母、数字或下划线")
        self._pwd_edit.setPlaceholderText("8-64 位，需同时包含字母与数字")

        form = QFormLayout()
        form.addRow("服务端地址", self._url_edit)
        form.addRow("账号", self._user_edit)
        form.addRow("口令", self._pwd_edit)

        self._login_btn = QPushButton("登录")
        self._register_btn = QPushButton("注册新账号")
        self._cancel_btn = QPushButton("取消")
        self._login_btn.setDefault(True)

        btn_row = QHBoxLayout()
        btn_row.addWidget(self._register_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(self._login_btn)
        btn_row.addWidget(self._cancel_btn)

        tip = QLabel("提示：管理员账号（admin / secaudit）由服务端引导创建，不参与扫描业务；扫描任务需普通用户登录。")
        tip.setWordWrap(True)
        tip.setStyleSheet("color: #666; font-size: 12px;")

        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addLayout(btn_row)
        layout.addWidget(tip)

        self._login_btn.clicked.connect(self._on_login)
        self._register_btn.clicked.connect(self._on_register)
        self._cancel_btn.clicked.connect(self.reject)

    # ------------------------------------------------------------------ 内部
    def _credentials(self) -> tuple[str, str, str]:
        return (
            self._url_edit.text().strip(),
            self._user_edit.text().strip(),
            self._pwd_edit.text(),
        )

    def _on_register(self):
        url, username, password = self._credentials()
        if not username or not password:
            QMessageBox.warning(self, "提示", "请先填写账号与口令")
            return
        self._client.base_url = url.rstrip("/")
        try:
            self._client.register(username, password)
            QMessageBox.information(self, "注册成功", "账号已创建，请点击“登录”进入系统。")
        except ApiError as exc:
            QMessageBox.warning(self, "注册失败", f"[{exc.status}] {exc.message}")

    def _on_login(self):
        url, username, password = self._credentials()
        if not username or not password:
            QMessageBox.warning(self, "提示", "请填写账号与口令")
            return
        self._client.base_url = url.rstrip("/")
        try:
            self._client.login(username, password)
        except ApiError as exc:
            QMessageBox.warning(self, "登录失败", f"[{exc.status}] {exc.message}")
            return
        self.accept()
