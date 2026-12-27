"""主窗口：任务列表、任务详情、脱敏命中清单与扫描操作。

对接服务端任务接口（接口 4-12）：
  创建 / 列表 / 停止 / 续扫 / 详情 / 命中清单 / 删除 / 生成副本 / 复验。
扫描在服务端创建任务后即后台执行，本窗口通过定时轮询刷新进度与命中结果。
"""
from __future__ import annotations

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtWidgets import (
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from api_client import ApiClient, ApiError
from constants import CATEGORY_LABELS, ROLE_LABELS, STATUS_LABELS, VERIFY_LABELS

POLL_INTERVAL_MS = 8000  # 扫描中定时刷新间隔


class MainWindow(QMainWindow):
    """CleanScope 主窗口。"""

    def __init__(self, client: ApiClient):
        super().__init__()
        self._client = client
        self._task_ids: list[int] = []
        self._selected_id: int | None = None

        self.setWindowTitle("净界 CleanScope — 客户端")
        self.resize(1080, 680)

        self._build_ui()
        self._timer = QTimer(self)
        self._timer.timeout.connect(self.refresh_tasks)
        self._timer.start(POLL_INTERVAL_MS)

        self.refresh_tasks()

    # ================================================================ 界面
    def _build_ui(self):
        root = QWidget(self)
        root_layout = QVBoxLayout(root)

        # 顶部：用户信息 + 退出登录
        top = QHBoxLayout()
        user = self._client.user or {}
        self._user_label = QLabel(
            f"用户：{user.get('username', '-')}（{ROLE_LABELS.get(user.get('role', ''), user.get('role', '-'))}）"
        )
        self._user_label.setStyleSheet("font-weight: bold;")
        self._logout_btn = QPushButton("退出登录")
        top.addWidget(self._user_label)
        top.addStretch(1)
        top.addWidget(self._logout_btn)
        root_layout.addLayout(top)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self._build_task_panel())
        splitter.addWidget(self._build_detail_panel())
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 1)
        root_layout.addWidget(splitter)
        self.setCentralWidget(root)

        self._logout_btn.clicked.connect(self._on_logout)

    def _build_task_panel(self) -> QGroupBox:
        box = QGroupBox("任务列表")
        layout = QVBoxLayout(box)

        self._task_table = QTableWidget(0, 6)
        self._task_table.setHorizontalHeaderLabels(
            ["ID", "扫描目录", "状态", "进度", "文件数", "复验"]
        )
        self._task_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._task_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._task_table.cellClicked.connect(self._on_task_clicked)
        layout.addWidget(self._task_table)

        btn_row = QHBoxLayout()
        self._refresh_btn = QPushButton("刷新")
        self._new_btn = QPushButton("新建扫描")
        self._stop_btn = QPushButton("停止")
        self._resume_btn = QPushButton("续扫")
        self._delete_btn = QPushButton("删除")
        for btn in (self._refresh_btn, self._new_btn, self._stop_btn,
                    self._resume_btn, self._delete_btn):
            btn_row.addWidget(btn)
        layout.addLayout(btn_row)

        self._refresh_btn.clicked.connect(self.refresh_tasks)
        self._new_btn.clicked.connect(self._on_create_task)
        self._stop_btn.clicked.connect(self._on_stop)
        self._resume_btn.clicked.connect(self._on_resume)
        self._delete_btn.clicked.connect(self._on_delete)
        return box

    def _build_detail_panel(self) -> QGroupBox:
        box = QGroupBox("任务详情与命中清单")
        layout = QVBoxLayout(box)

        form = QFormLayout()
        self._detail_values: dict[str, QLabel] = {}
        for key in ("根目录", "状态", "进度", "文件数 / 深度", "命中总数",
                    "命中类别数", "类别统计", "异常文件数", "断点位置",
                    "副本可用", "复验结论", "创建时间", "完成时间"):
            label = QLabel("-")
            label.setWordWrap(True)
            self._detail_values[key] = label
            form.addRow(key, label)
        layout.addLayout(form)

        layout.addWidget(QLabel("脱敏命中清单（不展示明文片段）："))
        self._hit_table = QTableWidget(0, 5)
        self._hit_table.setHorizontalHeaderLabels(
            ["类别", "文件路径", "位置", "脱敏预览", "规则 ID"]
        )
        self._hit_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._hit_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        layout.addWidget(self._hit_table)

        self._hit_summary = QLabel("共 0 条命中")
        layout.addWidget(self._hit_summary)

        btn_row = QHBoxLayout()
        self._hits_refresh_btn = QPushButton("刷新命中")
        self._copy_btn = QPushButton("生成脱敏副本")
        self._verify_btn = QPushButton("复验副本")
        btn_row.addWidget(self._hits_refresh_btn)
        btn_row.addWidget(self._copy_btn)
        btn_row.addWidget(self._verify_btn)
        btn_row.addStretch(1)
        layout.addLayout(btn_row)

        self._hits_refresh_btn.clicked.connect(self.refresh_hits)
        self._copy_btn.clicked.connect(self._on_masked_copy)
        self._verify_btn.clicked.connect(self._on_verify)
        return box

    # ================================================================ 数据
    def _call(self, fn, *args):
        """调用接口，失败弹提示并返回 None。"""
        try:
            return fn(*args)
        except ApiError as exc:
            QMessageBox.warning(self, "操作失败", f"[{exc.status}] {exc.message}")
            return None

    def refresh_tasks(self):
        data = self._call(self._client.list_tasks)
        if data is None:
            return
        items = data.get("items", [])
        self._task_ids = [item["id"] for item in items]

        self._task_table.setRowCount(len(items))
        for row, item in enumerate(items):
            self._task_table.setItem(row, 0, QTableWidgetItem(str(item["id"])))
            self._task_table.setItem(row, 1, QTableWidgetItem(item.get("root_name", "-")))
            self._task_table.setItem(
                row, 2, QTableWidgetItem(STATUS_LABELS.get(item["status"], item["status"]))
            )
            self._task_table.setItem(
                row, 3, QTableWidgetItem(f"{item.get('progress', 0)}%")
            )
            self._task_table.setItem(row, 4, QTableWidgetItem(str(item.get("file_count", 0))))
            self._task_table.setItem(
                row, 5, QTableWidgetItem(VERIFY_LABELS.get(item.get("verify_status", "pending"), "-"))
            )
        self._task_table.resizeColumnsToContents()

        # 保留选中项；若选中项已被删除则清空
        if self._selected_id not in self._task_ids:
            self._selected_id = self._task_ids[0] if self._task_ids else None
        if self._selected_id is not None:
            row = self._task_ids.index(self._selected_id)
            self._task_table.selectRow(row)
            self.refresh_detail()
            self.refresh_hits()
        else:
            self._clear_detail()

    def refresh_detail(self):
        if self._selected_id is None:
            return
        detail = self._call(self._client.task_detail, self._selected_id)
        if detail is None:
            return
        stats = "；".join(
            f"{CATEGORY_LABELS.get(k, k)} {v}" for k, v in detail.get("category_stats", {}).items()
        ) or "-"
        self._detail_values["根目录"].setText(detail.get("root_name", "-"))
        self._detail_values["状态"].setText(
            STATUS_LABELS.get(detail["status"], detail["status"])
        )
        self._detail_values["进度"].setText(f"{detail.get('progress', 0)}%")
        self._detail_values["文件数 / 深度"].setText(
            f"{detail.get('file_count', 0)} / {detail.get('depth', '-')}"
        )
        self._detail_values["命中总数"].setText(str(detail.get("hit_total", 0)))
        self._detail_values["命中类别数"].setText(str(detail.get("category_count", 0)))
        self._detail_values["类别统计"].setText(stats)
        self._detail_values["异常文件数"].setText(str(detail.get("exception_count", 0)))
        self._detail_values["断点位置"].setText(
            str(detail.get("checkpoint_index") if detail.get("checkpoint_index") is not None else "-")
        )
        self._detail_values["副本可用"].setText("是" if detail.get("copy_available") else "否")
        self._detail_values["复验结论"].setText(
            VERIFY_LABELS.get(detail.get("verify_status", "pending"), detail.get("verify_status", "-"))
        )
        self._detail_values["创建时间"].setText(detail.get("created_at", "-"))
        self._detail_values["完成时间"].setText(detail.get("finished_at") or "-")

        self._update_action_state(detail)

    def refresh_hits(self):
        if self._selected_id is None:
            return
        data = self._call(self._client.task_hits, self._selected_id)
        if data is None:
            return
        items = data.get("items", [])
        self._hit_table.setRowCount(len(items))
        for row, hit in enumerate(items):
            self._hit_table.setItem(
                row, 0, QTableWidgetItem(CATEGORY_LABELS.get(hit["category"], hit["category"]))
            )
            self._hit_table.setItem(row, 1, QTableWidgetItem(hit.get("file_path", "-")))
            self._hit_table.setItem(row, 2, QTableWidgetItem(str(hit.get("position", "-"))))
            self._hit_table.setItem(row, 3, QTableWidgetItem(hit.get("masked_preview", "-")))
            self._hit_table.setItem(row, 4, QTableWidgetItem(str(hit.get("rule_id") or "-")))
        self._hit_table.resizeColumnsToContents()
        self._hit_summary.setText(f"共 {data.get('total', 0)} 条命中")

    def _clear_detail(self):
        for label in self._detail_values.values():
            label.setText("-")
        self._hit_table.setRowCount(0)
        self._hit_summary.setText("共 0 条命中")
        self._update_action_state(None)

    def _update_action_state(self, detail: dict | None):
        status = (detail or {}).get("status")
        verify = (detail or {}).get("verify_status")
        self._stop_btn.setEnabled(status == "scanning")
        self._resume_btn.setEnabled(status in ("stopped", "abnormal"))
        self._delete_btn.setEnabled(detail is not None)
        self._copy_btn.setEnabled(status == "completed")
        self._verify_btn.setEnabled(status == "completed" and verify in ("pending", "failed"))

    # ================================================================ 操作
    def _on_task_clicked(self, row: int, _col: int):
        if 0 <= row < len(self._task_ids):
            self._selected_id = self._task_ids[row]
            self.refresh_detail()
            self.refresh_hits()

    def _on_create_task(self):
        directory = QFileDialog.getExistingDirectory(self, "选择待扫描目录")
        if not directory:
            return
        result = self._call(self._client.create_task, directory)
        if result is not None:
            self._selected_id = result["id"]
            self.refresh_tasks()
            QMessageBox.information(self, "已创建", f"任务 {result['id']} 已提交，扫描在后台执行。")

    def _require_selected(self) -> int | None:
        if self._selected_id is None:
            QMessageBox.information(self, "提示", "请先在左侧选择一个任务")
        return self._selected_id

    def _on_stop(self):
        tid = self._require_selected()
        if tid is None:
            return
        result = self._call(self._client.stop_task, tid)
        if result is not None:
            self.refresh_tasks()

    def _on_resume(self):
        tid = self._require_selected()
        if tid is None:
            return
        result = self._call(self._client.resume_task, tid)
        if result is not None:
            self.refresh_tasks()

    def _on_delete(self):
        tid = self._require_selected()
        if tid is None:
            return
        confirm = QMessageBox.question(
            self, "确认删除", "删除后命中记录与中间结果将一并清除，是否继续？"
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        result = self._call(self._client.delete_task, tid)
        if result is not None:
            self._selected_id = None
            self.refresh_tasks()
            QMessageBox.information(self, "已删除", result.get("message", "任务已删除"))

    def _on_masked_copy(self):
        tid = self._require_selected()
        if tid is None:
            return
        result = self._call(self._client.masked_copy, tid)
        if result is not None:
            self.refresh_detail()
            QMessageBox.information(
                self, "副本已生成",
                f"目录：{result.get('copy_dir')}\n文件数：{result.get('file_count')}，"
                f"跳过：{result.get('skipped')}，复验状态：{result.get('verify_status')}"
            )

    def _on_verify(self):
        tid = self._require_selected()
        if tid is None:
            return
        result = self._call(self._client.verify_copy, tid)
        if result is not None:
            self.refresh_detail()
            QMessageBox.information(
                self, "复验结论",
                f"状态：{VERIFY_LABELS.get(result.get('verify_status'), result.get('verify_status'))}\n"
                f"检出数：{result.get('hit_count') if result.get('hit_count') is not None else '复用历史结论'}\n"
                f"{result.get('message', '')}"
            )

    def _on_logout(self):
        self._call(self._client.logout)
        self.close()
