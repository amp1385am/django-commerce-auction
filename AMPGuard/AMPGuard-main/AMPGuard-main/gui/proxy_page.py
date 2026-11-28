"""
gui/proxy_page.py
──────────────────
Intercepting proxy page: starts/stops the ProxyWorker (mitmproxy-based),
lists captured flows, and lets the user inspect, resume, drop, edit-and-resume,
or replay any flow.

Usage from main_window.py:
    from gui.proxy_page import ProxyPage
    ...
    self.proxy_page = ProxyPage()
    self.pages.addWidget(self.proxy_page)
    # add "🔍  Proxy" to the sidebar list, in the same position
"""

import json

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLabel, QLineEdit,
    QTableWidget, QTableWidgetItem, QHeaderView, QCheckBox, QSplitter,
    QTextEdit, QDialog, QDialogButtonBox, QFormLayout, QComboBox,
    QMessageBox, QSizePolicy
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont

from core.proxy_worker import ProxyWorker


# ══════════════════════════════════════════════════════
#  EDIT & RESUME DIALOG
# ══════════════════════════════════════════════════════

class EditFlowDialog(QDialog):
    """Lets the user edit an intercepted request before forwarding it."""

    def __init__(self, flow_data: dict, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Edit Request")
        self.setMinimumWidth(560)
        self.setMinimumHeight(480)
        self.setStyleSheet("""
            QDialog { background-color: #111; color: #ccc; }
            QLabel { color: #888; font-size: 11px; font-weight: 600; }
            QLineEdit, QTextEdit, QComboBox {
                background: #1a1a1a; color: #eee;
                border: 1px solid #2a2a2a; border-radius: 6px;
                padding: 6px;
                font-family: 'Courier New', monospace;
            }
        """)

        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        row = QHBoxLayout()
        self.method_box = QComboBox()
        self.method_box.addItems(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
        if flow_data.get("method") in [self.method_box.itemText(i) for i in range(self.method_box.count())]:
            self.method_box.setCurrentText(flow_data["method"])
        self.method_box.setFixedWidth(110)
        self.url_edit = QLineEdit(flow_data.get("url", ""))
        row.addWidget(self.method_box)
        row.addWidget(self.url_edit)
        layout.addLayout(row)

        layout.addWidget(QLabel("HEADERS (one per line, Key: Value)"))
        self.headers_edit = QTextEdit()
        headers = flow_data.get("req_headers", {}) or {}
        self.headers_edit.setPlainText(
            "\n".join(f"{k}: {v}" for k, v in headers.items())
        )
        self.headers_edit.setMaximumHeight(140)
        layout.addWidget(self.headers_edit)

        layout.addWidget(QLabel("BODY"))
        self.body_edit = QTextEdit()
        self.body_edit.setPlainText(flow_data.get("req_body", "") or "")
        layout.addWidget(self.body_edit)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def result_data(self):
        headers = {}
        for line in self.headers_edit.toPlainText().splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip()] = v.strip()
        return {
            "method": self.method_box.currentText(),
            "url": self.url_edit.text().strip(),
            "headers": headers,
            "body": self.body_edit.toPlainText(),
        }


# ══════════════════════════════════════════════════════
#  FLOW DETAIL PANEL
# ══════════════════════════════════════════════════════

class FlowDetailPanel(QTextEdit):
    """Read-only pretty-printed view of a single flow (request + response)."""

    def __init__(self):
        super().__init__()
        self.setReadOnly(True)
        self.setFont(QFont("Courier New", 10))
        self.setStyleSheet("""
            QTextEdit {
                background-color: #0d0d0d;
                color: #ccc;
                border: 1px solid #2a2a2a;
                border-radius: 8px;
                padding: 10px;
            }
        """)
        self.show_empty()

    def show_empty(self):
        self.setPlainText("Select a flow to see its details.")

    @staticmethod
    def _pretty_body(body: str) -> str:
        if not body:
            return "(empty)"
        try:
            return json.dumps(json.loads(body), indent=2, ensure_ascii=False)
        except Exception:
            return body

    def show_flow(self, flow: dict):
        lines = []
        lines.append(f"── REQUEST ──────────────────────────────")
        lines.append(f"{flow.get('method', '')} {flow.get('url', '')}")
        for k, v in (flow.get("req_headers") or {}).items():
            lines.append(f"{k}: {v}")
        lines.append("")
        lines.append(self._pretty_body(flow.get("req_body", "")))
        lines.append("")
        lines.append(f"── RESPONSE ─────────────────────────────")
        status = flow.get("status")
        lines.append(f"HTTP {status}" if status is not None else "(no response yet)")
        for k, v in (flow.get("resp_headers") or {}).items():
            lines.append(f"{k}: {v}")
        lines.append("")
        lines.append(self._pretty_body(flow.get("resp_body", "")))
        self.setPlainText("\n".join(lines))


# ══════════════════════════════════════════════════════
#  PROXY PAGE
# ══════════════════════════════════════════════════════

class ProxyPage(QWidget):

    STATUS_COLORS = {
        2: "#30d158",   # 2xx
        3: "#5ac8fa",   # 3xx
        4: "#ffd60a",   # 4xx
        5: "#ff2d55",   # 5xx
    }

    def __init__(self):
        super().__init__()

        self.worker: ProxyWorker | None = None
        self.flows: dict[str, dict] = {}       # flow_id -> flow_data
        self.pending_ids: set[str] = set()      # flows currently intercepted/paused
        self.row_of_id: dict[str, int] = {}     # flow_id -> table row

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(10)

        title = QLabel("Intercepting Proxy")
        title.setStyleSheet("color: #00ff99; font-size: 20px; font-weight: 700;")
        layout.addWidget(title)

        # ── Control bar ───────────────────────────────
        control_row = QHBoxLayout()

        self.host_input = QLineEdit("127.0.0.1")
        self.host_input.setFixedWidth(120)
        self.port_input = QLineEdit("8080")
        self.port_input.setFixedWidth(70)

        self.start_button = QPushButton("▶  Start Proxy")
        self.start_button.setFixedHeight(34)
        self.stop_button = QPushButton("■  Stop Proxy")
        self.stop_button.setFixedHeight(34)
        self.stop_button.setEnabled(False)

        self.intercept_checkbox = QCheckBox("Intercept requests")

        self.status_label = QLabel("● Stopped")
        self.status_label.setStyleSheet("color: #888; font-weight: 600;")

        control_row.addWidget(QLabel("Host:"))
        control_row.addWidget(self.host_input)
        control_row.addWidget(QLabel("Port:"))
        control_row.addWidget(self.port_input)
        control_row.addWidget(self.start_button)
        control_row.addWidget(self.stop_button)
        control_row.addWidget(self.intercept_checkbox)
        control_row.addStretch()
        control_row.addWidget(self.status_label)
        layout.addLayout(control_row)

        hint = QLabel(
            "💡 Point your browser or test client's proxy settings at host:port above, "
            "and trust mitmproxy's CA to intercept HTTPS. Use only against targets you're authorized to test."
        )
        hint.setStyleSheet("color: #666; font-size: 11px;")
        hint.setWordWrap(True)
        layout.addWidget(hint)

        # ── Flow table + detail panel ──────────────────
        splitter = QSplitter(Qt.Vertical)

        self.flow_table = QTableWidget()
        self.flow_table.setColumnCount(5)
        self.flow_table.setHorizontalHeaderLabels(["Time", "Method", "URL", "Status", "State"])
        self.flow_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.flow_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.flow_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.flow_table.setAlternatingRowColors(True)
        self.flow_table.setShowGrid(False)
        self.flow_table.verticalHeader().setVisible(False)
        self.flow_table.setStyleSheet("""
            QTableWidget {
                background-color: #111;
                alternate-background-color: #161616;
                color: #ccc;
                border: 1px solid #2a2a2a;
                border-radius: 8px;
                gridline-color: transparent;
                font-size: 12px;
            }
            QHeaderView::section {
                background-color: #1e1e1e;
                color: #888;
                font-weight: 600;
                font-size: 11px;
                padding: 6px 10px;
                border: none;
                border-bottom: 1px solid #2a2a2a;
            }
            QTableWidget::item { padding: 6px 10px; }
            QTableWidget::item:selected { background-color: #00ff9930; }
        """)
        self.flow_table.itemSelectionChanged.connect(self._on_row_selected)
        splitter.addWidget(self.flow_table)

        self.detail_panel = FlowDetailPanel()
        splitter.addWidget(self.detail_panel)
        splitter.setSizes([260, 260])

        layout.addWidget(splitter, stretch=1)

        # ── Flow action buttons ─────────────────────────
        actions_row = QHBoxLayout()
        self.resume_button = QPushButton("▶  Resume")
        self.drop_button = QPushButton("✖  Drop")
        self.edit_button = QPushButton("✎  Edit & Resume")
        self.replay_button = QPushButton("⟲  Replay")
        self.clear_button = QPushButton("🗑  Clear List")

        for btn in [self.resume_button, self.drop_button, self.edit_button,
                    self.replay_button, self.clear_button]:
            btn.setFixedHeight(32)
            actions_row.addWidget(btn)
        actions_row.addStretch()
        layout.addLayout(actions_row)

        self._update_action_buttons()

        # ── Signals ─────────────────────────────────────
        self.start_button.clicked.connect(self.start_proxy)
        self.stop_button.clicked.connect(self.stop_proxy)
        self.intercept_checkbox.toggled.connect(self._on_intercept_toggled)
        self.resume_button.clicked.connect(self._resume_selected)
        self.drop_button.clicked.connect(self._drop_selected)
        self.edit_button.clicked.connect(self._edit_selected)
        self.replay_button.clicked.connect(self._replay_selected)
        self.clear_button.clicked.connect(self._clear_flows)

    # ══════════════════════════════════════════════════
    #  LIFECYCLE
    # ══════════════════════════════════════════════════

    def start_proxy(self):
        if self.worker and self.worker.isRunning():
            return

        try:
            port = int(self.port_input.text().strip())
        except ValueError:
            QMessageBox.warning(self, "Invalid port", "Port must be a number.")
            return
        host = self.host_input.text().strip() or "127.0.0.1"

        self._clear_flows()

        self.worker = ProxyWorker(host=host, port=port)
        self.worker.request_signal.connect(self._on_request)
        self.worker.response_signal.connect(self._on_response)
        self.worker.status_signal.connect(self._on_status)
        self.worker.set_intercept(self.intercept_checkbox.isChecked())
        self.worker.start()

        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.host_input.setEnabled(False)
        self.port_input.setEnabled(False)
        self.status_label.setText(f"● Starting on {host}:{port}...")
        self.status_label.setStyleSheet("color: #ffd60a; font-weight: 600;")

    def stop_proxy(self):
        if self.worker:
            self.worker.stop_proxy()
            self.worker.wait(1500)
            self.worker = None

        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.host_input.setEnabled(True)
        self.port_input.setEnabled(True)
        self.status_label.setText("● Stopped")
        self.status_label.setStyleSheet("color: #888; font-weight: 600;")

    def shutdown(self):
        """Call this from MainWindow.closeEvent so the proxy thread doesn't linger."""
        if self.worker and self.worker.isRunning():
            self.worker.stop_proxy()
            self.worker.wait(1500)

    # ══════════════════════════════════════════════════
    #  WORKER SIGNAL HANDLERS
    # ══════════════════════════════════════════════════

    def _on_status(self, message: str):
        self.status_label.setText(f"● {message}")
        self.status_label.setStyleSheet("color: #00ff99; font-weight: 600;")

    def _on_intercept_toggled(self, checked: bool):
        if self.worker:
            self.worker.set_intercept(checked)

    def _on_request(self, flow_data: dict):
        fid = flow_data["id"]
        self.flows[fid] = flow_data
        if self.intercept_checkbox.isChecked():
            self.pending_ids.add(fid)

        row = self.flow_table.rowCount()
        self.flow_table.insertRow(row)
        self.row_of_id[fid] = row
        self._render_row(row, flow_data)
        self._update_action_buttons()

    def _on_response(self, flow_data: dict):
        fid = flow_data["id"]
        merged = self.flows.get(fid, {})
        merged.update(flow_data)
        self.flows[fid] = merged
        self.pending_ids.discard(fid)

        row = self.row_of_id.get(fid)
        if row is None:
            # replay responses may not have a matching request row
            row = self.flow_table.rowCount()
            self.flow_table.insertRow(row)
            self.row_of_id[fid] = row
        self._render_row(row, merged)

        if self.flow_table.currentRow() == row:
            self.detail_panel.show_flow(merged)
        self._update_action_buttons()

    # ══════════════════════════════════════════════════
    #  TABLE RENDERING
    # ══════════════════════════════════════════════════

    def _render_row(self, row: int, flow: dict):
        self.flow_table.setItem(row, 0, QTableWidgetItem(flow.get("timestamp", "")))
        self.flow_table.setItem(row, 1, QTableWidgetItem(flow.get("method", "")))
        self.flow_table.setItem(row, 2, QTableWidgetItem(flow.get("url", "")))

        status = flow.get("status")
        status_item = QTableWidgetItem(str(status) if status is not None else "…")
        if status:
            color = self.STATUS_COLORS.get(status // 100, "#aaa")
            status_item.setForeground(QColor(color))
        self.flow_table.setItem(row, 3, status_item)

        fid = flow.get("id", "")
        state = "⏸ Intercepted" if fid in self.pending_ids else (
            "✓ Done" if status is not None else "… In flight"
        )
        state_item = QTableWidgetItem(state)
        if fid in self.pending_ids:
            state_item.setForeground(QColor("#ffd60a"))
        self.flow_table.setItem(row, 4, state_item)

    def _on_row_selected(self):
        flow = self._selected_flow()
        if flow:
            self.detail_panel.show_flow(flow)
        else:
            self.detail_panel.show_empty()
        self._update_action_buttons()

    def _selected_flow(self) -> dict | None:
        row = self.flow_table.currentRow()
        if row < 0:
            return None
        for fid, r in self.row_of_id.items():
            if r == row:
                return self.flows.get(fid)
        return None

    def _update_action_buttons(self):
        flow = self._selected_flow()
        is_pending = bool(flow and flow.get("id") in self.pending_ids)
        has_flow = flow is not None
        self.resume_button.setEnabled(is_pending)
        self.drop_button.setEnabled(is_pending)
        self.edit_button.setEnabled(is_pending)
        self.replay_button.setEnabled(has_flow)

    # ══════════════════════════════════════════════════
    #  FLOW ACTIONS
    # ══════════════════════════════════════════════════

    def _resume_selected(self):
        flow = self._selected_flow()
        if not flow or not self.worker:
            return
        self.worker.resume(flow["id"])
        self.pending_ids.discard(flow["id"])
        row = self.row_of_id.get(flow["id"])
        if row is not None:
            self._render_row(row, flow)
        self._update_action_buttons()

    def _drop_selected(self):
        flow = self._selected_flow()
        if not flow or not self.worker:
            return
        self.worker.drop(flow["id"])
        self.pending_ids.discard(flow["id"])
        row = self.row_of_id.get(flow["id"])
        if row is not None:
            self.flow_table.setItem(row, 4, QTableWidgetItem("✖ Dropped"))
        self._update_action_buttons()

    def _edit_selected(self):
        flow = self._selected_flow()
        if not flow or not self.worker:
            return
        dlg = EditFlowDialog(flow, parent=self)
        if dlg.exec() == QDialog.Accepted:
            data = dlg.result_data()
            self.worker.modify_and_resume(
                flow["id"], data["method"], data["url"], data["headers"], data["body"]
            )
            self.pending_ids.discard(flow["id"])
            row = self.row_of_id.get(flow["id"])
            if row is not None:
                self.flow_table.setItem(row, 4, QTableWidgetItem("✎ Edited & resumed"))
            self._update_action_buttons()

    def _replay_selected(self):
        flow = self._selected_flow()
        if not flow or not self.worker:
            return
        self.worker.replay(
            flow["id"], flow.get("method"), flow.get("url"),
            flow.get("req_headers"), flow.get("req_body")
        )

    def _clear_flows(self):
        self.flow_table.setRowCount(0)
        self.flows.clear()
        self.pending_ids.clear()
        self.row_of_id.clear()
        self.detail_panel.show_empty()
        self._update_action_buttons()