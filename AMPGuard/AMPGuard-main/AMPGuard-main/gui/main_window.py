import os
import webbrowser
from datetime import datetime

import requests

from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QTextEdit, QLineEdit, QLabel,
    QProgressBar, QFrame, QListWidget, QStackedWidget,
    QTableWidget, QTableWidgetItem, QComboBox,
    QSizePolicy, QHeaderView, QDialog, QDialogButtonBox,
    QScrollArea, QFormLayout, QDoubleSpinBox, QTabWidget,
    QApplication   
)        
from PySide6.QtCore import Qt, QPropertyAnimation, QEasingCurve, QSettings
from PySide6.QtGui import QColor, QFont, QTextCharFormat, QTextCursor

try:
    from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
except ImportError:  # older matplotlib
    from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure

from core.workers import ScanWorker, APIScanWorker
from core.report_generator import ReportGenerator
from core.database import DatabaseManager
from core.csv_exporter import CSVExporter
from core.md_exporter import MarkdownExporter
from core.xml_exporter import XMLExporter

APP_VERSION = "0.4.5"


# ══════════════════════════════════════════════════════
#  VULN DETAIL POPUP
# ══════════════════════════════════════════════════════

class VulnDetailDialog(QDialog):
    """Popup showing full details of a single vulnerability."""

    SEVERITY_COLORS = {
        "Critical": "#ff2d55",
        "High":     "#ff6b35",
        "Medium":   "#ffd60a",
        "Low":      "#30d158",
    }

    HINTS = {
        "SQL Injection":           "Use parameterized queries / prepared statements. Never concatenate user input into SQL.",
        "Reflected XSS":           "Encode all user-supplied output. Implement a strict Content-Security-Policy.",
        "Form XSS":                "Validate and encode form inputs server-side before rendering.",
        "LFI / Path Traversal":    "Whitelist allowed file paths. Never pass user input directly to file-system calls.",
        "SSRF":                    "Whitelist allowed outbound URLs. Block requests to internal/cloud metadata IPs.",
        "Missing CSRF Token":      "Add a cryptographically random CSRF token to every state-changing POST form.",
        "Missing Security Header": "Add the missing HTTP security header to all responses.",
        "Interesting Endpoint":    "Review whether this endpoint should be publicly accessible.",
    }

    def __init__(self, vuln: dict, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Vulnerability Detail")
        self.setMinimumWidth(560)
        self.setStyleSheet("""
            QDialog { background-color: #111; color: #ccc; }
            QLabel { color: #ccc; }
        """)

        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        layout.setContentsMargins(24, 20, 24, 20)

        sev = vuln.get("severity", "—")
        color = self.SEVERITY_COLORS.get(sev, "#888")

        # Header
        header = QHBoxLayout()
        type_lbl = QLabel(vuln.get("type", "Unknown"))
        type_lbl.setStyleSheet("font-size: 18px; font-weight: 700; color: #fff;")
        sev_lbl = QLabel(f"  {sev}  ")
        sev_lbl.setStyleSheet(
            f"background:{color}; color:{'#000' if sev in ('Medium', 'Low') else '#fff'};"
            f"border-radius:4px; font-weight:700; font-size:12px; padding:2px 8px;"
        )
        sev_lbl.setFixedHeight(24)
        header.addWidget(type_lbl)
        header.addStretch()
        header.addWidget(sev_lbl)
        layout.addLayout(header)

        # Divider
        line = QFrame()
        line.setFrameShape(QFrame.HLine)
        line.setStyleSheet("color: #2a2a2a;")
        layout.addWidget(line)

        def field(label: str, value: str, mono=False):
            row = QVBoxLayout()
            row.setSpacing(2)
            lbl = QLabel(label.upper())
            lbl.setStyleSheet("color:#555; font-size:10px; font-weight:700;")
            val = QLabel(value or "—")
            val.setWordWrap(True)
            val.setTextInteractionFlags(Qt.TextSelectableByMouse)
            style = "color:#e0e0e0; font-size:13px;"
            if mono:
                style += " font-family: 'Courier New', monospace;"
            val.setStyleSheet(style)
            row.addWidget(lbl)
            row.addWidget(val)
            return row

        layout.addLayout(field("URL", vuln.get("url", "—"), mono=True))
        layout.addLayout(field("Detail", vuln.get("detail") or "No additional detail"))
        layout.addLayout(field("Severity", sev))
        layout.addLayout(field(
            "Detected at",
            vuln.get("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        ))
        layout.addLayout(field(
            "Remediation",
            self.HINTS.get(vuln.get("type", ""), "Consult OWASP guidelines for remediation advice.")
        ))

        btn = QDialogButtonBox(QDialogButtonBox.Close)
        btn.rejected.connect(self.reject)
        btn.setStyleSheet("""
            QPushButton {
                background:#00ff99; color:#000;
                border:none; border-radius:6px;
                padding:6px 20px; font-weight:700;
            }
            QPushButton:hover { background:#00e588; }
        """)
        layout.addWidget(btn)


# ══════════════════════════════════════════════════════
#  DUAL CHART WIDGET  (Bar + Pie side-by-side)
# ══════════════════════════════════════════════════════

class ChartWidget(FigureCanvas):

    SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]
    COLORS = {
        "Critical": "#ff2d55",
        "High":     "#ff6b35",
        "Medium":   "#ffd60a",
        "Low":      "#30d158",
    }
    TYPE_COLORS = {
        "SQL Injection":           "#ff2d55",
        "Reflected XSS":           "#ff6b35",
        "Form XSS":                "#ff9f4a",
        "LFI / Path Traversal":    "#ffd60a",
        "SSRF":                    "#bf5af2",
        "Missing CSRF Token":      "#5ac8fa",
        "Missing Security Header": "#30d158",
        "Interesting Endpoint":    "#888888",
        "Other":                   "#aaaaaa",
    }

    def __init__(self):
        fig = Figure(figsize=(9, 3.6), facecolor="#1a1a1a")
        super().__init__(fig)
        self.setMinimumHeight(240)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self._draw_empty()

    def _draw_empty(self):
        self.figure.clear()
        for i, title in enumerate(["Vuln Types", "Severity Split"]):
            ax = self.figure.add_subplot(1, 2, i + 1)
            ax.set_facecolor("#1a1a1a")
            ax.text(0.5, 0.5, "No data", color="#444",
                    ha="center", va="center", transform=ax.transAxes, fontsize=12)
            ax.set_title(title, color="#00ff99", fontsize=11, pad=10)
            ax.tick_params(colors="#555")
            for spine in ax.spines.values():
                spine.set_edgecolor("#2a2a2a")
        try:
            self.figure.tight_layout(pad=2)
        except Exception:
            pass
        self.draw()
        self.draw()

    def update_chart(self, vulnerabilities):
        if not vulnerabilities:
            self._draw_empty()
            return

        self.figure.clear()

        type_counts: dict = {}
        sev_counts = {s: 0 for s in self.SEVERITY_ORDER}

        for v in vulnerabilities:
            t = v.get("type", "Other")
            s = v.get("severity", "")
            type_counts[t] = type_counts.get(t, 0) + 1
            if s in sev_counts:
                sev_counts[s] += 1

        # Bar chart (left)
        ax_bar = self.figure.add_subplot(1, 2, 1)
        ax_bar.set_facecolor("#1a1a1a")

        labels = list(type_counts.keys())
        values = list(type_counts.values())
        bar_colors = [self.TYPE_COLORS.get(lbl, "#00ff99") for lbl in labels]
        bars = ax_bar.barh(labels, values, color=bar_colors, height=0.55)
        ax_bar.set_xlabel("Count", color="#666", fontsize=9)
        ax_bar.tick_params(axis="y", labelsize=8, colors="#aaa")
        ax_bar.tick_params(axis="x", labelsize=8, colors="#555")
        for spine in ax_bar.spines.values():
            spine.set_edgecolor("#2a2a2a")
        for bar, val in zip(bars, values):
            ax_bar.text(
                bar.get_width() + 0.05, bar.get_y() + bar.get_height() / 2,
                str(val), va="center", color="#ccc", fontsize=8
            )
        ax_bar.set_title("Vuln Types", color="#00ff99", fontsize=11, pad=10)

        # Pie chart (right)
        ax_pie = self.figure.add_subplot(1, 2, 2)
        ax_pie.set_facecolor("#1a1a1a")

        pie_labels = [s for s in self.SEVERITY_ORDER if sev_counts[s] > 0]
        pie_values = [sev_counts[s] for s in pie_labels]
        pie_colors = [self.COLORS[s] for s in pie_labels]

        if pie_values:
            _, _, autotexts = ax_pie.pie(
                pie_values,
                labels=pie_labels,
                colors=pie_colors,
                autopct="%1.0f%%",
                startangle=140,
                wedgeprops={"linewidth": 2, "edgecolor": "#1a1a1a"},
                textprops={"color": "white", "fontsize": 9},
            )
            for at in autotexts:
                at.set_color("white")
                at.set_fontsize(8)
        else:
            ax_pie.text(0.5, 0.5, "No data", color="#444",
                        ha="center", va="center", transform=ax_pie.transAxes)

        ax_pie.set_title("Severity Split", color="#00ff99", fontsize=11, pad=10)

        try:
            self.figure.tight_layout(pad=2)
        except Exception:
            pass
        self.draw()
        self.draw()


# ══════════════════════════════════════════════════════
#  STAT CARD
# ══════════════════════════════════════════════════════

class StatCard(QFrame):

    def __init__(self, title: str, icon: str, accent: str = "#00ff99"):
        super().__init__()
        self.accent = accent
        self.setObjectName("StatCard")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(4)

        top = QHBoxLayout()
        icon_lbl = QLabel(icon)
        icon_lbl.setStyleSheet(f"color: {accent}; font-size: 18px;")
        title_lbl = QLabel(title)
        title_lbl.setStyleSheet("color: #888; font-size: 12px; font-weight: 600;")
        top.addWidget(icon_lbl)
        top.addWidget(title_lbl)
        top.addStretch()
        layout.addLayout(top)

        self.value_label = QLabel("0")
        self.value_label.setStyleSheet(
            f"color: {accent}; font-size: 32px; font-weight: 700;"
        )
        self.value_label.setAlignment(Qt.AlignLeft)
        layout.addWidget(self.value_label)

        self.setStyleSheet(f"""
            #StatCard {{
                background-color: #1e1e1e;
                border: 1px solid #2a2a2a;
                border-radius: 10px;
            }}
            #StatCard:hover {{ border: 1px solid {accent}; }}
        """)

    def set_value(self, v):
        self.value_label.setText(str(v))


# ══════════════════════════════════════════════════════
#  STATS BAR
# ══════════════════════════════════════════════════════

class StatsBar(QFrame):

    def __init__(self):
        super().__init__()
        self.setObjectName("StatsBar")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 6, 12, 6)
        layout.setSpacing(24)

        self._lbl_urls = self._make_metric("URLs scanned", "0 / 0")
        self._lbl_speed = self._make_metric("Speed", "0 URL/s")
        self._lbl_eta = self._make_metric("ETA", "—")

        for row in [self._lbl_urls, self._lbl_speed, self._lbl_eta]:
            layout.addLayout(row["layout"])
        layout.addStretch()

        self.setStyleSheet("""
            #StatsBar {
                background: #181818;
                border: 1px solid #2a2a2a;
                border-radius: 8px;
            }
        """)
        self.setVisible(False)

    def _make_metric(self, name: str, default: str) -> dict:
        col = QVBoxLayout()
        col.setSpacing(1)
        n = QLabel(name)
        n.setStyleSheet("color: #555; font-size: 10px; font-weight: 600;")
        v = QLabel(default)
        v.setStyleSheet("color: #cccccc; font-size: 13px; font-weight: 600;")
        col.addWidget(n)
        col.addWidget(v)
        return {"layout": col, "value": v}

    def update_stats(self, data: dict):
        self.setVisible(True)
        self._lbl_urls["value"].setText(f"{data['urls_scanned']} / {data['urls_total']}")
        self._lbl_speed["value"].setText(f"{data['speed']} URL/s")
        eta = data["eta_sec"]
        self._lbl_eta["value"].setText(
            f"{eta}s" if eta > 0 else ("Done" if data["urls_scanned"] > 0 else "—")
        )

    def reset(self):
        self._lbl_urls["value"].setText("0 / 0")
        self._lbl_speed["value"].setText("0 URL/s")
        self._lbl_eta["value"].setText("—")
        self.setVisible(False)


# ══════════════════════════════════════════════════════
#  RICH TERMINAL
# ══════════════════════════════════════════════════════

class RichTerminal(QTextEdit):

    COLORS = {
        "[SYSTEM]":  "#00ff99",
        "[INFO]":    "#5ac8fa",
        "[SCAN]":    "#64d2ff",
        "[API]":     "#64d2ff",
        "[CRAWLER]": "#bf5af2",
        "[FOUND]":   "#30d158",
        "[VULN]":    "#ff375f",
        "[FORM]":    "#ffd60a",
        "[DEBUG]":   "#636366",
        "[HEADER]":  "#636366",
        "[REPORT]":  "#5ac8fa",
        "[ERROR]":   "#ff453a",
        "[MULTI]":   "#ffd60a",
        "[TEST]":    "#ffd60a",
        "[HTTP":     "#3a3a3a",
    }
    DEFAULT_COLOR = "#a0a0a0"

    def __init__(self):
        super().__init__()
        self.setReadOnly(True)
        self.setFont(QFont("Courier New", 11))
        self.setStyleSheet("""
            QTextEdit {
                background-color: #0d0d0d;
                color: #a0a0a0;
                border: 1px solid #2a2a2a;
                border-radius: 8px;
                padding: 8px;
            }
        """)
        self.setMinimumHeight(180)

    def append_colored(self, message: str):
        color = self.DEFAULT_COLOR
        for tag, c in self.COLORS.items():
            if tag in message:
                color = c
                break

        cursor = self.textCursor()
        cursor.movePosition(QTextCursor.End)
        fmt = QTextCharFormat()
        fmt.setForeground(QColor(color))
        cursor.setCharFormat(fmt)
        cursor.insertText(message + "\n")
        self.setTextCursor(cursor)
        self.ensureCursorVisible()


# ══════════════════════════════════════════════════════
#  MAIN WINDOW
# ══════════════════════════════════════════════════════

class MainWindow(QMainWindow):

    SEVERITY_COLORS = {
        "Critical": ("#ff2d55", "#fff"),
        "High":     ("#ff6b35", "#fff"),
        "Medium":   ("#ffd60a", "#000"),
        "Low":      ("#30d158", "#000"),
    }

    AUTH_TYPES = ["None", "Basic Auth", "Cookie (from string)", "Bearer Token"]

    def __init__(self):
        super().__init__()

        self.db = DatabaseManager()
        self.workers = []                       # keep refs so threads are never GC'd while running
        self.current_vulnerabilities = []       # all findings of the active scan
        self.displayed_vulnerabilities = []     # findings currently shown in the table (after filter)
        self.auth_config = {
            "type": "None",
            "basic": {"username": "", "password": ""},
            "cookie": "",
            "bearer": "",
        }
        self.request_delay = 0.2
        self.sidebar_expanded = True

        # state of the scan that is running right now (one scan at a time)
        self._active_target = ""
        self._multi_queue = []
        self._multi_mode = False

        self.setWindowTitle(f"AMPGuard v{APP_VERSION}")
        self.resize(1400, 900)

        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QHBoxLayout(central)
        main_layout.setSpacing(0)
        main_layout.setContentsMargins(0, 0, 0, 0)

        # ── Sidebar ───────────────────────────────────
        self.sidebar = QListWidget()
        # NOTE: setMaximumWidth (not setFixedWidth) so the collapse animation can work
        self.sidebar.setMinimumWidth(0)
        self.sidebar.setMaximumWidth(220)
        for item in ["🛡  Dashboard", "⚡  Scanner", "📄  Reports", "⚙  Settings"]:
            self.sidebar.addItem(item)
        self.sidebar.setStyleSheet("""
            QListWidget {
                background-color: #141414;
                color: #888;
                border: none;
                outline: 0;
                font-size: 14px;
                padding: 8px 0;
            }
            QListWidget::item {
                padding: 13px 18px;
                border-radius: 8px;
                margin: 2px 8px;
            }
            QListWidget::item:selected {
                background-color: #00ff9922;
                color: #00ff99;
                font-weight: bold;
            }
            QListWidget::item:hover:!selected {
                background-color: #1e1e1e;
                color: #cccccc;
            }
        """)

        self.toggle_sidebar_button = QPushButton("☰")
        self.toggle_sidebar_button.setFixedSize(40, 40)
        self.toggle_sidebar_button.setStyleSheet("""
            QPushButton { background: transparent; color: #888; font-size: 18px; border: none; }
            QPushButton:hover { color: #00ff99; }
        """)

        sidebar_wrapper = QVBoxLayout()
        sidebar_wrapper.setContentsMargins(0, 6, 0, 0)
        sidebar_wrapper.setSpacing(0)
        sidebar_wrapper.addWidget(self.toggle_sidebar_button, alignment=Qt.AlignLeft)
        sidebar_wrapper.addWidget(self.sidebar)

        sidebar_frame = QFrame()
        sidebar_frame.setStyleSheet("background-color: #141414; border-right: 1px solid #222;")
        sidebar_frame.setLayout(sidebar_wrapper)

        # ── Pages ─────────────────────────────────────
        self.pages = QStackedWidget()

        # ── Dashboard ─────────────────────────────────
        dash = QWidget()
        dash_layout = QVBoxLayout(dash)
        dash_layout.setSpacing(10)
        dash_layout.setContentsMargins(20, 16, 20, 16)

        title = QLabel("AMPGuard  ·  Web Pentest Scanner")
        title.setStyleSheet("font-size: 22px; font-weight: 700; color: #00ff99;")
        dash_layout.addWidget(title)

        url_row = QHBoxLayout()
        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("https://target.example.com")
        self.url_input.setMinimumHeight(38)
        self.start_button = QPushButton("▶  Start Scan")
        self.start_button.setFixedHeight(38)
        self.start_button.setFixedWidth(140)
        url_row.addWidget(self.url_input)
        url_row.addWidget(self.start_button)
        dash_layout.addLayout(url_row)

        self.progress = QProgressBar()
        self.progress.setValue(0)
        self.progress.setFixedHeight(6)
        self.progress.setTextVisible(False)
        self.progress.setStyleSheet("""
            QProgressBar { background: #222; border-radius: 3px; border: none; }
            QProgressBar::chunk { background: #00ff99; border-radius: 3px; }
        """)
        dash_layout.addWidget(self.progress)

        self.stats_bar = StatsBar()
        dash_layout.addWidget(self.stats_bar)

        cards_row = QHBoxLayout()
        cards_row.setSpacing(10)
        self.sqli_card = StatCard("SQL Injection", "💉", "#ff2d55")
        self.xss_card = StatCard("XSS", "⚡", "#ff6b35")
        self.lfi_card = StatCard("LFI", "📂", "#ffd60a")
        self.ssrf_card = StatCard("SSRF", "🌐", "#bf5af2")
        self.csrf_card = StatCard("CSRF", "🔓", "#5ac8fa")
        self.cards = [self.sqli_card, self.xss_card, self.lfi_card,
                      self.ssrf_card, self.csrf_card]
        for card in self.cards:
            cards_row.addWidget(card)
        dash_layout.addLayout(cards_row)

        filter_row = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search vulnerabilities…")
        self.search_input.setMaximumWidth(300)
        self.severity_filter = QComboBox()
        self.severity_filter.addItems(["All", "Critical", "High", "Medium", "Low"])
        filter_row.addWidget(self.search_input)
        filter_row.addWidget(self.severity_filter)
        filter_row.addStretch()
        dash_layout.addLayout(filter_row)

        mid_row = QHBoxLayout()
        mid_row.setSpacing(12)

        self.terminal = RichTerminal()
        self.terminal.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        mid_row.addWidget(self.terminal, stretch=3)

        self.chart = ChartWidget()
        mid_row.addWidget(self.chart, stretch=3)

        dash_layout.addLayout(mid_row)

        # Vuln table
        self.vuln_table = QTableWidget()
        self.vuln_table.setColumnCount(3)
        self.vuln_table.setHorizontalHeaderLabels(["Type", "URL", "Severity"])
        self.vuln_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.vuln_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.vuln_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.vuln_table.setAlternatingRowColors(True)
        self.vuln_table.setShowGrid(False)
        self.vuln_table.verticalHeader().setVisible(False)
        self.vuln_table.setMaximumHeight(220)
        self.vuln_table.setToolTip("Double-click a row to see full details")
        self.vuln_table.setStyleSheet("""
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
        self.vuln_table.doubleClicked.connect(self._show_vuln_detail)
        dash_layout.addWidget(self.vuln_table)

        # ── Scanner page ──────────────────────────────
        scanner_page = QWidget()
        scanner_layout = QVBoxLayout(scanner_page)
        scanner_layout.setContentsMargins(20, 16, 20, 16)

        tabs = QTabWidget()

        # Tab 1: Multi-Target
        multi_widget = QWidget()
        multi_layout = QVBoxLayout(multi_widget)
        multi_layout.addWidget(QLabel("Targets (one URL per line) — scanned one after another:"))
        self.multi_target_input = QTextEdit()
        self.multi_target_input.setPlaceholderText(
            "https://target1.example.com\nhttps://target2.example.com"
        )
        multi_layout.addWidget(self.multi_target_input)
        self.multi_scan_button = QPushButton("▶  Start Multi-Target Scan")
        self.multi_scan_button.setFixedHeight(36)
        multi_layout.addWidget(self.multi_scan_button)
        tabs.addTab(multi_widget, "🌐 Multi-Target")

        # Tab 2: REST API Scanner
        api_widget = QWidget()
        api_layout = QVBoxLayout(api_widget)
        api_layout.addWidget(QLabel("Base URL:"))
        self.api_base_url = QLineEdit()
        self.api_base_url.setPlaceholderText("https://api.target.com/v1")
        api_layout.addWidget(self.api_base_url)

        api_layout.addWidget(QLabel("Endpoints (one per line, format: GET /users or POST /users)"))
        self.api_endpoints = QTextEdit()
        self.api_endpoints.setPlaceholderText("GET /users\nPOST /users\nGET /users/{id}\nPUT /users/{id}")
        api_layout.addWidget(self.api_endpoints)

        self.api_scan_button = QPushButton("🚀 Start API Scan")
        self.api_scan_button.setFixedHeight(36)
        api_layout.addWidget(self.api_scan_button)
        tabs.addTab(api_widget, "🔌 REST API")

        scanner_layout.addWidget(tabs)

        # ── Reports page ──────────────────────────────
        reports_page = QWidget()
        reports_layout = QVBoxLayout(reports_page)
        reports_layout.setContentsMargins(20, 16, 20, 16)

        reports_title = QLabel("Scan History & Reports")
        reports_title.setStyleSheet("color: #00ff99; font-size: 20px; font-weight: 700;")
        reports_layout.addWidget(reports_title)

        self.history_table = QTableWidget()
        self.history_table.setColumnCount(3)
        self.history_table.setHorizontalHeaderLabels(["ID", "Target", "Date"])
        self.history_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.history_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.history_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.history_table.setShowGrid(False)
        self.history_table.verticalHeader().setVisible(False)
        self.history_table.setStyleSheet(self.vuln_table.styleSheet())
        reports_layout.addWidget(self.history_table)

        reports_layout.addWidget(QLabel("Generated Reports:"))
        self.report_list = QListWidget()
        self.report_list.setMaximumHeight(160)
        reports_layout.addWidget(self.report_list)

        self.open_report_button = QPushButton("📂  Open Selected Report")
        self.open_report_button.setFixedHeight(36)
        reports_layout.addWidget(self.open_report_button)
        reports_layout.addStretch()

        # ── Settings page ─────────────────────────────
        settings_page = QWidget()
        settings_layout = QVBoxLayout(settings_page)
        settings_layout.setContentsMargins(20, 16, 20, 16)

        settings_title = QLabel("Settings")
        settings_title.setStyleSheet("color: #00ff99; font-size: 20px; font-weight: 700;")
        settings_layout.addWidget(settings_title)

        settings_layout.addWidget(QLabel("UI Theme:"))
        self.theme_selector = QComboBox()
        self.theme_selector.addItems(["Cyber Dark", "Hacker Neon"])
        settings_layout.addWidget(self.theme_selector)

        self.apply_theme_button = QPushButton("Apply Theme")
        self.apply_theme_button.setFixedHeight(36)
        settings_layout.addWidget(self.apply_theme_button)

        auth_label = QLabel("Authentication")
        auth_label.setStyleSheet("color: #00ff99; font-size: 16px; margin-top: 20px;")
        settings_layout.addWidget(auth_label)
        self.auth_button = QPushButton("🔐 Configure Authentication")
        self.auth_button.setFixedHeight(36)
        settings_layout.addWidget(self.auth_button)

        rate_label = QLabel("Rate Limiting")
        rate_label.setStyleSheet("color: #00ff99; font-size: 16px; margin-top: 20px;")
        settings_layout.addWidget(rate_label)

        delay_layout = QHBoxLayout()
        delay_layout.addWidget(QLabel("Delay between requests (seconds):"))
        self.delay_spinbox = QDoubleSpinBox()
        self.delay_spinbox.setRange(0.0, 5.0)
        self.delay_spinbox.setSingleStep(0.1)
        self.delay_spinbox.setValue(0.2)
        self.delay_spinbox.setSuffix(" s")
        delay_layout.addWidget(self.delay_spinbox)
        delay_layout.addStretch()
        settings_layout.addLayout(delay_layout)

        info_label = QLabel("💡 Lower delay = faster scan, higher risk of being blocked. Recommended: 0.2–0.5 s")
        info_label.setStyleSheet("color: #888; font-size: 11px; margin-left: 20px;")
        settings_layout.addWidget(info_label)

        settings_layout.addStretch()

        # ── Assemble ──────────────────────────────────
        self.pages.addWidget(dash)
        self.pages.addWidget(scanner_page)
        self.pages.addWidget(reports_page)
        self.pages.addWidget(settings_page)

        main_layout.addWidget(sidebar_frame)
        main_layout.addWidget(self.pages, stretch=1)

        # Load saved settings (before connecting valueChanged)
        self.load_theme("cyber_dark.qss")
        self.load_auth_settings()
        self.load_rate_limiting_settings()

        # Connect signals
        self.start_button.clicked.connect(self.start_scan)
        self.multi_scan_button.clicked.connect(self.start_multi_scan)
        self.api_scan_button.clicked.connect(self.start_api_scan)
        self.sidebar.currentRowChanged.connect(self.pages.setCurrentIndex)
        self.open_report_button.clicked.connect(self.open_report)
        self.search_input.textChanged.connect(self.filter_vulnerabilities)
        self.severity_filter.currentTextChanged.connect(self.filter_vulnerabilities)
        self.toggle_sidebar_button.clicked.connect(self.toggle_sidebar)
        self.apply_theme_button.clicked.connect(self.change_theme)
        self.auth_button.clicked.connect(self.open_auth_dialog)
        self.delay_spinbox.valueChanged.connect(self.on_delay_changed)

        self.sidebar.setCurrentRow(0)
        self.load_scan_history()

    # ══════════════════════════════════════════════════
    #  HELPERS
    # ══════════════════════════════════════════════════

    @staticmethod
    def _normalize_url(url: str) -> str:
        url = url.strip()
        if url and not url.lower().startswith(("http://", "https://")):
            url = "https://" + url
        return url

    def _make_session(self):
        """Return an authenticated requests.Session, or None if auth is disabled."""
        if self.auth_config["type"] == "None":
            return None
        cfg = self.auth_config
        return self._create_session_from_config(
            cfg["type"],
            cfg["basic"]["username"],
            cfg["basic"]["password"],
            cfg["cookie"],
            cfg["bearer"],
        )

    def create_authenticated_session(self):
        return self._make_session() or requests.Session()

    def _set_busy(self, busy: bool):
        for btn in (self.start_button, self.multi_scan_button, self.api_scan_button):
            btn.setEnabled(not busy)

    def _is_busy(self) -> bool:
        return any(w.isRunning() for w in self.workers)

    def _prune_workers(self):
        self.workers = [w for w in self.workers if w.isRunning()]

    def _reset_results(self):
        self.current_vulnerabilities = []
        self.displayed_vulnerabilities = []
        self.vuln_table.setRowCount(0)
        self.progress.setValue(0)
        self.stats_bar.reset()
        for card in self.cards:
            card.set_value(0)
        self.chart.update_chart([])

    # ══════════════════════════════════════════════════
    #  VULN DETAIL POPUP
    # ══════════════════════════════════════════════════

    def _show_vuln_detail(self, index):
        row = index.row()
        if row < 0 or row >= len(self.displayed_vulnerabilities):
            return
        dlg = VulnDetailDialog(self.displayed_vulnerabilities[row], parent=self)
        dlg.exec()

    # ══════════════════════════════════════════════════
    #  AUTHENTICATION
    # ══════════════════════════════════════════════════

    def open_auth_dialog(self):
        cfg = self.auth_config

        dialog = QDialog(self)
        dialog.setWindowTitle("Authentication Configuration")
        dialog.setMinimumWidth(450)
        layout = QVBoxLayout(dialog)

        layout.addWidget(QLabel("Authentication Type:"))
        auth_type = QComboBox()
        auth_type.addItems(self.AUTH_TYPES)
        layout.addWidget(auth_type)

        stack = QStackedWidget()
        stack.addWidget(QWidget())  # "None"

        basic_widget = QWidget()
        basic_layout = QFormLayout(basic_widget)
        basic_user = QLineEdit(cfg["basic"]["username"])
        basic_pass = QLineEdit(cfg["basic"]["password"])
        basic_pass.setEchoMode(QLineEdit.Password)
        basic_layout.addRow("Username:", basic_user)
        basic_layout.addRow("Password:", basic_pass)
        stack.addWidget(basic_widget)

        cookie_widget = QWidget()
        cookie_layout = QVBoxLayout(cookie_widget)
        cookie_edit = QTextEdit()
        cookie_edit.setPlaceholderText("sessionid=abc123; csrftoken=xyz...")
        cookie_edit.setPlainText(cfg["cookie"])
        cookie_layout.addWidget(QLabel("Cookie header value (e.g., key1=value1; key2=value2):"))
        cookie_layout.addWidget(cookie_edit)
        stack.addWidget(cookie_widget)

        token_widget = QWidget()
        token_layout = QVBoxLayout(token_widget)
        token_edit = QLineEdit(cfg["bearer"])
        token_edit.setPlaceholderText("eyJhbGciOiJIUzI1NiIs...")
        token_layout.addWidget(QLabel("Token:"))
        token_layout.addWidget(token_edit)
        stack.addWidget(token_widget)

        layout.addWidget(stack)
        auth_type.currentIndexChanged.connect(stack.setCurrentIndex)

        idx = self.AUTH_TYPES.index(cfg["type"]) if cfg["type"] in self.AUTH_TYPES else 0
        auth_type.setCurrentIndex(idx)
        stack.setCurrentIndex(idx)

        test_btn = QPushButton("Test Connection (with target URL)")
        layout.addWidget(test_btn)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)

        def test_auth():
            target = self._normalize_url(self.url_input.text())
            if not target:
                self.terminal.append_colored("[ERROR] Please enter a target URL in Dashboard first.")
                return
            session = self._create_session_from_config(
                auth_type.currentText(),
                basic_user.text(),
                basic_pass.text(),
                cookie_edit.toPlainText().strip(),
                token_edit.text().strip()
            )
            try:
                resp = session.get(target, timeout=10)
                self.terminal.append_colored(f"[TEST] Auth test to {target} -> HTTP {resp.status_code}")
                if resp.status_code < 400:
                    self.terminal.append_colored("[TEST] Success! Authentication seems valid.")
                else:
                    self.terminal.append_colored(f"[TEST] Unexpected status code: {resp.status_code}")
            except Exception as e:
                self.terminal.append_colored(f"[TEST] Error: {e}")

        test_btn.clicked.connect(test_auth)

        if dialog.exec() == QDialog.Accepted:
            atype = auth_type.currentText()
            self.auth_config = {
                "type": atype,
                "basic": {"username": basic_user.text(), "password": basic_pass.text()},
                "cookie": cookie_edit.toPlainText().strip(),
                "bearer": token_edit.text().strip(),
            }
            self.save_auth_settings()
            self.terminal.append_colored(f"[SYSTEM] Authentication configured: {atype}")

    def _create_session_from_config(self, atype, basic_user, basic_pass, cookie_str, bearer_token):
        session = requests.Session()
        if atype == "Basic Auth":
            session.auth = (basic_user, basic_pass)
        elif atype == "Cookie (from string)":
            for pair in cookie_str.split(";"):
                if "=" in pair:
                    k, v = pair.strip().split("=", 1)
                    session.cookies.set(k, v)
        elif atype == "Bearer Token":
            session.headers.update({"Authorization": f"Bearer {bearer_token}"})
        return session

    def save_auth_settings(self):
        settings = QSettings("AMPGuard", "Auth")
        settings.setValue("type", self.auth_config["type"])
        settings.setValue("basic_user", self.auth_config["basic"]["username"])
        settings.setValue("basic_pass", self.auth_config["basic"]["password"])
        settings.setValue("cookie", self.auth_config["cookie"])
        settings.setValue("bearer", self.auth_config["bearer"])

    def load_auth_settings(self):
        settings = QSettings("AMPGuard", "Auth")
        atype = str(settings.value("type", "None"))
        if atype not in self.AUTH_TYPES:
            atype = "None"
        self.auth_config = {
            "type": atype,
            "basic": {
                "username": str(settings.value("basic_user", "")),
                "password": str(settings.value("basic_pass", "")),
            },
            "cookie": str(settings.value("cookie", "")),
            "bearer": str(settings.value("bearer", "")),
        }

    # ══════════════════════════════════════════════════
    #  RATE LIMITING
    # ══════════════════════════════════════════════════

    def load_rate_limiting_settings(self):
        settings = QSettings("AMPGuard", "App")
        try:
            delay = float(settings.value("request_delay", 0.2))
        except (TypeError, ValueError):
            delay = 0.2
        self.request_delay = delay
        self.delay_spinbox.setValue(delay)

    def on_delay_changed(self, value):
        self.request_delay = value
        settings = QSettings("AMPGuard", "App")
        settings.setValue("request_delay", value)

    # ══════════════════════════════════════════════════
    #  SCAN CONTROL
    # ══════════════════════════════════════════════════

    def _launch_scan(self, target: str):
        """Start a WebScanner worker for one target."""
        self._active_target = target
        self._reset_results()
        self._prune_workers()

        worker = ScanWorker(target, session=self._make_session(), delay=self.request_delay)
        worker.log_signal.connect(self.terminal.append_colored)
        worker.vuln_found_signal.connect(self.add_vuln_live)
        worker.progress_signal.connect(self.progress.setValue)
        worker.stats_signal.connect(self.stats_bar.update_stats)
        worker.finished_signal.connect(self._on_scan_finished)
        self.workers.append(worker)
        worker.start()

    def start_scan(self):
        if self._is_busy():
            return

        target = self._normalize_url(self.url_input.text())
        if not target:
            self.terminal.append_colored("[ERROR] Please enter a target URL.")
            return

        self._multi_mode = False
        self._multi_queue = []

        self.terminal.clear()
        self.terminal.append_colored("[SYSTEM] Reminder: scan only systems you are authorized to test.")
        if self.auth_config["type"] != "None":
            self.terminal.append_colored(f"[SYSTEM] Using authentication: {self.auth_config['type']}")
        self.terminal.append_colored(
            f"[SYSTEM] Rate limiting: {self.request_delay:.1f} s delay between requests"
        )

        self._set_busy(True)
        self._launch_scan(target)

    def start_multi_scan(self):
        if self._is_busy():
            return

        targets = [
            self._normalize_url(t)
            for t in self.multi_target_input.toPlainText().splitlines()
            if t.strip()
        ]
        if not targets:
            self.terminal.append_colored("[ERROR] Please enter at least one target.")
            return

        self._multi_mode = True
        self._multi_queue = targets

        self.terminal.clear()
        self.terminal.append_colored("[SYSTEM] Reminder: scan only systems you are authorized to test.")
        if self.auth_config["type"] != "None":
            self.terminal.append_colored(
                f"[SYSTEM] Using authentication for multi-scan: {self.auth_config['type']}"
            )
        self.terminal.append_colored(
            f"[SYSTEM] Rate limiting for multi-scan: {self.request_delay:.1f} s delay"
        )
        self.terminal.append_colored(f"[MULTI] {len(targets)} target(s) queued")

        self._set_busy(True)
        self.sidebar.setCurrentRow(0)  # show results on the Dashboard
        self._run_next_multi()

    def _run_next_multi(self):
        if not self._multi_queue:
            self._multi_mode = False
            self._set_busy(False)
            self.terminal.append_colored("[MULTI] All scans completed.")
            return
        target = self._multi_queue.pop(0)
        self.terminal.append_colored(f"[MULTI] Starting scan: {target}")
        self._launch_scan(target)

    def start_api_scan(self):
        if self._is_busy():
            return

        base = self._normalize_url(self.api_base_url.text())
        endpoints = [
            line.strip() for line in self.api_endpoints.toPlainText().splitlines()
            if line.strip()
        ]
        if not base or not endpoints:
            self.terminal.append_colored("[ERROR] Base URL and endpoints are required.")
            return

        self._multi_mode = False
        self._multi_queue = []
        self._active_target = base

        self.terminal.clear()
        self.terminal.append_colored("[SYSTEM] Reminder: scan only systems you are authorized to test.")
        if self.auth_config["type"] != "None":
            self.terminal.append_colored(f"[SYSTEM] Using authentication: {self.auth_config['type']}")
        self.terminal.append_colored(
            f"[SYSTEM] Rate limiting: {self.request_delay:.1f} s delay between requests"
        )

        self._set_busy(True)
        self._reset_results()
        self._prune_workers()
        self.sidebar.setCurrentRow(0)  # show results on the Dashboard

        worker = APIScanWorker(
            base, endpoints, session=self._make_session(), delay=self.request_delay
        )
        worker.log_signal.connect(self.terminal.append_colored)
        worker.vuln_found_signal.connect(self.add_vuln_live)
        worker.finished_signal.connect(self._on_scan_finished)
        self.workers.append(worker)
        worker.start()

    def _on_scan_finished(self, vulnerabilities: list):
        """Shared finish handler for single / multi / API scans."""
        target = self._active_target
        self.progress.setValue(100)
        self.current_vulnerabilities = list(vulnerabilities)
        self._refresh_table()
        self.chart.update_chart(self.current_vulnerabilities)
        self._update_cards_from_vulns()
        self.terminal.append_colored(f"[SYSTEM] Scan completed: {target} ({len(vulnerabilities)} findings)")

        self._save_to_database(target, vulnerabilities)
        self._generate_reports(target, vulnerabilities)
        self.load_scan_history()

        if self._multi_mode:
            self._run_next_multi()
        else:
            self._set_busy(False)

    def _save_to_database(self, target, vulnerabilities):
        try:
            scan_id = self.db.save_scan(target, str(datetime.now()))
            for v in vulnerabilities:
                self.db.save_vulnerability(
                    scan_id, v.get("type", ""), v.get("url", ""), v.get("severity", "")
                )
        except Exception as e:
            self.terminal.append_colored(f"[ERROR] Database save failed: {e}")

    def _generate_reports(self, target, vulnerabilities):
        generators = [
            ("JSON",     ReportGenerator.generate_json_report),
            ("HTML",     ReportGenerator.generate_html_report),
            ("PDF",      ReportGenerator.generate_pdf_report),
            ("CSV",      CSVExporter.export),
            ("Markdown", MarkdownExporter.export),
            ("XML",      XMLExporter.export),
        ]
        for tag, gen in generators:
            try:
                path = gen(target, vulnerabilities)
                self.terminal.append_colored(f"[REPORT] {tag} saved: {path}")
                self.report_list.addItem(path)
            except Exception as e:
                self.terminal.append_colored(f"[ERROR] {tag} report failed: {e}")

    # ══════════════════════════════════════════════════
    #  VULN TABLE
    # ══════════════════════════════════════════════════

    def _passes_filter(self, vuln: dict) -> bool:
        q = self.search_input.text().strip().lower()
        sev = self.severity_filter.currentText()
        if q and q not in vuln.get("type", "").lower() and q not in vuln.get("url", "").lower():
            return False
        if sev != "All" and vuln.get("severity") != sev:
            return False
        return True

    def _fill_table(self, vulns: list):
        self.displayed_vulnerabilities = list(vulns)
        self.vuln_table.setRowCount(len(vulns))
        for row, v in enumerate(vulns):
            self._set_row(row, v)

    def _refresh_table(self):
        self._fill_table([v for v in self.current_vulnerabilities if self._passes_filter(v)])

    def add_vuln_live(self, vuln: dict):
        self.current_vulnerabilities.append(vuln)
        if self._passes_filter(vuln):
            self.displayed_vulnerabilities.append(vuln)
            row = self.vuln_table.rowCount()
            self.vuln_table.insertRow(row)
            self._set_row(row, vuln)
        self.chart.update_chart(self.current_vulnerabilities)
        self._update_cards_from_vulns()

    def _set_row(self, row: int, vuln: dict):
        self.vuln_table.setItem(row, 0, QTableWidgetItem(vuln.get("type", "")))
        self.vuln_table.setItem(row, 1, QTableWidgetItem(vuln.get("url", "")))
        sev = vuln.get("severity", "")
        item = QTableWidgetItem(f"  {sev}  ")
        item.setTextAlignment(Qt.AlignCenter)
        bg, fg = self.SEVERITY_COLORS.get(sev, ("#444", "#fff"))
        item.setBackground(QColor(bg))
        item.setForeground(QColor(fg))
        font = item.font()
        font.setBold(True)
        item.setFont(font)
        self.vuln_table.setItem(row, 2, item)

    def filter_vulnerabilities(self, *_):
        self._refresh_table()

    def _update_cards_from_vulns(self):
        counts = {"sql": 0, "xss": 0, "lfi": 0, "ssrf": 0, "csrf": 0}
        for v in self.current_vulnerabilities:
            t = v.get("type", "").lower()
            if "sql" in t:
                counts["sql"] += 1
            elif "xss" in t:
                counts["xss"] += 1
            elif "lfi" in t or "path traversal" in t:
                counts["lfi"] += 1
            elif "ssrf" in t:
                counts["ssrf"] += 1
            elif "csrf" in t:
                counts["csrf"] += 1
        self.sqli_card.set_value(counts["sql"])
        self.xss_card.set_value(counts["xss"])
        self.lfi_card.set_value(counts["lfi"])
        self.ssrf_card.set_value(counts["ssrf"])
        self.csrf_card.set_value(counts["csrf"])

    # ══════════════════════════════════════════════════
    #  REPORTS / HISTORY / UI HELPERS
    # ══════════════════════════════════════════════════

    def open_report(self):
        item = self.report_list.currentItem()
        if not item:
            return
        path = os.path.abspath(item.text())
        if os.path.exists(path):
            webbrowser.open(path)
        else:
            self.terminal.append_colored("[ERROR] Report file not found.")

    def load_scan_history(self):
        scans = self.db.get_scans()
        self.history_table.setRowCount(len(scans))
        for row, scan in enumerate(scans):
            for col, val in enumerate(scan[:3]):
                self.history_table.setItem(row, col, QTableWidgetItem(str(val)))

    def toggle_sidebar(self):
        self.animation = QPropertyAnimation(self.sidebar, b"maximumWidth")
        self.animation.setDuration(280)
        self.animation.setEasingCurve(QEasingCurve.InOutCubic)
        if self.sidebar_expanded:
            self.animation.setStartValue(220)
            self.animation.setEndValue(0)
            self.sidebar_expanded = False
        else:
            self.animation.setStartValue(0)
            self.animation.setEndValue(220)
            self.sidebar_expanded = True
        self.animation.start()

    def load_theme(self, theme_file: str):
        try:
            base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            path = os.path.join(base, "gui", "styles", theme_file)
            with open(path, "r", encoding="utf-8") as f:
                self.setStyleSheet(f.read())
        except Exception as e:
            print(f"Theme error: {e}")

    def change_theme(self):
        name = self.theme_selector.currentText()
        file = "cyber_dark.qss" if name == "Cyber Dark" else "hacker_neon.qss"
        self.load_theme(file)
        self.terminal.append_colored(f"[SYSTEM] Theme changed to {name}")

    def closeEvent(self, event):
        # Do not leave scan threads running after the window is closed
        for w in self.workers:
            if w.isRunning():
                w.terminate()
                w.wait(1000)
        super().closeEvent(event)