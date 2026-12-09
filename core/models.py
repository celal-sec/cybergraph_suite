"""Data models, neon eDEX-UI theme, entity styles, and scan profiles."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict

EDEX_NEON_STYLESHEET = """
QMainWindow, QWidget {
    background-color: #04060b;
    color: #d8f3ff;
    font-family: "DejaVu Sans Mono", "Inter", monospace;
    font-size: 12px;
}
QMenuBar {
    background-color: #070b14;
    border-bottom: 1px solid #00f5d4;
    color: #00f5d4;
    padding: 3px 6px;
}
QMenuBar::item {
    padding: 4px 12px;
    background: transparent;
}
QMenuBar::item:selected {
    background-color: #ff2a85;
    color: #ffffff;
}
QToolBar {
    background-color: #070b14;
    border-bottom: 1px solid #162844;
    spacing: 5px;
    padding: 4px 8px;
}
QDockWidget {
    font-weight: bold;
    color: #00f5d4;
}
QDockWidget::title {
    background-color: #070b14;
    border: 1px solid #162844;
    border-bottom: 1px solid #00f5d4;
    padding: 5px 8px;
    color: #00f5d4;
}
QLineEdit, QComboBox, QPlainTextEdit, QListWidget, QTreeWidget, QTableWidget {
    background-color: #060a12;
    border: 1px solid #1b3152;
    border-radius: 4px;
    padding: 4px 7px;
    color: #e2f5ff;
    selection-background-color: #ff2a85;
    selection-color: #ffffff;
}
QLineEdit:focus, QComboBox:focus {
    border: 1px solid #00f5d4;
    background-color: #091120;
}
QPushButton {
    background-color: #0b1322;
    border: 1px solid #1f3b64;
    border-radius: 4px;
    padding: 4px 10px;
    color: #cbeaff;
    font-weight: bold;
}
QPushButton:hover {
    background-color: #11203a;
    border: 1px solid #00f5d4;
    color: #00f5d4;
}
QPushButton#navBtn {
    background-color: #070c16;
    border: 1px solid #1b3152;
    color: #7da6c7;
    padding: 6px 12px;
    letter-spacing: 1px;
}
QPushButton#navBtn:checked {
    background-color: #08242c;
    border: 1px solid #00f5d4;
    border-bottom: 2px solid #ff2a85;
    color: #00f5d4;
}
QPushButton#filterBtn {
    background-color: #070c16;
    border: 1px solid #1b3152;
    color: #6b8cae;
    padding: 3px 8px;
    font-size: 11px;
}
QPushButton#filterBtn:checked {
    background-color: #08222a;
    border: 1px solid #00f5d4;
    color: #00f5d4;
}
QPushButton#runBtn {
    background-color: #05261c;
    border: 1px solid #00ff9f;
    color: #00ff9f;
}
QPushButton#runBtn:hover {
    background-color: #00ff9f;
    color: #04060b;
}
QPushButton#stopBtn {
    background-color: #290816;
    border: 1px solid #ff2a85;
    color: #ff2a85;
}
QPushButton#stopBtn:hover {
    background-color: #ff2a85;
    color: #ffffff;
}
QPushButton#ctrlCBtn {
    background-color: #261603;
    border: 1px solid #ffb703;
    color: #ffb703;
    padding: 2px 8px;
    font-size: 11px;
}
QPushButton#ctrlCBtn:hover {
    background-color: #ffb703;
    color: #04060b;
}
QStatusBar {
    background-color: #070b14;
    border-top: 1px solid #00f5d4;
    color: #00f5d4;
}
QMenu {
    background-color: #070b14;
    border: 1px solid #00f5d4;
    padding: 4px;
}
QMenu::item {
    padding: 6px 22px 6px 12px;
    border-radius: 3px;
}
QMenu::item:selected {
    background-color: #ff2a85;
    color: #ffffff;
}
QCheckBox {
    spacing: 5px;
    color: #00f5d4;
    font-weight: bold;
}
QCheckBox::indicator {
    width: 14px;
    height: 14px;
    border-radius: 3px;
    border: 1px solid #00f5d4;
    background: #060a12;
}
QCheckBox::indicator:checked {
    background: #00f5d4;
}
QHeaderView::section {
    background-color: #070b14;
    color: #00f5d4;
    border: 1px solid #1b3152;
    padding: 5px;
    font-weight: bold;
}
QProgressBar {
    border: 1px solid #00f5d4;
    border-radius: 3px;
    background-color: #04060b;
    text-align: center;
    color: #ffffff;
}
QProgressBar::chunk {
    background-color: #00f5d4;
}
"""

ENTITY_STYLES: Dict[str, Dict[str, str]] = {
    "network": {"label": "NETWORK / SUBNET", "color": "#c77dff", "bg": "#150a26", "icon_type": "network"},
    "modem": {"label": "MODEM / ROUTER", "color": "#ff9e00", "bg": "#241404", "icon_type": "modem"},
    "phone": {"label": "PHONE / MOBILE", "color": "#00bbf9", "bg": "#061b29", "icon_type": "phone"},
    "pc": {"label": "PC / WORKSTATION", "color": "#00f5d4", "bg": "#051d1f", "icon_type": "pc"},
    "host": {"label": "HOST / DEVICE", "color": "#00f5d4", "bg": "#051d1f", "icon_type": "host"},
    "exit_node": {"label": "EXIT / WAN HOP", "color": "#ff2a85", "bg": "#260818", "icon_type": "exit_node"},
    "os": {"label": "OPERATING SYS", "color": "#ffb703", "bg": "#211604", "icon_type": "os"},
    "port": {"label": "OPEN SERVICE", "color": "#39ff14", "bg": "#07200b", "icon_type": "port"},
    "port_filtered": {"label": "FILTERED PORT", "color": "#ff9e00", "bg": "#241404", "icon_type": "port"},
    "port_closed": {"label": "CLOSED PORT", "color": "#64748b", "bg": "#0f1520", "icon_type": "port"},
    "vuln": {"label": "NSE / CVE", "color": "#ff2a85", "bg": "#260817", "icon_type": "vuln"},
}

SCAN_PROFILES: Dict[str, str] = {
    "Quick Scan (-F -T4)": "-F -T4 -v",
    "Service & Version (-sV -T4)": "-sV -T4 -v",
    "Aggressive + Traceroute (-A -T4)": "-A -T4 -v",
    "Host Discovery (-sn)": "-sn -v",
    "SYN Stealth (-sS -T4)": "-sS -T4 -v",
    "All Ports (-p- -T4)": "-p- -T4 -v",
    "Vuln Scripts (--script vuln)": "-sV --script vuln -T4 -v",
    "FIN Stealth (-sF -T4)": "-sF -T4 -v",
    "Xmas Tree (-sX -T4)": "-sX -T4 -v",
    "Null Scan (-sN -T4)": "-sN -T4 -v",
    "ACK Firewall Probe (-sA -T4)": "-sA -T4 -v",
    "Fragmented Stealth (-f -sS -T3)": "-f -sS -T3 -v",
    "TCP+UDP Top 50 (-sS -sU --top-ports 50)": "-sS -sU --top-ports 50 -sV -T4 -v",
    "HTTP/SSL Enum (80,443,8080,8443)": "-sV --script http-title,ssl-cert,http-methods -p 80,443,8080,8443 -v",
    "SMB & NetBIOS Audit (139,445)": "-sV --script smb-os-discovery,smb2-security-mode -p 139,445 -v",
    "Paranoid Slow (-sS -T1 -f)": "-sS -T1 -f -v",
    "Custom": "-sV -T4 -v",
}


@dataclass
class EntityData:
    entity_id: str
    entity_type: str
    title: str
    subtitle: str = ""
    target_value: str = ""
    properties: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EdgeData:
    source_id: str
    target_id: str
    label: str = ""
