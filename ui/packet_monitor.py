"""Live defensive network packet monitor tab (tshark with tcpdump fallback)."""

from __future__ import annotations

import os
import re
import shlex
import shutil
from collections import Counter
from typing import Dict, List, Optional, Set

from core.pty_worker import PtyCommandWorker
from core.qt_compat import (
    QCheckBox,
    QColor,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
    Signal,
)

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TCPDUMP_LINE_RE = re.compile(
    r"^(\S+)\s+IP\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(?:\.(\S+))?\s+>\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(?:\.(\S+))?:\s*(.*)$"
)


class PacketMonitorWidget(QWidget):
    """Real-time passive packet inspection using tshark (or tcpdump fallback)."""

    export_ips_requested = Signal(list)
    log_to_terminal = Signal(str)
    password_prompt = Signal(bool)

    def __init__(self, default_iface: str = "eth0", parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.default_iface = default_iface
        self.worker: Optional[PtyCommandWorker] = None
        self._buf = ""
        self.proto_counts: Counter[str] = Counter()
        self.seen_ips: Set[str] = set()
        self._max_rows = 400

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        # Control Bar
        bar = QFrame()
        bar.setStyleSheet("QFrame { background-color: #070b14; border: 1px solid #162844; border-radius: 5px; }")
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(8, 5, 8, 5)
        bl.setSpacing(6)

        bl.addWidget(QLabel("Arayüz:"))
        self.iface_input = QLineEdit(default_iface)
        self.iface_input.setMaximumWidth(100)
        bl.addWidget(self.iface_input)

        bl.addWidget(QLabel("BPF Filtre:"))
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("ör: tcp port 443 veya dns veya icmp")
        self.filter_input.setMinimumWidth(180)
        bl.addWidget(self.filter_input)

        self.sudo_chk = QCheckBox("sudo")
        self.sudo_chk.setChecked(True)
        bl.addWidget(self.sudo_chk)

        self.start_btn = QPushButton("▶ İzlemeyi Başlat")
        self.start_btn.setObjectName("runBtn")
        self.start_btn.clicked.connect(self.start_capture)
        bl.addWidget(self.start_btn)

        self.stop_btn = QPushButton("■ Durdur")
        self.stop_btn.setObjectName("stopBtn")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_capture)
        bl.addWidget(self.stop_btn)

        bl.addStretch()

        self.to_topo_btn = QPushButton("◈ IP'leri Topolojiye Ekle")
        self.to_topo_btn.clicked.connect(self._emit_ips)
        bl.addWidget(self.to_topo_btn)

        clear_btn = QPushButton("Temizle")
        clear_btn.clicked.connect(self.clear_packets)
        bl.addWidget(clear_btn)

        layout.addWidget(bar)

        # Protocol Stats Bar
        self.stats_lbl = QLabel("Toplam: 0  |  TCP: 0  |  UDP: 0  |  DNS: 0  |  ICMP: 0  |  Benzersiz IP: 0")
        self.stats_lbl.setStyleSheet(
            "color: #00f5d4; background-color: #060a12; border: 1px solid #162844; padding: 5px 10px; font-weight: bold;"
        )
        layout.addWidget(self.stats_lbl)

        # Packet Table
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["Zaman", "Kaynak IP", "Hedef IP", "Protokol", "Boyut", "Bilgi"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.table.verticalHeader().setVisible(False)
        layout.addWidget(self.table)

    def start_capture(self) -> None:
        if self.worker and self.worker.isRunning():
            return

        iface = self.iface_input.text().strip() or "any"
        bpf = self.filter_input.text().strip()

        tshark_bin = shutil.which("tshark")
        tcpdump_bin = shutil.which("tcpdump")

        if tshark_bin:
            self._backend = "tshark"
            cmd = [
                tshark_bin, "-l", "-n", "-i", iface,
                "-T", "fields", "-E", "separator=|",
                "-e", "frame.time_relative", "-e", "ip.src", "-e", "ip.dst",
                "-e", "_ws.col.Protocol", "-e", "frame.len", "-e", "_ws.col.Info",
            ]
            if bpf:
                cmd += ["-f", bpf]
        elif tcpdump_bin:
            self._backend = "tcpdump"
            cmd = [tcpdump_bin, "-l", "-n", "-i", iface]
            if bpf:
                try:
                    cmd += shlex.split(bpf)
                except ValueError as exc:
                    QMessageBox.warning(self, "Filtre Hatası", f"Geçersiz BPF filtresi: {exc}")
                    return
        else:
            QMessageBox.critical(
                self,
                "Araç Bulunamadı",
                "Sistemde 'tshark' veya 'tcpdump' bulunamadı.\nKurulum: sudo apt install tshark tcpdump",
            )
            return

        if self.sudo_chk.isChecked() and os.geteuid() != 0:
            sudo_bin = shutil.which("sudo")
            if sudo_bin:
                cmd = [sudo_bin] + cmd

        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.log_to_terminal.emit(f"\n$ {' '.join(shlex.quote(c) for c in cmd)}\n")

        self.worker = PtyCommandWorker(cmd, parent=self)
        self.worker.output_chunk.connect(self._on_chunk)
        self.worker.password_prompt.connect(self.password_prompt.emit)
        self.worker.finished_signal.connect(self._on_finished)
        self.worker.start()

    def stop_capture(self) -> None:
        if self.worker and self.worker.isRunning():
            self.worker.stop()

    def write_input(self, text: str) -> None:
        if self.worker and self.worker.isRunning():
            self.worker.write_input(text)

    def clear_packets(self) -> None:
        self.table.setRowCount(0)
        self.proto_counts.clear()
        self.seen_ips.clear()
        self._update_stats()

    def _on_chunk(self, chunk: str) -> None:
        self._buf += chunk
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            line = line.strip()
            if not line:
                continue
            if self._backend == "tshark" and "|" in line:
                parts = line.split("|", 5)
                if len(parts) == 6:
                    t, src, dst, proto, length, info = parts
                    self._add_packet_row(t[:7], src or "-", dst or "-", proto or "OTHER", length or "-", info)
                    continue
            if self._backend == "tcpdump":
                m = TCPDUMP_LINE_RE.match(line)
                if m:
                    t, src, sp, dst, dp, rest = m.groups()
                    proto = "UDP" if "UDP" in rest else ("ICMP" if "ICMP" in rest else "TCP")
                    self._add_packet_row(t[:10], src, dst, proto, "-", rest)
                    continue
            self.log_to_terminal.emit(line + "\n")

    def _add_packet_row(self, t: str, src: str, dst: str, proto: str, length: str, info: str) -> None:
        if self.table.rowCount() >= self._max_rows:
            self.table.removeRow(0)

        row = self.table.rowCount()
        self.table.insertRow(row)

        p_up = proto.upper()
        self.proto_counts[p_up] += 1
        self.proto_counts["TOTAL"] += 1
        for ip in (src, dst):
            if IP_RE.match(ip):
                self.seen_ips.add(ip)

        p_color = "#00f5d4"
        if "DNS" in p_up:
            p_color = "#ffb703"
        elif "ICMP" in p_up:
            p_color = "#ff2a85"
        elif "UDP" in p_up:
            p_color = "#c77dff"

        vals = [t, src, dst, proto, length, info]
        for col, val in enumerate(vals):
            it = QTableWidgetItem(val)
            if col == 3:
                it.setForeground(QColor(p_color))
            self.table.setItem(row, col, it)

        self.table.scrollToBottom()
        self._update_stats()

    def _update_stats(self) -> None:
        tot = self.proto_counts["TOTAL"]
        tcp = self.proto_counts["TCP"] + self.proto_counts["TLS"] + self.proto_counts["HTTP"]
        udp = self.proto_counts["UDP"]
        dns = self.proto_counts["DNS"]
        icmp = self.proto_counts["ICMP"]
        self.stats_lbl.setText(
            f"Toplam: {tot}  |  TCP/TLS: {tcp}  |  UDP: {udp}  |  DNS: {dns}  |  ICMP: {icmp}  |  Benzersiz IP: {len(self.seen_ips)}"
        )

    def _emit_ips(self) -> None:
        if not self.seen_ips:
            QMessageBox.information(self, "IP Yok", "Henüz canlı trafikte yakalanmış IP adresi yok.")
            return
        self.export_ips_requested.emit(sorted(self.seen_ips))

    def _on_finished(self, _ok: bool, _xp: str, err: str) -> None:
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        if err:
            self.log_to_terminal.emit(f"\n[!] Paket izleme: {err}\n")
