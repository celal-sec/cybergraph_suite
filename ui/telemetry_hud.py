"""Live eDEX-UI System & Network Telemetry HUD (/proc/stat, /proc/meminfo, /proc/net/dev)."""

from __future__ import annotations

from collections import deque
from typing import Any, Deque, Optional, Tuple

from core.qt_compat import (
    QColor,
    QHBoxLayout,
    QLabel,
    QPainter,
    QPainterPath,
    QPen,
    QTimer,
    QWidget,
)


class SparklineWidget(QWidget):
    """Compact neon dual-line sparkline for RX (cyan) and TX (magenta) throughput."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setFixedSize(130, 24)
        self.rx_hist: Deque[float] = deque([0.0] * 28, maxlen=28)
        self.tx_hist: Deque[float] = deque([0.0] * 28, maxlen=28)

    def push(self, rx_kbps: float, tx_kbps: float) -> None:
        self.rx_hist.append(rx_kbps)
        self.tx_hist.append(tx_kbps)
        self.update()

    def paintEvent(self, event: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        p.fillRect(0, 0, w, h, QColor("#04070e"))
        p.setPen(QPen(QColor("#162844"), 1))
        p.drawRect(0, 0, w - 1, h - 1)

        peak = max(10.0, max(self.rx_hist), max(self.tx_hist))
        for hist, color in ((self.rx_hist, "#00f5d4"), (self.tx_hist, "#ff2a85")):
            path = QPainterPath()
            step_x = (w - 4) / max(1, len(hist) - 1)
            for idx, val in enumerate(hist):
                x = 2 + idx * step_x
                y = h - 3 - (val / peak) * (h - 6)
                if idx == 0:
                    path.moveTo(x, y)
                else:
                    path.lineTo(x, y)
            p.setPen(QPen(QColor(color), 1.5))
            p.drawPath(path)


class TelemetryHudWidget(QWidget):
    """Displays live Linux CPU%, RAM%, and active interface RX/TX KB/s."""

    def __init__(self, iface: str, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.iface = iface
        self._prev_cpu: Optional[Tuple[int, int]] = None
        self._prev_net: Optional[Tuple[int, int]] = None

        layout = QHBoxLayout(self)
        layout.setContentsMargins(4, 0, 4, 0)
        layout.setSpacing(8)

        self.cpu_lbl = QLabel("CPU: --%")
        self.cpu_lbl.setStyleSheet("color: #00ff9f; font-weight: bold;")
        layout.addWidget(self.cpu_lbl)

        self.ram_lbl = QLabel("RAM: --%")
        self.ram_lbl.setStyleSheet("color: #ffb703; font-weight: bold;")
        layout.addWidget(self.ram_lbl)

        self.net_lbl = QLabel("RX:0 TX:0 KB/s")
        self.net_lbl.setStyleSheet("color: #00f5d4; font-weight: bold;")
        layout.addWidget(self.net_lbl)

        self.spark = SparklineWidget(self)
        layout.addWidget(self.spark)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._sample)
        self._timer.start(1000)
        self._sample()

    def _read_cpu(self) -> float:
        try:
            with open("/proc/stat", "r", encoding="utf-8") as f:
                parts = f.readline().split()
            vals = [int(x) for x in parts[1:8]]
            idle = vals[3] + vals[4]
            total = sum(vals)
            if self._prev_cpu is None:
                self._prev_cpu = (idle, total)
                return 0.0
            d_idle = idle - self._prev_cpu[0]
            d_total = max(1, total - self._prev_cpu[1])
            self._prev_cpu = (idle, total)
            return max(0.0, min(100.0, (1.0 - d_idle / d_total) * 100.0))
        except Exception:
            return 0.0

    def _read_ram(self) -> float:
        try:
            info = {}
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    k, v = line.split(":", 1)
                    info[k] = int(v.strip().split()[0])
            total = max(1, info.get("MemTotal", 1))
            avail = info.get("MemAvailable", info.get("MemFree", 0))
            return ((total - avail) / total) * 100.0
        except Exception:
            return 0.0

    def _read_net(self) -> Tuple[float, float]:
        try:
            with open("/proc/net/dev", "r", encoding="utf-8") as f:
                for line in f:
                    if ":" not in line:
                        continue
                    name, rest = line.split(":", 1)
                    if name.strip() == self.iface:
                        cols = rest.split()
                        rx, tx = int(cols[0]), int(cols[8])
                        if self._prev_net is None:
                            self._prev_net = (rx, tx)
                            return 0.0, 0.0
                        drx = max(0, rx - self._prev_net[0]) / 1024.0
                        dtx = max(0, tx - self._prev_net[1]) / 1024.0
                        self._prev_net = (rx, tx)
                        return drx, dtx
        except Exception:
            pass
        return 0.0, 0.0

    def _sample(self) -> None:
        cpu = self._read_cpu()
        ram = self._read_ram()
        rx, tx = self._read_net()
        self.cpu_lbl.setText(f"CPU:{cpu:4.1f}%")
        self.ram_lbl.setText(f"RAM:{ram:4.1f}%")
        self.net_lbl.setText(f"↓{rx:5.1f} ↑{tx:5.1f} KB/s")
        self.spark.push(rx, tx)
