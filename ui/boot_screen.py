"""eDEX-UI animated boot splash screen with CYBERGRAPH logo."""

from __future__ import annotations

import os
import random
from typing import Any

from core.qt_compat import (
    QApplication,
    QColor,
    QLabel,
    QPainter,
    QPen,
    QPixmap,
    QPlainTextEdit,
    QProgressBar,
    Qt,
    QTimer,
    QVBoxLayout,
    QWidget,
    Signal,
)


class EdexBootScreen(QWidget):
    boot_finished = Signal()

    BOOT_LINES = [
        "[BOOT] CYBERGRAPH Kernel v3.5 başlatılıyor...",
        "[0x01] Neon Topoloji & Çoklu Yerleşim Motoru yükleniyor...",
        "[0x02] Linux PTY İnteraktif Terminal alt sistemi bağlanıyor...",
        "[0x03] Canlı Sistem, Ağ Telemetri ve Paket İzleme HUD'ı hazır...",
        "[0x04] Pasif CVE/Advisory ve Cihaz Sınıflandırıcılar kaydediliyor...",
        "[ OK ] Sistem hazır. Tam ekran CYBERGRAPH arayüzü açılıyor...",
    ]

    def __init__(self) -> None:
        super().__init__()
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.WindowStaysOnTopHint)
        self.setFixedSize(650, 440)
        self.setStyleSheet("background-color: #03050a;")
        screen = QApplication.primaryScreen()
        if screen is not None:
            geo = screen.availableGeometry()
            self.move(
                geo.x() + (geo.width() - self.width()) // 2,
                geo.y() + (geo.height() - self.height()) // 2,
            )

        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 20, 26, 52)
        layout.setSpacing(8)

        logo_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets", "cybergraph_logo.jpg")
        if os.path.exists(logo_path):
            logo_lbl = QLabel()
            logo_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            logo_lbl.setStyleSheet("background: transparent;")
            pix = QPixmap(logo_path).scaled(96, 96, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
            logo_lbl.setPixmap(pix)
            layout.addWidget(logo_lbl)

        title = QLabel("CYBERGRAPH")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet(
            "color: #00f5d4; background: transparent; font-family: 'DejaVu Sans Mono', monospace; "
            "font-size: 25px; font-weight: bold; letter-spacing: 5px;"
        )
        layout.addWidget(title)

        self.hex_lbl = QLabel("SYS.MEM: 0x00F5D4  |  PTY: READY  |  TELEMETRY: ACTIVE")
        self.hex_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.hex_lbl.setStyleSheet(
            "color: #ff2a85; background: transparent; font-family: 'DejaVu Sans Mono', monospace; "
            "font-size: 10px; letter-spacing: 2px;"
        )
        layout.addWidget(self.hex_lbl)

        self.log_box = QPlainTextEdit()
        self.log_box.setReadOnly(True)
        self.log_box.setStyleSheet(
            "background-color: rgba(4, 8, 16, 220); color: #00ff9f; border: 1px solid #13314d; "
            "font-family: 'DejaVu Sans Mono', monospace; font-size: 11px; padding: 8px;"
        )
        layout.addWidget(self.log_box)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setFixedHeight(14)
        layout.addWidget(self.progress)

        self._step = 0
        self._scan_y = 0
        self._bars = [random.randint(6, 26) for _ in range(36)]

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(300)

        self._fx_timer = QTimer(self)
        self._fx_timer.timeout.connect(self._fx_tick)
        self._fx_timer.start(45)

    def _fx_tick(self) -> None:
        self._scan_y = (self._scan_y + 7) % self.height()
        self._bars = [max(4, min(28, b + random.randint(-6, 6))) for b in self._bars]
        addr = random.randint(0x100000, 0xFFFFFF)
        self.hex_lbl.setText(f"SYS.MEM: 0x{addr:06X}  |  PTY: MOUNTED  |  SCANLINE: {self._scan_y:03d}px")
        self.update()

    def paintEvent(self, event: Any) -> None:
        super().paintEvent(event)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()

        p.setPen(QPen(QColor(0, 245, 212, 18), 1))
        for x in range(0, w, 32):
            p.drawLine(x, 0, x, h)
        for y in range(0, h, 32):
            p.drawLine(0, y, w, y)

        p.setPen(QPen(QColor("#00f5d4"), 2.4))
        c = 22
        for x0, y0, dx, dy in ((8, 8, 1, 1), (w - 8, 8, -1, 1), (8, h - 8, 1, -1), (w - 8, h - 8, -1, -1)):
            p.drawLine(x0, y0, x0 + dx * c, y0)
            p.drawLine(x0, y0, x0, y0 + dy * c)

        bar_w, gap = 10, 5
        start_x = (w - len(self._bars) * (bar_w + gap)) // 2
        for i, bh in enumerate(self._bars):
            col = QColor("#00f5d4") if i % 3 else QColor("#ff2a85")
            col.setAlpha(185)
            p.fillRect(start_x + i * (bar_w + gap), h - 14 - bh, bar_w, bh, col)

        p.fillRect(0, self._scan_y, w, 2, QColor(0, 245, 212, 55))

    def _tick(self) -> None:
        if self._step < len(self.BOOT_LINES):
            self.log_box.appendPlainText(self.BOOT_LINES[self._step])
            self._step += 1
            self.progress.setValue(int((self._step / len(self.BOOT_LINES)) * 100))
        else:
            self._finish()

    def _finish(self) -> None:
        self._timer.stop()
        self._fx_timer.stop()
        self.close()
        self.boot_finished.emit()
