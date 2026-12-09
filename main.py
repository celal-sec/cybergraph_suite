#!/usr/bin/env python3
"""Entry point for NMAP // eDEX-RECON Modular Linux Suite."""

from __future__ import annotations

import os
import sys

# Ensure package root is on sys.path when run as `python3 main.py`
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.qt_compat import QApplication
from ui.boot_screen import EdexBootScreen
from ui.main_window import NmapMaltegoWindow


def main() -> None:
    app = QApplication(sys.argv)
    win = NmapMaltegoWindow()

    splash = EdexBootScreen()
    splash.boot_finished.connect(win.showMaximized)
    splash.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
