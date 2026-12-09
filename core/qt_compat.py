"""Qt6 compatibility layer (PyQt6 preferred, PySide6 fallback)."""

from __future__ import annotations

import sys

QT_BINDING = None

try:
    from PyQt6.QtCore import (
        QBuffer,
        QIODevice,
        QObject,
        QPointF,
        QRectF,
        Qt,
        QThread,
        QTimer,
        pyqtSignal as Signal,
    )
    from PyQt6.QtGui import (
        QAction,
        QBrush,
        QColor,
        QFont,
        QFontMetrics,
        QIcon,
        QPixmap,
        QImage,
        QKeySequence,
        QShortcut,
        QPainter,
        QPainterPath,
        QPen,
        QPolygonF,
        QTextCursor,
    )
    from PyQt6.QtWidgets import (
        QApplication,
        QCheckBox,
        QComboBox,
        QDialog,
        QDockWidget,
        QFileDialog,
        QFrame,
        QGraphicsItem,
        QGraphicsPathItem,
        QGraphicsScene,
        QGraphicsView,
        QGridLayout,
        QHBoxLayout,
        QHeaderView,
        QInputDialog,
        QLabel,
        QLineEdit,
        QListWidget,
        QListWidgetItem,
        QMainWindow,
        QMenu,
        QMessageBox,
        QPlainTextEdit,
        QProgressBar,
        QPushButton,
        QScrollArea,
        QStackedWidget,
        QStatusBar,
        QTableWidget,
        QTableWidgetItem,
        QToolBar,
        QTreeWidget,
        QTreeWidgetItem,
        QVBoxLayout,
        QWidget,
    )

    QT_BINDING = "PyQt6"
except ImportError:
    try:
        from PySide6.QtCore import (
            QBuffer,
        QIODevice,
        QObject,
            QPointF,
            QRectF,
            Qt,
            QThread,
            QTimer,
            Signal,
        )
        from PySide6.QtGui import (
            QAction,
            QBrush,
            QColor,
            QFont,
            QFontMetrics,
            QIcon,
            QPixmap,
        QIcon,
        QPixmap,
            QImage,
            QKeySequence,
            QShortcut,
        QKeySequence,
        QShortcut,
            QPainter,
            QPainterPath,
            QPen,
            QPolygonF,
            QTextCursor,
        )
        from PySide6.QtWidgets import (
            QApplication,
            QCheckBox,
            QComboBox,
            QDialog,
        QDialog,
            QDockWidget,
            QFileDialog,
            QFrame,
            QGraphicsItem,
            QGraphicsPathItem,
            QGraphicsScene,
            QGraphicsView,
            QGridLayout,
            QHBoxLayout,
            QHeaderView,
            QInputDialog,
            QLabel,
            QLineEdit,
            QListWidget,
            QListWidgetItem,
            QMainWindow,
            QMenu,
            QMessageBox,
            QPlainTextEdit,
            QProgressBar,
            QPushButton,
            QScrollArea,
            QStackedWidget,
            QStatusBar,
            QTableWidget,
            QTableWidgetItem,
            QToolBar,
            QTreeWidget,
            QTreeWidgetItem,
            QVBoxLayout,
            QWidget,
        )

        QT_BINDING = "PySide6"
    except ImportError:
        sys.stderr.write(
            "[!] Hata: PyQt6 veya PySide6 bulunamadı.\n"
            "    Kurulum: sudo apt install python3-pyqt6 nmap  (veya: pip install PyQt6)\n"
        )
        sys.exit(1)
