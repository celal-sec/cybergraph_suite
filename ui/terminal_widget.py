"""Built-in interactive Linux PTY terminal widget with sudo password masking."""

from __future__ import annotations

import getpass
import socket
from typing import Optional

from core.qt_compat import (
    QFont,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTextCursor,
    QVBoxLayout,
    QWidget,
    Signal,
)


class NeonTerminalWidget(QWidget):
    command_submitted = Signal(str)
    ctrl_c_clicked = Signal()

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._user = getpass.getuser()
        self._host = socket.gethostname()
        self._password_mode = False
        self._active_worker = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(4)

        header = QHBoxLayout()
        header.setContentsMargins(4, 2, 4, 2)

        dots = QLabel("● ● ●")
        dots.setStyleSheet("color: #ff2a85; font-size: 11px; letter-spacing: 2px;")
        header.addWidget(dots)

        self.title_lbl = QLabel(f"  {self._user}@{self._host}:~  [PTY.SHELL]")
        self.title_lbl.setStyleSheet("color: #00f5d4; font-weight: bold;")
        header.addWidget(self.title_lbl)
        header.addStretch()

        clear_btn = QPushButton("Temizle")
        clear_btn.setStyleSheet("padding: 2px 8px; font-size: 11px;")
        clear_btn.clicked.connect(self.clear_terminal)
        header.addWidget(clear_btn)

        layout.addLayout(header)

        self.screen = QPlainTextEdit()
        self.screen.setReadOnly(True)
        self.screen.setFont(QFont("DejaVu Sans Mono", 10))
        self.screen.setStyleSheet(
            "QPlainTextEdit { background-color: #020408; color: #00ff9f; border: 1px solid #00f5d4; border-radius: 5px; padding: 6px; }"
        )
        layout.addWidget(self.screen)

        prompt_row = QHBoxLayout()
        prompt_row.setSpacing(6)

        self.prompt_lbl = QLabel(f"┌──({self._user}@{self._host})─[~] $")
        self.prompt_lbl.setStyleSheet("color: #ff2a85; font-weight: bold;")
        prompt_row.addWidget(self.prompt_lbl)

        self.input_line = QLineEdit()
        self.input_line.setFont(QFont("DejaVu Sans Mono", 10))
        self.input_line.setPlaceholderText("CYBERGRAPH")
        self.input_line.setStyleSheet(
            "QLineEdit { background-color: #020408; color: #00f5d4; border: 1px solid #1b3152; padding: 4px 8px; }"
            "QLineEdit:focus { border: 1px solid #ff2a85; }"
        )
        self.input_line.returnPressed.connect(self._on_enter)
        prompt_row.addWidget(self.input_line)

        layout.addLayout(prompt_row)

    def set_active_process(self, active: bool) -> None:
        self._active_worker = active
        if not active:
            self.set_password_mode(False)

    def set_password_mode(self, enabled: bool) -> None:
        self._password_mode = enabled
        if enabled:
            self.prompt_lbl.setText("[KEY] [sudo parola]:")
            self.prompt_lbl.setStyleSheet("color: #ffb703; font-weight: bold;")
            self.input_line.setEchoMode(QLineEdit.EchoMode.Password)
            self.input_line.setPlaceholderText("Sudo şifrenizi yazıp Enter'a basın (gizli)...")
            self.input_line.setFocus()
        else:
            self.prompt_lbl.setText(f"┌──({self._user}@{self._host})─[~] $")
            self.prompt_lbl.setStyleSheet("color: #ff2a85; font-weight: bold;")
            self.input_line.setEchoMode(QLineEdit.EchoMode.Normal)
            self.input_line.setPlaceholderText("CYBERGRAPH")

    def append_output(self, text: str) -> None:
        cursor = self.screen.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertText(text)
        self.screen.setTextCursor(cursor)
        self.screen.ensureCursorVisible()

    def clear_terminal(self) -> None:
        self.screen.clear()

    def _on_enter(self) -> None:
        text = self.input_line.text()
        self.input_line.clear()
        if self._password_mode:
            self.append_output("********\n")
            self.set_password_mode(False)
        elif not self._active_worker and text.strip():
            self.append_output(f"\n{self._user}@{self._host}:~$ {text}\n")
        self.command_submitted.emit(text)
