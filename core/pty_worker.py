"""PTY-based interactive Linux command runner (with controlling terminal for sudo)."""

from __future__ import annotations

import fcntl
import os
import pty
import re
import select
import signal
import struct
import subprocess
import termios
from typing import List, Optional

from .qt_compat import QObject, QThread, Signal

ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
PASSWORD_PROMPT_RE = re.compile(
    r"(\[sudo\]\s*password|password\s+for|parola|şifre|password\s*:)",
    re.IGNORECASE,
)


class PtyCommandWorker(QThread):
    output_chunk = Signal(str)
    password_prompt = Signal(bool)
    finished_signal = Signal(bool, str, str)

    def __init__(self, cmd: List[str], xml_path: str = "", parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self.cmd = cmd
        self.xml_path = xml_path
        self._master_fd: Optional[int] = None
        self._process: Optional[subprocess.Popen[bytes]] = None
        self._cancelled = False

    def write_input(self, text: str) -> None:
        if self._master_fd is not None:
            try:
                os.write(self._master_fd, text.encode("utf-8", errors="replace"))
            except OSError:
                pass

    def send_sigint(self) -> None:
        self.write_input("\x03")

    def stop(self) -> None:
        self._cancelled = True
        self.send_sigint()
        if self._process and self._process.poll() is None:
            try:
                os.killpg(os.getpgid(self._process.pid), signal.SIGTERM)
            except OSError:
                try:
                    self._process.terminate()
                except OSError:
                    pass

    def run(self) -> None:
        master_fd, slave_fd = pty.openpty()
        self._master_fd = master_fd

        try:
            winsize = struct.pack("HHHH", 32, 120, 0, 0)
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsize)
        except OSError:
            pass

        env = os.environ.copy()
        env["TERM"] = "xterm-256color"

        def _setup_pty_child() -> None:
            os.setsid()
            try:
                fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
            except OSError:
                pass

        try:
            self._process = subprocess.Popen(
                self.cmd,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                preexec_fn=_setup_pty_child,
                close_fds=True,
                env=env,
            )
        except Exception as exc:
            os.close(slave_fd)
            os.close(master_fd)
            self._master_fd = None
            self.finished_signal.emit(False, self.xml_path, f"Çalıştırma hatası: {exc}")
            return

        os.close(slave_fd)

        while True:
            rlist, _, _ = select.select([master_fd], [], [], 0.1)
            if master_fd in rlist:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                text = data.decode("utf-8", errors="replace")
                clean = ANSI_ESCAPE_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")
                if clean:
                    self.output_chunk.emit(clean)
                    if PASSWORD_PROMPT_RE.search(clean):
                        self.password_prompt.emit(True)

            if self._process.poll() is not None:
                while True:
                    r2, _, _ = select.select([master_fd], [], [], 0.05)
                    if master_fd not in r2:
                        break
                    try:
                        rem = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not rem:
                        break
                    clean = ANSI_ESCAPE_RE.sub("", rem.decode("utf-8", errors="replace"))
                    clean = clean.replace("\r\n", "\n").replace("\r", "\n")
                    if clean:
                        self.output_chunk.emit(clean)
                break

        try:
            os.close(master_fd)
        except OSError:
            pass
        self._master_fd = None

        rc = self._process.wait() if self._process else -1
        self.password_prompt.emit(False)

        if self._cancelled:
            self.finished_signal.emit(False, self.xml_path, "İşlem kullanıcı tarafından durduruldu.")
        elif rc != 0:
            self.finished_signal.emit(False, self.xml_path, f"Çıkış kodu: {rc}")
        else:
            self.finished_signal.emit(True, self.xml_path, "")
