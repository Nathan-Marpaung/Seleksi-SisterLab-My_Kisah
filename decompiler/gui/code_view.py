"""Read-only pseudo-C++ text view with click-to-navigate on calls."""
from __future__ import annotations

from PySide6.QtCore import Signal, Qt
from PySide6.QtGui import QFont, QTextCursor, QColor
from PySide6.QtWidgets import QPlainTextEdit


class CodeView(QPlainTextEdit):
    call_activated = Signal(int)
    line_selected = Signal(int)  # instruction address for the clicked line, or -1

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setReadOnly(True)
        self.setFont(QFont("Consolas", 10))
        self.setLineWrapMode(QPlainTextEdit.NoWrap)
        self._line_targets: dict[int, int] = {}     # line number -> call target addr
        self._line_addrs: dict[int, int] = {}        # line number -> instruction addr
        self.setMouseTracking(True)
        self.setStyleSheet(
            "QPlainTextEdit { background-color: #1e1e1e; color: #d4d4d4; }"
        )

    def set_content(self, text: str, line_targets: dict[int, int], line_addrs: dict[int, int]):
        self.setPlainText(text)
        self._line_targets = line_targets
        self._line_addrs = line_addrs

    def mouseDoubleClickEvent(self, event):
        cursor = self.cursorForPosition(event.pos())
        block_no = cursor.blockNumber()
        target = self._line_targets.get(block_no)
        if target is not None:
            self.call_activated.emit(target)
            return
        super().mouseDoubleClickEvent(event)

    def mousePressEvent(self, event):
        super().mousePressEvent(event)
        cursor = self.cursorForPosition(event.pos())
        block_no = cursor.blockNumber()
        addr = self._line_addrs.get(block_no, -1)
        self.line_selected.emit(addr)

    def goto_addr(self, addr: int) -> None:
        for line_no, a in self._line_addrs.items():
            if a == addr:
                block = self.document().findBlockByNumber(line_no)
                cursor = QTextCursor(block)
                self.setTextCursor(cursor)
                self.centerCursor()
                return
