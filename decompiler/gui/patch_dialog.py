"""Live binary-patching dialog (bonus feature)."""
from __future__ import annotations

from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton,
    QDialogButtonBox, QMessageBox,
)

from ..core.patcher import Patcher, PatchError


class PatchDialog(QDialog):
    def __init__(self, patcher: Patcher, addr: int, size: int, current_text: str, parent=None):
        super().__init__(parent)
        self.patcher = patcher
        self.addr = addr
        self.size = size
        self.result_record = None
        self.setWindowTitle(f"Patch instruction @ {addr:#x}")
        self.resize(420, 140)

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(f"Address: {addr:#x}   (original size: {size} bytes)"))
        layout.addWidget(QLabel("New instruction (Intel syntax, e.g. 'mov eax, 1'):"))
        self.edit = QLineEdit(current_text)
        layout.addWidget(self.edit)
        self.info = QLabel("")
        self.info.setWordWrap(True)
        layout.addWidget(self.info)

        btns = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        btns.accepted.connect(self._apply)
        btns.rejected.connect(self.reject)
        layout.addWidget(btns)

    def _apply(self) -> None:
        text = self.edit.text().strip()
        try:
            rec = self.patcher.patch_instruction(self.addr, text, self.size)
        except PatchError as e:
            QMessageBox.critical(self, "Patch failed", str(e))
            return
        self.result_record = rec
        self.accept()
