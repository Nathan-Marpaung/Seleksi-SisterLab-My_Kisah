"""Disassembly table: address / opcode bytes / mnemonic / operands.

Double-clicking a `call` row jumps to the callee's own reconstruction;
right-clicking any row offers live binary patching (bonus feature).
"""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont, QColor
from PySide6.QtWidgets import QTableWidget, QTableWidgetItem, QMenu, QAbstractItemView

from ..core.disassembler import Insn


class DisasmView(QTableWidget):
    call_activated = Signal(int)
    patch_requested = Signal(int, int, str)  # addr, size, current text

    COLS = ["Address", "Bytes", "Mnemonic", "Operands"]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setColumnCount(len(self.COLS))
        self.setHorizontalHeaderLabels(self.COLS)
        self.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.verticalHeader().setVisible(False)
        self.setFont(QFont("Consolas", 9))
        self.setStyleSheet("QTableWidget { background-color: #1e1e1e; color: #d4d4d4; gridline-color: #333; }")
        self.setContextMenuPolicy(Qt.CustomContextMenu)
        self.customContextMenuRequested.connect(self._context_menu)
        self.cellDoubleClicked.connect(self._on_double_click)
        self._rows: list[Insn] = []
        self._addr_to_row: dict[int, int] = {}

    def set_instructions(self, insns: list[Insn], call_labels: dict[int, str] | None = None) -> None:
        call_labels = call_labels or {}
        self._rows = insns
        self._addr_to_row = {}
        self.setRowCount(len(insns))
        for row, ins in enumerate(insns):
            self._addr_to_row[ins.addr] = row
            self.setItem(row, 0, QTableWidgetItem(f"{ins.addr:#010x}"))
            self.setItem(row, 1, QTableWidgetItem(ins.opcode_hex))
            self.setItem(row, 2, QTableWidgetItem(ins.mnemonic))
            op_str = ins.op_str
            if ins.addr in call_labels:
                op_str += f"   ; {call_labels[ins.addr]}"
            item = QTableWidgetItem(op_str)
            if ins.is_call or ins.is_jump:
                item.setForeground(QColor("#4fc1ff"))
            self.setItem(row, 3, item)
        self.resizeColumnsToContents()

    def select_addr(self, addr: int) -> None:
        row = self._addr_to_row.get(addr)
        if row is not None:
            self.selectRow(row)
            self.scrollToItem(self.item(row, 0))

    def _on_double_click(self, row: int, col: int) -> None:
        ins = self._rows[row]
        target = ins.branch_target()
        if target is not None and (ins.is_call or ins.is_jump):
            self.call_activated.emit(target)

    def _context_menu(self, pos) -> None:
        row = self.currentRow()
        if row < 0 or row >= len(self._rows):
            return
        ins = self._rows[row]
        menu = QMenu(self)
        patch_action = menu.addAction(f"Patch instruction at {ins.addr:#x}...")
        action = menu.exec(self.mapToGlobal(pos))
        if action == patch_action:
            self.patch_requested.emit(ins.addr, ins.size, ins.text)
