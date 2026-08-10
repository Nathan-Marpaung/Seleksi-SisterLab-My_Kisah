"""Capstone-based x86-64 disassembly.

Capstone only decodes instructions (mnemonic/operands/opcode bytes);
all control-flow reconstruction and pseudo-C decompilation happens on
top of this in cfg.py / decompiler.py, hand-written for this project.
"""
from __future__ import annotations

import dataclasses

import capstone
from capstone.x86 import (
    X86_OP_REG, X86_OP_IMM, X86_OP_MEM,
    X86_GRP_JUMP, X86_GRP_CALL, X86_GRP_RET, X86_GRP_IRET,
)

from .elf_loader import ElfImage, FunctionInfo


@dataclasses.dataclass
class Insn:
    addr: int
    size: int
    raw: bytes
    mnemonic: str
    op_str: str
    cs: "capstone.CsInsn"

    @property
    def opcode_hex(self) -> str:
        return " ".join(f"{b:02x}" for b in self.raw)

    @property
    def text(self) -> str:
        return f"{self.mnemonic} {self.op_str}".strip()

    @property
    def is_jump(self) -> bool:
        return X86_GRP_JUMP in self.cs.groups

    @property
    def is_call(self) -> bool:
        return X86_GRP_CALL in self.cs.groups

    @property
    def is_ret(self) -> bool:
        return X86_GRP_RET in self.cs.groups or X86_GRP_IRET in self.cs.groups

    @property
    def bare_mnemonic(self) -> str:
        """Mnemonic with CPU-hint prefixes (e.g. CET 'notrack') stripped."""
        return self.mnemonic.rsplit(" ", 1)[-1]

    @property
    def is_cond_jump(self) -> bool:
        return self.is_jump and self.bare_mnemonic != "jmp"

    @property
    def is_unconditional_jump(self) -> bool:
        return self.bare_mnemonic == "jmp"

    def branch_target(self) -> int | None:
        if not self.is_jump and not self.is_call:
            return None
        for op in self.cs.operands:
            if op.type == X86_OP_IMM:
                return op.imm
        return None

    def next_addr(self) -> int:
        return self.addr + self.size


class Disassembler:
    def __init__(self, image: ElfImage):
        self.image = image
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        md.syntax = capstone.CS_OPT_SYNTAX_INTEL
        self.md = md

    def disasm_range(self, addr: int, data: bytes) -> list[Insn]:
        out = []
        for ci in self.md.disasm(data, addr):
            out.append(Insn(
                addr=ci.address, size=ci.size, raw=bytes(ci.bytes),
                mnemonic=ci.mnemonic, op_str=ci.op_str, cs=ci,
            ))
        return out

    def disasm_function(self, func: FunctionInfo) -> list[Insn]:
        size = func.size
        if size <= 0:
            size = self._guess_size(func.addr)
        data = self.image.read_bytes(func.addr, size)
        insns = self.disasm_range(func.addr, data)
        return insns

    def _guess_size(self, addr: int, cap: int = 8192) -> int:
        data = self.image.read_bytes(addr, cap)
        if not data:
            return 0
        end = addr
        for ci in self.md.disasm(data, addr):
            end = ci.address + ci.size
            if ci.mnemonic in ("ret", "retf", "hlt"):
                break
        return end - addr
