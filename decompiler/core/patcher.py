"""Live binary patching.

The user edits one instruction's assembly text; we re-assemble it
with Keystone and splice the resulting bytes back into both the
in-memory ElfImage (so every view -- disassembly, pseudo-C,
call graph -- can be refreshed immediately) and the binary file on
disk (so the patch is a *real* patch, not just a display trick).

Because x86-64 is variable length, a patch that assembles to fewer
bytes than the original instruction is padded with NOPs; a patch that
assembles to more bytes is rejected (splicing extra bytes would shift
every following instruction and is out of scope for this tool -- the
standard limitation of in-place binary patching).
"""
from __future__ import annotations

import dataclasses

import keystone

from .elf_loader import ElfImage


class PatchError(Exception):
    pass


@dataclasses.dataclass
class PatchRecord:
    addr: int
    old_bytes: bytes
    new_bytes: bytes
    asm_text: str


class Patcher:
    def __init__(self, image: ElfImage, file_path: str):
        self.image = image
        self.file_path = file_path
        self.ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64)
        self.history: list[PatchRecord] = []

    def assemble(self, addr: int, asm_text: str) -> bytes:
        try:
            encoding, _count = self.ks.asm(asm_text, addr)
        except keystone.KsError as e:
            raise PatchError(f"assembly failed: {e}")
        if not encoding:
            raise PatchError("assembler produced no bytes")
        return bytes(encoding)

    def patch_instruction(self, addr: int, asm_text: str, original_size: int) -> PatchRecord:
        new_bytes = self.assemble(addr, asm_text)
        if len(new_bytes) > original_size:
            raise PatchError(
                f"assembled instruction is {len(new_bytes)} bytes, "
                f"which does not fit in the original {original_size} bytes "
                f"(in-place patching cannot grow an instruction)"
            )
        if len(new_bytes) < original_size:
            new_bytes = new_bytes + b"\x90" * (original_size - len(new_bytes))

        sec = self.image.section_at(addr)
        if sec is None:
            raise PatchError(f"address {addr:#x} is not inside any loaded section")
        if not sec.has_file_data:
            # .bss and friends occupy no bytes in the file, so sh_offset does
            # not point at them -- writing there would corrupt an unrelated
            # part of the binary.
            raise PatchError(f"section {sec.name} has no file backing and cannot be patched")
        old_bytes = sec.read(addr, original_size)

        start = addr - sec.addr
        buf = bytearray(sec.data)
        buf[start:start + original_size] = new_bytes
        sec.data = bytes(buf)

        file_offset = sec.offset + start
        with open(self.file_path, "r+b") as f:
            f.seek(file_offset)
            f.write(new_bytes)

        rec = PatchRecord(addr=addr, old_bytes=old_bytes, new_bytes=new_bytes, asm_text=asm_text)
        self.history.append(rec)
        return rec
