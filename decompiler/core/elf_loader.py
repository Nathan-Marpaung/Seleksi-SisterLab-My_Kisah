"""ELF binary loading and static analysis front-end.

Parses an x86-64 ELF (PIE or non-PIE) using pyelftools, extracting:
  - section map (name -> vaddr/size/raw bytes) for reading arbitrary
    byte ranges at a given virtual address,
  - the function symbol table (name, address, size),
  - PLT stub -> imported symbol name mapping (used to recognize calls
    into libc/libstdc++ such as operator<<, malloc, etc.),
  - C++ name demangling.

Addresses used throughout the decompiler are *link-time virtual
addresses* as stored in the ELF (the values readelf/objdump show).
For PIE binaries these are relative to the module's load base; we
never need the real runtime base for static analysis.
"""
from __future__ import annotations

import bisect
import dataclasses
import functools
import shutil
import subprocess
from typing import Optional

from elftools.elf.elffile import ELFFile
from elftools.elf.constants import SH_FLAGS
from elftools.elf.relocation import RelocationSection


@dataclasses.dataclass
class Section:
    name: str
    addr: int
    size: int
    offset: int
    data: bytes
    executable: bool
    writable: bool
    alloc: bool
    has_file_data: bool = True   # False for SHT_NOBITS (.bss): sh_offset is meaningless

    def contains(self, addr: int) -> bool:
        return self.alloc and self.addr <= addr < self.addr + self.size

    def read(self, addr: int, size: int) -> bytes:
        start = addr - self.addr
        return self.data[start:start + size]


@dataclasses.dataclass
class FunctionInfo:
    name: str            # mangled (raw symbol) name
    display_name: str    # demangled, human readable
    addr: int
    size: int
    section: str
    is_library: bool = False   # not user code (crt startup, etc.)
    is_plt_stub: bool = False  # synthetic PLT thunk, no real body


@dataclasses.dataclass
class ElfImage:
    path: str
    entry: int
    is_pie: bool
    is_64bit: bool
    little_endian: bool
    sections: list[Section]
    functions: list[FunctionInfo]          # sorted by addr, real defined functions
    plt_map: dict[int, str]                # plt stub addr -> imported symbol display name

    def section_at(self, addr: int) -> Optional[Section]:
        for s in self.sections:
            if s.contains(addr):
                return s
        return None

    def read_bytes(self, addr: int, size: int) -> bytes:
        sec = self.section_at(addr)
        if sec is None:
            return b""
        return sec.read(addr, size)

    def function_by_name(self, name: str) -> Optional[FunctionInfo]:
        for f in self.functions:
            if f.name == name or f.display_name == name:
                return f
        return None

    def function_at(self, addr: int) -> Optional[FunctionInfo]:
        for f in self.functions:
            if f.addr <= addr < f.addr + max(f.size, 1):
                return f
        return None

    def read_cstring(self, addr: int, max_len: int = 200) -> Optional[str]:
        """Best-effort read of a NUL terminated printable ASCII string
        at `addr`, used to recover string-literal arguments (e.g. the
        text passed to operator<<). Returns None if it doesn't look
        like a string."""
        sec = self.section_at(addr)
        if sec is None or sec.executable:
            return None
        raw = sec.read(addr, max_len)
        nul = raw.find(b"\x00")
        if nul == -1:
            return None
        if nul == 0:
            return None
        chunk = raw[:nul]
        try:
            text = chunk.decode("utf-8")
        except UnicodeDecodeError:
            return None
        if not all(32 <= ord(c) < 127 or c in "\t\n\r" for c in text):
            return None
        return text


@functools.lru_cache(maxsize=1)
def _has_cxxfilt() -> bool:
    return shutil.which("c++filt") is not None


def demangle(name: str) -> str:
    """Demangle an Itanium C++ mangled name. Falls back to the raw
    name if c++filt is unavailable or the name isn't mangled."""
    if not name.startswith("_Z"):
        return name
    if _has_cxxfilt():
        try:
            out = subprocess.run(
                ["c++filt", "--no-params", name],
                capture_output=True, text=True, timeout=5,
            )
            if out.returncode == 0:
                res = out.stdout.strip()
                if res:
                    return res
        except Exception:
            pass
    return name


_LIBRARY_PREFIXES = (
    "__", "_start", "_init", "_fini", "_dl_", "deregister_tm_clones",
    "register_tm_clones", "frame_dummy", "call_weak_fn",
)


def _looks_like_library_symbol(name: str) -> bool:
    if any(name.startswith(p) for p in _LIBRARY_PREFIXES):
        return True
    if name in ("main",):
        return False
    return False


class ElfLoader:
    def load(self, path: str) -> ElfImage:
        with open(path, "rb") as f:
            data = f.read()
        return self.load_bytes(path, data)

    def load_bytes(self, path: str, data: bytes) -> ElfImage:
        import io
        stream = io.BytesIO(data)
        ef = ELFFile(stream)

        is_64bit = ef.elfclass == 64
        little_endian = ef.little_endian
        is_pie = ef.header["e_type"] == "ET_DYN"
        entry = ef.header["e_entry"]

        sections: list[Section] = []
        for sec in ef.iter_sections():
            flags = sec["sh_flags"]
            alloc = bool(flags & SH_FLAGS.SHF_ALLOC)
            has_file_data = sec["sh_type"] != "SHT_NOBITS"
            raw = sec.data() if has_file_data else b"\x00" * sec["sh_size"]
            sections.append(Section(
                name=sec.name,
                addr=sec["sh_addr"],
                size=sec["sh_size"],
                offset=sec["sh_offset"],
                data=raw,
                executable=bool(flags & SH_FLAGS.SHF_EXECINSTR),
                writable=bool(flags & SH_FLAGS.SHF_WRITE),
                alloc=alloc,
                has_file_data=has_file_data,
            ))

        functions: dict[int, FunctionInfo] = {}
        symtab = ef.get_section_by_name(".symtab") or ef.get_section_by_name(".dynsym")
        section_names = [s.name for s in ef.iter_sections()]
        if symtab is not None:
            for sym in symtab.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC":
                    continue
                if sym["st_shndx"] in ("SHN_UNDEF",):
                    continue
                addr = sym["st_value"]
                size = sym["st_size"]
                name = sym.name or f"sub_{addr:x}"
                if not name:
                    continue
                shndx = sym["st_shndx"]
                secname = section_names[shndx] if isinstance(shndx, int) and shndx < len(section_names) else ""
                disp = demangle(name)
                is_lib = _looks_like_library_symbol(name)
                # prefer symbols that already have a nonzero size when duplicates collide
                if addr in functions and functions[addr].size >= size:
                    continue
                functions[addr] = FunctionInfo(
                    name=name, display_name=disp, addr=addr, size=size,
                    section=secname, is_library=is_lib,
                )

        # PLT stubs: map stub address -> imported symbol name via relocations.
        plt_map: dict[int, str] = {}
        self._collect_plt(ef, plt_map)

        func_list = sorted(functions.values(), key=lambda f: f.addr)
        return ElfImage(
            path=path, entry=entry, is_pie=is_pie, is_64bit=is_64bit,
            little_endian=little_endian, sections=sections,
            functions=func_list, plt_map=plt_map,
        )

    def _collect_plt(self, ef: ELFFile, plt_map: dict[int, str]) -> None:
        # Build addr -> name from .rela.plt (or .rela.dyn IRELATIVE/JUMP_SLOT)
        dynsym = ef.get_section_by_name(".dynsym")
        rela_plt = ef.get_section_by_name(".rela.plt")
        plt_sec = ef.get_section_by_name(".plt.sec") or ef.get_section_by_name(".plt")
        if plt_sec is None:
            return
        plt_base = plt_sec["sh_addr"]
        # typical PLT stub size is 16 bytes on x86-64
        stub_size = 16
        entries: list[str] = []
        if rela_plt is not None and isinstance(rela_plt, RelocationSection) and dynsym is not None:
            syms = list(dynsym.iter_symbols())
            for i, rel in enumerate(rela_plt.iter_relocations()):
                sym_idx = rel["r_info_sym"]
                name = syms[sym_idx].name if sym_idx < len(syms) else f"reloc_{i}"
                entries.append(demangle(name) if name else f"plt_{i}")
        # first stub in .plt (non .plt.sec) is usually the PLT0 resolver stub
        offset = 0
        if plt_sec.name == ".plt":
            offset = stub_size  # skip PLT0
        for i, name in enumerate(entries):
            addr = plt_base + offset + i * stub_size
            plt_map[addr] = name + "@plt"
