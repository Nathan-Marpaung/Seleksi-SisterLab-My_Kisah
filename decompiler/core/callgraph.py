"""Whole-binary call graph recovery.

Scans every recognized function's disassembly for `call` instructions
(and tail-call `jmp`s recovered by cfg.build_cfg) and resolves each
target to either another user function, a PLT-imported library
routine, or leaves it unresolved (indirect call through a register /
memory operand -- common for function pointers or vtable calls).
"""
from __future__ import annotations

import dataclasses

import networkx as nx

from .elf_loader import ElfImage, FunctionInfo
from .disassembler import Disassembler
from .cfg import build_cfg


@dataclasses.dataclass
class CallEdge:
    caller: int
    callee: int | None       # resolved function addr, or None if unresolved
    callee_name: str
    is_tail_call: bool
    is_indirect: bool
    call_site: int            # address of the call/jmp instruction


class CallGraph:
    def __init__(self, image: ElfImage):
        self.image = image
        self.graph = nx.DiGraph()
        self.edges: list[CallEdge] = []
        self._build()

    def _resolve(self, target: int) -> tuple[int | None, str]:
        f = self.image.function_at(target)
        if f is not None:
            return f.addr, f.display_name
        if target in self.image.plt_map:
            return None, self.image.plt_map[target]
        return None, f"sub_{target:x}"

    def _build(self) -> None:
        disasm = Disassembler(self.image)
        for func in self.image.functions:
            self.graph.add_node(func.addr, name=func.display_name, is_library=func.is_library)

        for func in self.image.functions:
            insns = disasm.disasm_function(func)
            cfg = build_cfg(func.addr, insns)
            for ins in insns:
                if not ins.is_call:
                    continue
                target = ins.branch_target()
                if target is None:
                    self.edges.append(CallEdge(func.addr, None, "<indirect>", False, True, ins.addr))
                    continue
                callee_addr, name = self._resolve(target)
                self.edges.append(CallEdge(func.addr, callee_addr, name, False, False, ins.addr))
                if callee_addr is not None:
                    self.graph.add_edge(func.addr, callee_addr, call_site=ins.addr, tail=False)
                else:
                    self.graph.add_node(target, name=name, is_library=True, external=True)
                    self.graph.add_edge(func.addr, target, call_site=ins.addr, tail=False)

            for blk in cfg.blocks.values():
                if blk.tail_call_target is None:
                    continue
                target = blk.tail_call_target
                callee_addr, name = self._resolve(target)
                self.edges.append(CallEdge(func.addr, callee_addr, name, True, False, blk.last.addr))
                dst = callee_addr if callee_addr is not None else target
                if callee_addr is None:
                    self.graph.add_node(dst, name=name, is_library=True, external=True)
                self.graph.add_edge(func.addr, dst, call_site=blk.last.addr, tail=True)

    def callers_of(self, func_addr: int) -> list[int]:
        return list(self.graph.predecessors(func_addr)) if func_addr in self.graph else []

    def callees_of(self, func_addr: int) -> list[int]:
        return list(self.graph.successors(func_addr)) if func_addr in self.graph else []
