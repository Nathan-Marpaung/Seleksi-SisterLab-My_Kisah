"""Basic-block control flow graph recovery for a single function.

Standard leader-based basic block partitioning:
  - the function entry is a leader,
  - any instruction that is the target of an intra-function jump is a
    leader,
  - the instruction immediately following a (conditional) jump or a
    ret is a leader.

Jumps whose target lies outside the function's own address range are
treated as tail calls (common with -O2/-O3 when the compiler turns a
trailing `call f; ret` into `jmp f`) and terminate the block as an
"exit" edge rather than a normal intra-function branch.
"""
from __future__ import annotations

import dataclasses

from .disassembler import Insn


@dataclasses.dataclass
class BasicBlock:
    addr: int
    insns: list[Insn] = dataclasses.field(default_factory=list)
    succs: list[int] = dataclasses.field(default_factory=list)
    preds: list[int] = dataclasses.field(default_factory=list)
    tail_call_target: int | None = None  # set if block ends in an out-of-function jmp

    @property
    def end_addr(self) -> int:
        if not self.insns:
            return self.addr
        last = self.insns[-1]
        return last.addr + last.size

    @property
    def last(self) -> Insn:
        return self.insns[-1]


@dataclasses.dataclass
class FunctionCFG:
    func_addr: int
    func_end: int
    blocks: dict[int, BasicBlock]
    entry: int

    def ordered_blocks(self) -> list[BasicBlock]:
        return [self.blocks[a] for a in sorted(self.blocks)]


def build_cfg(func_addr: int, insns: list[Insn]) -> FunctionCFG:
    if not insns:
        return FunctionCFG(func_addr, func_addr, {}, func_addr)

    func_end = insns[-1].addr + insns[-1].size
    by_addr = {ins.addr: i for i, ins in enumerate(insns)}

    leaders = {func_addr}
    for idx, ins in enumerate(insns):
        if ins.is_jump:
            target = ins.branch_target()
            if target is not None and func_addr <= target < func_end and target in by_addr:
                leaders.add(target)
            if idx + 1 < len(insns):
                leaders.add(insns[idx + 1].addr)
        elif ins.is_ret:
            if idx + 1 < len(insns):
                leaders.add(insns[idx + 1].addr)

    sorted_leaders = sorted(leaders)
    leader_set = set(sorted_leaders)

    blocks: dict[int, BasicBlock] = {}
    cur_addr = None
    cur_insns: list[Insn] = []

    def flush():
        nonlocal cur_addr, cur_insns
        if cur_addr is not None:
            blocks[cur_addr] = BasicBlock(addr=cur_addr, insns=cur_insns)
        cur_addr = None
        cur_insns = []

    for ins in insns:
        if ins.addr in leader_set:
            flush()
            cur_addr = ins.addr
        cur_insns.append(ins)
    flush()

    # wire up successor/predecessor edges
    addrs_sorted = sorted(blocks)
    for i, addr in enumerate(addrs_sorted):
        blk = blocks[addr]
        last = blk.last
        next_block_addr = addrs_sorted[i + 1] if i + 1 < len(addrs_sorted) else None

        if last.is_ret:
            continue

        if last.is_jump:
            target = last.branch_target()
            in_range = target is not None and func_addr <= target < func_end
            if target is not None and in_range and target in blocks:
                blk.succs.append(target)
            elif target is not None and not in_range:
                blk.tail_call_target = target
            if last.is_cond_jump and next_block_addr is not None:
                blk.succs.append(next_block_addr)
            continue

        # fallthrough (includes calls, which don't terminate a block's
        # control flow in this CFG - they always return to the next insn)
        if next_block_addr is not None:
            blk.succs.append(next_block_addr)

    for addr, blk in blocks.items():
        for s in blk.succs:
            if s in blocks:
                blocks[s].preds.append(addr)

    return FunctionCFG(func_addr=func_addr, func_end=func_end, blocks=blocks, entry=func_addr)
