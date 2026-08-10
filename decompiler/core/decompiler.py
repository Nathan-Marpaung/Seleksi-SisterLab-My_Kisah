"""Heuristic pseudo-C++ decompiler.

Pipeline per function:
  1. disassemble (disassembler.py) and build a basic-block CFG (cfg.py)
  2. strip the stack-protector (canary) branch and prologue/epilogue
     boilerplate so they don't pollute the recovered source
  3. compute dominators / post-dominators and natural-loop headers
     with networkx
  4. recursively "structure" the CFG into if/else and while statements
     (falling back to a labelled goto for the rare edge that doesn't
     fit a structured shape, so we never crash or mis-render -- this
     matches the assignment's "doesn't need to be identical, just a
     reasonable control-flow/operation reconstruction" bar)
  5. translate each visible instruction to a pseudo-C statement with
     light intra-block copy-propagation so -O1 register shuffling
     doesn't show up as noise

Each emitted line remembers the instruction address it came from, so
the GUI can map source lines <-> addresses <-> disassembly rows, and
jump to a callee's reconstruction when a call expression is clicked.
"""
from __future__ import annotations

import dataclasses
import re

import networkx as nx
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

from .elf_loader import ElfImage, FunctionInfo
from .disassembler import Disassembler, Insn
from .cfg import build_cfg, FunctionCFG, BasicBlock
from . import regs as R


@dataclasses.dataclass
class SwitchInfo:
    idx_family: str
    table_addr: int
    cases: list[tuple[int, int]]     # (case value, target addr)
    default_addr: int | None


@dataclasses.dataclass
class DecompiledLine:
    text: str
    indent: int
    addr: int | None = None
    call_target: int | None = None   # resolved user-function addr referenced on this line, if any


@dataclasses.dataclass
class DecompiledFunction:
    func: FunctionInfo
    lines: list[DecompiledLine]
    addr_to_line: dict[int, int]

    def render(self) -> str:
        out = []
        for ln in self.lines:
            out.append(("    " * ln.indent) + ln.text)
        return "\n".join(out)


COND_MAP = {
    "je": ("==", False), "jz": ("==", False),
    "jne": ("!=", False), "jnz": ("!=", False),
    "jl": ("<", False), "jnge": ("<", False),
    "jle": ("<=", False), "jng": ("<=", False),
    "jg": (">", False), "jnle": (">", False),
    "jge": (">=", False), "jnl": (">=", False),
    "jb": ("<", True), "jnae": ("<", True), "jc": ("<", True),
    "jbe": ("<=", True), "jna": ("<=", True),
    "ja": (">", True), "jnbe": (">", True),
    "jae": (">=", True), "jnb": (">=", True), "jnc": (">=", True),
    "js": ("<", None),   # sign set -> value < 0
    "jns": (">=", None),  # sign clear -> value >= 0
}

# SSE scalar ops address float/double memory; without this a `movsd` load
# renders as *(long*) and the value reads as an integer.
_FP_CTYPE = {m: ("double" if m.endswith("sd") else "float")
             for m in ("movsd", "movss", "addsd", "subsd", "mulsd", "divsd",
                       "addss", "subss", "mulss", "divss")}

_ARITH_OPS = {
    "add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^",
    "shl": "<<", "sal": "<<", "shr": ">>", "sar": ">>",
    "imul": "*", "mul": "*",
}


def _is_zero_idiom(ins: Insn) -> bool:
    """`xor r, r` / `sub r, r` / `pxor x, x` -- zeroing, not a real read."""
    ops = ins.cs.operands
    return (ins.mnemonic in ("xor", "sub", "pxor", "xorps", "xorpd")
            and len(ops) == 2
            and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG
            and ops[0].reg == ops[1].reg)


class _FuncCtx:
    def __init__(self, image: ElfImage, disasm: Disassembler, func: FunctionInfo, cfg: FunctionCFG):
        self.image = image
        self.disasm = disasm
        self.func = func
        self.cfg = cfg
        self.stack_vars: dict[tuple[str, int], str] = {}
        self.tmp_counter = 0
        self.arity_cache: dict[int, int] = {}
        self.reg_var_names: dict[str, str] = {}
        self.switch_info: dict[int, SwitchInfo] = {}
        # Every local the function needs, in first-seen order. All of
        # these are emitted as a declaration block at the top of the
        # function rather than at their first assignment: a register or
        # stack slot first written inside an `if` arm or a loop body is
        # very often still live *after* that block, so declaring it in
        # place would produce out-of-scope references in the output.
        self.decl_types: dict[str, str] = {}

    def declare(self, name: str, ctype: str) -> None:
        if name not in self.decl_types:
            self.decl_types[name] = ctype

    def reg_var_name(self, family: str, size_bits: int = 64) -> str:
        if family not in self.reg_var_names:
            self.reg_var_names[family] = f"r_{family}"
        name = self.reg_var_names[family]
        ctype = "double" if family.startswith("xmm") else R.c_type_for_size(size_bits)
        self.declare(name, ctype)
        return name

    def stack_name(self, base_family: str, disp: int, size_bits: int) -> str:
        key = (base_family, disp)
        if key in self.stack_vars:
            return self.stack_vars[key]
        if disp < 0:
            name = f"var_{-disp:x}"
        elif disp >= 0x10:
            name = f"arg_{disp:x}"
        else:
            name = f"loc_{disp:x}"
        self.stack_vars[key] = name
        self.declare(name, R.c_type_for_size(size_bits))
        return name

    def new_tmp(self) -> str:
        self.tmp_counter += 1
        return f"t{self.tmp_counter}"

    def infer_arity(self, target_addr: int) -> int:
        if target_addr in self.arity_cache:
            return self.arity_cache[target_addr]
        f = self.image.function_at(target_addr)
        if f is None or f.addr != target_addr:
            self.arity_cache[target_addr] = -1
            return -1
        try:
            insns = self.disasm.disasm_function(f)
        except Exception:
            self.arity_cache[target_addr] = -1
            return -1
        written: set[str] = set()
        used: set[str] = set()
        for ins in insns:
            # regs_access() reports *implicit* operands too, which matters:
            # cqo/idiv/mul write rdx without naming it, and treating that
            # later `mov rsi, rdx` as a read-before-write would invent a
            # phantom third argument.
            try:
                regs_read, regs_written = ins.cs.regs_access()
            except Exception:
                regs_read, regs_written = (), ()
            if _is_zero_idiom(ins):
                # `xor edx, edx` is reported as reading edx, but the idiom
                # only zeroes it -- counting that as a read would invent an
                # extra incoming argument.
                regs_read = ()
            for r in regs_read:
                fam = R.reg_family(ins.cs.reg_name(r))
                if fam in R.ARG_FAMILIES and fam not in written:
                    used.add(fam)
            for r in regs_written:
                written.add(R.reg_family(ins.cs.reg_name(r)))
            if ins.is_call:
                # A call clobbers every caller-saved register, so any later
                # read is reading the call's aftermath, not an incoming
                # argument. Modelling that explicitly is what lets the scan
                # safely continue past the first call/ret -- stopping there
                # instead would miss the arguments of any function whose
                # first block is an early-exit test (very common at -O2/-O3).
                written |= R.CALLER_SAVED
        n = 0
        for fam in R.ARG_FAMILIES:
            if fam in used:
                n += 1
            else:
                break
        self.arity_cache[target_addr] = n
        return n


class _BlockTranslator:
    """Translates one basic block's instructions into pseudo-C
    statement lines, applying local (single-block) copy propagation
    through a register -> current symbolic expression map."""

    def __init__(self, ctx: _FuncCtx, hidden: set[int], initial_state: dict[str, str] | None = None,
                 force_families: set[str] | None = None, initial_cmp=None):
        self.ctx = ctx
        self.hidden = hidden
        self.reg_state: dict[str, str] = dict(initial_state) if initial_state else {}
        self.pending_cmp: tuple[str, str, bool] | None = initial_cmp
        self.lines: list[DecompiledLine] = []
        # Register families that must be materialized into a real local
        # variable instead of being folded into an expression -- see
        # _Emitter._compute_force_families.
        self.force_families: set[str] = force_families or set()
        self._cur_insn: Insn | None = None

    def _read_reg(self, name: str) -> str:
        fam = R.reg_family(name)
        if fam in self.reg_state:
            return self.reg_state[fam]
        if fam in self.force_families:
            # A materialized family always lives in its variable, so a read
            # with no tracked expression (a block entered only by goto, whose
            # incoming state we did not carry) still refers to that variable
            # rather than leaking the raw register name.
            return self.ctx.reg_var_name(fam, R.reg_size(name))
        return fam

    def _write_reg(self, name: str, expr: str) -> None:
        fam = R.reg_family(name)
        if fam in self.force_families and self._cur_insn is not None:
            varname = self.ctx.reg_var_name(fam, R.reg_size(name))
            self.reg_state[fam] = varname
            if expr == varname:
                return   # `x = x;` (e.g. movzx eax, al after setcc) -- no-op
            self._emit(self._cur_insn, f"{varname} = {expr};")
        else:
            self.reg_state[fam] = expr

    def _set_flags_from(self, reg_name: str) -> None:
        """Arithmetic/logic instructions leave their result in the flags,
        so a following jcc/setcc tests *that result*, not whatever `cmp`
        came before it. Recording the (post-write) destination expression
        as the pending comparison is what turns `and edi,1; jne` into
        `(a1 & 1) != 0` instead of silently reusing a stale `cmp`."""
        self.pending_cmp = (self._read_reg(reg_name), "0", False)

    def _set_flags_expr(self, expr: str) -> None:
        self.pending_cmp = (expr, "0", False)

    def _fmt_imm(self, val: int) -> str:
        if -10 <= val <= 10:
            return str(val)
        if val < 0:
            return f"-0x{-val:x}"
        return f"0x{val:x}"

    def _mem_target(self, insn: Insn, op) -> tuple[int | None, str, str]:
        """Returns (resolved_absolute_addr_or_None, base_family_or_'', kind)
        where kind is 'stack' | 'rip' | 'index' | 'plain'."""
        m = op.mem
        base_name = insn.cs.reg_name(m.base) if m.base != 0 else None
        base_fam = R.reg_family(base_name) if base_name else ""
        if m.base == X86_REG_RIP:
            target = insn.addr + insn.size + m.disp
            return target, base_fam, "rip"
        if base_fam in ("rbp", "rsp") and m.index == 0:
            return None, base_fam, "stack"
        if m.index != 0:
            return None, base_fam, "index"
        return None, base_fam, "plain"

    def _format_mem(self, insn: Insn, op, force_ctype: str | None = None) -> str:
        m = op.mem
        size_bits = op.size * 8
        target, base_fam, kind = self._mem_target(insn, op)
        if kind == "stack":
            return self.ctx.stack_name(base_fam, m.disp, size_bits)
        if kind == "rip":
            s = self.ctx.image.read_cstring(target)
            if s is not None:
                escaped = s.replace("\\", "\\\\").replace('"', '\\"')
                return f"\"{escaped}\""
            fn = self.ctx.image.function_at(target)
            if fn is not None:
                return f"&{fn.display_name}"
            ctype = force_ctype or R.c_type_for_size(size_bits)
            return f"*({ctype}*)0x{target:x} /* data_{target:x} */"
        ctype = force_ctype or R.c_type_for_size(size_bits)
        if kind == "index" and m.disp == 0 and m.scale in (1, 2, 4, 8):
            idx_expr = self._read_reg(R.reg_family(insn.cs.reg_name(m.index)))
            return f"{self._read_reg(base_fam) if base_fam else '0'}[{idx_expr}]"
        return f"*({ctype}*)({self._addr_expr(insn, m, base_fam, kind)})"

    def _addr_expr(self, insn: Insn, m, base_fam: str, kind: str) -> str:
        """Render `base + index*scale +/- disp` as a readable C expression,
        omitting the parts that are identity (scale 1, zero displacement) and
        folding a negative displacement into a subtraction."""
        parts: list[str] = []
        if base_fam:
            parts.append(self._read_reg(base_fam))
        if kind == "index" and m.index != 0:
            idx_expr = self._read_reg(R.reg_family(insn.cs.reg_name(m.index)))
            parts.append(idx_expr if m.scale == 1 else f"{idx_expr}*{m.scale}")
        expr = parts[0] if parts else "0"
        for p in parts[1:]:
            expr += f" + {p}"
        if m.disp:
            sym = "+" if m.disp > 0 else "-"
            expr += f" {sym} {self._fmt_imm(abs(m.disp))}"
        return expr

    def _format_operand(self, insn: Insn, op, force_ctype: str | None = None) -> str:
        if op.type == X86_OP_REG:
            return self._read_reg(insn.cs.reg_name(op.reg))
        if op.type == X86_OP_IMM:
            return self._fmt_imm(op.imm)
        if op.type == X86_OP_MEM:
            return self._format_mem(insn, op, force_ctype)
        return "?"

    def _emit(self, insn: Insn, text: str, call_target: int | None = None) -> None:
        self.lines.append(DecompiledLine(text=text, indent=0, addr=insn.addr, call_target=call_target))

    def _assign_mem(self, insn: Insn, dst_op, src_expr: str) -> None:
        m = dst_op.mem
        target, base_fam, kind = self._mem_target(insn, dst_op)
        if kind == "stack":
            size_bits = dst_op.size * 8
            name = self.ctx.stack_name(base_fam, m.disp, size_bits)
            self._emit(insn, f"{name} = {src_expr};")
            return
        dst_txt = self._format_mem(insn, dst_op)
        self._emit(insn, f"{dst_txt} = {src_expr};")

    def _cond_expr(self, mnemonic: str) -> str:
        if self.pending_cmp is None:
            return f"/* {mnemonic} */ 1"
        lhs, rhs, _ = self.pending_cmp
        suffix = mnemonic
        op, _unsigned = COND_MAP.get(suffix, ("!=", False))
        if suffix in ("js", "jns"):
            return f"{lhs} {op} 0"
        return f"{lhs} {op} {rhs}"

    def translate_body(self, blk: BasicBlock, skip_last: bool) -> None:
        insns = blk.insns[:-1] if skip_last and len(blk.insns) > 0 else blk.insns
        for insn in insns:
            if insn.addr in self.hidden:
                continue
            self._cur_insn = insn
            self._translate_one(insn)

    def _translate_one(self, insn: Insn) -> None:
        mnem = insn.mnemonic
        ops = insn.cs.operands

        if mnem == "endbr64" or mnem == "nop":
            return

        if mnem in ("push",):
            return
        if mnem in ("pop",):
            return

        # Stack-frame bookkeeping (`sub rsp, N`, `mov rbp, rsp`, ...) is not
        # program data; stack slots are already recovered as named locals.
        if ops and ops[0].type == X86_OP_REG and \
                R.reg_family(insn.cs.reg_name(ops[0].reg)) in ("rsp", "rbp"):
            return

        if mnem == "lea":
            dst, src = ops[0], ops[1]
            addr_expr = self._lea_expr(insn, src)
            self._write_reg(insn.cs.reg_name(dst.reg), addr_expr)
            return

        if mnem == "mov" or mnem == "movabs":
            dst, src = ops[0], ops[1]
            src_expr = self._format_operand(insn, src)
            if dst.type == X86_OP_REG:
                if src.type == X86_OP_MEM and self._mem_target(insn, src)[2] == "rip" and \
                        self.ctx.image.read_cstring(self._mem_target(insn, src)[0] or -1) is None and \
                        self.ctx.image.function_at(self._mem_target(insn, src)[0] or -1) is None:
                    pass
                self._write_reg(insn.cs.reg_name(dst.reg), src_expr)
            else:
                self._assign_mem(insn, dst, src_expr)
            return

        if mnem in ("movzx", "movsx", "movsxd"):
            dst, src = ops[0], ops[1]
            src_expr = self._format_operand(insn, src)
            self._write_reg(insn.cs.reg_name(dst.reg), src_expr)
            return

        if mnem in ("movss", "movsd", "movq", "movd", "movapd", "movaps"):
            dst, src = ops[0], ops[1]
            src_expr = self._format_operand(insn, src, _FP_CTYPE.get(mnem))
            if dst.type == X86_OP_REG:
                self._write_reg(insn.cs.reg_name(dst.reg), src_expr)
            else:
                self._assign_mem(insn, dst, src_expr)
            return

        if mnem.startswith("cmov"):
            dst, src = ops[0], ops[1]
            cond_key = "j" + mnem[4:]
            cond = self._cond_expr(cond_key)
            dst_expr = self._read_reg(insn.cs.reg_name(dst.reg))
            src_expr = self._format_operand(insn, src)
            self._write_reg(insn.cs.reg_name(dst.reg), f"({cond} ? {src_expr} : {dst_expr})")
            return

        if mnem in ("movdqa", "movdqu", "movups", "movupd"):
            dst, src = ops[0], ops[1]
            src_expr = self._format_operand(insn, src)
            if dst.type == X86_OP_REG:
                self._write_reg(insn.cs.reg_name(dst.reg), src_expr)
            else:
                self._assign_mem(insn, dst, src_expr)
            return

        if mnem in ("pxor",) and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
            self._write_reg(insn.cs.reg_name(ops[0].reg), "0")
            return

        if mnem in ("paddd", "paddq", "paddw", "paddb", "psubd", "psubq"):
            dst, src = ops[0], ops[1]
            sym = "+" if mnem.startswith("padd") else "-"
            dst_expr = self._read_reg(insn.cs.reg_name(dst.reg))
            src_expr = self._format_operand(insn, src)
            self._write_reg(insn.cs.reg_name(dst.reg), f"simd_{sym}({dst_expr}, {src_expr})")
            return

        if mnem in ("addsd", "subsd", "mulsd", "divsd", "addss", "subss", "mulss", "divss"):
            dst, src = ops[0], ops[1]
            op_sym = {"add": "+", "sub": "-", "mul": "*", "div": "/"}[mnem[:3]]
            dst_expr = self._read_reg(insn.cs.reg_name(dst.reg))
            src_expr = self._format_operand(insn, src, _FP_CTYPE.get(mnem))
            self._write_reg(insn.cs.reg_name(dst.reg), f"({dst_expr} {op_sym} {src_expr})")
            return

        if mnem in ("cvtsi2sd", "cvtsi2ss"):
            dst, src = ops[0], ops[1]
            src_expr = self._format_operand(insn, src)
            self._write_reg(insn.cs.reg_name(dst.reg), f"(double)({src_expr})")
            return

        if mnem in ("cvttsd2si", "cvttss2si", "cvtsd2si"):
            dst, src = ops[0], ops[1]
            src_expr = self._format_operand(insn, src)
            self._write_reg(insn.cs.reg_name(dst.reg), f"(long)({src_expr})")
            return

        if mnem == "xor" and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
            self._write_reg(insn.cs.reg_name(ops[0].reg), "0")
            self._set_flags_expr("0")
            return

        if mnem in _ARITH_OPS and len(ops) == 2:
            dst, src = ops[0], ops[1]
            sym = _ARITH_OPS[mnem]
            src_expr = self._format_operand(insn, src)
            if dst.type == X86_OP_REG:
                dst_expr = self._read_reg(insn.cs.reg_name(dst.reg))
                new_expr = f"({dst_expr} {sym} {src_expr})"
                self._write_reg(insn.cs.reg_name(dst.reg), new_expr)
                self._set_flags_from(insn.cs.reg_name(dst.reg))
            else:
                dst_expr = self._format_mem(insn, dst)
                combined = f"({dst_expr} {sym} {src_expr})"
                self._assign_mem(insn, dst, combined)
                self._set_flags_expr(combined)
            return

        if mnem == "imul" and len(ops) == 3:
            dst, a, b = ops
            a_expr = self._format_operand(insn, a)
            b_expr = self._format_operand(insn, b)
            self._write_reg(insn.cs.reg_name(dst.reg), f"({a_expr} * {b_expr})")
            self._set_flags_from(insn.cs.reg_name(dst.reg))
            return

        if mnem in ("inc", "dec") and len(ops) == 1:
            dst = ops[0]
            sym = "+" if mnem == "inc" else "-"
            if dst.type == X86_OP_REG:
                dst_expr = self._read_reg(insn.cs.reg_name(dst.reg))
                self._write_reg(insn.cs.reg_name(dst.reg), f"({dst_expr} {sym} 1)")
                self._set_flags_from(insn.cs.reg_name(dst.reg))
            else:
                dst_expr = self._format_mem(insn, dst)
                combined = f"({dst_expr} {sym} 1)"
                self._assign_mem(insn, dst, combined)
                self._set_flags_expr(combined)
            return

        if mnem in ("neg", "not") and len(ops) == 1:
            dst = ops[0]
            sym = "-" if mnem == "neg" else "~"
            if dst.type == X86_OP_REG:
                self._write_reg(insn.cs.reg_name(dst.reg), f"({sym}{self._read_reg(insn.cs.reg_name(dst.reg))})")
                if mnem == "neg":   # `not` leaves the flags untouched
                    self._set_flags_from(insn.cs.reg_name(dst.reg))
            return

        if mnem in ("cmp", "test"):
            a = self._format_operand(insn, ops[0])
            b = self._format_operand(insn, ops[1])
            if mnem == "test" and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
                self.pending_cmp = (a, "0", False)
            elif mnem == "test":
                self.pending_cmp = (f"({a} & {b})", "0", False)
            else:
                self.pending_cmp = (a, b, False)
            return

        if mnem.startswith("set"):
            cond_key = "j" + mnem[3:]
            dst = ops[0]
            cond = self._cond_expr(cond_key)
            self._write_reg(insn.cs.reg_name(dst.reg), f"({cond} ? 1 : 0)")
            return

        if mnem in ("cdq", "cqo", "cwd", "cdqe"):
            return

        if mnem in ("idiv", "div") and len(ops) == 1:
            divisor = self._format_operand(insn, ops[0])
            dividend = self._read_reg("rax")
            # The remainder must be written FIRST: both results are
            # derived from the *pre-division* rax, but when rax is
            # materialized each write becomes a real statement, so writing the
            # quotient into rax first would make the remainder read the
            # already-overwritten value.
            self._write_reg("rdx", f"({dividend} % {divisor})")
            self._write_reg("rax", f"({dividend} / {divisor})")
            return

        if mnem == "call":
            self._translate_call(insn, ops)
            return

        if insn.is_jump or insn.is_ret:
            return

        # unrecognized instruction: keep it visible so nothing is silently dropped
        self._emit(insn, f"/* {mnem} {insn.op_str} (unhandled) */")

    def _lea_expr(self, insn: Insn, src) -> str:
        if src.type != X86_OP_MEM:
            return self._format_operand(insn, src)
        m = src.mem
        target, base_fam, kind = self._mem_target(insn, src)
        if kind == "stack":
            return f"&{self.ctx.stack_name(base_fam, m.disp, 64)}"
        if kind == "rip":
            s = self.ctx.image.read_cstring(target)
            if s is not None:
                escaped = s.replace("\\", "\\\\").replace('"', '\\"')
                return f"\"{escaped}\""
            fn = self.ctx.image.function_at(target)
            if fn is not None:
                return f"&{fn.display_name}"
            return f"&data_{target:x}"
        return f"({self._addr_expr(insn, m, base_fam, kind)})"

    def _translate_call(self, insn: Insn, ops) -> None:
        target = None
        callee_txt = None
        if ops and ops[0].type == X86_OP_IMM:
            target = ops[0].imm
        if target is not None:
            fn = self.ctx.image.function_at(target)
            if fn is not None:
                callee_txt = fn.display_name
                arity = self.ctx.infer_arity(fn.addr)
            elif target in self.ctx.image.plt_map:
                callee_txt = self.ctx.image.plt_map[target].replace("@plt", "")
                arity = -1
            else:
                callee_txt = f"sub_{target:x}"
                arity = -1
        else:
            reg_op = ops[0] if ops else None
            callee_txt = f"(*{self._format_operand(insn, reg_op)})" if reg_op is not None else "(*unknown)"
            arity = -1

        if arity < 0:
            arity = 2
        arg_exprs = []
        for fam in R.ARG_FAMILIES[:arity]:
            arg_exprs.append(self.reg_state.get(fam, fam))
        call_expr = f"{callee_txt}({', '.join(arg_exprs)})"

        tmp = self.ctx.new_tmp()
        resolved = target if (target is not None and self.ctx.image.function_at(target) is not None) else None
        # Emit the call statement *before* binding rax. `tmp` is already a
        # fresh single-assignment name, so it is bound directly rather than
        # through _write_reg -- routing it through _write_reg would, inside a
        # loop (materialized rax), emit `r_rax = tN;` on the line *above* the
        # `auto tN = ...` that defines it.
        self._emit(insn, f"auto {tmp} = {call_expr};", call_target=resolved)
        self.reg_state["rax"] = tmp


class Decompiler:
    def __init__(self, image: ElfImage):
        self.image = image
        self.disasm = Disassembler(image)

    # ---- public API -------------------------------------------------
    def decompile(self, func: FunctionInfo) -> DecompiledFunction:
        insns = self.disasm.disasm_function(func)
        cfg = build_cfg(func.addr, insns)
        self.strip_canary_edges(cfg)
        hidden = self._detect_hidden(cfg)

        probe_ctx = _FuncCtx(self.image, self.disasm, func, cfg)
        self._detect_switches(cfg, probe_ctx, hidden)
        arity = probe_ctx.infer_arity(func.addr)
        params_line_regs = R.ARG_FAMILIES[:max(arity, 0)]
        param_txt = ", ".join(f"long a{i+1}" for i in range(len(params_line_regs)))

        def run_pass(known_labels: set[int]) -> tuple["_Emitter", _FuncCtx]:
            # A fresh _FuncCtx per pass: the context accumulates declared
            # locals and temp-name counters, so reusing it across the two
            # passes would make the second pass think everything is already
            # declared and silently drop the declarations.
            ctx = _FuncCtx(self.image, self.disasm, func, cfg)
            self._detect_switches(cfg, ctx, hidden)
            em = _Emitter(ctx, hidden, known_labels=known_labels)
            em.out.append(DecompiledLine(text=f"{func.display_name}({param_txt}) {{", indent=0, addr=func.addr))
            for i, fam in enumerate(params_line_regs):
                em.reg_state[fam] = f"a{i+1}"
            em.run()
            em.out.append(DecompiledLine(text="}", indent=0, addr=None))
            return em, ctx

        probe, probe_pass_ctx = run_pass(known_labels=set())
        if probe.goto_targets:
            emitter, ctx = run_pass(known_labels=probe.goto_targets)
        else:
            emitter, ctx = probe, probe_pass_ctx

        self._eliminate_dead_stores(emitter.out, set(ctx.decl_types))
        self._drop_empty_else(emitter.out)

        # A path that structured into a plain fallthrough leaves the function
        # without a closing return; emit the one the ABI implies.
        body_end = emitter.out[-2].text.strip() if len(emitter.out) >= 2 else ""
        if body_end and not body_end.startswith(("return", "goto", "break")) and not body_end.endswith("{"):
            ret_var = ctx.reg_var_names.get(emitter.ret_family)
            emitter.out.insert(len(emitter.out) - 1,
                               DecompiledLine(text=f"return {ret_var};" if ret_var else "return;", indent=1))

        # Stack-passed arguments (7th onward under System V) are incoming
        # parameters, not locals -- declaring them alongside the locals would
        # read as uninitialised reads.
        stack_args = [n for n in ctx.decl_types if n.startswith("arg_")]
        if stack_args:
            stack_args.sort(key=lambda n: int(n[4:], 16))
            extra = ", ".join(f"{ctx.decl_types[n]} {n}" for n in stack_args)
            head = emitter.out[0]
            head.text = f"{func.display_name}({(param_txt + ', ' + extra) if param_txt else extra}) {{"
            for n in stack_args:
                del ctx.decl_types[n]

        # Declaration block at the top of the function (see _FuncCtx.decl_types)
        if ctx.decl_types:
            decls = [DecompiledLine(text=f"{ctype} {name};", indent=1, addr=None)
                     for name, ctype in ctx.decl_types.items()]
            decls.append(DecompiledLine(text="", indent=0, addr=None))
            emitter.out[1:1] = decls

        addr_to_line = {}
        for idx, ln in enumerate(emitter.out):
            if ln.addr is not None and ln.addr not in addr_to_line:
                addr_to_line[ln.addr] = idx
        return DecompiledFunction(func=func, lines=emitter.out, addr_to_line=addr_to_line)

    @staticmethod
    def _drop_empty_else(lines: list[DecompiledLine]) -> None:
        """Turn `} else { }` (an else arm whose whole body folded away) back
        into a plain `}`."""
        i = 0
        while i < len(lines) - 1:
            if lines[i].text.strip() == "} else {" and lines[i + 1].text.strip() == "}":
                lines[i].text = "}"
                del lines[i + 1]
                continue
            i += 1

    _ASSIGN_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*(.+);\s*$")

    def _eliminate_dead_stores(self, lines: list[DecompiledLine], locals_: set[str]) -> None:
        """Drop `x = <expr>;` when x is provably overwritten before being
        read again. Materializing multi-def registers (see
        _compute_force_families) turns things GCC uses as scratch -- the
        `xor eax, eax` before a call, a value recomputed on the next line --
        into visible statements, and those reads noticeably worse.

        Deliberately conservative: scanning stops at anything that changes
        control flow (a brace, label, goto, break, return, switch/case), so a
        store is only removed when the overwrite is unconditionally reached
        along a straight-line run. Side-effecting right-hand sides (anything
        containing a call) are never removed.
        """
        stop_prefixes = ("if", "while", "}", "{", "return", "goto", "break", "switch", "case", "default", "L_")

        def is_control(text: str) -> bool:
            t = text.strip()
            return (not t) or t.endswith("{") or t.endswith("}") or \
                any(t.startswith(p) for p in stop_prefixes)

        i = 0
        while i < len(lines):
            m = self._ASSIGN_RE.match(lines[i].text)
            if m is None or is_control(lines[i].text):
                i += 1
                continue
            name, rhs = m.group(1), m.group(2)
            if name not in locals_ or "(" in rhs:
                i += 1
                continue
            dead = False
            for j in range(i + 1, len(lines)):
                text = lines[j].text
                if is_control(text):
                    break
                m2 = self._ASSIGN_RE.match(text)
                reads_it = bool(re.search(rf"\b{re.escape(name)}\b", m2.group(2) if m2 else text))
                if reads_it:
                    break
                if m2 is not None and m2.group(1) == name:
                    dead = True
                    break
            if dead:
                lines.pop(i)
                continue
            i += 1

    # ---- switch / jump-table recovery ---------------------------------
    def _detect_switches(self, cfg: FunctionCFG, ctx: _FuncCtx, hidden: set[int]) -> None:
        """Recognizes the canonical GCC `jmp reg` jump-table dispatch:
            lea base, [rip+off]           ; base = table address
            movsxd idx2, [base+idx*4]     ; idx2 = table[idx] (signed 32-bit delta)
            add    idx2, base             ; idx2 = table + delta  (== case address)
            jmp    idx2
        bounded by a `cmp idx, N` + ja/jae to a default case in a
        (dominating) predecessor block. Only this shape is supported;
        anything else falls back to the generic "indirect jump -> dead
        end" handling, which is safe (never crashes) but incomplete."""
        for addr, blk in cfg.blocks.items():
            if not blk.insns:
                continue
            last = blk.insns[-1]
            if not (last.is_jump and last.bare_mnemonic == "jmp"):
                continue
            ops = last.cs.operands
            if not ops or ops[0].type != X86_OP_REG:
                continue
            jmp_fam = R.reg_family(last.cs.reg_name(ops[0].reg))

            add_insn = None
            for ins in reversed(blk.insns[:-1]):
                if ins.mnemonic == "add" and len(ins.cs.operands) == 2:
                    d, s = ins.cs.operands
                    if d.type == X86_OP_REG and R.reg_family(ins.cs.reg_name(d.reg)) == jmp_fam and s.type == X86_OP_REG:
                        add_insn = ins
                        break
            if add_insn is None:
                continue
            base_fam = R.reg_family(add_insn.cs.reg_name(add_insn.cs.operands[1].reg))

            load_insn = None
            for ins in reversed(blk.insns[:-1]):
                if ins.addr >= add_insn.addr:
                    continue
                if ins.mnemonic in ("movsxd", "movzx", "mov") and len(ins.cs.operands) == 2:
                    d, s = ins.cs.operands
                    if (d.type == X86_OP_REG and R.reg_family(ins.cs.reg_name(d.reg)) == jmp_fam
                            and s.type == X86_OP_MEM and s.mem.base != 0
                            and R.reg_family(ins.cs.reg_name(s.mem.base)) == base_fam and s.mem.index != 0):
                        load_insn = ins
                        break
            if load_insn is None:
                continue
            idx_fam = R.reg_family(load_insn.cs.reg_name(load_insn.cs.operands[1].mem.index))
            scale = load_insn.cs.operands[1].mem.scale
            table_disp = load_insn.cs.operands[1].mem.disp

            lea_insn = None
            for ins in reversed(blk.insns[:-1]):
                if ins.addr >= load_insn.addr:
                    continue
                if ins.mnemonic == "lea" and len(ins.cs.operands) == 2:
                    d = ins.cs.operands[0]
                    if d.type == X86_OP_REG and R.reg_family(ins.cs.reg_name(d.reg)) == base_fam:
                        lea_insn = ins
                        break
            if lea_insn is None:
                continue
            src = lea_insn.cs.operands[1]
            if src.type != X86_OP_MEM or src.mem.base != X86_REG_RIP:
                continue
            table_addr = lea_insn.addr + lea_insn.size + src.mem.disp + table_disp

            bound = None
            default_addr = None
            for pred_addr in blk.preds:
                pred = cfg.blocks.get(pred_addr)
                if pred is None or not pred.insns:
                    continue
                plast = pred.insns[-1]
                if not (plast.is_jump and plast.is_cond_jump):
                    continue
                for ins in reversed(pred.insns[:-1]):
                    if ins.mnemonic == "cmp" and len(ins.cs.operands) == 2:
                        a, b = ins.cs.operands
                        if a.type == X86_OP_REG and R.reg_family(ins.cs.reg_name(a.reg)) == idx_fam and b.type == X86_OP_IMM:
                            bound = b.imm
                            break
                if bound is None:
                    continue
                target = plast.branch_target()
                default_addr = target if target != addr else None
                for s in pred.succs:
                    if s != addr:
                        default_addr = s
                break
            if bound is None:
                continue

            entry_count = bound + 1
            cases: list[tuple[int, int]] = []
            ok = True
            for i in range(entry_count):
                raw = self.image.read_bytes(table_addr + i * 4, 4)
                if len(raw) != 4:
                    ok = False
                    break
                delta = int.from_bytes(raw, "little", signed=True)
                target = table_addr + delta
                if target not in cfg.blocks:
                    ok = False
                    break
                cases.append((i, target))
            if not ok or not cases:
                continue

            for ins in (lea_insn, load_insn, add_insn):
                hidden.add(ins.addr)
            ctx.switch_info[addr] = SwitchInfo(idx_fam, table_addr, cases, default_addr)

    # ---- prologue/epilogue/canary stripping --------------------------
    def _detect_hidden(self, cfg: FunctionCFG) -> set[int]:
        hidden: set[int] = set()
        blocks = cfg.ordered_blocks()
        if not blocks:
            return hidden
        entry = blocks[0]
        i = 0
        ins_list = entry.insns
        if i < len(ins_list) and ins_list[i].mnemonic == "endbr64":
            hidden.add(ins_list[i].addr); i += 1
        if i < len(ins_list) and ins_list[i].mnemonic == "push" and ins_list[i].op_str == "rbp":
            hidden.add(ins_list[i].addr); i += 1
            if i < len(ins_list) and ins_list[i].mnemonic == "mov" and ins_list[i].op_str == "rbp, rsp":
                hidden.add(ins_list[i].addr); i += 1
        while i < len(ins_list) and ins_list[i].mnemonic == "push":
            hidden.add(ins_list[i].addr); i += 1
        if i < len(ins_list) and ins_list[i].mnemonic == "sub" and ins_list[i].op_str.startswith("rsp,"):
            hidden.add(ins_list[i].addr); i += 1

        # Stack-protector scaffolding. Two shapes to erase:
        #   prologue:  mov rax, fs:[0x28] ; mov [rbp-N], rax
        #   epilogue:  mov rax, [rbp-N]   ; sub/xor rax, fs:[0x28] ; jne fail
        # Anything touching the fs: segment here is canary handling, never
        # user data, so the whole pair goes -- otherwise the check leaks into
        # the output as bogus arithmetic on a magic address.
        for blk in blocks:
            for j, ins in enumerate(blk.insns):
                if "fs:" not in ins.op_str:
                    continue
                hidden.add(ins.addr)
                cs_ops = ins.cs.operands
                if not cs_ops or cs_ops[0].type != X86_OP_REG:
                    continue
                dst_fam = R.reg_family(ins.cs.reg_name(cs_ops[0].reg))
                if ins.mnemonic == "mov" and j + 1 < len(blk.insns):
                    nxt = blk.insns[j + 1]
                    n_ops = nxt.cs.operands
                    if (nxt.mnemonic == "mov" and len(n_ops) == 2 and n_ops[1].type == X86_OP_REG
                            and R.reg_family(nxt.cs.reg_name(n_ops[1].reg)) == dst_fam):
                        hidden.add(nxt.addr)
                elif ins.mnemonic in ("sub", "xor", "cmp") and j > 0:
                    prev = blk.insns[j - 1]
                    p_ops = prev.cs.operands
                    if (prev.mnemonic == "mov" and len(p_ops) == 2 and p_ops[0].type == X86_OP_REG
                            and R.reg_family(prev.cs.reg_name(p_ops[0].reg)) == dst_fam):
                        hidden.add(prev.addr)
            for ins in blk.insns:
                if ins.mnemonic == "call" and ins.branch_target() is not None:
                    fn = self.image.function_at(ins.branch_target())
                    name = fn.display_name if fn else self.image.plt_map.get(ins.branch_target(), "")
                    if "stack_chk_fail" in name:
                        hidden.add(ins.addr)

        for blk in blocks:
            insns2 = blk.insns
            for k in range(len(insns2)):
                ins = insns2[k]
                if ins.mnemonic == "pop":
                    is_epilogue_tail = all(
                        x.mnemonic in ("pop", "ret", "leave") for x in insns2[k:]
                    )
                    if is_epilogue_tail:
                        hidden.add(ins.addr)
                if ins.mnemonic == "leave":
                    hidden.add(ins.addr)
        return hidden

    def strip_canary_edges(self, cfg: FunctionCFG) -> None:
        for addr, blk in list(cfg.blocks.items()):
            if len(blk.succs) != 2:
                continue
            for succ_addr in list(blk.succs):
                succ = cfg.blocks.get(succ_addr)
                if succ is None:
                    continue
                calls_chk_fail = any(
                    ins.mnemonic == "call" and ins.branch_target() is not None and
                    "stack_chk_fail" in (self.image.function_at(ins.branch_target()).display_name
                                          if self.image.function_at(ins.branch_target())
                                          else self.image.plt_map.get(ins.branch_target(), ""))
                    for ins in succ.insns
                )
                if calls_chk_fail:
                    blk.succs = [s for s in blk.succs if s != succ_addr]


class _Emitter:
    def __init__(self, ctx: _FuncCtx, hidden: set[int], known_labels: set[int] | None = None):
        self.ctx = ctx
        self.hidden = hidden
        self.cfg = ctx.cfg
        self.out: list[DecompiledLine] = []
        self.visited: set[int] = set()
        self.reg_state: dict[str, str] = {}
        self.pending_cmp = None
        self.goto_targets: set[int] = set()
        self.pending_exits: list[int] = []
        self.known_labels = known_labels or set()
        self._labeled: set[int] = set()
        self.pdom = self._compute_postdom()
        self.loop_headers, self.loop_body = self._find_loops()
        self.force_families = self._compute_force_families()
        self.ret_family = self._infer_return_family()

    def _infer_return_family(self) -> str:
        """System V returns integers/pointers in rax and float/double in
        xmm0. Pick whichever the function defines last (by address): a
        double-returning function still churns rax for its pointer
        bookkeeping, so simply preferring rax would return the loop
        cursor instead of the computed value."""
        last_rax = last_xmm0 = -1
        for blk in self.cfg.blocks.values():
            for ins in blk.insns:
                if ins.addr in self.hidden or not ins.cs.operands:
                    continue
                dst = ins.cs.operands[0]
                if dst.type != X86_OP_REG:
                    continue
                fam = R.reg_family(ins.cs.reg_name(dst.reg))
                if fam == "rax" or ins.mnemonic == "call":
                    last_rax = max(last_rax, ins.addr)
                elif fam == "xmm0":
                    last_xmm0 = max(last_xmm0, ins.addr)
        return "xmm0" if last_xmm0 > last_rax else "rax"

    def _return_value(self, translator: "_BlockTranslator") -> str | None:
        val = translator.reg_state.get(self.ret_family)
        if val is None and self.ret_family != "rax":
            val = translator.reg_state.get("rax")
        return val

    def _compute_force_families(self) -> set[str]:
        """Decide which register families cannot be folded into an
        expression and must become real local variables instead.

        Folding a register into the expression that produced it is what
        makes the output readable, but it is only valid when the value
        has exactly one reaching definition everywhere it is read. Two
        cases break that:

        * a family defined in more than one basic block -- after a
          control-flow merge a read could see either definition, so
          folding would silently bake in whichever arm happened to be
          emitted last (this is the phi-node case, and it is what made
          -O2 `factorial` return a peeled constant instead of the
          accumulator),
        * a family defined anywhere inside a loop -- the value is
          carried across iterations, so it has to persist in a variable
          even when there is only one definition site.

        Materializing exactly these and nothing else keeps ordinary
        straight-line code folded while staying correct at merges and
        around loops.
        """
        def_block_count: dict[str, int] = {}
        for addr in self.cfg.blocks:
            for fam in self._scan_written_families({addr}):
                def_block_count[fam] = def_block_count.get(fam, 0) + 1
        forced = {fam for fam, n in def_block_count.items() if n > 1}
        for body in self.loop_body.values():
            forced |= self._scan_written_families(body)
        # rsp/rbp are frame bookkeeping, never program data -- materializing
        # them would turn `sub rsp, 0x28` into a visible statement.
        forced.discard("rsp")
        forced.discard("rbp")
        return forced

    # -- analysis --------------------------------------------------
    def _graph(self) -> nx.DiGraph:
        g = nx.DiGraph()
        for a, blk in self.cfg.blocks.items():
            g.add_node(a)
            for s in blk.succs:
                if s in self.cfg.blocks:
                    g.add_edge(a, s)
        return g

    def _compute_postdom(self) -> dict[int, int | None]:
        g = self._graph()
        EXIT = -1
        g.add_node(EXIT)
        for a, blk in self.cfg.blocks.items():
            if not blk.succs or blk.tail_call_target is not None:
                g.add_edge(a, EXIT)
        rg = g.reverse(copy=True)
        reachable = nx.descendants(rg, EXIT) | {EXIT}
        sub = rg.subgraph(reachable)
        try:
            idom = nx.immediate_dominators(sub, EXIT)
        except Exception:
            return {}
        result: dict[int, int | None] = {}
        for k, v in idom.items():
            if k == EXIT:
                continue
            result[k] = None if v == EXIT else v
        return result

    def _find_loops(self) -> tuple[dict[int, set[int]], dict[int, set[int]]]:
        g = self._graph()
        try:
            idom = nx.immediate_dominators(g, self.cfg.entry)
        except Exception:
            idom = {}

        def dominates(d: int, n: int) -> bool:
            cur = n
            seen = set()
            while cur in idom and cur not in seen:
                if cur == d:
                    return True
                seen.add(cur)
                nxt = idom[cur]
                if nxt == cur:
                    break
                cur = nxt
            return cur == d

        headers: dict[int, set[int]] = {}
        for a, blk in self.cfg.blocks.items():
            for s in blk.succs:
                if s in self.cfg.blocks and dominates(s, a):
                    headers.setdefault(s, set()).add(a)

        bodies: dict[int, set[int]] = {}
        for header, sources in headers.items():
            body = {header}
            stack = list(sources)
            while stack:
                n = stack.pop()
                if n in body:
                    continue
                body.add(n)
                for p in g.predecessors(n):
                    if p not in body:
                        stack.append(p)
            bodies[header] = body
        return headers, bodies

    # -- emission ----------------------------------------------------
    def _push(self, text: str, indent: int, addr: int | None = None, call_target: int | None = None):
        self.out.append(DecompiledLine(text=text, indent=indent, addr=addr, call_target=call_target))

    def _loop_exit_stmt(self, loop_ctx, target: int | None) -> str:
        """`break` only reaches the loop's single fallthrough successor. A
        loop with more than one exit target (an early `return`-style exit
        plus the normal one, which is what a `do/while` containing a
        `return` compiles to) needs the other exits to say where they go --
        otherwise the block they land on is never emitted at all and its
        code silently disappears from the reconstruction."""
        primary = loop_ctx[2] if len(loop_ctx) > 2 else None
        if target is None or target == primary:
            return "break;"
        self.goto_targets.add(target)
        if target not in self.pending_exits:
            self.pending_exits.append(target)
        return f"goto L_{target:x};"

    def run(self) -> None:
        if self.cfg.entry in self.cfg.blocks:
            self.emit_region(self.cfg.entry, None, 1, None)
        # Blocks only reachable through a secondary loop exit are emitted
        # after the main body; they are reached exclusively by goto, so
        # placement does not affect semantics.
        while self.pending_exits:
            target = self.pending_exits.pop(0)
            if target in self.visited:
                continue
            self.emit_region(target, None, 1, None)

    def _translate_block(self, addr: int) -> tuple[str, object, "_BlockTranslator"]:
        """Runs the block translator (mutating self.reg_state via a
        carried-forward copy) and returns (kind, payload, translator)
        where kind in {ret, tailcall, seq, if}. `cond` payloads carry
        already-rendered condition text (translation always happens
        before we read pending_cmp / reg_state, fixing the ordering
        that a Capstone jcc's condition text depends on)."""
        blk = self.cfg.blocks[addr]
        last = blk.insns[-1] if blk.insns else None
        is_ctrl = last is not None and (last.is_jump or last.is_ret)
        translator = _BlockTranslator(self.ctx, self.hidden, initial_state=self.reg_state,
                                      force_families=self.force_families, initial_cmp=self.pending_cmp)
        translator.translate_body(blk, skip_last=is_ctrl)
        self.reg_state = translator.reg_state
        self.pending_cmp = translator.pending_cmp

        if last is None:
            return ("seq", blk.succs[0] if blk.succs else None, translator)
        if last.is_ret:
            return ("ret", None, translator)
        if blk.tail_call_target is not None and not blk.succs:
            target = blk.tail_call_target
            fn = self.ctx.image.function_at(target)
            name = fn.display_name if fn else self.ctx.image.plt_map.get(target, f"sub_{target:x}")
            arity = self.ctx.infer_arity(target) if fn else 4
            if arity < 0:
                arity = 4
            args = ", ".join(translator.reg_state.get(f, f) for f in R.ARG_FAMILIES[:arity])
            return ("tailcall", f"return {name}({args});", translator)
        if addr in self.ctx.switch_info:
            info = self.ctx.switch_info[addr]
            selector = translator.reg_state.get(info.idx_family, info.idx_family)
            return ("switch", (selector, info.cases, info.default_addr), translator)
        if last.is_jump and last.bare_mnemonic == "jmp":
            return ("seq", blk.succs[0] if blk.succs else None, translator)
        if last.is_jump and last.is_cond_jump and len(blk.succs) <= 1:
            # the other edge was pruned (e.g. stack-protector check)
            return ("seq", blk.succs[0] if blk.succs else None, translator)
        if last.is_jump and last.is_cond_jump:
            cond = translator._cond_expr(last.mnemonic)
            target = last.branch_target()
            taken = target if target in self.cfg.blocks else None
            fallthrough = None
            for s in blk.succs:
                if s != taken:
                    fallthrough = s
            if taken is None and blk.succs:
                taken = blk.succs[0]
                fallthrough = blk.succs[1] if len(blk.succs) > 1 else None
            return ("if", (cond, taken, fallthrough), translator)
        if blk.succs:
            return ("seq", blk.succs[0], translator)
        return ("ret", None, translator)

    def emit_region(self, addr: int | None, stop: int | None, indent: int, loop_ctx) -> None:
        while addr is not None and addr != stop:
            if addr not in self.cfg.blocks:
                return
            if loop_ctx is not None and addr not in loop_ctx[1]:
                self._push(self._loop_exit_stmt(loop_ctx, addr), indent)
                return
            if addr in self.visited:
                self.goto_targets.add(addr)
                self._push(f"goto L_{addr:x};", indent)
                return
            self.visited.add(addr)
            if addr in self.known_labels and addr not in self._labeled:
                self._labeled.add(addr)
                self._push(f"L_{addr:x}:", max(indent - 1, 0))

            if addr in self.loop_headers and (loop_ctx is None or loop_ctx[0] != addr):
                addr = self._emit_loop(addr, indent)
                continue

            kind, payload, translator = self._translate_block(addr)
            for ln in translator.lines:
                ln.indent = indent
                self.out.append(ln)
            last_insn = self.cfg.blocks[addr].insns[-1] if self.cfg.blocks[addr].insns else None

            if kind == "ret":
                rv = self._return_value(translator)
                a = last_insn.addr if last_insn else addr
                self._push(f"return {rv};" if rv is not None else "return;", indent, a)
                return
            if kind == "tailcall":
                self._push(payload, indent, last_insn.addr if last_insn else addr)
                return
            if kind == "switch":
                selector, cases, default_addr = payload
                self._push(f"switch ({selector}) {{", indent)
                for val, target in cases:
                    self.goto_targets.add(target)
                    self._push(f"case {val}: goto L_{target:x};", indent + 1)
                if default_addr is not None:
                    self.goto_targets.add(default_addr)
                    self._push(f"default: goto L_{default_addr:x};", indent + 1)
                self._push("}", indent)
                all_targets = sorted(set(t for _, t in cases) | ({default_addr} if default_addr is not None else set()))
                for t in all_targets:
                    if t not in self.visited:
                        self.emit_region(t, stop, indent, loop_ctx)
                return
            if kind == "seq":
                addr = payload
                continue
            if kind == "if":
                cond, taken, fallthrough = payload
                if loop_ctx is not None:
                    header, body = loop_ctx[0], loop_ctx[1]
                    t_out = taken is not None and taken not in body
                    f_out = fallthrough is not None and fallthrough not in body
                    if t_out and not f_out:
                        self._push(f"if ({cond}) {{ {self._loop_exit_stmt(loop_ctx, taken)} }}", indent)
                        addr = fallthrough
                        continue
                    if f_out and not t_out:
                        self._push(f"if (!({cond})) {{ {self._loop_exit_stmt(loop_ctx, fallthrough)} }}", indent)
                        addr = taken
                        continue
                ipdom = self.pdom.get(addr, None)
                merge = ipdom if ipdom is not None else stop
                snapshot = dict(self.reg_state)
                if taken == merge or taken is None:
                    self._push(f"if (!({cond})) {{", indent)
                    if fallthrough is not None:
                        self.emit_region(fallthrough, merge, indent + 1, loop_ctx)
                    self._push("}", indent)
                elif fallthrough == merge or fallthrough is None:
                    self._push(f"if ({cond}) {{", indent)
                    self.emit_region(taken, merge, indent + 1, loop_ctx)
                    self._push("}", indent)
                else:
                    self._push(f"if ({cond}) {{", indent)
                    self.emit_region(taken, merge, indent + 1, loop_ctx)
                    self.reg_state = dict(snapshot)
                    self._push("} else {", indent)
                    self.emit_region(fallthrough, merge, indent + 1, loop_ctx)
                    self._push("}", indent)
                    # both arms reach merge; keep the else/fallthrough arm's
                    # bindings (best-effort - true control-flow merges of
                    # divergent values are a real phi, which this
                    # string-based translator does not model precisely)
                addr = merge
                continue
            return

    def _scan_written_families(self, addrs: set[int]) -> set[str]:
        write_mnems = {
            "mov", "movabs", "movzx", "movsx", "movsxd", "movss", "movsd", "movq", "movd",
            "movapd", "movaps", "lea", "add", "sub", "and", "or", "xor", "shl", "sal", "shr",
            "sar", "imul", "mul", "inc", "dec", "neg", "not",
            # SSE: without these an accumulator living in xmm0 (any float or
            # double arithmetic) is never materialized, so the whole
            # computation folds away and the function decompiles to just its
            # pointer bookkeeping.
            "addsd", "subsd", "mulsd", "divsd", "addss", "subss", "mulss", "divss",
            "cvtsi2sd", "cvtsi2ss", "cvttsd2si", "cvttss2si", "cvtsd2si", "cvtss2sd", "cvtsd2ss",
            "movdqa", "movdqu", "movups", "pxor", "paddd", "paddq", "paddw", "paddb",
            "psubd", "psubq", "sqrtsd", "sqrtss", "unpcklps", "unpcklpd",
        }
        out: set[str] = set()
        for a in addrs:
            blk = self.cfg.blocks.get(a)
            if blk is None:
                continue
            for ins in blk.insns:
                if ins.addr in self.hidden:
                    continue
                if ins.mnemonic in write_mnems and ins.cs.operands:
                    dst = ins.cs.operands[0]
                    if dst.type == X86_OP_REG:
                        out.add(R.reg_family(ins.cs.reg_name(dst.reg)))
                elif ins.mnemonic.startswith("set") and ins.cs.operands:
                    dst = ins.cs.operands[0]
                    if dst.type == X86_OP_REG:
                        out.add(R.reg_family(ins.cs.reg_name(dst.reg)))
                elif ins.mnemonic == "call":
                    out.add("rax")
                elif ins.mnemonic in ("idiv", "div"):
                    out.add("rax")
                    out.add("rdx")
        return out

    def _emit_loop(self, header: int, indent: int) -> int | None:
        body = self.loop_body.get(header, {header})
        pre_state = dict(self.reg_state)

        written = self._scan_written_families(body)
        for fam in sorted(written):
            cur = self.reg_state.get(fam)
            if cur is None or cur.startswith("r_"):
                continue
            varname = self.ctx.reg_var_name(fam)
            self._push(f"{varname} = {cur};", indent)
            self.reg_state[fam] = varname

        self._push("while (true) {", indent)
        kind, payload, translator = self._translate_block(header)
        for ln in translator.lines:
            ln.indent = indent + 1
            self.out.append(ln)
        last_insn = self.cfg.blocks[header].insns[-1] if self.cfg.blocks[header].insns else None

        exit_addr = None
        if kind == "if":
            cond, taken, fallthrough = payload
            taken_in = taken is not None and taken in body
            fall_in = fallthrough is not None and fallthrough in body
            if taken_in and not fall_in:
                exit_addr, cont = fallthrough, taken
                self._push(f"if (!({cond})) break;", indent + 1)
            elif fall_in and not taken_in:
                exit_addr, cont = taken, fallthrough
                self._push(f"if ({cond}) break;", indent + 1)
            else:
                exit_addr, cont = fallthrough, taken
                self._push(f"if (!({cond})) break;", indent + 1)
            # exit_addr is settled before the body is walked so that any
            # *other* exit the body takes is recognised as a secondary one
            # and emitted as a goto rather than a lossy bare `break`.
            if cont is not None and cont != header:
                self.emit_region(cont, header, indent + 1, (header, body, exit_addr))
        elif kind == "seq":
            target = payload
            if target is not None and target != header:
                self.emit_region(target, header, indent + 1, (header, body, None))
            exit_addr = None
        elif kind == "ret":
            rv = self._return_value(translator)
            a = last_insn.addr if last_insn else header
            self._push(f"return {rv};" if rv is not None else "return;", indent + 1, a)
            exit_addr = None
        elif kind == "tailcall":
            self._push(payload, indent + 1, last_insn.addr if last_insn else header)
            exit_addr = None

        self._push("}", indent)
        if exit_addr is None:
            self.reg_state = pre_state
        return exit_addr
