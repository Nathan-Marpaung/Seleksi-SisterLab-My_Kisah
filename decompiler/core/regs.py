"""x86-64 register name normalization helpers.

Capstone reports operands using the concrete sub-register name that
was actually encoded (eax vs rax vs al ...). For pseudo-C emission we
want to group all of those under one logical "family" (the sink they
all write into), and separately know the access width so we can pick
a plausible C type / truncate correctly.
"""
from __future__ import annotations

import re

_GP64 = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
         "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]

_LOW32 = {"rax": "eax", "rbx": "ebx", "rcx": "ecx", "rdx": "edx",
          "rsi": "esi", "rdi": "edi", "rbp": "ebp", "rsp": "esp"}
_LOW16 = {"rax": "ax", "rbx": "bx", "rcx": "cx", "rdx": "dx",
          "rsi": "si", "rdi": "di", "rbp": "bp", "rsp": "sp"}
_LOW8 = {"rax": "al", "rbx": "bl", "rcx": "cl", "rdx": "dl"}
_LOW8L = {"rsi": "sil", "rdi": "dil", "rbp": "bpl", "rsp": "spl"}

_NAME_TO_FAMILY: dict[str, tuple[str, int]] = {}
for r in _GP64:
    _NAME_TO_FAMILY[r] = (r, 64)
for base, name in _LOW32.items():
    _NAME_TO_FAMILY[name] = (base, 32)
for base, name in _LOW16.items():
    _NAME_TO_FAMILY[name] = (base, 16)
for base, name in _LOW8.items():
    _NAME_TO_FAMILY[name] = (base, 8)
for base, name in _LOW8L.items():
    _NAME_TO_FAMILY[name] = (base, 8)
# NOTE: the high-byte registers (ah/bh/ch/dh) are deliberately *not* mapped
# onto their 64-bit parent. They alias bits 8-15, not the low byte, so
# treating `mov ah, x` as a write to rax would silently corrupt the tracked
# value of rax. Leaving them unmapped makes reg_family() return the name
# itself, which keeps them visible and harmless instead of wrong.
for i in range(8, 16):
    _NAME_TO_FAMILY[f"r{i}"] = (f"r{i}", 64)
    _NAME_TO_FAMILY[f"r{i}d"] = (f"r{i}", 32)
    _NAME_TO_FAMILY[f"r{i}w"] = (f"r{i}", 16)
    _NAME_TO_FAMILY[f"r{i}b"] = (f"r{i}", 8)

# floating point / vector (SSE) - -O1 code uses xmm0.. for double/float math and args
_XMM_RE = re.compile(r"^xmm(\d+)$")


def reg_family(name: str) -> str:
    name = name.lower()
    if name in _NAME_TO_FAMILY:
        return _NAME_TO_FAMILY[name][0]
    m = _XMM_RE.match(name)
    if m:
        return name
    return name


def reg_size(name: str) -> int:
    name = name.lower()
    if name in _NAME_TO_FAMILY:
        return _NAME_TO_FAMILY[name][1]
    if _XMM_RE.match(name):
        return 128
    return 64


# System V AMD64 ABI integer/pointer argument register order.
ARG_REGS_64 = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
ARG_REGS_32 = ["edi", "esi", "edx", "ecx", "r8d", "r9d"]
ARG_FAMILIES = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
ARG_XMM = [f"xmm{i}" for i in range(8)]

RETURN_FAMILY_INT = "rax"
RETURN_XMM = "xmm0"

CALLER_SAVED = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}
CALLEE_SAVED = {"rbx", "rbp", "r12", "r13", "r14", "r15", "rsp"}


def c_type_for_size(size_bits: int, signed: bool = True) -> str:
    mapping_signed = {8: "int8_t", 16: "int16_t", 32: "int", 64: "long"}
    mapping_unsigned = {8: "uint8_t", 16: "uint16_t", 32: "unsigned int", 64: "unsigned long"}
    m = mapping_signed if signed else mapping_unsigned
    return m.get(size_bits, "int")
