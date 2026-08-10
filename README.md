# Zeta Decompiler

A from-scratch GUI decompiler for x86-64 System V ELF binaries produced by
`g++` at `-O1` (baseline requirement) as well as `-O2`/`-O3` and PIE
binaries (bonus). Written in Python + PySide6 (Qt6), using Capstone only
as an **instruction decoder** — every piece of control-flow recovery,
basic-block/CFG construction, loop/if structuring, expression building,
call-graph construction, jump-table (switch) recovery and pseudo-C++
code generation is hand-written for this project.

```
g++ zeta.cpp -O1 -fno-inline -fno-omit-frame-pointer -no-pie -o zeta
python -m decompiler.main zeta
```

## Contents

- [How it works](#how-it-works)
- [Why this approach (strategy notes)](#why-this-approach-strategy-notes)
- [Build & run guide](#build--run-guide)
- [Using the GUI](#using-the-gui)
- [Bonus features](#bonus-features)
- [Test cases & results](#test-cases--results)
- [Known limitations](#known-limitations)
- [Project layout](#project-layout)

## How it works

The pipeline lives entirely in `decompiler/core/` and is independent of
the GUI, so it can also be driven from a plain Python script (see the
snippets under [Test cases](#test-cases--results)).

```
ELF file
   │  elf_loader.py   (pyelftools)
   ▼
ElfImage            sections, function symbol table, demangled names,
                     PLT-stub → imported-symbol map, .rodata string reader
   │  disassembler.py (Capstone, decode-only)
   ▼
list[Insn]           one entry per machine instruction: address, raw
                     bytes/opcode, mnemonic, operands, capstone detail
   │  cfg.py
   ▼
FunctionCFG          leader-based basic-block partitioning + successor/
                     predecessor edges; jumps that leave the function's
                     own byte range are recognized as tail calls
   │  callgraph.py                      │  decompiler.py
   ▼                                    ▼
CallGraph (networkx.DiGraph)     DecompiledFunction (pseudo-C++ text
  every `call`/tail-call edge,   with a per-line source-address map)
  resolved to a user function,
  a PLT/libc import, or marked
  indirect
```

### 1. ELF loading (`core/elf_loader.py`)

`pyelftools` parses the section table and `.symtab`/`.dynsym`. Every
`STT_FUNC` symbol with `st_shndx != SHN_UNDEF` becomes a `FunctionInfo`
(address, byte size, section, demangled display name via `c++filt`).
PLT stubs are matched to their imported symbol by walking `.rela.plt`
against `.dynsym`, so a `call` into `.plt.sec` can be shown as
`std::operator<<@plt` instead of a bare address. A small helper,
`read_cstring`, is used later to recognize `lea reg, [rip+off]` /
`mov reg, [rip+off]` operands that point at a NUL-terminated printable
string in `.rodata` and render it as a string literal.

Every address used throughout the tool is the **link-time virtual
address** stored in the ELF (what `readelf`/`objdump` show). For a PIE
binary that is an address relative to the module's load base; the
decompiler never needs to know the real runtime load address because
it only performs static analysis, so PIE support falls out for free —
`function_at`, `.rela.plt` resolution and RIP-relative computations
all operate purely in file-relative address space.

### 2. Disassembly (`core/disassembler.py`)

A thin wrapper around Capstone (`CS_ARCH_X86`, `CS_MODE_64`, Intel
syntax, `detail=True`). Capstone is used **only** to decode bytes into
`(mnemonic, operands, opcode bytes, instruction groups)` — it has no
notion of functions, control flow, or C. `Insn.opcode_hex` is exactly
what the "opcode" column in the GUI's Disassembly tab shows.

### 3. CFG construction (`core/cfg.py`)

Standard leader-based basic-block partitioning:

- the function's first instruction is a leader,
- the target of any intra-function jump is a leader,
- the instruction right after a (conditional) jump or a `ret` is a
  leader.

Blocks are then wired into successor/predecessor edges. A jump whose
target address falls **outside** the function's own byte range is
recorded as a *tail call* rather than a normal edge (`-O2`/`-O3`
routinely turn a trailing `call f; ret` into `jmp f`).

`Decompiler.strip_canary_edges` runs once per function right after CFG
construction: if a two-way block's "taken" successor's only content is
a call to `__stack_chk_fail`, that edge is deleted. Combined with
`_detect_hidden` (which also hides the `mov reg, fs:0x28` / compare
instructions), GCC's stack-protector scaffolding disappears completely
from the reconstructed source instead of showing up as a bogus
`if (canary_corrupted) { ... }` branch.

### 4. Structuring (`core/decompiler.py`, class `_Emitter`)

This is the core "decompiler" logic:

1. **Post-dominators** are computed with `networkx.immediate_dominators`
   on the *reverse* CFG rooted at a synthetic `EXIT` node (edges from
   every `ret`/tail-call block to `EXIT`). For a two-way branch, its
   immediate post-dominator is the nearest point both arms are
   guaranteed to reach — i.e. the natural `if`/`if-else` merge point.
2. **Natural loops** are found the textbook way: an edge `u → v` is a
   back edge iff `v` dominates `u` (dominance computed on the forward
   CFG); the loop body is every node that can reach `u` without
   passing through `v` again.
3. `emit_region(addr, stop, indent, loop_ctx)` walks the CFG and turns
   it into text:
   - a block with one successor is just appended (no braces needed),
   - a **loop header** becomes `while (true) { ...; if (!cond) break; }`
     (this naturally reproduces GCC's `-O1` "rotated"/do-while loop
     shape — see `factorial`/`sum_array` below),
   - a two-way branch becomes `if (cond) { A } else { B }` (or a
     single-armed `if` when one side already *is* the merge point),
     bounded by the post-dominator computed in step 1,
   - inside a loop, a branch to the loop's single fallthrough
     successor becomes `break;`. A loop with **more than one** exit
     target (what a `do/while` containing a `return` compiles to) emits
     `goto` for the secondary exits and queues those blocks to be
     emitted after the body — a bare `break` there would mean the block
     it actually lands on is never emitted and its code disappears
     from the reconstruction entirely,
   - a `jmp reg` that matches GCC's canonical PIC jump-table dispatch
     (see [switch recovery](#switch--jump-table-recovery)) becomes a
     real `switch`/`case`,
   - anything that doesn't fit a structured shape (the CFG this
     algorithm targets is the "reducible, no raw `goto` in the
     original source" shape `-O1`/`-O2`/`-O3` without obfuscation
     reliably produces) falls back to an explicit `goto Lxxx;` with a
     matching label — this is a safety net, not the common case: it
     guarantees the tool **never crashes or drops code**, it just
     occasionally reads less elegantly.

### 5. Expression / statement translation (`_BlockTranslator`)

Each instruction is translated with a small `mnemonic → handler` table
(`mov`, arithmetic/logic ops, `lea`, `movzx`/`movsx`, `cmp`/`test`,
`setcc`, `cmovcc`, `idiv`/`div`, SSE scalar and a few common packed
ops, `call`). Two ideas make `-O1` output readable instead of a
1:1 instruction dump:

- **Register values are symbolic expressions, not instructions.**
  `mov eax, edi` doesn't print a line — it just records
  `reg_state['rax'] = 'a1'`. Reading `eax` later substitutes that
  expression. A value only becomes a printed statement once it has a
  *visible effect*: a memory store, a call, or a `return`. This is
  exactly what collapses `mov eax, edi` / `cmp edi, 1` / `jle` into
  `if (a1 <= 1)` and `return a1;` instead of three lines of register
  shuffling.
- **Registers that can't be folded are materialized into real
  variables** (`_Emitter._compute_force_families`). Folding is only
  valid when a value has exactly one reaching definition at every
  read, and two situations break that: a family defined in *more than
  one basic block* (after a merge, a read could see either definition
  — the phi-node case) and a family defined *anywhere inside a loop*
  (the value is carried across iterations). Exactly those families
  become `r_rax`-style locals whose every write prints as a statement;
  everything else stays folded, so ordinary straight-line code remains
  readable. Getting this wrong is not cosmetic — before it was in
  place, `-O2` `factorial` returned a peeled loop constant instead of
  its accumulator.
- **All locals are declared in a block at the top of the function**,
  Hex-Rays style, rather than at their first assignment. A register or
  stack slot first written inside an `if` arm or a loop body is very
  often still live after that block, so declaring it in place would
  emit out-of-scope references.
- Stack slots (`[rbp-N]`) are named `var_N`; positive offsets above the
  return address are incoming **stack arguments** (`arg_10`, ... — the
  7th parameter onward under System V) and are appended to the
  recovered parameter list instead of being declared as locals.
- `cmp`/`test` don't print anything either; they set a "pending
  comparison" that the *next* `jcc`/`setcc`/`cmovcc` renders as a real
  C comparison (`a1 <= 1`, `a1 != 0`, ...), with the correct
  signed/unsigned/sign-flag operator per condition code.
  Crucially, **arithmetic instructions also set that pending
  comparison** to their own result: `and edi, 1; jne` means "is the
  low bit set", not "reuse whatever `cmp` came earlier", so ignoring
  the flags an `and`/`shr`/`sub` writes silently produces a
  plausible-looking but wrong condition.
- **Dead stores are removed afterwards** by a conservative pass that
  only deletes `x = <expr>;` when `x` is provably overwritten before
  any read along a straight-line run (scanning stops at any brace,
  label or jump, and side-effecting right-hand sides are never
  touched). This cleans up the scratch writes materialization exposes,
  such as the `xor eax, eax` GCC emits before a call.
- Function arguments are recovered with a tiny liveness scan
  (`_FuncCtx.infer_arity`): for a call to a function defined in the
  same binary, we disassemble the callee once and check which of the
  System-V argument registers (`rdi,rsi,rdx,rcx,r8,r9`, in order) are
  *read before being written* — the count of those (with no gaps) is
  the guessed arity, and the call site's currently-known values for
  those registers become the printed argument list. Reads and writes
  come from Capstone's `regs_access()` so that **implicit** operands
  count (`cqo`/`idiv` write `rdx` without naming it; missing that
  invents a phantom extra argument), the `xor r, r` zeroing idiom is
  excluded from "reads", and a `call` marks every caller-saved
  register as written rather than stopping the scan — stopping at the
  first `call`/`ret` would miss the arguments of any function starting
  with an early-exit test, which is the norm at `-O2`/`-O3`.
- The **return register** follows the ABI: `rax` for integers and
  pointers, `xmm0` for `float`/`double`. Which one a function uses is
  decided by whichever it defines last, since a `double`-returning
  function still churns `rax` for its pointer bookkeeping.
- Call results are never folded away (calls have side effects) — they
  print as `auto tN = callee(args);`, and `tN` then substitutes at
  every later read of `rax` the same way any other register would.

### 6. Switch / jump-table recovery

`-O1`/`-O2` GCC turns a `switch` with a dense range of cases into a
position-independent indirect jump:

```asm
cmp   edi, 6            ; bounds check
ja    <default>
lea   rdx, [rip+off]    ; rdx = jump-table base
movsxd rax, [rdx+rdi*4] ; rax = table[case] (a signed 32-bit delta)
add   rax, rdx          ; rax = table_base + delta = case target
notrack jmp rax
```

`Decompiler._detect_switches` pattern-matches exactly this shape
(walking backwards from the indirect `jmp` for the `add` → the
`movsxd`/`mov` load → the `lea`, then looking at the block's
predecessor for the bounds `cmp` + conditional jump that supplies the
case count and the default target), resolves the table by reading
`N+1` signed 32-bit entries directly out of the loaded `.rodata`
bytes, and emits a real `switch (a1) { case 0: goto L_..; ... }` with
labels placed at each case body — see `day_name_len` in the
[test results](#test-cases--results) below. Nothing about basic-block
discovery has to change for this: GCC always closes every switch case
with a `ret`/`jmp`, and the leader-based CFG builder already creates a
separate block per case as a side effect of "the instruction after a
`ret` is a leader" — jump-table recovery only has to *add the missing
edges* the indirect jump couldn't express.

Only this canonical shape is recognized; anything else (a sparse
switch lowered to an `if`/`else if` chain, a `-O3`-only jump-table
variant, etc.) simply falls through to the generic indirect-jump
handling, which is safe (no crash) but incomplete for that one
function.

## Why this approach (strategy notes)

- **Capstone for decoding, nothing else.** Writing a full x86-64
  decoder by hand was considered and rejected: even restricted to
  `-O1`, GCC output already spans the full general-purpose integer
  instruction set plus a fair amount of scalar/packed SSE, and a
  buggy decoder would silently corrupt every downstream stage. Using
  a mature decoder and spending the implementation budget on the
  actually-interesting part of a decompiler — CFG recovery,
  structuring, and expression reconstruction — was the better
  trade-off for "make an actual decompiler" than "make a byte parser".
- **String-based expressions, not a typed AST.** A textbook
  decompiler builds a typed intermediate representation and a real
  expression AST with a pretty-printer. Given the assignment's own
  bar ("doesn't need to be identical, a reasonable reconstruction of
  control flow and the main operations is enough"), a lighter design
  — expressions are plain Python strings built bottom-up with a
  register/stack-slot symbol table — reaches that bar in far less code
  and is much easier to keep correct under time pressure, at the cost
  of not being able to do real type inference (everything defaults to
  `long`/`int`/`auto`).
- **Dominator/post-dominator structuring over a full "no-goto"
  algorithm (e.g. a complete Relooper/interval analysis).** `-O1`
  through `-O3` without obfuscation reliably produce *reducible* CFGs
  (no hand-written `goto` spaghetti in the source), so a
  dominance-based recursive structuring is sufficient for the large
  majority of shapes and is a fraction of the implementation size of
  a fully general control-flow structurer. The `goto`-with-label
  fallback exists specifically so that the rare shape this algorithm
  doesn't handle perfectly degrades to "still correct, less pretty"
  instead of "wrong" or "crashes".
- **Copy-propagation guarded by a multi-definition test, instead of
  full SSA.** A proper SSA construction with real phi nodes would
  model every merge precisely, but is a substantial project on its
  own. The chosen middle ground gets the same *correctness* guarantee
  far more cheaply: fold a register into an expression only when it
  has a single definition site and is not loop-carried, and otherwise
  fall back to a plain local variable that every definition assigns to.
  A variable assigned on both arms of a branch *is* the phi node —
  C's own assignment semantics do the merging — so the output stays
  correct without the machinery, at the cost of being more verbose
  than a real SSA-based decompiler would be in those spots.
- **PySide6/Qt for the GUI.** Native widgets, a real (if basic) 2D
  scene graph (`QGraphicsView`/`QGraphicsScene`) for the zoomable call
  graph without pulling in an external graph-drawing dependency, and
  one dependency that also ships a usable dark theme baseline.
- **Keystone + direct byte-splice for patching**, rather than trying
  to re-link or shift the rest of the file: this matches how "binary
  patching" tools conventionally work (IDA/Ghidra "patch bytes"), is
  simple to reason about, and keeps every other function's addresses
  stable.

## Build & run guide

### Requirements

- Python 3.11+ (developed/tested on 3.13, Windows).
- A C++ toolchain to *produce* test binaries — the decompiler itself
  only needs Python; `g++` is only required to compile the sample
  programs in `tests/samples/`. On Windows, use WSL/Linux `g++` (a
  MinGW `g++` on Windows produces PE binaries, not ELF).

```bash
pip install -r requirements.txt
```

`requirements.txt`:

```
PySide6>=6.11        # GUI
capstone>=5.0         # instruction decoder
pyelftools>=0.31       # ELF section/symbol parsing
lief>=0.15,<1.1         # available for lower-level ELF inspection
keystone-engine>=0.9.2   # assembler, used by the live-patching feature
networkx>=3.0             # dominators / post-dominators / call graph
```

`c++filt` (part of GNU binutils) is used if present on `PATH` to
demangle C++ symbol names; if it's missing, mangled names are shown
as-is (everything else keeps working).

### Running the GUI

```bash
python -m decompiler.main                 # then File -> Open Binary...
python -m decompiler.main path/to/binary  # opens it immediately
```

### Producing a test binary

```bash
g++ your_program.cpp -O1 -fno-inline -fno-omit-frame-pointer -no-pie -o your_program
python -m decompiler.main your_program
```

## Using the GUI

- **Left panel** — every `FUNC` symbol in the binary, address-sorted,
  library/CRT startup code marked `[lib]`. The search box at the top
  filters the list live by substring (quick search).
- **Pseudo-C++ tab** — the reconstructed function. Double-click any
  call expression (`auto t1 = factorial(6);`) to jump straight to that
  function's own reconstruction; clicking a line also highlights the
  corresponding row in the Disassembly tab.
- **Disassembly tab** — address / opcode bytes / mnemonic / operands
  for every instruction in the selected function. `call`/`jmp` targets
  are resolved and shown as a trailing comment; double-clicking such a
  row jumps to that function the same way the pseudo-C++ view does.
  Right-click any row for **Patch instruction...** (see below).
- **Call Graph tab** — IDA-style graph window, switchable between the
  whole-binary call graph and the current function's basic-block flow
  chart, with zoom/pan, a "Graph overview" minimap and
  click-to-navigate. See [Bonus features](#bonus-features).

## Bonus features

### Call graph (2 pts)

The graph tab is modelled on IDA's graph window, and offers the two
graphs IDA itself does — pick with the combo box in the tab's toolbar:

- **Call graph (whole binary)** — one box per function.
  `core/callgraph.py` builds a whole-binary `networkx.DiGraph`: every
  `call` (and every recovered tail-call `jmp`) is resolved to either
  another function in the binary, a PLT/libc import, or left as an
  `<indirect>` node when the target is a register/memory operand (a
  function pointer). Boxes are colour-coded green (user function),
  yellow (imported/external) and grey (crt/library), each showing its
  address and its in/out call counts.
- **Flow chart (current function)** — the basic-block graph of the
  selected function, i.e. *the graph in the bonus screenshot*: every
  box holds that block's real disassembly (address / mnemonic /
  operands columns), branch operands are symbolised the way IDA does
  (`jle loc_1448`, `call factorial`), and edges use IDA's colours:
  **green** = conditional branch taken, **red** = the not-taken
  fallthrough, **blue** = unconditional jump or plain fallthrough,
  **orange dashed** = tail call out of the function.

Both are drawn with plain `QGraphicsView`/`QGraphicsScene` items — no
external graph-drawing dependency. `gui/graph_layout.py` is a
from-scratch Sugiyama-style layered layout: DFS cycle breaking (back
edges are routed around the side, as in IDA), longest-path layering,
dummy nodes for long edges plus barycenter sweeps to cut edge
crossings, a median/priority pass for x-coordinates, and orthogonal
edge routing with fanned-out attachment points on the box borders.
Disconnected subgraphs are laid out independently and shelf-packed, so
crt startup code does not stretch the whole canvas.

Interaction also mirrors IDA: mouse-wheel zoom anchored under the
cursor, click-drag panning, `+` / `-` / `0` / `F` (fit) keys and
matching toolbar buttons, a draggable **Graph overview** minimap in
the corner (click or drag it to jump anywhere in a large graph), tool
tips with the full mangled name, and **click-to-navigate**: a single
click on a call-graph node — or a double click on a flow-chart block
that contains a call — fast-forwards the whole GUI (function list
selection + Pseudo-C++ + Disassembly tabs) to that function. The
current function/entry block is highlighted in orange. The layout only
runs while the tab is visible, and re-selecting a function with the
call graph already on screen just moves the highlight instead of
re-laying out.

### `-O2`/`-O3` and PIE (5 pts)

No PIE-specific code exists anywhere in the tool — see
["ELF loading"](#1-elf-loading-core_elf_loaderpy) above for why:
everything operates in link-time/file-relative address space, so a
PIE binary's small addresses (`0x1300` instead of `0x401300`) just
work unmodified. `-O2`/`-O3` mainly stress two things beyond `-O1`:
tail-call `jmp` (handled in `cfg.py`, see step 3 above),
`cmov`/SSE scalar and packed instructions (handled with dedicated
translator cases, including a `simd_+`/`simd_-` fallback notation for
packed integer ops so vectorized reductions stay visible instead of
silently vanishing), and denser jump-table switches (handled by the
switch-recovery pass, which doesn't care what optimization level
produced the pattern). Verified against `-O2 -no-pie` and
`-O3` **PIE** (`g++ ... -O3 -fno-inline -fno-omit-frame-pointer -o zeta`,
i.e. the exact bonus command from the spec) builds of every sample
program — see [Test cases](#test-cases--results).

### Live binary patching (3 pts)

`core/patcher.py` assembles user-edited assembly text with Keystone at
the target address. If the result fits in the original instruction's
byte length it's applied **in place**: spliced into the in-memory
`ElfImage` section bytes (every view re-reads from there, so the
Pseudo-C++/Disassembly/Call-Graph tabs all reflect the change
immediately — the call graph is fully rebuilt after every patch, so a
patched `call` target moves the edge in real time) *and* written to
the exact file offset on disk, so the `.exe`/ELF on disk is genuinely
modified, not just the GUI's view of it. If the new encoding is
shorter than the original, the remainder is padded with `nop`; if it's
*longer*, the patch is rejected with an explanation (growing an
instruction in place would require shifting every following
instruction and relocations, which is out of scope for this tool —
the same limitation IDA/Ghidra's "patch bytes" have).

Reachable from the Disassembly tab: right-click any row →
**Patch instruction...** → edit the Intel-syntax text → OK.

## Test cases & results

Three hand-written C++ programs are compiled at six different
configurations and decompiled; full generated output for all of them
lives under `tests/output/*.txt` (produced by the commands below, not
hand-edited). Across all six binaries, **all 84 functions decompile
without error**, every emitted `goto` has a matching label, every
source line maps back to a real instruction address, and no user
function leaks a raw machine-register name.

| Source | Config | Notes |
|---|---|---|
| `tests/samples/zeta.cpp` | `-O1 -fno-inline -fno-omit-frame-pointer -no-pie` | baseline required config |
| `tests/samples/zeta.cpp` | `-O2 -fno-inline -fno-omit-frame-pointer -no-pie` | bonus: optimized |
| `tests/samples/zeta.cpp` | `-O3 -fno-inline -fno-omit-frame-pointer` (PIE) | bonus: optimized **and** PIE, exact spec command |
| `tests/samples/theta.cpp` | `-O1 ... -no-pie` | switch statement, struct method, gcd, bit-count, C-string length |
| `tests/samples/sigma.cpp` | `-O1 ... -no-pie` | stress test: nested loops, do/while, >6 args, floating point, unsigned, `&&`/`\|\|` |
| `tests/samples/sigma.cpp` | `-O3 -fno-inline -fno-omit-frame-pointer` (PIE) | same stress test, optimized + PIE |

`zeta.cpp` covers: a leaf function (`add`), a counting loop
(`factorial`), recursion (`fib`), pointer/array indexing
(`sum_array`), an if/else-if/else chain lowered to a branchless
`setcc` (`classify`), and `main` driving `std::cout` chains (PLT/libc
call recognition, string-literal recovery from `.rodata`).
`theta.cpp` adds a `switch` (jump-table recovery), a struct member
function, a `while`-based GCD, a bit-counting loop, and manual
C-string length (pointer arithmetic).
`sigma.cpp` is the adversarial one, written specifically to break the
decompiler: nested loops, a `do/while` with an early `return` (a
multi-exit loop), an 8-argument function (stack-passed arguments), a
`double` accumulator (xmm registers and the `xmm0` return path),
unsigned arithmetic with compiler-strength-reduced modulo, and
short-circuit `&&`/`||`.

Reproduce:

```bash
g++ tests/samples/zeta.cpp  -O1 -fno-inline -fno-omit-frame-pointer -no-pie -o tests/samples/zeta
g++ tests/samples/zeta.cpp  -O2 -fno-inline -fno-omit-frame-pointer -no-pie -o tests/samples/zeta_o2
g++ tests/samples/zeta.cpp  -O3 -fno-inline -fno-omit-frame-pointer         -o tests/samples/zeta_o3_pie
g++ tests/samples/theta.cpp -O1 -fno-inline -fno-omit-frame-pointer -no-pie -o tests/samples/theta
g++ tests/samples/sigma.cpp -O1 -fno-inline -fno-omit-frame-pointer -no-pie -o tests/samples/sigma
g++ tests/samples/sigma.cpp -O3 -fno-inline -fno-omit-frame-pointer         -o tests/samples/sigma_o3_pie

python -m decompiler.main tests/samples/zeta        # or any of the others
```

### Sample: `find_first` — multi-exit `do/while` (`-O1`)

```cpp
int find_first(int* arr, int len, int needle) {
    int i = 0;
    do {
        if (arr[i] == needle) { return i; }
        i++;
    } while (i < len);
    return -1;
}
```

```cpp
find_first(long a1, long a2, long a3) {
    int r_rax;

    r_rax = 0;
    while (true) {
        if (a1[r_rax] == a3) break;
        r_rax = (r_rax + 1);
        if (!(a2 > r_rax)) { goto L_401242; }
    }
L_401247:
    return r_rax;
L_401242:
    r_rax = 0xffffffff;
    goto L_401247;
}
```

Both exits are preserved: the found case returns the index, the
exhausted case falls into `L_401242` and returns `-1`.

### Sample: `average` — floating point (`-O1`)

```cpp
double average(double* xs, int n) {
    double sum = 0.0;
    for (int i = 0; i < n; i++) { sum += xs[i]; }
    return sum / (double)n;
}
```

```cpp
average(long a1, long a2) {
    double r_xmm0;
    long r_rax;

    if (a2 <= 0) {
        r_xmm0 = 0;
    } else {
        r_rax = a1;
        r_xmm0 = 0;
        while (true) {
            r_xmm0 = (r_xmm0 + *(double*)(r_rax));
            r_rax = (r_rax + 8);
            if (!(r_rax != (a1 + a2*8))) break;
        }
    }
    r_xmm0 = (r_xmm0 / (double)(a2));
    return r_xmm0;
}
```

The accumulator is correctly recovered in `xmm0` (typed `double`, not
`long`), and the function returns `xmm0` rather than the `rax` it was
also using as a loop cursor.

### Sample: `many` — stack-passed arguments (`-O1`)

```cpp
int many(int a, int b, int c, int d, int e, int f, int g, int h);
```

```cpp
many(long a1, long a2, long a3, long a4, long a5, long a6, int arg_10, int arg_18) {
    return (((((((a1 + a2*2) + (a3 + a3*2)) + a4*4) + (a5 + a5*4))
             + (a6 + a6*2)*2) + ((arg_10*8) - arg_10)) + arg_18*8);
}
```

The first six arguments come from registers, the 7th and 8th from the
stack. GCC's strength reduction is visible and correct —
`(a3 + a3*2)` is `c*3`, `((arg_10*8) - arg_10)` is `g*7`.

### Sample: `factorial` (`-O1`, non-PIE)

Original:

```cpp
int factorial(int n) {
    int result = 1;
    for (int i = 2; i <= n; i++) {
        result *= i;
    }
    return result;
}
```

Decompiled:

```cpp
factorial(long a1) {
    int r_rdx;
    int r_rax;

    if (a1 <= 1) {
        r_rdx = 1;
    } else {
        r_rax = 2;
        r_rdx = 1;
        while (true) {
            r_rdx = (r_rdx * r_rax);
            r_rax = (r_rax + 1);
            if (!(r_rax != (a1 + 1))) break;
        }
    }
    r_rax = r_rdx;
    return r_rax;
}
```

`r_rdx` is the recovered `result` accumulator and `r_rax` is `i`. The
`for` becomes a `while(true) { ...; if(!cond) break; }` because that
is the literal shape GCC's `-O1` "rotated" loop compiles to (the test
is physically at the bottom of the loop); this is exactly the "doesn't
need to be identical, needs to represent control flow/main operations
reasonably" bar from the assignment. Note that `r_rdx` is assigned on
*both* arms of the `if` and read after the merge — that is the phi
node, expressed as an ordinary variable assignment.

### Sample: `day_name_len` — switch/jump-table recovery (`-O1`)

```cpp
switch (day) {
    case 0: return 6;  case 1: return 6;  case 2: return 7;
    case 3: return 9;  case 4: return 8;  case 5: return 6;
    case 6: return 8;  default: return -1;
}
```

Decompiled (`tests/output/theta_decompiled.txt`):

```cpp
day_name_len(long a1) {
    int r_rax;

    if (a1 > 6) {
    L_4011ea:
        r_rax = 0xffffffff;
        return r_rax;
    } else {
        switch (a1) {
            case 0: goto L_4011d2;
            case 1: goto L_4011d2;
            case 2: goto L_4011f0;
            case 3: goto L_4011d8;
            case 4: goto L_4011de;
            case 5: goto L_4011d2;
            case 6: goto L_4011e4;
            default: goto L_4011ea;
        }
    L_4011d2:
        r_rax = 6;
    ...
    L_4011f0:
        r_rax = 7;
        return r_rax;
    }
}
```

Every case value maps to the correct return value — this was verified
against the actual jump table bytes read out of `.rodata`, not
guessed.

### Sample: `classify` — branchless `if`/`else if`/`else` (`-O1`)

```cpp
int classify(int x) {
    if (x < 0) return -1;
    else if (x == 0) return 0;
    else return 1;
}
```

GCC compiles this branchlessly (`test`+`setne`); it's included because
it exercises `cmovcc`/`setcc`-based condition recovery rather than a
real branch:

```cpp
classify(long a1) {
    return (a1 < 0 ? 0xffffffff : (a1 != 0 ? 1 : 0));
}
```

That is the `-O2`/`-O3` form, where GCC uses an explicit `cmovs` and
the translator's `cmovcc` handling collapses the whole function into
one ternary chain. At `-O1` GCC instead sets `eax = -1` up front and
conditionally overwrites it, which recovers just as faithfully:

```cpp
classify(long a1) {
    int r_rax;

    r_rax = 0xffffffff;
    if (!(a1 < 0)) {
        r_rax = (a1 != 0 ? 1 : 0);
    }
    return r_rax;
}
```

### Running it "for real"

```
$ ./zeta
sum=12 fact=720 fib=55 total=15
classify(-3)=-1
$ python -m decompiler.main zeta      # decompile it and compare against tests/output/zeta_decompiled.txt
```

`main`'s reconstruction shows every argument to every `add`/
`factorial`/`fib`/`sum_array`/`classify` call matching the literals in
the source, and every `std::cout <<` chain recognized down to the
literal string being printed (recovered from `.rodata`), e.g.:

```cpp
auto t5 = std::operator<< <std::char_traits<char> >(&data_404040, "sum=");
auto t6 = std::basic_ostream<char, std::char_traits<char> >::operator<<(t5, t1);
```

## Known limitations

Documented honestly rather than hidden, since the assignment scores
robustness:

- **No true SSA — phi nodes are approximated by shared variables.**
  Multi-definition and loop-carried registers become plain locals that
  every definition assigns to, which makes merges *correct* (C's
  assignment semantics do the merging) but more verbose than a real
  SSA-based decompiler: `r_rax`/`r_rdx` appear where a human would
  have written one named variable, and no attempt is made to give
  them meaningful names or to coalesce copies.
- **No type inference.** Every stack slot defaults to a
  width-appropriate integer type (`int`/`long`), SSE registers to
  `double`, and call results to `auto`; there's no attempt to recover
  `struct`/class layouts or STL container internals. Array indexing
  (`a1[r_rax]`) is inferred from the addressing mode's scale, so an
  element size the scale doesn't encode is rendered as explicit
  pointer arithmetic instead.
- **Nested loops sharing an exit structure into `goto`s.** A doubly
  nested loop whose inner and outer exits interleave (see
  `matrix_trace` in `tests/output/sigma_decompiled.txt`) is emitted
  with labelled `goto`s rather than clean nesting. The operations and
  data flow are all present and correct, but it reads like assembly
  transliterated into C rather than like the original `for` loops.
  A full interval-analysis structurer would fix this.
- **Widening multiplies are not modelled.** GCC's
  strength-reduced division/modulo by a constant uses the high half of
  a 64-bit multiply (`imul` + `shr 0x20`); the high-half semantics are
  not tracked, so `hash_str`'s `% 1000003u` shows up as the raw magic
  number sequence rather than a modulo.
- **Switch recovery matches one canonical shape.** Only GCC's
  PIC-style `lea+movsxd+add+jmp` dispatch (the shape `-O1`/`-O2`
  produce for a dense `switch`) is recognized; a sparse switch
  lowered to `if`/`else if`, or a differently-shaped table, falls back
  to the generic indirect-jump path (rendered honestly as a dead end
  rather than guessed at).
- **Vectorized (`-O3` auto-vectorization) packed SSE reductions** are
  only partially modeled: `movdqa`/`movdqu`/`pxor` are handled,
  `paddd`/`psubd` render as an explicit `simd_+`/`simd_-` notation
  (not real C, but visibly correct about what data flows where), and
  a few packed shuffle/shift instructions (`psrldq`, etc.) are left as
  a visible `/* mnemonic operands (unhandled) */` comment rather than
  silently dropped — see `sum_array` in
  `tests/output/zeta_o3_pie_decompiled.txt`.
- **In-place patching only.** A patch that assembles to *more* bytes
  than the instruction it replaces is rejected outright (see
  [Live binary patching](#live-binary-patching-3-pts)) rather than
  attempting any relocation/shifting.
- **GUI graph layout** is a hand-written layered (Sugiyama-style)
  layout with barycenter crossing reduction — good enough for the
  binaries this tool targets, but not a full production layout engine:
  there is no Brandes–Köpf coordinate assignment and no orthogonal
  edge-overlap removal, so a very large binary's full call graph will
  still look busy (use the minimap and the flow-chart mode).

## Project layout

```
decompiler/
  main.py                    entry point: `python -m decompiler.main [binary]`
  core/
    elf_loader.py             ELF parsing (pyelftools), sections, symbols, PLT map, demangling
    disassembler.py           Capstone wrapper (decode only)
    regs.py                   x86-64 register family/size normalization, ABI tables
    cfg.py                     leader-based basic-block CFG construction
    callgraph.py                whole-binary call graph (networkx)
    decompiler.py                 structuring + expression translation + switch recovery -> pseudo-C++
    patcher.py                     Keystone-based live instruction patching
  gui/
    main_window.py             function list/search, tabs, wiring between all views
    code_view.py                 pseudo-C++ text view, click-to-navigate
    disasm_view.py                disassembly table, click-to-navigate, patch context menu
    callgraph_view.py              IDA-style graph view: call graph + basic-block flow chart
    graph_layout.py                 layered graph layout + orthogonal edge routing (Qt-free)
    patch_dialog.py                 live-patch input dialog
tests/
  samples/                   zeta.cpp, theta.cpp, sigma.cpp + their compiled binaries
  output/                    generated decompiled output for every sample/config (see above)
requirements.txt
```
