# Debugging guests that fail under emu2

This is a field manual for post-mortem analysis of CP/M-86 and DOS programs
that misbehave or die under emu2.  The examples are real — each technique
listed here is in the recipe because a bug was missed without it.

## The forensic trio

| Tool | Env var | Output | When |
|---|---|---|---|
| **BDOS/CPU trace log** | `EMU2_DEBUG=dos` (or `int`, `cpu`, `port`, `video`) | `<prog>-<kind>.<n>.log` next to CWD | Trace what the guest *did* |
| **Flat RAM dump** | `EMU2_RAMDUMP=<file>` | 1 MB flat guest physical memory | Inspect guest *state* at exit (FCBs, heap, buffers) |
| **ELF core dump** | `EMU2_COREDUMP=<file>` | Standard ELF32 core with 1 MB `PT_LOAD` + `NT_PRSTATUS` note | Find *where* in the guest you exited — load in gdb / radare2 / Ghidra / pyelftools |

All three can be enabled together.  All three run via `atexit()` so they
fire on normal exit, DOS `INT 21h/4C`, CP/M BDOS 0/143, `print_error()`
exits, `cpu_trap()` exits, and signal-caught exits (`SIGINT`, `SIGTERM`)
— but NOT on `SIGKILL` or `abort()`.

## Lesson 0 — read stderr carefully

**The stderr error you see at the TOP of merged output may be your exit
trigger from mid-run, not a startup warning.**

`emu2`'s stderr is unbuffered; the guest's stdout (via BDOS 2/9) is
block-buffered when piped.  With `> out.txt 2>&1`, stderr writes land
live and the stdout flush happens only at `exit()` — so a `print_error`
from an emu2 internal (like `init_keyboard` failing to open `/dev/tty`)
appears in the file *before* the guest's buffered output, reading like a
startup warning that was recovered from.  It isn't.  It's the exit.

**Rule of thumb:** when you see both `EXIT=1` and a mystery stderr line
at the top, try adding `--unbuffered` to shell wrappers or run with
`stdbuf -oL`, and re-check the order.

## Lesson 1 — use EMU2_COREDUMP first

```sh
$ EMU2_COREDUMP=emu.core emu2 UNZIP.CMD CORNER.ZIP
...
$ file emu.core
emu.core: ELF 32-bit LSB core file, Intel 80386
```

### gdb

```sh
$ gdb -q emu.core
(gdb) set architecture i8086
(gdb) info registers
eax 0x0  ebx 0x0  ecx 0x2500  ...
eip 0xe1  cs 0x0
(gdb) x/8i $cs*16+$eip        # disassemble at the dying instruction
```

GDB disassembles 8086 real-mode correctly with `set architecture i8086`.
Memory views work; breakpoints don't (this is a core file, there is no
live process).  The `cs*16+$eip` trick is how you convert real-mode
segment:offset into the flat virtual address GDB uses for `PT_LOAD`.

### readelf / objdump

```sh
$ readelf -h emu.core      # confirm ELF32, EM_386, ET_CORE
$ readelf -l emu.core      # one PT_NOTE + one PT_LOAD at vaddr 0
$ readelf -n emu.core      # NT_PRSTATUS raw register dump
$ objdump -D -b binary -mi386 -Mintel,i8086 emu.core | less
                           # full flat disasm; add --adjust-vma=-0x118
                           # to re-zero the ELF/note header area
```

### Python (pyelftools)

```python
from elftools.elf.elffile import ELFFile
import struct
with open('emu.core','rb') as fh:
    e = ELFFile(fh)
    for s in e.iter_segments():
        if s.header.p_type == 'PT_LOAD':
            mem = s.data()             # 1 MB flat guest memory, mem[seg*16+off]
    for s in e.iter_segments():
        if s.header.p_type == 'PT_NOTE':
            for n in s.iter_notes():
                if n.n_type == 'NT_PRSTATUS':
                    # pr_reg starts at offset 72 inside i386 prstatus
                    regs = struct.unpack_from('<17I', n.n_desc, 72)
                    ebx,ecx,edx,esi,edi,ebp,eax,ds,es,fs,gs,oax,eip,cs,fl,esp,ss = regs
                    print(f'{cs:04x}:{eip:04x}')
```

### Ghidra / radare2 / IDA

All three open ELF cores natively — no manual load-base or arch nudge
required.  Pick your favourite.

## Lesson 2 — EMU2_RAMDUMP for guest-level state

The core file *is* a superset of the RAM dump (same 1 MB flat image
inside the `PT_LOAD`).  Keep `EMU2_RAMDUMP=` for scripts that just want
a raw 1 MB file with no ELF decoding step, or for pre-core-support
tooling.  New analyses should prefer `EMU2_COREDUMP`.

### Inspecting CP/M state structures

With the flat image in hand (either the raw dump or from the core's
`PT_LOAD`), the forensic targets are:

**File control blocks (FCBs).**  Search for the 36-byte FCB layout —
drive byte, 8-char uppercase space-padded name, 3-char extension:

```sh
$ strings -n 8 ramdump.bin | grep "MYFILE"
$ python3 -c "d=open('ramdump.bin','rb').read(); import re; [print(hex(m.start())) for m in re.finditer(rb'MYFILE  DAT', d)]"
```

Once located, the full FCB fields (`EX`, `S1`, `S2`, `RC`, `CR`, random
record) tell you whether the file was opened, read from, written to, or
left in a half-initialised state.

**Open-handle tables (Watcom dfile_t etc.).**  The near-DGROUP is at
`DS*16`; your runtime library's `dfiles[]` array lives in the data
segment somewhere.  Dumping `DS:0..FFFF` and searching for a filename
anchors the per-handle struct (position, length, flags).

**PSP, DTA, allocation chain.**  Standard CP/M-86 layout starting from
`DS*16 + 0x5C` (default FCB) or wherever the loader placed the PSP.

## Lesson 3 — EMU2_DEBUG for the full BDOS/INT trace

```sh
$ EMU2_DEBUG="dos int" emu2 PROG.CMD args
# produces PROG.CMD-dos.0.log and PROG.CMD-int.0.log
```

`dos` and `int` are dirt-cheap compared to `cpu`.  The trace shows every
BDOS call with function number, FCB contents, resulting AX/BX.  When the
guest claims to have written data but you see no `write random` entry
in the trace — believe the trace.  When the trace shows a tight
sequence of `putchar` calls dumping a `"replace FILE? [y]..."` banner
you didn't expect, your test dir wasn't fresh.

**Always start from an empty temp dir** when reproducing extraction /
write bugs.  A stale output file from a previous run turns the next run
into an interactive overwrite prompt with no TTY — a completely
different code path.

## Case study — "UnZip stops at W8K-1.DAT" (2026-12-09)

Reported symptom: 16-file CORNER.ZIP extraction consistently stops at
file 14 (W8K-1.DAT) with `EXIT=1`.

Wrong guesses the trio ruled out:

1. **"Watcom clib `lib_malloc` truncates FAR→NEAR in large model"** —
   RAM dump confirmed `_FP_BASE(fp)` is `unsigned char *` which is
   FAR in large model.  No truncation.  10 minutes to rule out.
2. **"The write path is corrupted"** — BDOS trace showed no `write
   random` call for W8K-1.DAT.  The failure is *before* writes start.
3. **"Inflate loop is pathological for 8191 bytes"** — total wall time
   0.06s.  It is not a hang.  It is an *early* exit.

Right answer (found via CPU-state instrumentation plus the core dump
CS:IP):

- Core dump shows `CS:IP = 0x0098:0x1F5F` at exit.
- That IP is inside the guest.  But the exit reason wasn't a guest
  BDOS/INT — it was an emu2 internal `print_error()` call from
  `init_keyboard` failing to `open("/dev/tty")`.
- UnZip polls BDOS fn 11 (console status) to check for Ctrl-C abort.
  The first poll in a headless shell triggers emu2's lazy `kbhit()`
  init, which dies.  The file at which it dies depends on polling
  timing — it is not W8K-1.DAT specifically.

Takeaways:

- `EXIT=1` from emu2 matches many unrelated exit paths (`DOS 4C 01`,
  `print_error`, signal-killed `exit_handler`).  Always resolve the
  exit path explicitly before building hypotheses.
- Core dumps + CS:IP are the first lookup, before going deep on guest
  state.  Half of the time you discover the failure is in emu2
  itself, not in the guest.

## Worked example — stack walk from a core file

emu2 is single-threaded, so there is exactly one stack and one unwind
chain.  Here is a full walkthrough using the CORNER.ZIP extraction core:

### Step 1 — pull registers from `NT_PRSTATUS`

```python
import struct
d = open('emu.core','rb').read()
# ELF32 ehdr=52, 2x phdr=32 each.  Note at 0x74; desc starts at 0x74+12+8.
# pr_reg sits 72 bytes into the i386 prstatus layout.
regs = struct.unpack_from('<17I', d, 0x74 + 12 + 8 + 72)
ebx,ecx,edx,esi,edi,ebp,eax,ds,es,fs,gs,oax,eip,cs,fl,esp,ss = regs
```

```
CS:IP = 0000:00E1   SS:SP = 2570:9280   BP = 008C
DS = 3483  ES = 2570
```

`CS = 0x0000` is suspicious — the guest's code segments live at
`0x0098` and above, so this IP cannot be guest code.  Phys 0x000E1 is
inside the **interrupt vector table**.  That means we're caught in
emu2's **`INT 0E0h` entry stub** (the kernel-side of CP/M BDOS), not in
the guest.

### Step 2 — read the stack through the PT_LOAD

```python
MEM = d[0x118:0x118 + 0x100000]   # the 1 MB flat guest image
def rd16(seg, off): a = seg*16+off; return MEM[a] | (MEM[a+1] << 8)
for i in range(8):
    print(f'SS:[{(esp+2*i):04X}] = {rd16(ss, esp+2*i):04X}')
```

```
SS:[9280] = 00A3     <- IP pushed by INT
SS:[9282] = 0098     <- CS pushed by INT
SS:[9284] = 0286     <- FLAGS pushed by INT
```

Classic `INT` push order on 8086: `FLAGS; CS; IP`.  So the guest return
address is `CS:IP = 0098:00A3`.  The instruction *that* executed the
`INT 0E0h` sits two bytes earlier at `0098:00A1` (the `INT imm8`
encoding is `CD E0`).

### Step 3 — map `CS` to a logical segment using the linker map

Watcom large-model CP/M-86 lays out each 64 KB code segment contiguously
starting at a load base.  On this run `DS = 0x3483`.  Looking at the map:

```
Group                           Address              Size
DGROUP                          0005:0000            0000aa78
```

DGROUP is logical segment 5, so code segments 0001..0003 sit **below**
`DS` in 0x1000-paragraph steps.  On another run `DS` was `0x3487` but
`CS` stayed `0x0098` — code load base is stable:

```
logical 0001 (CS)  ->  actual 0x0098
logical 0002 (CS)  ->  actual 0x1098
logical 0003 (CS)  ->  actual 0x2098
```

So `0098:00A1` is `logical 0001:00A1`.  In the map:

```
BEGTEXT                CODE  AUTO  0001:0000  000000a4
crt0lm_TEXT            CODE  AUTO  0001:00a4  00000000
cpm86_TEXT             CODE  AUTO  0001:00b0  00000e05
```

IP `0x00A1` is at offset `0xA1` of BEGTEXT (size `0xA4`) — three bytes
before the end.  Peeking at the memory there:

```
0098:00A1   CD E0       int  0E0h           ; BDOS call
0098:00A3   CB          retf                ; never reached (BDOS 0 = exit)
```

That is **crt0lm's exit idiom** — set `CL=0` (BDOS fn 0, "system reset"),
`int 0E0h`, program over.

### Step 4 — the conclusion the exit code alone can't give

Three independent pieces of evidence confirm UnZip exited **through its
own crt0** rather than being killed by an emu2 internal path or a guest
trap:

1. **Register snapshot**: `CS=0` says we're in the INT stub, not
   mid-instruction in guest code.
2. **Stack top is a clean INT frame**: three consecutive words that
   decode as `IP; CS; FLAGS`, all pointing inside the mapped program.
3. **Instruction before the return address disassembles to `int 0E0h`
   with `CL = 0`** — the canonical "BDOS terminate" sequence.

A failure mode that looked identical to `EXIT=0` on the outside — say a
caller forgetting to clean up some state before calling exit — would
show a different return-site function and a different byte pattern.
This technique catches it.

### GDB in Docker — interactive register/memory inspection

A standard Linux GDB in Docker opens the core file natively, giving an
interactive replacement for the Python scripts in Step 1-2 above.
This works on hosts without a native GDB (e.g. macOS without brew).

```
# Dockerfile.gdb
FROM --platform=linux/amd64 debian:stable-slim
RUN apt-get update -qq && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    gdb file && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["gdb"]
```

Build once (`docker build -t cpm86-gdb -f Dockerfile.gdb .`) and run
against any core:

```sh
docker run --rm -v "$PWD:/w" -w /w cpm86-gdb -batch \
  -ex 'set arch i386' \
  -ex 'core emu.core' \
  -ex 'set arch i8086' \
  -ex 'info registers' \
  -ex 'x/8i $cs*16+$eip' \
  -ex 'x/8xw $ss*16+$esp'
```

**Order matters.**  You must `set arch i386` *before* loading the core
(the core is tagged `EM_386` and GDB refuses it otherwise), then switch
to `set arch i8086` *after* for correct opcode decoding.

What works:

- Full register snapshot (`info registers`).
- Flat memory read at any linear address (`x/16bx 0xe0`).
- Stack dump via `$ss*16+$esp`.
- Interactive REPL — faster than re-running Python for each poke.

What does not work:

- **Watcom DWARF symbols are not read.**  GDB finds the 34 compile
  units in the `.sym` sidecar but reads zero due to Watcom's
  "invalid abbreviation set offset" bug in all non-leaf CUs
  (`maintenance print statistics` → `Number of read CUs: 0`).
  Function name / line resolution from a core address does not work.
- `.debug_aranges` is rejected (`segment_selector_size 2 is not
  supported`) — the DWARF address-range index for fast CU-by-pc lookup
  requires GDB support for 16-bit real-mode segmented addressing in its
  aranges reader, which upstream GDB does not have.
- i8086 disassembler is partially broken: it decodes opcode lengths
  correctly but prints some operands with 32-bit register names
  (`%eax` instead of `ax`).  Opcode mnemonics are right; register
  syntax is misleading on complex instructions.

For source-level analysis use `wdis -s` on the module's `.obj` file
(next section).  GDB-in-docker is for register and memory state only.

### Source-level view with Open Watcom's own tools

If the target was built with `wcc -d1` (or higher), `wdis` can produce
assembler listings with **C source lines interleaved as comments** —
exactly what we need to turn `CS:IP → source line` without any external
debugger:

```sh
# Build with line numbers (cheap: ~200B per .obj, no CMD impact):
wcc -d1 ... -fo=fileio.obj fileio.c

# Later, from a core snapshot:
wdis -a -s fileio.obj > fileio.lst
# fileio.lst:
#
#   ; while(data_left > 0) {
#   L$47:
#   1234  83 7E FA 00        cmp     word ptr -0x6[bp],0x0000
#   ...
```

Workflow for a core post-mortem that stays entirely inside Open Watcom:

1. Extract `CS:IP` from the ELF core's `NT_PRSTATUS` (recipe above).
2. Compute logical segment: `log = (CS - CS_BASE) / 0x1000 + 1`, where
   `CS_BASE` is the actual load paragraph (stable per program — spot it
   once by matching `UNZIP.map`'s DGROUP offset against the core's `DS`).
3. Look up `log:IP` in `UNZIP.map` → the `*_TEXT` module it falls in.
4. `wdis -a -s MODULE.obj > MODULE.lst` and search for the offset.
5. The line above the matching hex-address comment is the C source line.

DWARF emission via `wcc -hd -d2` + `wlink debug dwarf option symfile=X.sym`
also works and produces a standard ELF32 sidecar, but LLVM's dwarfdump
can't resolve 16-bit segmented addresses (`error: non-zero segment
selector size ... is not supported`) and clib's compile units have
corrupted `addr_size` fields.  For CP/M-86 real-mode post-mortem,
**`wdis -s` on the module's `.obj` is the straight path**; DWARF is a
detour that only pays off if you're hooking up a modern debugger.

### Why there's no deeper stack to walk

Single-threaded, and the Watcom `main → exit → crt0lm` chain is all
`near call`/`retn` — those push 16-bit return offsets only, no `CS`.
Watcom doesn't emit DWARF or Linux-style frame info; `BP` is used as a
frame pointer under `-of+/-ol`, so a BP-chain walk works if the compiler
was invoked with those, but UnZip here is built `-ot` (optimize for
time) which may elide `BP`.  For deeper traces:

- Use `BP` cautiously — verify it points back into SS stack range
  (`SP ≤ BP ≤ SP + 64K`) before dereferencing `[BP]` as "saved BP".
- Scan the stack for **words that look like code offsets** — anything
  in `0x0000..<segsize>` where the preceding bytes in that segment are
  a `call` opcode (`E8 xx xx` near, `9A xx xx xx xx` far).  Verifies as
  "yes, that word was pushed by a real call" rather than random data.
- The `-s` section in `UNZIP.map` has the public-symbol list in
  `offset: name` order; grep for the nearest offset below each candidate
  return address to name the function that was executing.

## Scripting the trio

```sh
#!/bin/sh
# dump-and-die.sh — wrap a guest run so every run leaves a core, RAM,
# and BDOS trace next to the CMD file.
set -eu
prog=$1; shift
base=${prog%.CMD}
export EMU2_COREDUMP=$base.core
export EMU2_RAMDUMP=$base.ram
export EMU2_DEBUG=dos
exec emu2 "$prog" "$@"
```

Tiny cost, huge win when something rare fires once at 3 AM.


## 8086 disassembly + C source in debuggers (`--sym` & `cpm86-core2elf.py`)

Standard GDB, LLDB, and CLion lock `elf32-i386` cores to 32-bit disassembly.
Choose the tool based on whether you need real 16-bit 8086 instructions, C
source/variables, or both:

1. **All-in-one 16-bit 8086 disasm + C source + locals (`analyze-core.py`):**
   ```sh
   .venv/bin/python3 tools/analyze-core.py foo.core --map foo.map --sym foo.sym --source-lines 3
   ```
   Uses Capstone (`CS_MODE_16`) for 8086 disassembly at `CS:IP` and a pure-Python
   DWARF-2 reader (supporting `addr_size=2`) for `file:line`, source context, and
   `SS:BP` locals/structs/pointers.

2. **C frames, source lines, and variables in GDB / LLDB / CLion (`cpm86-core2elf.py`):**
   ```sh
   .venv/bin/python3 tools/cpm86-core2elf.py foo.core --sym foo.sym --map foo.map -o foo
   ```
   Relocates code/DWARF to flat physical addresses at `VMA_BASE=0x100000` and
   generates synthetic `.debug_frame` CFI rules from `DW_AT_return_address`:
   - **Docker `gdb`** (mount the source tree at the same path for `list`):
     ```sh
     docker run --rm -v "$PWD:$PWD" cpm86-gdb -batch \
       -ex "file $PWD/foo.debug.elf" -ex "core-file $PWD/foo.debug.core" \
       -ex "bt full" -ex "list"
     ```
   - **CLion / macOS LLDB:** open `foo.debug.elf` + `foo.debug.core`, then run
     `target modules load --file foo.debug.elf .text 0x100000` in the LLDB console
     (note: disassembly in GDB/LLDB/CLion remains 32-bit `i386`).

3. **8086 instructions interleaved with C source (`wdis -s` & raw RAM):**
   - Watcom `wdis -s foo.obj` (on `-d2` objects) gives clean 16-bit 8086 assembly
     interleaved with C source lines.
   - GNU `objdump -D -b binary -m i8086 --start-address=0x... --stop-address=0x... ram.bin`
     disassembles any physical range from an `EMU2_RAMDUMP` image.
