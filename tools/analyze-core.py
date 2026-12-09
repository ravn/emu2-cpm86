#!/usr/bin/env python3
"""
analyze-core.py -- post-mortem analyzer for emu2 ELF core dumps.

Reads a core produced by EMU2_COREDUMP and prints everything an engineer
needs to form a first hypothesis in under 5 seconds:

  * register snapshot + exit-site classification
  * 16-bit disassembly at CS:IP (via capstone)
  * stack walk with return-address candidates annotated against a .map file
  * guest region hints from DS (DGROUP / PSP / FCB area)
  * instruction-byte heuristic: is CS:IP inside code or garbage (IVT/data)?

Usage:
    analyze-core.py <core> [--map UNZIP.map] [--symdump] [--mem-around ADDR]

Deliberately written to be grepable and re-runnable; the output is for
Claude or a human to quote verbatim without needing follow-up queries.
No external deps beyond capstone (optional — the analyzer degrades
gracefully if it's not present and does raw hex instead).
"""
from __future__ import annotations
import argparse
import re
import struct
import sys
from pathlib import Path

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_16
    HAVE_CAPSTONE = True
except ImportError:
    HAVE_CAPSTONE = False


# ---------------------------------------------------------------------------
# ELF core parsing
# ---------------------------------------------------------------------------

def parse_elf_core(path):
    """Return (regs_dict, mem_bytes, load_vaddr, load_size, raw_prstatus)."""
    d = Path(path).read_bytes()
    if d[:4] != b'\x7fELF':
        sys.exit(f'{path}: not an ELF file')
    if d[4] != 1:
        sys.exit(f'{path}: expected ELFCLASS32, got {d[4]}')

    # ELF32 header fields we need
    e_phoff    = struct.unpack_from('<I', d, 0x1C)[0]
    e_phentsz  = struct.unpack_from('<H', d, 0x2A)[0]
    e_phnum    = struct.unpack_from('<H', d, 0x2C)[0]

    regs = None
    mem = None
    load_vaddr = None
    load_size = None
    raw_prstatus = None

    for i in range(e_phnum):
        pheader = d[e_phoff + i*e_phentsz : e_phoff + (i+1)*e_phentsz]
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack_from('<6I', pheader)
        if p_type == 4:  # PT_NOTE
            off = p_offset
            end = p_offset + p_filesz
            while off < end:
                namesz, descsz, ntype = struct.unpack_from('<3I', d, off)
                name_off = off + 12
                desc_off = name_off + ((namesz + 3) & ~3)
                next_off = desc_off + ((descsz + 3) & ~3)
                if ntype == 1:  # NT_PRSTATUS
                    reg_off = desc_off + 72  # pr_reg offset in i386 prstatus
                    fields = struct.unpack_from('<17I', d, reg_off)
                    (ebx,ecx,edx,esi,edi,ebp,eax,ds,es,fs,gs,
                     oax,eip,cs,eflags,esp,ss) = fields
                    regs = dict(
                        ax=eax&0xFFFF, bx=ebx&0xFFFF, cx=ecx&0xFFFF, dx=edx&0xFFFF,
                        si=esi&0xFFFF, di=edi&0xFFFF, bp=ebp&0xFFFF, sp=esp&0xFFFF,
                        ip=eip&0xFFFF,
                        cs=cs&0xFFFF, ds=ds&0xFFFF, es=es&0xFFFF, ss=ss&0xFFFF,
                        fs=fs&0xFFFF, gs=gs&0xFFFF,
                        flags=eflags&0xFFFF)
                    raw_prstatus = d[desc_off:desc_off+descsz]
                off = next_off
        elif p_type == 1:  # PT_LOAD
            mem = d[p_offset : p_offset + p_filesz]
            load_vaddr = p_vaddr
            load_size = p_memsz

    if regs is None:
        sys.exit(f'{path}: no NT_PRSTATUS in note segment')
    if mem is None:
        sys.exit(f'{path}: no PT_LOAD in core')
    return regs, mem, load_vaddr, load_size, raw_prstatus


def read_phys16(mem, addr):
    return mem[addr] | (mem[addr+1] << 8)

def read_phys8(mem, addr):
    return mem[addr]

def seg_off_to_phys(seg, off):
    return ((seg & 0xFFFF) * 16 + (off & 0xFFFF)) & 0xFFFFF


# ---------------------------------------------------------------------------
# UNZIP.map parsing (Watcom linker map)
# ---------------------------------------------------------------------------

SEG_RE  = re.compile(r'^(\S+_TEXT)\s+CODE\s+AUTO\s+(\w+):(\w+)\s+(\w+)')
SYM_RE  = re.compile(r'^(\w+):(\w+)\s+(\S+)\s*$')
BEGTEXT_RE = re.compile(r'^(BEGTEXT)\s+CODE\s+AUTO\s+(\w+):(\w+)\s+(\w+)')

def parse_map(path):
    """Return dict logical_seg -> list of (name, start_off, size).
    Also returns a 'symbols' dict logical_seg -> list of (off, symbol_name).
    """
    segs = {}  # log_seg -> [(name, off, size)]
    syms = {}  # log_seg -> [(off, name)]
    for line in Path(path).read_text(errors='ignore').splitlines():
        m = SEG_RE.match(line) or BEGTEXT_RE.match(line)
        if m:
            name, seg, off, size = m.group(1), int(m.group(2),16), int(m.group(3),16), int(m.group(4),16)
            segs.setdefault(seg, []).append((name, off, size))
            continue
        m = SYM_RE.match(line)
        if m:
            seg, off, name = int(m.group(1),16), int(m.group(2),16), m.group(3)
            # Filter: only real public symbols (end in _ in Watcom)
            if name.endswith('_') or name.startswith('_'):
                syms.setdefault(seg, []).append((off, name))
    # sort symbols by offset for bisect
    for s in syms.values():
        s.sort()
    return segs, syms


def resolve_seg(logical_seg, ip, segs):
    if logical_seg not in segs:
        return None
    for name, off, size in sorted(segs[logical_seg], key=lambda x: x[1]):
        if off <= ip < off + size:
            return f'{name}+0x{ip-off:X} (module size 0x{size:X})'
    return None

def resolve_sym(logical_seg, ip, syms):
    """Find nearest symbol at or before ip in logical_seg."""
    if logical_seg not in syms:
        return None
    s = syms[logical_seg]
    best = None
    for off, name in s:
        if off <= ip:
            best = (off, name)
        else:
            break
    if best:
        return f'{best[1]} + 0x{ip - best[0]:X}'
    return None


# ---------------------------------------------------------------------------
# Heuristics
# ---------------------------------------------------------------------------

def classify_exit_site(regs, mem):
    """Return a human-readable classification of where the CPU was at exit."""
    cs, ip = regs['cs'], regs['ip']
    phys = seg_off_to_phys(cs, ip)
    hints = []
    if cs == 0 and ip < 0x400:
        hints.append('CS:IP inside IVT (0:0000-0:03FF) — emu2 INT entry stub or warm-boot')
    if cs == 0 and 0xE0 <= ip <= 0xE2:
        hints.append('specifically at INT 0E0h handler entry (CP/M BDOS dispatch)')
    if cs == 0 and 0x80 <= ip <= 0xFF:
        hints.append('or in low IVT region used by emu2 for internal INT stubs')
    # Look at bytes at CS:IP
    bytes_here = bytes(mem[phys:phys+8])
    if bytes_here.startswith(b'\x00\x00\x00'):
        hints.append('bytes at CS:IP are 00 00 00... — likely data/IVT, not code')
    if bytes_here.startswith(b'\xcd'):
        hints.append(f'bytes start with CD {bytes_here[1]:02X} — pending INT {bytes_here[1]:02X}h')
    if bytes_here.startswith(b'\xcb'):
        hints.append('bytes start with CB — RETF (clean return from a far call)')
    return hints


def guess_cs_base(regs, mem, segs):
    """Find the paragraph at which the guest's code segments are loaded.

    Strategy:
      1. If regs.cs looks plausible (low mem, >=0x40 to skip IVT) and we
         can map it to a known logical segment, use it directly.
      2. Otherwise CS=0 (or very low) means we trapped into an emu2 INT
         stub; the real guest caller is on the stack as a far-ret pair
         near SS:SP.  Walk the first ~10 words looking for (ip, cs)
         pairs where cs is plausible.

    Returns (cs_base_paragraph, logical_seg_of_current_cs or guest_cs_seg).
    """
    cs = regs['cs']
    if not segs:
        return None, None

    def try_cs(cs_val):
        for log in sorted(segs.keys()):
            cand = cs_val - (log-1) * 0x1000
            if 0x40 <= cand < 0x2000:  # skip IVT/BIOS-data region
                return cand, log
        return None

    # 1. direct CS
    direct = try_cs(cs)
    if direct and cs >= 0x40:
        return direct

    # 2. recover from stack: look for a far-ret pair (ip_word, cs_word)
    ss, sp = regs['ss'], regs['sp']
    for i in range(10):
        ip_word = read_phys16(mem, seg_off_to_phys(ss, (sp + 2*i) & 0xFFFF))
        cs_word = read_phys16(mem, seg_off_to_phys(ss, (sp + 2*i + 2) & 0xFFFF))
        if cs_word >= 0x40:
            cand = try_cs(cs_word)
            if cand:
                return cand

    return None, None


# ---------------------------------------------------------------------------
# Disassembly + stack walk
# ---------------------------------------------------------------------------

def disasm_at(mem, phys, n_bytes=24, base_addr=None):
    base_addr = base_addr if base_addr is not None else phys
    data = bytes(mem[phys:phys+n_bytes])
    if not HAVE_CAPSTONE:
        return [f'{base_addr+i:05X}: {b:02X}' for i,b in enumerate(data[:16])]
    md = Cs(CS_ARCH_X86, CS_MODE_16)
    out = []
    for insn in md.disasm(data, base_addr):
        hex_bytes = ' '.join(f'{b:02X}' for b in insn.bytes)
        out.append(f'{insn.address:05X}: {hex_bytes:<18} {insn.mnemonic} {insn.op_str}')
    if not out:
        out = [f'{base_addr:05X}: {" ".join(f"{b:02X}" for b in data[:16])}  (not decodable)']
    return out


def walk_stack(regs, mem, segs, syms, cs_base, n_words=16):
    """Dump stack bytes and heuristically tag return addresses."""
    ss, sp = regs['ss'], regs['sp']
    lines = []
    for i in range(n_words):
        off = (sp + 2*i) & 0xFFFF
        phys = seg_off_to_phys(ss, off)
        val = read_phys16(mem, phys)
        tag = ''
        # Heuristic 1: pair (val, next_val) looks like a far return IP:CS
        # Skip all-zero pairs (uninitialised stack) and val==0 (unlikely IP)
        if i+1 < n_words and val != 0:
            v2 = read_phys16(mem, seg_off_to_phys(ss, (sp + 2*(i+1)) & 0xFFFF))
            # Is v2 a plausible CS? (close to CS_BASE in 0x1000 steps, and >= 0x40)
            if cs_base is not None and v2 >= 0x40:
                for k in range(8):
                    if v2 == cs_base + k*0x1000:
                        log_seg = k + 1
                        sym = resolve_sym(log_seg, val, syms)
                        mod = resolve_seg(log_seg, val, segs)
                        tag_info = sym or mod or f'log {log_seg:04X}:{val:04X}'
                        tag = f'  far-ret -> {v2:04X}:{val:04X}  ({tag_info})'
                        break
        lines.append(f'SS:[{off:04X}] = {val:04X}{tag}')
    return lines


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description='Post-mortem analyzer for emu2 ELF cores')
    ap.add_argument('core', help='path to ELF core file')
    ap.add_argument('--map', help='Watcom linker .map file', default=None)
    ap.add_argument('--mem-around', help='also dump 64B around this guest linear addr (hex)', default=None)
    ap.add_argument('--stack-words', type=int, default=16)
    ap.add_argument('--disasm-bytes', type=int, default=32)
    args = ap.parse_args()

    regs, mem, _, _, _ = parse_elf_core(args.core)
    segs, syms = parse_map(args.map) if args.map else ({}, {})

    print(f'=== core: {args.core} ===')
    print(f'AX={regs["ax"]:04X} BX={regs["bx"]:04X} CX={regs["cx"]:04X} DX={regs["dx"]:04X}')
    print(f'SI={regs["si"]:04X} DI={regs["di"]:04X} BP={regs["bp"]:04X} SP={regs["sp"]:04X}')
    print(f'CS:IP = {regs["cs"]:04X}:{regs["ip"]:04X}   SS={regs["ss"]:04X} DS={regs["ds"]:04X} ES={regs["es"]:04X}')
    print(f'FLAGS = {regs["flags"]:04X}')

    print(f'\n=== exit-site classification ===')
    hints = classify_exit_site(regs, mem)
    if hints:
        for h in hints: print(f'  * {h}')
    else:
        print('  (no special hints — looks like ordinary guest code)')

    cs_base, cs_log = guess_cs_base(regs, mem, segs) if segs else (None, None)
    if cs_base is not None:
        print(f'\n=== CS_BASE heuristic ===')
        print(f'  Best guess CS_BASE = 0x{cs_base:04X}, current CS is logical segment 0x{cs_log:04X}')
        sym = resolve_sym(cs_log, regs['ip'], syms)
        mod = resolve_seg(cs_log, regs['ip'], segs)
        if sym:  print(f'  Nearest public symbol: {sym}')
        if mod:  print(f'  Module/offset: {mod}')

    print(f'\n=== disasm at CS:IP (phys 0x{seg_off_to_phys(regs["cs"],regs["ip"]):05X}) ===')
    phys = seg_off_to_phys(regs['cs'], regs['ip'])
    for line in disasm_at(mem, phys, args.disasm_bytes, base_addr=regs['ip']):
        print(f'  {line}')

    print(f'\n=== stack ({args.stack_words} words at SS:SP = {regs["ss"]:04X}:{regs["sp"]:04X}) ===')
    for line in walk_stack(regs, mem, segs, syms, cs_base, args.stack_words):
        print(f'  {line}')

    if args.mem_around:
        addr = int(args.mem_around, 16)
        print(f'\n=== memory around 0x{addr:05X} ===')
        lo, hi = max(0, addr-32), min(0x100000, addr+32)
        for base in range(lo, hi, 16):
            row = ' '.join(f'{mem[base+i]:02X}' for i in range(16))
            ascii = ''.join(chr(b) if 32 <= b < 127 else '.' for b in mem[base:base+16])
            marker = ' <--' if base <= addr < base+16 else ''
            print(f'  {base:05X}: {row}  {ascii}{marker}')

if __name__ == '__main__':
    main()
