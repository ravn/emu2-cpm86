#!/usr/bin/env python3
"""
cpm86-core2elf.py -- convert an emu2 CP/M-86 core + Watcom .sym/.map into a
flat 32-bit ELF + core pair (<out>.debug.elf, <out>.debug.core) readable by
standard GDB, LLDB, and CLion.

Why: emu2 dumps 1 MB RAM at flat vaddr 0 with raw 16-bit registers, while
Watcom .sym uses segment-relative 16-bit DWARF (addr_size=2, Watcom reg
numbers, no .debug_frame).  This tool relocates everything to flat physical
addresses (cs_base*16 + off, ss*16 + bp) and emits synthetic .debug_frame CFI
rules using DW_AT_return_address so standard unwinders walk 16-bit frames.

Usage:
    cpm86-core2elf.py <in.core> --sym <in.sym> [--map <in.map>] -o <out_prefix>
"""
from __future__ import annotations
import argparse
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('analyze_core', HERE / 'analyze-core.py')
ac = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ac)

# Non-zero base VMA so LLDB/CLion auto-loads .text without `target modules load`
VMA_BASE = 0x100000


def uleb128(val):
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            b |= 0x80
        out.append(b)
        if not val:
            break
    return bytes(out)


def sleb128(val):
    out = bytearray()
    more = True
    while more:
        b = val & 0x7F
        val >>= 7
        if (val == 0 and (b & 0x40) == 0) or (val == -1 and (b & 0x40) != 0):
            more = False
        else:
            b |= 0x80
        out.append(b)
    return bytes(out)


def pad4(buf):
    rem = len(buf) & 3
    return buf + (b'\x00' * (4 - rem)) if rem else buf


def build_debug_abbrev():
    # 1: DW_TAG_compile_unit (children)
    # 2: DW_TAG_base_type
    # 3: DW_TAG_subprogram (children)
    # 4: DW_TAG_formal_parameter
    # 5: DW_TAG_variable
    entries = [
        (1, 0x11, 1, [(0x03, 0x08), (0x25, 0x08), (0x13, 0x0b), (0x10, 0x06), (0x11, 0x01), (0x12, 0x01)]),
        (2, 0x24, 0, [(0x03, 0x08), (0x3e, 0x0b), (0x0b, 0x0b)]),
        (3, 0x2e, 1, [(0x03, 0x08), (0x3f, 0x0c), (0x11, 0x01), (0x12, 0x01), (0x49, 0x13), (0x40, 0x0a)]),
        (4, 0x05, 0, [(0x03, 0x08), (0x49, 0x13), (0x02, 0x0a)]),
        (5, 0x34, 0, [(0x03, 0x08), (0x49, 0x13), (0x02, 0x0a)]),
    ]
    out = bytearray()
    for code, tag, has_ch, attrs in entries:
        out += uleb128(code) + uleb128(tag) + bytes([has_ch])
        for aname, aform in attrs:
            out += uleb128(aname) + uleb128(aform)
        out += b'\x00\x00'
    out += b'\x00'
    return bytes(out)


def build_debug_line_for_cu(cu_path, rows):
    """Build one DWARF-2 .debug_line unit with flat 32-bit addresses."""
    if not rows:
        return b''
    p = Path(cu_path or 'unknown.c')
    file_name = p.name.encode('utf-8', errors='replace') + b'\x00'
    dir_name = (str(p.parent) + '\x00').encode('utf-8', errors='replace') if str(p.parent) not in ('', '.') else b''

    prologue = bytearray()
    prologue += bytes([1, 1, 0xFB & 0xFF, 14, 10])  # min_insn=1, is_stmt=1, line_base=-5, range=14, op_base=10
    prologue += bytes([0, 1, 1, 1, 1, 0, 0, 0, 1])   # std_opcode_lengths
    if dir_name:
        prologue += dir_name
    prologue += b'\x00'
    prologue += file_name
    prologue += bytes([1 if dir_name else 0, 0, 0])   # dir_idx, mtime, length
    prologue += b'\x00'

    prog = bytearray()
    cur_addr = 0
    cur_line = 1
    first = True
    for flat_addr, _, line, _ in rows:
        if first:
            prog += bytes([0, 5, 2]) + struct.pack('<I', flat_addr)  # DW_LNE_set_address (4B)
            cur_addr = flat_addr
            first = False
        elif flat_addr != cur_addr:
            delta = flat_addr - cur_addr
            if delta > 0:
                prog += bytes([2]) + uleb128(delta)  # DW_LNS_advance_pc
                cur_addr = flat_addr
        if line != cur_line:
            prog += bytes([3]) + sleb128(line - cur_line)  # DW_LNS_advance_line
            cur_line = line
        prog += bytes([1])  # DW_LNS_copy
    prog += bytes([0, 1, 1])  # DW_LNE_end_sequence

    total_len = 2 + 4 + len(prologue) + len(prog)
    return struct.pack('<IHI', total_len, 2, len(prologue)) + bytes(prologue) + bytes(prog)


def build_debug_info_and_line(funcs_by_cu, dlines, seg_phys):
    """Build flat addr_size=4 .debug_info and .debug_line sections."""
    info = bytearray()
    line_sec = bytearray()

    for cu_path, cu_funcs in funcs_by_cu.items():
        # Collect flat line rows belonging to this CU's functions
        cu_rows = []
        for fn in cu_funcs:
            lo = seg_phys(fn['seg'] or 1, fn['low_pc'])
            hi = seg_phys(fn['seg'] or 1, fn['high_pc'])
            for addr, fname, ln, fpath in dlines:
                if fn['low_pc'] <= addr < fn['high_pc']:
                    cu_rows.append((seg_phys(fn['seg'] or 1, addr), fname, ln, fpath))
        cu_rows.sort(key=lambda r: r[0])

        stmt_off = len(line_sec)
        line_sec += build_debug_line_for_cu(cu_path, cu_rows)

        cu_low = min(seg_phys(fn['seg'] or 1, fn['low_pc']) for fn in cu_funcs)
        cu_high = max(seg_phys(fn['seg'] or 1, fn['high_pc']) for fn in cu_funcs)

        cu_start = len(info)
        cu_body = bytearray()
        # Abbrev 1: compile_unit
        cu_body += uleb128(1)
        cu_body += (cu_path or 'unknown.c').encode('utf-8', errors='replace') + b'\x00'
        cu_body += b'Open Watcom C/cpm86-core2elf\x00'
        cu_body += bytes([0x02])  # DW_LANG_C89
        cu_body += struct.pack('<III', stmt_off, cu_low, cu_high)

        # Base types: key -> CU-relative offset
        base_types = {}
        needed_types = {('int', 2, 0x05)}
        for fn in cu_funcs:
            for loc in fn['locals']:
                if loc['artificial'] or loc['fbreg'] is None:
                    continue
                tname = loc['type_name']
                bsz = loc['byte_size'] if loc['byte_size'] in (1, 2, 4, 8) else 2
                enc = 0x07 if ('unsigned' in tname or '*' in tname or tname == 'char') else 0x05
                needed_types.add((tname, bsz, enc))
        for tname, bsz, enc in sorted(needed_types):
            base_types[(tname, bsz)] = 11 + len(cu_body)
            cu_body += uleb128(2) + tname.encode('utf-8', errors='replace') + b'\x00' + bytes([enc, bsz])

        int_ref = base_types[('int', 2)]
        for fn in cu_funcs:
            f_low = seg_phys(fn['seg'] or 1, fn['low_pc'])
            f_high = seg_phys(fn['seg'] or 1, fn['high_pc'])
            cu_body += uleb128(3)
            cu_body += fn['name'].encode('utf-8', errors='replace') + b'\x00'
            cu_body += bytes([1])  # external
            cu_body += struct.pack('<III', f_low, f_high, int_ref)
            cu_body += bytes([1, 0x55])  # DW_AT_frame_base = DW_OP_reg5 (EBP)

            for loc in fn['locals']:
                if loc['artificial'] or loc['fbreg'] is None:
                    continue
                bsz = loc['byte_size'] if loc['byte_size'] in (1, 2, 4, 8) else 2
                tref = base_types.get((loc['type_name'], bsz), int_ref)
                loc_expr = bytes([0x91]) + sleb128(loc['fbreg'])  # DW_OP_fbreg
                acode = 4 if loc['is_param'] else 5
                cu_body += uleb128(acode)
                cu_body += loc['name'].encode('utf-8', errors='replace') + b'\x00'
                cu_body += struct.pack('<I', tref)
                cu_body += bytes([len(loc_expr)]) + loc_expr
            cu_body += b'\x00'  # end subprogram children

        cu_body += b'\x00'  # end CU children
        unit_len = 7 + len(cu_body)  # version(2) + abbr_off(4) + addr_size(1) + body
        info += struct.pack('<IHIB', unit_len, 2, 0, 4) + bytes(cu_body)

    return bytes(info), bytes(line_sec)


def build_debug_frame(funcs, seg_phys, ss_vma):
    """Build synthetic DWARF-2 .debug_frame CFI for 16-bit Watcom frames."""
    # CIE: version=1, aug="", code_align=1, data_align=-4, ra=8 (EIP)
    cie_body = bytearray()
    cie_body += struct.pack('<I', 0xFFFFFFFF)  # CIE_id
    cie_body += bytes([1, 0])                  # version=1, aug=""
    cie_body += uleb128(1) + sleb128(-4) + bytes([8])
    cie_body += bytes([0x0c, 5, 0])            # DW_CFA_def_cfa(reg 5=EBP, off=0)
    cie_padded = pad4(bytes(cie_body))
    out = bytearray(struct.pack('<I', len(cie_padded)) + cie_padded)

    for fn in funcs:
        if fn['ret_fbreg'] is None:
            continue
        f_low = seg_phys(fn['seg'] or 1, fn['low_pc'])
        f_range = max(1, seg_phys(fn['seg'] or 1, fn['high_pc']) - f_low)
        rfb = fn['ret_fbreg']

        # EBP (reg 5) = *(uint16_t*)CFA + ss_vma
        ebp_expr = bytes([0x94, 0x02, 0x0c]) + struct.pack('<I', ss_vma) + bytes([0x22])
        # EIP (reg 8) = *(uint16_t*)(CFA + rfb) + (*(uint16_t*)(CFA + rfb + 2) << 4) + VMA_BASE
        eip_expr = (
            bytes([0x12, 0x23]) + uleb128(rfb) + bytes([0x94, 0x02]) +
            bytes([0x16, 0x23]) + uleb128(rfb + 2) + bytes([0x94, 0x02]) +
            bytes([0x34, 0x24, 0x22, 0x0c]) + struct.pack('<I', VMA_BASE) + bytes([0x22])
        )
        # ESP (reg 4) = CFA + rfb + 4
        esp_expr = bytes([0x23]) + uleb128(rfb + 4)

        fde_body = bytearray()
        fde_body += struct.pack('<III', 0, f_low, f_range)
        for reg, expr in ((5, ebp_expr), (8, eip_expr), (4, esp_expr)):
            fde_body += bytes([0x16]) + uleb128(reg) + uleb128(len(expr)) + expr
        fde_padded = pad4(bytes(fde_body))
        out += struct.pack('<I', len(fde_padded)) + fde_padded

    return bytes(out)


def write_flat_elf(out_path, mem, funcs, syms, dlines, cs_base, ss_base, flat_eip):
    def seg_phys(seg, off):
        return VMA_BASE + (((cs_base + (seg - 1) * 0x1000) * 16 + off) & 0xFFFFF)

    funcs_by_cu = {}
    for fn in funcs:
        funcs_by_cu.setdefault(fn.get('cu_path') or fn.get('cu_name') or 'unknown.c', []).append(fn)

    sec_abbrev = build_debug_abbrev()
    sec_info, sec_line = build_debug_info_and_line(funcs_by_cu, dlines, seg_phys)
    sec_frame = build_debug_frame(funcs, seg_phys, VMA_BASE + ss_base)

    # Build .strtab and .symtab (SHN_INDEX=1 is .text)
    strtab = bytearray(b'\x00')
    symtab = bytearray(b'\x00' * 16)  # STN_UNDEF
    seen_names = set()
    for fn in funcs:
        name = fn['name']
        if name in seen_names:
            continue
        seen_names.add(name)
        noff = len(strtab)
        strtab += name.encode('utf-8', errors='replace') + b'\x00'
        lo = seg_phys(fn['seg'] or 1, fn['low_pc'])
        sz = max(1, seg_phys(fn['seg'] or 1, fn['high_pc']) - lo)
        symtab += struct.pack('<IIIBBH', noff, lo, sz, (1 << 4) | 2, 0, 1)  # STB_GLOBAL, STT_FUNC, .text

    for seg_id, entries in syms.items():
        for off, name in entries:
            if name in seen_names:
                continue
            seen_names.add(name)
            noff = len(strtab)
            strtab += name.encode('utf-8', errors='replace') + b'\x00'
            symtab += struct.pack('<IIIBBH', noff, seg_phys(seg_id, off), 0, (1 << 4) | 2, 0, 1)

    # Assemble sections
    # 0: null, 1: .text (1MB), 2: .debug_info, 3: .debug_abbrev, 4: .debug_line,
    # 5: .debug_frame, 6: .symtab, 7: .strtab, 8: .shstrtab
    shstrtab = bytearray(b'\x00')

    def add_shname(s):
        o = len(shstrtab)
        shstrtab.extend(s.encode('ascii') + b'\x00')
        return o

    ehdr_sz, phdr_sz, shdr_sz = 52, 32, 40
    num_secs = 9
    text_off = 0x1000  # page-aligned for clean PT_LOAD

    names = [0] + [add_shname(n) for n in ('.text', '.debug_info', '.debug_abbrev', '.debug_line', '.debug_frame', '.symtab', '.strtab', '.shstrtab')]
    blobs = [b'', mem, sec_info, sec_abbrev, sec_line, sec_frame, bytes(symtab), bytes(strtab), bytes(shstrtab)]
    # Fix .shstrtab name offset already added; recompute blobs[8]
    blobs[8] = bytes(shstrtab)

    offs = [0] * num_secs
    cur = text_off
    for i in range(1, num_secs):
        cur = (cur + 3) & ~3
        offs[i] = cur
        cur += len(blobs[i])
    shoff = (cur + 3) & ~3

    # ELF32 header (ET_EXEC, EM_386, ELFOSABI_LINUX=3)
    e_ident = b'\x7fELF' + bytes([1, 1, 1, 3]) + b'\x00' * 8
    ehdr = struct.pack('<16sHHIIIIIHHHHHH', e_ident, 2, 3, 1, flat_eip, ehdr_sz, shoff, 0, ehdr_sz, phdr_sz, 1, shdr_sz, num_secs, 8)
    phdr = struct.pack('<8I', 1, text_off, VMA_BASE, VMA_BASE, len(mem), len(mem), 7, 0x1000)

    shdrs = bytearray(b'\x00' * shdr_sz)  # [0] null
    # [1] .text
    shdrs += struct.pack('<10I', names[1], 1, 6, VMA_BASE, offs[1], len(blobs[1]), 0, 0, 16, 0)
    # [2..5] .debug_*
    for i in range(2, 6):
        shdrs += struct.pack('<10I', names[i], 1, 0, 0, offs[i], len(blobs[i]), 0, 0, 1, 0)
    # [6] .symtab (link=7 .strtab, info=1)
    shdrs += struct.pack('<10I', names[6], 2, 0, 0, offs[6], len(blobs[6]), 7, 1, 4, 16)
    # [7] .strtab
    shdrs += struct.pack('<10I', names[7], 3, 0, 0, offs[7], len(blobs[7]), 0, 0, 1, 0)
    # [8] .shstrtab
    shdrs += struct.pack('<10I', names[8], 3, 0, 0, offs[8], len(blobs[8]), 0, 0, 1, 0)

    out = bytearray(shoff + len(shdrs))
    out[0:ehdr_sz] = ehdr
    out[ehdr_sz:ehdr_sz+phdr_sz] = phdr
    for i in range(1, num_secs):
        out[offs[i]:offs[i]+len(blobs[i])] = blobs[i]
    out[shoff:shoff+len(shdrs)] = shdrs
    Path(out_path).write_bytes(bytes(out))


def write_flat_core(out_path, raw_prstatus, mem, flat_eip, flat_ebp, flat_esp):
    prs = bytearray(raw_prstatus)
    # pr_reg starts at offset 72; fields: ebx,ecx,edx,esi,edi,ebp,eax,ds,es,fs,gs,orig_eax,eip,cs,eflags,esp,ss
    struct.pack_into('<I', prs, 72 + 5 * 4, flat_ebp)
    struct.pack_into('<I', prs, 72 + 12 * 4, flat_eip)
    struct.pack_into('<I', prs, 72 + 13 * 4, 0x23)  # flat 32-bit user CS
    struct.pack_into('<I', prs, 72 + 15 * 4, flat_esp)
    struct.pack_into('<I', prs, 72 + 16 * 4, 0x2B)  # flat 32-bit user SS

    note_hdr = struct.pack('<3I', 5, len(prs), 1) + b'CORE\x00\x00\x00\x00'
    note_blob = note_hdr + pad4(bytes(prs))

    ehdr_sz, phdr_sz = 52, 32
    note_off = ehdr_sz + 2 * phdr_sz
    load_off = (note_off + len(note_blob) + 0xFFF) & ~0xFFF

    e_ident = b'\x7fELF' + bytes([1, 1, 1, 3]) + b'\x00' * 8
    ehdr = struct.pack('<16sHHIIIIIHHHHHH', e_ident, 4, 3, 1, 0, ehdr_sz, 0, 0, ehdr_sz, phdr_sz, 2, 40, 0, 0)
    ph_note = struct.pack('<8I', 4, note_off, 0, 0, len(note_blob), 0, 0, 4)
    ph_load = struct.pack('<8I', 1, load_off, VMA_BASE, VMA_BASE, len(mem), len(mem), 7, 0x1000)

    out = bytearray(load_off + len(mem))
    out[0:ehdr_sz] = ehdr
    out[ehdr_sz:ehdr_sz+phdr_sz] = ph_note
    out[ehdr_sz+phdr_sz:ehdr_sz+2*phdr_sz] = ph_load
    out[note_off:note_off+len(note_blob)] = note_blob
    out[load_off:load_off+len(mem)] = mem
    Path(out_path).write_bytes(bytes(out))


def main():
    ap = argparse.ArgumentParser(description='Convert emu2 CP/M-86 core + Watcom .sym to flat ELF + core for GDB/LLDB/CLion')
    ap.add_argument('core', help='input emu2 ELF core file')
    ap.add_argument('--sym', required=True, help='input Watcom DWARF .sym file')
    ap.add_argument('--map', default=None, help='optional Watcom .map file')
    ap.add_argument('-o', '--out-prefix', required=True, help='output prefix (<prefix>.debug.elf, <prefix>.debug.core)')
    args = ap.parse_args()

    regs, mem, _, _, raw_prstatus = ac.parse_elf_core(args.core)
    segs, syms = ac.parse_map(args.map) if args.map else ({}, {})
    funcs, dwarf_syms, dlines = ac.parse_dwarf_sym(args.sym)
    for seg_id, entries in dwarf_syms.items():
        if seg_id not in syms:
            syms[seg_id] = entries
    if not segs and funcs:
        segs[1] = [('DWARF_TEXT', 0, 0xFFFF)]

    cs_base, _ = ac.guess_cs_base(regs, mem, segs)
    if cs_base is None:
        sys.exit('ERROR: could not determine CS_BASE from core + map/sym')

    ss_base = (regs['ss'] * 16) & 0xFFFFF
    flat_ebp = VMA_BASE + ((ss_base + regs['bp']) & 0xFFFFF)
    flat_esp = VMA_BASE + ((ss_base + regs['sp']) & 0xFFFFF)

    if regs['cs'] >= 0x40:
        flat_eip = VMA_BASE + ((regs['cs'] * 16 + regs['ip']) & 0xFFFFF)
    else:
        # IVT/BDOS trap: locate the innermost DWARF function matching regs['bp']
        flat_eip = VMA_BASE + ((cs_base * 16) & 0xFFFFF)
        _, ret_frames = ac.walk_stack(regs, mem, segs, syms, cs_base, 64, funcs, dlines)
        ret_by_off = {off: fn for off, _, _, fn in ret_frames}
        for fn in funcs:
            if fn['ret_fbreg'] is not None and ((regs['bp'] + fn['ret_fbreg']) & 0xFFFF) in ret_by_off:
                # Pick a PC inside the function body (last line if available, else low_pc)
                fn_lines = [a for a, _, _, _ in dlines if fn['low_pc'] <= a < fn['high_pc']]
                pc_off = fn_lines[-1] if fn_lines else fn['low_pc']
                flat_eip = VMA_BASE + (((cs_base + ((fn['seg'] or 1) - 1) * 0x1000) * 16 + pc_off) & 0xFFFFF)
                break

    elf_out = f'{args.out_prefix}.debug.elf'
    core_out = f'{args.out_prefix}.debug.core'
    write_flat_elf(elf_out, mem, funcs, syms, dlines, cs_base, ss_base, flat_eip)
    write_flat_core(core_out, raw_prstatus, mem, flat_eip, flat_ebp, flat_esp)
    print(f'Wrote {elf_out} and {core_out} (CS_BASE=0x{cs_base:04X}, flat EIP=0x{flat_eip:05X}, EBP=0x{flat_ebp:05X})')


if __name__ == '__main__':
    main()
