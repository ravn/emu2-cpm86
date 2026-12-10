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
    analyze-core.py <core> [--map UNZIP.map] [--sym UNZIP.sym] [--mem-around ADDR]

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
# DWARF-2 (.sym) parsing (pure Python; supports addr_size = 2 and 4)
# ---------------------------------------------------------------------------

def read_elf_sections(path):
    """Return dict {section_name: bytes} for an ELF32 file."""
    d = Path(path).read_bytes()
    if d[:4] != b'\x7fELF' or d[4] != 1:
        sys.exit(f'{path}: not an ELF32 file')
    e_shoff = struct.unpack_from('<I', d, 0x20)[0]
    e_shentsz, e_shnum, e_shstrndx = struct.unpack_from('<HHH', d, 0x2E)
    shstr_hdr = struct.unpack_from('<10I', d, e_shoff + e_shstrndx * e_shentsz)
    shstr = d[shstr_hdr[4] : shstr_hdr[4] + shstr_hdr[5]]

    def cstr(blob, off):
        end = blob.find(b'\x00', off)
        return blob[off:end].decode('utf-8', errors='replace') if end != -1 else ''

    sections = {}
    for i in range(e_shnum):
        sh = struct.unpack_from('<10I', d, e_shoff + i * e_shentsz)
        name = cstr(shstr, sh[0])
        if name:
            sections[name] = d[sh[4] : sh[4] + sh[5]]
    return sections


def read_uleb128(data, off):
    val, shift = 0, 0
    while off < len(data):
        b = data[off]
        off += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return val, off


def read_sleb128(data, off):
    val, shift, b = 0, 0, 0
    while off < len(data):
        b = data[off]
        off += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if (b & 0x80) == 0:
            break
    if b & 0x40:
        val -= (1 << shift)
    return val, off


def parse_abbrev_table(data, off):
    """Parse one DWARF abbreviation table starting at off."""
    abbrevs = {}
    while off < len(data):
        code, off = read_uleb128(data, off)
        if code == 0:
            break
        tag, off = read_uleb128(data, off)
        has_children = data[off] != 0
        off += 1
        attrs = []
        while off < len(data):
            name, off = read_uleb128(data, off)
            form, off = read_uleb128(data, off)
            if name == 0 and form == 0:
                break
            attrs.append((name, form))
        abbrevs[code] = (tag, has_children, attrs)
    return abbrevs


def read_dwarf_form(data, off, form, addr_size, cu_start):
    """Decode one DWARF-2 attribute value; return (value, new_off)."""
    if form == 0x16:  # DW_FORM_indirect
        form, off = read_uleb128(data, off)
    if form == 0x01:  # DW_FORM_addr
        val = int.from_bytes(data[off:off+addr_size], 'little')
        return val, off + addr_size
    if form == 0x03:  # DW_FORM_block2
        n = struct.unpack_from('<H', data, off)[0]
        return data[off+2:off+2+n], off + 2 + n
    if form == 0x04:  # DW_FORM_block4
        n = struct.unpack_from('<I', data, off)[0]
        return data[off+4:off+4+n], off + 4 + n
    if form == 0x05:  # DW_FORM_data2
        return struct.unpack_from('<H', data, off)[0], off + 2
    if form == 0x06:  # DW_FORM_data4
        return struct.unpack_from('<I', data, off)[0], off + 4
    if form == 0x07:  # DW_FORM_data8
        return struct.unpack_from('<Q', data, off)[0], off + 8
    if form == 0x08:  # DW_FORM_string
        end = data.find(b'\x00', off)
        return data[off:end].decode('utf-8', errors='replace'), end + 1
    if form == 0x09:  # DW_FORM_block
        n, off = read_uleb128(data, off)
        return data[off:off+n], off + n
    if form == 0x0a:  # DW_FORM_block1
        n = data[off]
        return data[off+1:off+1+n], off + 1 + n
    if form in (0x0b, 0x0c):  # DW_FORM_data1, DW_FORM_flag
        return data[off], off + 1
    if form == 0x0d:  # DW_FORM_sdata
        return read_sleb128(data, off)
    if form == 0x0f:  # DW_FORM_udata
        return read_uleb128(data, off)
    if form == 0x10:  # DW_FORM_ref_addr
        val = int.from_bytes(data[off:off+addr_size], 'little')
        return val, off + addr_size
    if form == 0x11:  # DW_FORM_ref1
        return cu_start + data[off], off + 1
    if form == 0x12:  # DW_FORM_ref2
        return cu_start + struct.unpack_from('<H', data, off)[0], off + 2
    if form == 0x13:  # DW_FORM_ref4
        return cu_start + struct.unpack_from('<I', data, off)[0], off + 4
    if form == 0x14:  # DW_FORM_ref8
        return cu_start + struct.unpack_from('<Q', data, off)[0], off + 8
    if form == 0x15:  # DW_FORM_ref_udata
        rel, off = read_uleb128(data, off)
        return cu_start + rel, off
    raise ValueError(f'Unsupported DWARF form 0x{form:x}')


def parse_debug_line(line_data, stmt_off):
    """Parse one DWARF-2 .debug_line program at stmt_off.
    Returns list of (addr, filename, line).
    """
    if stmt_off + 10 > len(line_data):
        return []
    unit_len, ver, pro_len = struct.unpack_from('<IHI', line_data, stmt_off)
    unit_end = stmt_off + 4 + unit_len
    min_insn_len = line_data[stmt_off + 10]
    default_is_stmt = line_data[stmt_off + 11] != 0
    line_base = struct.unpack_from('<b', line_data, stmt_off + 12)[0]
    line_range = line_data[stmt_off + 13]
    opcode_base = line_data[stmt_off + 14]
    p = stmt_off + 15 + max(0, opcode_base - 1)
    # include_directories
    while p < unit_end and line_data[p] != 0:
        p = line_data.find(b'\x00', p) + 1
    p += 1
    # file_names
    files = [('<unknown>', '')]
    while p < unit_end and line_data[p] != 0:
        end = line_data.find(b'\x00', p)
        fname = line_data[p:end].decode('utf-8', errors='replace')
        p = end + 1
        _, p = read_uleb128(line_data, p)  # dir_idx
        _, p = read_uleb128(line_data, p)  # mtime
        _, p = read_uleb128(line_data, p)  # length
        files.append((Path(fname).name, fname))
    p = stmt_off + 10 + pro_len

    addr, file_idx, line = 0, 1, 1
    is_stmt = default_is_stmt
    rows = []

    def emit():
        fname, fpath = files[file_idx] if 0 <= file_idx < len(files) else ('<unknown>', '')
        rows.append((addr, fname, line, fpath))

    while p < unit_end:
        op = line_data[p]
        p += 1
        if op == 0:  # extended opcode
            ext_len, p = read_uleb128(line_data, p)
            ext_end = p + ext_len
            if ext_len >= 1:
                ext_op = line_data[p]
                if ext_op == 1:  # DW_LNE_end_sequence
                    emit()
                    addr, file_idx, line = 0, 1, 1
                    is_stmt = default_is_stmt
                elif ext_op == 2:  # DW_LNE_set_address
                    addr = int.from_bytes(line_data[p+1:ext_end], 'little')
                elif ext_op == 3:  # DW_LNE_define_file
                    end = line_data.find(b'\x00', p + 1)
                    raw_fn = line_data[p+1:end].decode('utf-8', errors='replace')
                    files.append((Path(raw_fn).name, raw_fn))
                # ext_op == 4: DW_LNE_WATCOM_set_segment_OLD (ignore segment selector)
            p = ext_end
        elif op < opcode_base:
            if op == 1:    # DW_LNS_copy
                emit()
            elif op == 2:  # DW_LNS_advance_pc
                adv, p = read_uleb128(line_data, p)
                addr += adv * min_insn_len
            elif op == 3:  # DW_LNS_advance_line
                adv, p = read_sleb128(line_data, p)
                line += adv
            elif op == 4:  # DW_LNS_set_file
                file_idx, p = read_uleb128(line_data, p)
            elif op == 5:  # DW_LNS_set_column
                _, p = read_uleb128(line_data, p)
            elif op == 6:  # DW_LNS_negate_stmt
                is_stmt = not is_stmt
            elif op in (7, 8):  # DW_LNS_set_basic_block, DW_LNS_const_add_pc
                if op == 8:
                    addr += ((255 - opcode_base) // line_range) * min_insn_len
            elif op == 9:  # DW_LNS_fixed_advance_pc
                addr += struct.unpack_from('<H', line_data, p)[0]
                p += 2
            else:
                # skip standard operands if any
                pass
        else:
            adj = op - opcode_base
            addr += (adj // line_range) * min_insn_len
            line += line_base + (adj % line_range)
            emit()
    return rows


def parse_dwarf_sym(path):
    """Parse .debug_info/.debug_abbrev/.debug_line from a Watcom .sym ELF file.
    Returns (funcs, dwarf_syms, lines).
    """
    secs = read_elf_sections(path)
    info = secs.get('.debug_info', b'')
    abbrev_sec = secs.get('.debug_abbrev', b'')
    line_sec = secs.get('.debug_line', b'')

    funcs = []
    dwarf_syms = {}
    lines = []

    off = 0
    while off + 11 <= len(info):
        cu_start = off
        unit_len, ver, abbr_off, addr_size = struct.unpack_from('<IHIB', info, off)
        cu_end = off + 4 + unit_len
        off += 11
        abbrevs = parse_abbrev_table(abbrev_sec, abbr_off)

        types = {}  # die_off -> (name, byte_size, target_off, members_or_None)
        cu_name = ''
        cu_path = ''
        stack = []  # stack of (tag, func_or_struct_dict_or_None)

        while off < cu_end:
            die_off = off
            code, off = read_uleb128(info, off)
            if code == 0:
                if stack:
                    stack.pop()
                continue
            tag, has_children, attr_specs = abbrevs[code]
            attrs = {}
            for aname, aform in attr_specs:
                attrs[aname], off = read_dwarf_form(info, off, aform, addr_size, cu_start)

            # Extract DW_AT_segment (0x46) if DW_OP_const2u (0x0a)
            seg_val = 0
            seg_blk = attrs.get(0x46)
            if isinstance(seg_blk, (bytes, bytearray)) and len(seg_blk) >= 3 and seg_blk[0] == 0x0a:
                seg_val = struct.unpack_from('<H', seg_blk, 1)[0]

            cur_node = None
            if tag == 0x11:  # DW_TAG_compile_unit
                cu_path = attrs.get(0x03, '')
                cu_name = Path(cu_path).name
                if 0x10 in attrs and line_sec:  # DW_AT_stmt_list
                    try:
                        lines.extend(parse_debug_line(line_sec, attrs[0x10]))
                    except Exception:
                        pass
            elif tag == 0x24:  # DW_TAG_base_type
                types[die_off] = (attrs.get(0x03, 'base'), attrs.get(0x0b, 2), None, None)
            elif tag == 0x13:  # DW_TAG_structure_type
                members = []
                sname = attrs.get(0x03, '<struct>')
                types[die_off] = (f'struct {sname}', attrs.get(0x0b, 0), None, members)
                cur_node = ('struct', members)
            elif tag == 0x0d:  # DW_TAG_member
                parent_struct = next((n[1] for _, n in reversed(stack) if n and n[0] == 'struct'), None)
                if parent_struct is not None:
                    mloc = attrs.get(0x38)  # DW_AT_data_member_location
                    moff = 0
                    if isinstance(mloc, (bytes, bytearray)) and len(mloc) >= 2 and mloc[0] == 0x23:
                        moff, _ = read_uleb128(mloc, 1)
                    elif isinstance(mloc, int):
                        moff = mloc
                    parent_struct.append({
                        'name': attrs.get(0x03, '?'),
                        'type_off': attrs.get(0x49),
                        'offset': moff,
                    })
            elif tag in (0x0f, 0x16, 0x26, 0x35):  # pointer, typedef, const, volatile
                tname = attrs.get(0x03, '*' if tag == 0x0f else '')
                bsize = attrs.get(0x0b, addr_size if tag == 0x0f else None)
                types[die_off] = (tname, bsize, attrs.get(0x49), None)
            elif tag == 0x2e:  # DW_TAG_subprogram
                low_pc = attrs.get(0x11)
                high_pc = attrs.get(0x12)
                name = attrs.get(0x03, '<anon>')
                ret_loc = attrs.get(0x2a)  # DW_AT_return_address
                ret_fbreg = None
                if isinstance(ret_loc, (bytes, bytearray)) and len(ret_loc) >= 2 and ret_loc[0] == 0x91:
                    ret_fbreg, _ = read_sleb128(ret_loc, 1)
                if low_pc is not None and high_pc is not None:
                    fn_dict = {
                        'name': name,
                        'seg': seg_val,
                        'low_pc': low_pc,
                        'high_pc': high_pc,
                        'ret_fbreg': ret_fbreg,
                        'cu_name': cu_name,
                        'cu_path': cu_path,
                        'locals': [],
                        '_types': types,
                    }
                    funcs.append(fn_dict)
                    cur_node = ('func', fn_dict)
            elif tag in (0x05, 0x34):  # DW_TAG_formal_parameter, DW_TAG_variable
                parent_func = next((n[1] for _, n in reversed(stack) if n and n[0] == 'func'), None)
                if parent_func is not None:
                    loc = attrs.get(0x02)  # DW_AT_location
                    fbreg = None
                    if isinstance(loc, (bytes, bytearray)) and len(loc) >= 2 and loc[0] == 0x91:
                        fbreg, _ = read_sleb128(loc, 1)
                    parent_func['locals'].append({
                        'name': attrs.get(0x03, '?'),
                        'type_off': attrs.get(0x49),
                        'fbreg': fbreg,
                        'is_param': (tag == 0x05),
                        'artificial': bool(attrs.get(0x34, 0)),
                    })
                elif tag == 0x34 and 0x11 in attrs:  # top-level global variable
                    dwarf_syms.setdefault(seg_val or 1, []).append((attrs[0x11], attrs.get(0x03, '?')))
            elif tag == 0x0a and 0x11 in attrs:  # DW_TAG_label
                dwarf_syms.setdefault(seg_val or 1, []).append((attrs[0x11], attrs.get(0x03, '?')))

            if has_children:
                stack.append((tag, cur_node))

        off = cu_end

    # Resolve local variable type names, byte sizes, and struct members
    def resolve_type(types_map, toff, depth=0):
        if toff is None or toff not in types_map or depth > 8:
            return '?', 2, None
        tname, bsize, next_off, members = types_map[toff]
        if next_off is not None:
            sub_name, sub_size, sub_members = resolve_type(types_map, next_off, depth + 1)
            if tname == '*':
                return f'{sub_name}*', bsize or 2, None
            return tname or sub_name, bsize or sub_size, sub_members
        resolved_members = None
        if members:
            resolved_members = []
            for m in members:
                mt, ms, _ = resolve_type(types_map, m['type_off'], depth + 1)
                resolved_members.append({'name': m['name'], 'type_name': mt, 'byte_size': ms, 'offset': m['offset']})
        return tname or '?', bsize or 2, resolved_members

    for fn in funcs:
        tmap = fn.pop('_types')
        for loc in fn['locals']:
            tname, bsize, members = resolve_type(tmap, loc.pop('type_off'))
            loc['type_name'] = tname
            loc['byte_size'] = bsize
            loc['members'] = members

    for s in dwarf_syms.values():
        s.sort()
    lines.sort(key=lambda r: r[0])
    return funcs, dwarf_syms, lines


def resolve_dwarf_func(log_seg, ip, funcs):
    """Find DWARF subprogram covering (log_seg, ip)."""
    for fn in funcs:
        if fn['low_pc'] <= ip < fn['high_pc']:
            if fn['seg'] == 0 or fn['seg'] == log_seg:
                return fn
    return None


def resolve_dwarf_line(ip, lines, fn=None):
    """Find (fname, line, fpath) at or before ip (optionally bounded by fn)."""
    lo = fn['low_pc'] if fn else 0
    best = None
    for row in lines:
        addr, fname, line = row[0], row[1], row[2]
        fpath = row[3] if len(row) > 3 else ''
        if addr < lo:
            continue
        if addr <= ip:
            best = (fname, line, fpath)
        else:
            break
    return best


def read_cstr_preview(mem, phys, maxlen=32):
    """Read a printable ASCII string preview from physical RAM."""
    chars = []
    for i in range(maxlen):
        if phys + i >= len(mem):
            break
        b = mem[phys + i]
        if b == 0:
            break
        chars.append(chr(b) if 32 <= b < 127 else '.')
    return ''.join(chars)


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


def walk_stack(regs, mem, segs, syms, cs_base, n_words=16, funcs=None, lines=None):
    """Dump stack bytes and heuristically tag return addresses."""
    ss, sp = regs['ss'], regs['sp']
    lines_out = []
    frames = []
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
                        fn = resolve_dwarf_func(log_seg, val, funcs or [])
                        if fn:
                            src = resolve_dwarf_line(val, lines or [], fn)
                            src_str = f' [{src[0]}:{src[1]}]' if src else ''
                            tag_info = f'{fn["name"]} + 0x{val - fn["low_pc"]:X}{src_str}'
                            frames.append((off, log_seg, val, fn))
                        else:
                            sym = resolve_sym(log_seg, val, syms)
                            mod = resolve_seg(log_seg, val, segs)
                            tag_info = sym or mod or f'log {log_seg:04X}:{val:04X}'
                        tag = f'  far-ret -> {v2:04X}:{val:04X}  ({tag_info})'
                        break
        lines_out.append(f'SS:[{off:04X}] = {val:04X}{tag}')
    return lines_out, frames


def dump_dwarf_locals(mem, ss, ds, bp, fn):
    """Format local variables, pointers, and struct fields for a frame at SS:BP."""
    out = []
    for loc in fn['locals']:
        if loc['artificial'] or loc['fbreg'] is None:
            continue
        off = (bp + loc['fbreg']) & 0xFFFF
        phys = seg_off_to_phys(ss, off)
        sz = loc['byte_size']
        tname = loc['type_name']
        members = loc.get('members')
        if members:
            fields = []
            for m in members:
                mphys = seg_off_to_phys(ss, (off + m['offset']) & 0xFFFF)
                msz = m['byte_size']
                if msz == 1:
                    mval = f'0x{read_phys8(mem, mphys):02X}'
                elif msz == 4:
                    mlo = read_phys16(mem, mphys)
                    mhi = read_phys16(mem, (mphys + 2) & 0xFFFFF)
                    mval = f'0x{mlo | (mhi << 16):08X}'
                else:
                    mval = f'0x{read_phys16(mem, mphys):04X}'
                fields.append(f'{m["name"]}={mval}')
            val_str = '{' + ', '.join(fields) + '}'
        elif sz == 1:
            raw = read_phys8(mem, phys)
            val_str = f'0x{raw:02X} ({raw})'
        elif sz == 4:
            lo = read_phys16(mem, phys)
            hi = read_phys16(mem, (phys + 2) & 0xFFFFF)
            raw = lo | (hi << 16)
            val_str = f'0x{raw:08X} ({raw})'
            if 'char*' in tname and hi != 0:
                s = read_cstr_preview(mem, seg_off_to_phys(hi, lo))
                val_str = f'{hi:04X}:{lo:04X} -> "{s}"'
        else:
            raw = read_phys16(mem, phys)
            sval = raw - 0x10000 if raw >= 0x8000 else raw
            val_str = f'0x{raw:04X} ({sval})'
            if 'char*' in tname and raw != 0:
                s = read_cstr_preview(mem, seg_off_to_phys(ds, raw))
                val_str += f' -> "{s}"'
        kind = 'param' if loc['is_param'] else 'local'
        sign = '+' if loc['fbreg'] >= 0 else ''
        out.append(f'    {kind:<5} {tname} {loc["name"]} @ [BP{sign}{loc["fbreg"]}] (SS:{off:04X}) = {val_str}')
    return out


def format_source_context(fpath, cu_path, target_line, context=3):
    """Return ±context source lines around target_line if file exists on disk."""
    p = Path(fpath) if fpath and Path(fpath).is_file() else (Path(cu_path) if cu_path and Path(cu_path).is_file() else None)
    if p is None:
        return []
    src_lines = p.read_text(errors='replace').splitlines()
    lo = max(1, target_line - context)
    hi = min(len(src_lines), target_line + context)
    out = []
    for ln in range(lo, hi + 1):
        mark = '->' if ln == target_line else '  '
        out.append(f'    {mark} {ln:4d} | {src_lines[ln - 1]}')
    return out


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description='Post-mortem analyzer for emu2 ELF cores')
    ap.add_argument('core', help='path to ELF core file')
    ap.add_argument('--map', help='Watcom linker .map file', default=None)
    ap.add_argument('--sym', help='Watcom DWARF .sym file', default=None)
    ap.add_argument('--mem-around', help='also dump 64B around this guest linear addr (hex)', default=None)
    ap.add_argument('--stack-words', type=int, default=16)
    ap.add_argument('--disasm-bytes', type=int, default=32)
    ap.add_argument('--source-lines', type=int, default=3, help='source context lines per DWARF frame (0 to disable)')
    args = ap.parse_args()

    regs, mem, _, _, _ = parse_elf_core(args.core)
    segs, syms = parse_map(args.map) if args.map else ({}, {})
    funcs, dwarf_syms, dlines = parse_dwarf_sym(args.sym) if args.sym else ([], {}, [])
    for seg_id, entries in dwarf_syms.items():
        if seg_id not in syms:
            syms[seg_id] = entries
    if not segs and funcs:
        segs[1] = [('DWARF_TEXT', 0, 0xFFFF)]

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
        if regs['cs'] >= 0x40:
            fn = resolve_dwarf_func(cs_log, regs['ip'], funcs)
            if fn:
                src = resolve_dwarf_line(regs['ip'], dlines, fn)
                src_str = f' [{src[0]}:{src[1]}]' if src else ''
                print(f'  DWARF function: {fn["name"]} + 0x{regs["ip"] - fn["low_pc"]:X}{src_str}')
        if sym:  print(f'  Nearest public symbol: {sym}')
        if mod:  print(f'  Module/offset: {mod}')

    print(f'\n=== disasm at CS:IP (phys 0x{seg_off_to_phys(regs["cs"],regs["ip"]):05X}) ===')
    phys = seg_off_to_phys(regs['cs'], regs['ip'])
    for line in disasm_at(mem, phys, args.disasm_bytes, base_addr=regs['ip']):
        print(f'  {line}')

    print(f'\n=== stack ({args.stack_words} words at SS:SP = {regs["ss"]:04X}:{regs["sp"]:04X}) ===')
    stack_lines, ret_frames = walk_stack(regs, mem, segs, syms, cs_base, args.stack_words, funcs, dlines)
    for line in stack_lines:
        print(f'  {line}')

    if funcs and cs_base is not None:
        bp_chain = []
        bp = regs['bp']
        ss = regs['ss']
        for _ in range(16):
            if bp < 0x100 or bp >= 0xFFF0:
                break
            bp_chain.append(bp)
            saved_bp = read_phys16(mem, seg_off_to_phys(ss, bp))
            if saved_bp <= bp:
                break
            bp = saved_bp

        matched = []
        # If CPU is directly inside a DWARF function, regs['bp'] is its frame
        if regs['cs'] >= 0x40:
            cur_fn = resolve_dwarf_func(cs_log, regs['ip'], funcs)
            if cur_fn and bp_chain:
                matched.append((bp_chain[0], cur_fn, regs['ip'], 'active'))
        # Otherwise, check if the innermost BP has a saved return address matching a caller frame
        ret_by_off = {off: (fn, ret_ip) for off, _, ret_ip, fn in ret_frames}
        if not matched and bp_chain:
            inner_bp = bp_chain[0]
            for cand_fn in funcs:
                if cand_fn['ret_fbreg'] is not None:
                    ret_off = (inner_bp + cand_fn['ret_fbreg']) & 0xFFFF
                    if ret_off in ret_by_off:
                        # Confirm cand_fn is not the caller itself unless recursive
                        matched.append((inner_bp, cand_fn, cand_fn['low_pc'], 'innermost BP'))
                        break
        # Match caller frames from ret_frames to the enclosing BP in bp_chain
        for off, log_seg, ret_ip, fn in ret_frames:
            enclosing = [b for b in bp_chain if b > off]
            frame_bp = enclosing[0] if enclosing else None
            if frame_bp is not None and not any(f is fn and b == frame_bp for b, f, _, _ in matched):
                matched.append((frame_bp, fn, ret_ip, 'caller'))
        if matched:
            print(f'\n=== DWARF frames / locals ===')
            for frame_bp, fn, f_ip, role in matched:
                src = resolve_dwarf_line(f_ip, dlines, fn)
                src_str = f' [{src[0]}:{src[1]}]' if src else ''
                print(f'  {fn["name"]} + 0x{f_ip - fn["low_pc"]:X}{src_str} (BP={frame_bp:04X}, {role})')
                if src and args.source_lines > 0:
                    for sline in format_source_context(src[2], fn.get('cu_path', ''), src[1], args.source_lines):
                        print(sline)
                for lline in dump_dwarf_locals(mem, ss, regs['ds'], frame_bp, fn):
                    print(lline)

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
