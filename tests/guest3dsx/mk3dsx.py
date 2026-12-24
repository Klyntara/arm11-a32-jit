#!/usr/bin/env python3
"""Convierte un ELF de ARM (enlazado con link.ld y --emit-relocs) en un .3dsx.
Uso: python3 -I mk3dsx.py entrada.elf salida.3dsx
Solo usa la biblioteca estandar. Las reubicaciones absolutas de 32 bits (R_ARM_ABS32) pasan a las tablas del
.3dsx; las saltos y referencias relativas no hacen falta porque las tres zonas conservan su separacion."""
import struct, sys

R_ARM_ABS32, R_ARM_TARGET1, R_ARM_REL32 = 2, 38, 3
REL_OK = {0, 1, 3, 10, 28, 29, 30, 42}   # NONE, PC24, REL32, THM_CALL, CALL, JUMP24, THM_JUMP24, PREL31: relativas o vacias

def main(src, dst):
    d = open(src, 'rb').read()
    if d[:4] != b'\x7fELF' or d[4] != 1 or d[5] != 1:
        sys.exit('no es un ELF32 little-endian')
    shoff, = struct.unpack_from('<I', d, 32)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', d, 46)
    secs = []
    for i in range(shnum):
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from('<IIIIIIIIII', d, shoff + i * shentsize)
        secs.append(dict(name=name, type=typ, addr=addr, off=off, size=size, link=link, info=info))
    stro = secs[shstrndx]['off']
    for s in secs:
        e = d.index(b'\0', stro + s['name'])
        s['n'] = d[stro + s['name']:e].decode()
    by = {s['n']: i for i, s in enumerate(secs)}
    def get(n):
        return secs[by[n]] if n in by else dict(n=n, addr=0, off=0, size=0, type=0)
    text, ro, data, bss = get('.text'), get('.rodata'), get('.data'), get('.bss')
    # los veneers ARM<->Thumb del enlazador guardan una direccion absoluta que --emit-relocs no registra
    for sec in secs:
        if sec['type'] == 2:                                   # SHT_SYMTAB
            strt = secs[sec['link']]['off']
            for k in range(sec['size'] // 16):
                nm, = struct.unpack_from('<I', d, sec['off'] + k * 16)
                e = d.index(b'\0', strt + nm)
                sym = d[strt + nm:e].decode(errors='replace')
                if '_from_arm' in sym or '_from_thumb' in sym or 'veneer' in sym:
                    sys.exit('el enlazador ha creado un veneer (%s): llama a las funciones del otro modo por puntero' % sym)
    if text['addr'] != 0:
        sys.exit('.text debe empezar en 0 (usa link.ld)')
    code_sz = (text['size'] + 3) & ~3
    ro_sz = (ro['size'] + 3) & ~3
    data_end = max(data['addr'] + data['size'], bss['addr'] + bss['size'])
    data_total = ((data_end - data['addr']) + 3) & ~3 if data['size'] or bss['size'] else 0
    bss_sz = (bss['size'] + 3) & ~3
    data_file = data_total - bss_sz
    code = d[text['off']:text['off'] + text['size']].ljust(code_sz, b'\0')
    rod = d[ro['off']:ro['off'] + ro['size']].ljust(ro_sz, b'\0') if ro['size'] else b''
    dat = (d[data['off']:data['off'] + data['size']] if data['size'] else b'').ljust(data_file, b'\0')
    abs_words = [set(), set(), set()]
    for s in secs:
        if s['type'] != 9:      # SHT_REL
            continue
        tgt = secs[s['info']]
        if tgt['n'] not in ('.text', '.rodata', '.data'):
            continue
        idx = {'.text': 0, '.rodata': 1, '.data': 2}[tgt['n']]
        for k in range(s['size'] // 8):
            r_off, r_info = struct.unpack_from('<II', d, s['off'] + 8 * k)
            t = r_info & 0xFF
            if t in (R_ARM_ABS32, R_ARM_TARGET1):
                abs_words[idx].add((r_off - tgt['addr']) // 4)
            elif t not in REL_OK:
                sys.exit('reubicacion ARM tipo %d no soportada en %s+0x%x' % (t, tgt['n'], r_off - tgt['addr']))
    tables, counts = [], []
    for ws in abs_words:
        ents, pos, i, w = [], 0, 0, sorted(ws)
        while i < len(w):
            skip = w[i] - pos
            run = 1
            while i + run < len(w) and w[i + run] == w[i] + run and run < 0xFFFF:
                run += 1
            while skip > 0xFFFF:
                ents.append((0xFFFF, 0)); skip -= 0xFFFF
            ents.append((skip, run))
            pos = w[i] + run
            i += run
        counts.append(len(ents))
        tables.append(b''.join(struct.pack('<HH', a, b) for a, b in ents))
    out = b'3DSX' + struct.pack('<HHIIIIII', 32, 8, 0, 0, code_sz, ro_sz, data_total, bss_sz)
    for c in counts:
        out += struct.pack('<II', c, 0)
    out += code + rod + dat + b''.join(tables)
    open(dst, 'wb').write(out)
    print('%s: codigo %d, rodata %d, datos %d (bss %d), reubicaciones %s' % (dst, code_sz, ro_sz, data_total, bss_sz, counts))

if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
