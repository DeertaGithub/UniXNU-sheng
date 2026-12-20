#!/usr/bin/env python3
"""Replace kernel_symbols() in patch-xnu-entry-probe.py with a pure-Python
Mach-O symbol parser.

macOS 26's /usr/bin/nm and Homebrew llvm-nm both die with SIGABRT on the
MH_FILESET kernel.macho produced by UniXNU, which aborts the whole payload
build.  This patcher rewrites only kernel_symbols(); the remaining nm uses in
the script operate on small ELF objects and stay on llvm-nm.

Usage: patch_probe_symbols.py [path/to/patch-xnu-entry-probe.py ...]
       (no args -> scripts/patch-xnu-entry-probe.py plus out/*/tree/scripts/)
"""
import sys
from pathlib import Path

MARK = 'def kernel_symbols(kernel):'
TAG = 'pure Python Mach-O parser'

NEW_FUNC = r'''def kernel_symbols(kernel):
    """Address -> name for the kernel's symbols (pure Python Mach-O parser)."""
    import struct
    pairs = []
    f = open(kernel, 'rb')
    header = f.read(32)
    if len(header) != 32:
        raise SystemExit('kernel is too short to be Mach-O')
    magic = struct.unpack_from('<I', header)[0]
    if magic != 0xfeedfacf:
        raise SystemExit('kernel is not a 64-bit Mach-O')
    ncmds = struct.unpack_from('<I', header, 16)[0]

    def commands(base, count):
        off = base + 32
        for _ in range(count):
            f.seek(off)
            cmd, size = struct.unpack('<II', f.read(8))
            if size < 8:
                raise SystemExit('bad load command size')
            yield cmd, size, off
            off += size

    def symbols_at(off):
        f.seek(off)
        _, _, symoff, nsyms, stroff, strsize = struct.unpack('<IIIIII', f.read(24))
        f.seek(stroff)
        strs = f.read(strsize)
        f.seek(symoff)
        blob = f.read(nsyms * 16)
        for i in range(nsyms):
            strx, ntype, nsect, ndesc, value = struct.unpack_from('<IBBHQ', blob, i * 16)
            if ntype & 0xe0 or (ntype & 0x0e) == 0 or not value or not strx:
                continue
            end = strs.find(b'\0', strx)
            if end <= strx:
                continue
            name = strs[strx:end].decode('utf-8', 'replace')
            if name:
                pairs.append((value, name))

    for cmd, size, off in commands(0, ncmds):
        if cmd == 0x2:                  # LC_SYMTAB (plain Mach-O)
            symbols_at(off)
        elif cmd == 0x80000035:        # LC_FILESET_ENTRY (MH_FILESET)
            f.seek(off)
            _, _, vmaddr, fileoff, entry_id, reserved = struct.unpack('<IIQQII', f.read(32))
            f.seek(fileoff)
            entry = f.read(32)
            if entry[:4] != b'\xcf\xfa\xed\xfe':
                continue
            entry_ncmds = struct.unpack_from('<I', entry, 16)[0]
            for sub_cmd, sub_size, sub_off in commands(fileoff, entry_ncmds):
                if sub_cmd == 0x2:
                    symbols_at(sub_off)
    f.close()
    table = {}
    for address, name in sorted(pairs, key=lambda item: item[0]):
        table.setdefault(address, name)
    return table'''


def patch(path):
    p = Path(path)
    s = p.read_text()
    if TAG in s:
        print('already patched:', p)
        return
    start = s.index(MARK)
    end = s.index('\n\n\ndef ', start)
    p.write_text(s[:start] + NEW_FUNC + s[end:])
    print('patched:', p)


if __name__ == '__main__':
    args = sys.argv[1:]
    if not args:
        args = ['scripts/patch-xnu-entry-probe.py']
        args += [str(p) for p in Path('out').glob('*/tree/scripts/patch-xnu-entry-probe.py')]
    for a in args:
        patch(a)
