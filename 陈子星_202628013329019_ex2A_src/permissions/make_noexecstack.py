"""Create the ELF32 control sample by clearing the executable-stack flag."""
import os
import struct
import sys

SRC = './ret2shellcode'
DST = './ret2shellcode_nx'

data = bytearray(open(SRC, 'rb').read())
if data[:4] != b'\x7fELF' or data[4] != 1:
    raise SystemExit('expected a 32-bit ELF')
e_phoff = struct.unpack_from('<I', data, 0x1c)[0]
e_phentsize = struct.unpack_from('<H', data, 0x2a)[0]
e_phnum = struct.unpack_from('<H', data, 0x2c)[0]

changed = 0
for i in range(e_phnum):
    off = e_phoff + i * e_phentsize
    p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
        struct.unpack_from('<IIIIIIII', data, off)
    if p_type == 0x6474e551:  # PT_GNU_STACK
        print(f'PT_GNU_STACK flags: {p_flags} -> {p_flags & ~1}')
        struct.pack_into('<I', data, off + 24, p_flags & ~1)
        changed += 1
if changed != 1:
    raise SystemExit(f'expected exactly one PT_GNU_STACK, found {changed}')
open(DST, 'wb').write(data)
os.chmod(DST, 0o755)
print(f'wrote {DST}')
