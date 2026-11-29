from pwn import *

context.log_level = 'error'
for path in ('./ret2shellcode', './ret2shellcode_nx'):
    io = process(path)
    io.recvuntil(b'No system for you this time !!!')
    print(f'== {path}')
    for line in open(f'/proc/{io.pid}/maps'):
        fields = line.split()
        start, end = (int(x, 16) for x in fields[0].split('-'))
        if fields[-1] in ('[stack]', '[heap]') or 0x0804a000 <= start < 0x0804b000:
            print(line.strip())
    io.close()
