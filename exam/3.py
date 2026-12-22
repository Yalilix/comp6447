from pwn import *

host = '6447.lol'
port = '6003'
local = './hydra'

context.log_level = "error"

# p = remote(host, port)
p = process(local)


payload = ''
p.sendline(payload);
p.interactive()