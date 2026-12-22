from pwn import *

p = process("./runner")
context.arch = "amd64"

# pause()

stringVar = b"HELLO WORLD!!!\n\x00"
owo1 = u64(stringVar[:8])
owo2 = u64(stringVar[8:])

# don't use shellcraft
payload = asm(f"""
mov rax, {owo2}
push rax
mov rax, {owo1}
push rax
							
mov rsi, rsp
mov rdx, 16
mov rax, 1
mov rdi, 1
syscall				
""")

p.sendlineafter(b"that\n", payload)

p.interactive()

# from pwn import *

# p = process("./runner")
# context.arch = "amd64"

# # pause()

# stringVar = "HELLO WORLD!!!\x00\x00"
# owo1 = u64(string[:8])
# owo2 = u64(string[8:])

# # don't use shellcraft
# payload = asm("""
# 							mov rax, 1
# 							mov rdi, 1
# 							mov rax, rip
# 							lea rsi, [rip+hello_word]
# 							mov rdx, 16
# 							syscall


# 							hello_world:
# 								.string "HELLO WORLD!!!"
							
																				
# """)

# p.sendlineafter(b"that\n", payload)

# p.interactive()