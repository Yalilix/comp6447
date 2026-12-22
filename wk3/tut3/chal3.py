from pwn import *

p = process("./runner")
context.arch = "amd64"

# payload = asm("""
# mov rax, 0
# mov rdi, 0
# mov rsp, 69
# mov rsi, rsp
# mov rdx, 69
# syscall				
# mov rdx, rax
# mov rax, 1
# mov rdi, 1
# mov rsi, rsp	
# syscall				
# """)

shellcode2 = asm('''

                 /* Allocate 528 bytes on stack to hold data */
                 sub rsp, 0x210

                 mov rax, 0
                 mov rdi, 0
                 mov rsi, rsp
                 mov rdx, 0x210
                 syscall

                 mov rdx, rax
                 mov rax, 1
                 mov rdi, 1
                 syscall

''')

# print(payload)

# p.sendlineafter(b"that\n", payload)
p.sendline(shellcode2)

p.sendline(b'Hello world lol test 1 2 3 4 5 6 7 7 8 9 !!!')

print(p.recv(528).decode('utf-8'))

p.interactive()