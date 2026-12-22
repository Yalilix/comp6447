from pwn import *

p = process("./runner")
context.arch = "amd64"

# int counter = 0
# while(1):
#     if (counter >= 10){ 
#         printf("You win!\n"); 
#         break; 
#     } else {
#         printf("%d\n",counter); 
#         counter += 1; 
#     }
# }

# int counter = 0
# while (counter < 10){ 
#      printf("%d\n",counter); 
#      counter += 1; 
# }
# printf("You win!\n"); 

# str1 = b"You win!\x0a" + b'\x00' * 7
# print(len(str1))
# owo1 = u64(str1)[:8]
# owo2 = u64(str1)[8:]

# payload = asm(f"""
# 							mov rbx, 0
# 							sub rsp, 8

# 							.loop:
# 							cmp r10, 10
# 							jge .win

# 							mov al, '0'
# 							add al, bl
# 							mov byte ptr [rsp], al
# 							mov byte ptr [rsp+1], 0x0a

							
# 							# printf()
# 							mov rdi, 1
# 							mov rsi, rsp
# 							mov rdx, 2
# 							mov rax, 1
# 							syscall

# 							inc bl
# 							jmp .loop
							
# 							.win:
# 							mov rax, 0
# 							mov rax, {owo2}
# 							push rax
# 							move rax, {owo1}
# 							push rax
														
# 							mov rax, 1
# 							mov rdi, 1
# 							mov rsi, rsp
# 							mov rdx, 9
# 							syscall	
# """)

shellcode4 = asm('''
                 /* Initialize */
                 
                 xor rbx, rbx /* rbx = 0 */
                 sub rsp, 0xa /* 10 bytes */

                 /* While loop */

                 start:

                 cmp rbx, 0xa
                 jge win

                 /* Load "%d\n\x00" in the rax register and push on the stack */

                 xor rax, rax /* rax = 0 */
                 add rax, 0x0a
                 shl rax, 8
                 add rax, 0x30
                 add rax, rbx
                 push rax

                 /* Print Counter */

                 mov rsi, rsp
                 mov rdx, 2
                 mov rdi, 1
                 mov rax, 1
                 syscall

                 /* Update Counter */

                 add rbx, 1
                 pop rax

                 jmp start
                 
                 win:

                 /* Write "You win!\n\x00\x00\x00\x00\x00\x00\x00 */

                 xor rax, rax
                 add rax, 0x0a
                 push rax

                 mov rax, 0x216E697720756F59
                 push rax

                 mov rax, 1
                 mov rdi, 1
                 mov rsi, rsp
                 mov rdx, 9
                 syscall

''')

# print(payload)
p.sendline(shellcode4)

# p.sendlineafter(b"that\n", payload)

p.interactive()