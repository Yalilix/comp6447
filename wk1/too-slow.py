from pwn import *

HOST = "6447.lol"
PORT = 1002

p = remote(HOST, PORT)
# p = process("./too-slow")

p.recvuntil(b"out!\n")

for i in range(10):
	ext1 = p.recvuntil(b"= ").strip().split(b" ")
	# log.info(f"{ext1}") 
	lhs = int(ext1[0])
	rhs = int(ext1[2])
	# log.info(f"{lhs + rhs}") 
	input1 = str(lhs + rhs).encode()
	p.sendline(input1)
	p.recvuntil(b"Answer!")
	# log.info(f" end of {i}") 	

p.interactive()