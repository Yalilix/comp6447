from pwn import *

HOST = "6447.lol"
PORT = 1001

p = remote(HOST, PORT)
p.recvuntil(b"{")

ext1 = p.recvline().strip().replace(b"}", b"")
# log.info(f"result: {ext1}")
input1 = int(ext1, 16)
# log.info(f"result: {input1}")
p.sendline(str(input1).encode())

p.recvuntil(b"MINUS ")

ext2 = p.recvline().strip().replace(b'!', b'')
input2 = hex(input1 - int(ext2, 16)).encode()
p.sendline(input2)

p.sendline(p32(input1))

p.recvuntil(b"line)\n")

ext3 = p.recvline().strip()
input3 = str(u32(ext3)).encode()
p.sendline(input3)

p.sendline(hex(u32(ext3)).encode())

p.recvuntil(b"is ")
ext4 = p.recvline().strip().split(b" ")
log.info(f"result: {ext4}")
lhs = int(ext4[0])
rhs = int(ext4[2].replace(b'?', b''))

input4 = str(lhs + rhs).encode()
p.sendline(input4)

p.recvuntil(b"decimal: ")
ext5 = p.recvline().strip()
input5 = str(int(ext5, 16)).encode()
p.sendline(input5)

p.recvuntil(b"decimal: ")
ext6 = p.recvline().strip()
input6 = str(u64(ext6)).encode()

p.sendline(input6)

p.sendline("password")

p.interactive()
