# intro

## General overview of problems faced

- I had issues understanding what it wanted, like when it said to send it back to me in decimal form, which i did converting the hex to dec via `int(x, 16)`. This however, wasn't the input so it took me quiet a while to figure out. In the end, I found that I need to encode it meaning changing it into a byte format using `.encode()`.

- Since I checked the file via `file ./intro`, it said 64 bits, so I assume
  converting any of the hex to little endian form via `p64` would be the correct input but it wasn't. This was a stupid mistake on my behalf because the hex that they told me to convert into little endian was clearly 4 bytes long, so converting it via `p64`, which requires 8 bytes long, was a dumb mistake on my behalf.

- The repetive functions calls as my knowledge in using the pwntools is at beginner level, so it felt redundant typing the same commands over and over. Would like to learn more techniques as I progress through the course.

## Script/Command used

```python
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

```

## Brief Explaination

- I used binary ninja to see an overview of the binary file in pseudo C.
- When I was extracting the ascii version of hex into dec, i had to use `int` and set the base to 16 to get it in decimal form.
- Whenever I need to send it back, I would encode it into bytes via `.encode()`.
- When there was extra characters behind the value, I would simply replace it with an empty string to remove it.
- using p32 or p64 helps me easily handle conversions to little endian form, similarly with u32 or u64, it made it easy to convert little endians to decimal forms
- finally, i used binary ninja to see the hardcoded string `password` for the final input.

# too slow

## General overview of problems faced

- I had a very silly issue where i did `recvline()` for the entire equation part plus the the scanf waiting part. Since there's no newline given that the scanf is waiting for input, it means that in the second run of the loop, it will wait until scanf gets an input. Thus the character `\n` will arrive after the user gives the input to the scanf, which causes the recvline to hang waiting. I found it the hard way as I was continuously getting too slow but I was convinced my solution was right.

## Script/Command used

```python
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
```

## Brief Explaination

- using binary ninja was extremely useful here. I was able to see how much times i need to get the correct answer in order to break out of the this loop, which would give me the flag.
- the amount of times i need to get the correct anwer was 9 times.
