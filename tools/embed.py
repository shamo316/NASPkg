#!/usr/bin/env python3
"""Turn a file into a C array: embed.py <input> <symbol> > out.c"""
import sys

data = open(sys.argv[1], "rb").read()
sym = sys.argv[2]
print(f"const unsigned char {sym}[] = {{")
for i in range(0, len(data), 16):
    print("  " + ", ".join(f"0x{b:02x}" for b in data[i:i + 16]) + ",")
print("  0x00\n};")
print(f"const unsigned int {sym}_len = {len(data)};")
