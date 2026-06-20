#!/usr/bin/env python3
# Scan a memory dump for live AES-256 key schedules (self-consistent FIPS-197 expansions).
import struct, sys

SBOX = bytes.fromhex(
"637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
"b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
"09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
"d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
"cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
"e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
"ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
"e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")
RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36,0x6c,0xd8,0xab,0x4d]

def expand256(key):  # 32-byte key -> 240-byte (60-word) schedule
    w = [list(key[i*4:i*4+4]) for i in range(8)]
    for i in range(8, 60):
        t = w[i-1][:]
        if i % 8 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[i//8 - 1]
        elif i % 8 == 4:
            t = [SBOX[b] for b in t]
        w.append([w[i-8][j] ^ t[j] for j in range(4)])
    return b''.join(bytes(x) for x in w)

def word8(key):  # cheap: only the first derived word, for fast rejection
    w0 = key[0:4]; w7 = key[28:32]
    rot = bytes((w7[1], w7[2], w7[3], w7[0]))
    return bytes(((w0[0] ^ SBOX[rot[0]] ^ RCON[0]) & 0xff, (w0[1] ^ SBOX[rot[1]]) & 0xff,
                  (w0[2] ^ SBOX[rot[2]]) & 0xff, (w0[3] ^ SBOX[rot[3]]) & 0xff))

path = sys.argv[1] if len(sys.argv) > 1 else 'dumpimg.bin'  # pass the OEP dump path as argv[1]
data = open(path, 'rb').read()
print('scanning %s (%d bytes) for self-consistent AES-256 schedules...' % (path, len(data)))
found = {}
mv = memoryview(data)
for off in range(0, len(data) - 240, 4):
    if mv[off+32:off+36] != word8(data[off:off+32]):
        continue
    key = data[off:off+32]
    if data[off:off+240] == expand256(key):
        h = key.hex()
        if h not in found:
            found[h] = off
            print('  AES-256 KEY @ off %#x: %s' % (off, h))
print('total distinct keys:', len(found))
