#!/usr/bin/env python3
"""verify_fw_header.py - reproduce the T-CON BL1 firmware-header acceptance check on the host.

BL1 (executes from RAM 0x20200000; dumped to analysis/dumps/mem/ram2_20200000.bin) validates a
512-byte slot header like this (routine at 0x202004e0..0x2020062e):
    u32  @+0x000 == 0x5A5AA5A5                      else "magickey error"
    u8   @+0x1F8 == 0x42                            else "type error"
    u24  @+0x1FC..0x1FE (big-endian) = code_size, 0 < size <= 0x3FE00   else "code_size error"
    u8   @+0x1FB == CRC8(body[0:code_size])          else "crc error"   (table-driven, init 0, no final xor)
The byte @+0x1FF is NOT checked by BL1. Nothing slot-specific is checked.

Usage: verify_fw_header.py HEADER.bin BODY.bin
READ-ONLY host tool. It never touches hardware.
"""
import sys, pathlib
TABLE = pathlib.Path(__file__).with_name("bl1_crc8_table.bin").read_bytes()
def crc8(data, init=0):
    c = init
    for b in data: c = TABLE[c ^ b]
    return c
def check(h, body):
    ok = True
    def rep(name, cond, detail):
        nonlocal ok; ok &= cond; print(f"  [{'ok ' if cond else 'BAD'}] {name}: {detail}")
    rep("magic", h[:4] == bytes.fromhex("5a5aa5a5"), h[:4].hex())
    rep("type", h[0x1f8] == 0x42, f"0x{h[0x1f8]:02x}")
    size = (h[0x1fc] << 16) | (h[0x1fd] << 8) | h[0x1fe]
    rep("code_size", 0 < size <= 0x3fe00, f"0x{size:x} ({size})")
    rep("body length", len(body) >= size, f"body has {len(body)} bytes")
    c = crc8(body[:size]); rep("crc8", c == h[0x1fb], f"computed 0x{c:02x}, header 0x{h[0x1fb]:02x}")
    print(f"  (+0x1ff = 0x{h[0x1ff]:02x}, not checked by BL1)")
    return ok
if __name__ == "__main__":
    h = open(sys.argv[1], "rb").read(); b = open(sys.argv[2], "rb").read()
    assert len(h) == 512, "header must be exactly 512 bytes"
    print("PASS" if check(h, b) else "FAIL")
