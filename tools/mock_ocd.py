#!/usr/bin/env python3
"""Minimal fake OpenOCD TCL server for dry-running the tools in this directory. No hardware involved.

Usage: mock_ocd.py PORT {master|slave} {zero|hdr|junk} [GLITCH] [WRITEMODE] [BOOTMODE]
  zero/hdr/junk  content of eMMC sector 0 (blank, valid header copy, garbage)
  GLITCH         none:0 | nostart:N | lostbp:N   inject a debug-link glitch every N read calls
  WRITEMODE      wok | wfail | wbad              behaviour of the first simulated sector write
  BOOTMODE       bootok | pollfail               outcome of a simulated boot
It needs local firmware dumps under analysis/dumps/emmc/ (not part of the repository).
"""
import socket, sys, re, struct, pathlib, hashlib
REPO = pathlib.Path(__file__).resolve().parent.parent
R = REPO / "analysis/dumps"
port, role, lba0mode = int(sys.argv[1]), sys.argv[2], sys.argv[3]
glitch = sys.argv[4] if len(sys.argv) > 4 else "none:0"
gkind, gn = glitch.split(":")[0], int(glitch.split(":")[1]); nres = 0
body = (R/"emmc/fw2_body_500200.bin").read_bytes(); rest = (R/"emmc/fw1_rest_040000.bin").read_bytes()
hdr = (R/"emmc/fw2_header_500000.bin").read_bytes()
overlay = {}          # sector address -> 512 bytes written through the fake emmc_write_retry3
wmode = sys.argv[5] if len(sys.argv) > 5 else "wok"     # wok | wfail (rc=1, nothing stored) | wbad (rc=0 but garbage stored)
nwrites = 0
bootmode = sys.argv[6] if len(sys.argv) > 6 else "bootok"   # bootok | pollfail
def emmc(addr, n):
    out = bytearray()
    for a in range(addr, addr + n, 512):
        if a in overlay: out += overlay[a]; continue
        slot = a % 0x500000 if a < 0xA00000 else None
        if a == 0: s = {"zero": bytes(512), "hdr": hdr, "junk": b"\x11" * 512}[lba0mode]
        elif 0x4700000 <= a < 0x4701000: s = bytes(512)
        elif a == 0x500000: s = hdr
        elif slot is not None and 0x200 <= slot < 0x40000: s = body[slot - 0x200: slot - 0x200 + 512]
        elif slot is not None and 0x40000 <= slot < 0xB0000: s = rest[slot - 0x40000: slot - 0x40000 + 512]
        else: s = hashlib.sha256(struct.pack("<Q", a)).digest() * 16
        out += s
    return bytes(out)
mem = {}; regs = {n: 0 for n in ["pc", "sp", "lr", "xPSR"] + [f"r{i}" for i in range(13)]}
state = "running"; bps = set(); ncalls = 0
CRCT = (REPO / "tools/bl1_crc8_table.bin").read_bytes()
def bl1_accepts_fw1():
    h = emmc(0, 512)
    if h[:4] != bytes.fromhex("5a5aa5a5") or h[0x1F8] != 0x42: return False
    size = (h[0x1FC] << 16) | (h[0x1FD] << 8) | h[0x1FE]
    if not 0 < size <= 0x3FE00: return False
    c = 0
    for b in emmc(0x200, (size + 511) // 512 * 512)[:size]: c = CRCT[c ^ b]
    return c == h[0x1FB]
def load_fw(slot_base=0x500000):
    for i, b in enumerate(emmc(slot_base + 0x200, 0x3C800)): mem[i] = b
def rd8(a):
    if 0xE0002008 <= a < 0xE0002008 + 32:      # FPB comparators (rev 2: addr | 1)
        i, k = divmod(a - 0xE0002008, 4); l = sorted(bps)
        return ((l[i] | 1) if i < len(l) else 0).to_bytes(4, "little")[k]
    if a == 0x5830017C + 1: return 0xEC if role == "slave" else 0x6C
    return mem.get(a, 0)
def handle(c):
    global state, ncalls, nres
    if c == "chip.cpu curstate": return state
    m = re.match(r"read_memory (0x[0-9a-f]+) (\d+) (\d+)$", c)
    if m:
        a, w, n = int(m[1], 0), int(m[2]) // 8, int(m[3])
        return " ".join("0x%x" % int.from_bytes(bytes(rd8(a + i * w + k) for k in range(w)), "little") for i in range(n))
    m = re.match(r"write_memory (0x[0-9a-f]+) (\d+) \{(.*)\}$", c)
    if m:
        a, w = int(m[1], 0), int(m[2]) // 8
        for i, v in enumerate(m[3].split()):
            for k, b in enumerate(int(v, 0).to_bytes(w, "little")): mem[a + i * w + k] = b
        return ""
    if c == "reset halt":
        mem.clear(); fw1 = bl1_accepts_fw1(); load_fw(0 if fw1 else 0x500000)
        mem[0x40100094] = 0xA if fw1 else 0xB; mem[0x200016B4] = 0 if fw1 else 1; mem[0x200016B8] = 0 if fw1 else 1
        regs.update(pc=0x1000130C, sp=0x20020000); state = "halted"; return "target halted due to debug-request"
    if c == "halt": state = "halted"; return ""
    m = re.match(r"bp (0x[0-9a-f]+) 2 hw$", c)
    if m: bps.add(int(m[1], 0)); return ""
    m = re.match(r"rbp (0x[0-9a-f]+)$", c)
    if m: bps.discard(int(m[1], 0)); return ""
    if c == "resume":
        if regs["pc"] == 0x6DD4:
            global nwrites
            assert (regs["r0"], regs["r1"], regs["r3"]) == (0, 0x2021C000, 0x200) and regs["r2"] in (0, 0x6600) and mem.get(regs["sp"], 0) == 0, \
                "MOCK: write call with unexpected arguments"
            data = bytes(mem.get(regs["r1"] + i, 0) for i in range(512)); nwrites += 1
            sys.stderr.write(f"MOCK WRITE #{nwrites} to {regs['r2']:#x}, sha-prefix {hashlib.sha256(data).hexdigest()[:16]}, mode {wmode}\n"); sys.stderr.flush()
            if wmode == "wfail" and nwrites == 1: regs["r0"] = 1
            elif wmode == "wbad" and nwrites == 1: overlay[regs["r2"]] = b"\x5a" * 512; regs["r0"] = 0
            else: overlay[regs["r2"]] = data; regs["r0"] = 0
            regs["pc"] = regs["lr"] & ~1; state = "halted" if regs["pc"] in bps else "running"; return ""
        if regs["pc"] == 0x6A98:
            nres += 1
            if gn and nres % gn == 0:
                bps.clear()                      # as OpenOCD does when it re-examines
                if gkind == "nostart": state = "halted"; return ""
            assert regs["r0"] == 0 and regs["r3"] == 0x200 and mem.get(regs["sp"], 0) == 0
            for i, b in enumerate(emmc(regs["r2"], regs["r3"])): mem[regs["r1"] + i] = b
            regs["r0"] = 0; regs["pc"] = regs["lr"] & ~1; ncalls += 1
            state = "halted" if regs["pc"] in bps else "running"
        elif 0x29B8 in bps and regs["pc"] >> 24 == 0x10:
            regs.update(pc=0x29B8, sp=0x2001FFF0); state = "halted"
        elif regs["pc"] == 0x29B8:
            if bootmode == "pollfail" and 0x38F4 in bps: regs["pc"] = 0x38F4; state = "halted"
            elif 0x2778 in bps: regs.update(pc=0x2778, sp=0x2001FF80); state = "halted"
            else:
                state = "running"
                for a, v in ((0x40131000, 0x00EE0E11), (0x40131018, 0x13), (0x40130018, 0x8002)):
                    for k, b in enumerate(v.to_bytes(4, "little")): mem[a + k] = b
        elif 0x2778 in bps and regs["pc"] >> 24 == 0x10:
            regs.update(pc=0x2778, sp=0x2001FF80); state = "halted"
        else:
            raise SystemExit(f"MOCK: unexpected resume at pc={regs['pc']:#x} -> a real core would run free here")
        return ""
    if c.startswith("wait_halt"): return "" if state == "halted" else "timed out while waiting for target halted"
    m = re.match(r"get_reg (\w+)$", c)
    if m: return f"{m[1]} 0x{regs[m[1]]:08x}"
    m = re.match(r"set_reg \{(.*)\}$", c)
    if m:
        t = m[1].split()
        for k, v in zip(t[::2], t[1::2]):
            if k == "pc": assert int(v, 0) in (0x6A98, 0x6DD4), "MOCK: pc set to an unexpected function"
            regs[k] = int(v, 0)
        return ""
    raise SystemExit(f"MOCK: unknown command {c!r}")
mem[0x40100094] = 0xA if bl1_accepts_fw1() else 0xB      # as left by BL1 on a powered unit
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(("127.0.0.1", port)); srv.listen(4)
while True:
    k, _ = srv.accept(); buf = b""
    while True:
        d = k.recv(65536)
        if not d: break
        buf += d
        while b"\x1a" in buf:
            c, buf = buf.split(b"\x1a", 1)
            k.sendall(handle(c.decode()).encode() + b"\x1a")
    k.close()
