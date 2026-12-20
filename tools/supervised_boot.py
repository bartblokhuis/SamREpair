#!/usr/bin/env python3
"""supervised_boot.py - first boot after a header restore, under debugger supervision.

TRANSIENT only: no eMMC access by this tool, RAM patches are lost at the next reset/power-off.

Why: the firmware erases its own FW#1 header (eMMC sector 0) after a single failed boot
handshake. This tool lets FW#1 run its REAL handshake once, but with the failure
consequences disarmed in RAM, so a failed attempt cannot blank the header again:
  0x640C  B510 -> 4770   blank routine returns immediately
  0x2A02  F000 -> BF00   no reset after a failed SPI handshake (first half of `bl system_reset`)
  0x2A04  F80D -> BF00   (second half)
  0x277E  B918 -> E003   no blank+reset after a GPIO5 timeout
The handshake decision logic itself (0x29E6/0x29E8) is NOT patched.

Sequence: role check -> `reset halt` both -> hw breakpoint at boot_seq entry 0x29B8 -> run
both to it -> require BL1 slot selector 0xA (FW#1 accepted) and a RAM image identical to
the reference build -> patch -> resume SLAVE then MASTER -> observe without halting.
If the boot looks healthy the cores are LEFT RUNNING; otherwise both are halted.

Usage: supervised_boot.py [--observe 40] [--port-master N --port-slave N]
"""
import argparse, collections, pathlib, re, socket, struct, sys, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from emmc_backup import Abort, SYSCON, SELECTOR, STRUCT, CODE_SIZE, reference_body, role_of  # noqa: E402

BOOT_SEQ = 0x000029B8
PATCHES = [(0x640C, 0xB510, 0x4770), (0x2A02, 0xF000, 0xBF00), (0x2A04, 0xF80D, 0xBF00), (0x277E, 0xB918, 0xE003)]
# Failure sites, watched with hardware breakpoints: reaching one halts that core BEFORE any consequence.
FAIL_SITES = {0x29F8: "SPI config handshake FAILED (failure branch of handshake_caller)",
              0x38F4: "GPIO5 wait TIMED OUT (the 'Boot GPIO CNT Over' path)"}
ALLOW = re.compile(r"^(read_memory 0x[0-9a-f]{8} (8|16|32) \d+|chip\.cpu curstate|get_reg \w+|reset halt|halt|resume|"
                   r"wait_halt \d+|r?bp 0x000029b8( 2 hw)?|r?bp 0x000029f8( 2 hw)?|r?bp 0x000038f4( 2 hw)?|"
                   + "|".join(f"write_memory 0x{a:08x} 16 \\{{0x{n:04x}\\}}" for a, _, n in PATCHES) + r")$")


class O:
    def __init__(self, name, port):
        self.name = name
        self.k = socket.create_connection(("127.0.0.1", port), timeout=30); self.k.settimeout(30)

    def cmd(self, c):
        if not ALLOW.match(c):
            raise Abort(f"blocked non-allowlisted command: {c!r}")
        self.k.sendall(c.encode() + b"\x1a"); b = b""
        while not b.endswith(b"\x1a"):
            d = self.k.recv(65536)
            if not d:
                raise ConnectionError
            b += d
        return b[:-1].decode("utf-8", "replace").strip()

    def state(self):
        return self.cmd("chip.cpu curstate")

    def rd(self, a, w=32, n=1):
        try:
            v = [int(t, 0) for t in self.cmd(f"read_memory 0x{a:08x} {w} {n}").split()]
            return v if len(v) == n else None
        except ValueError:
            return None

    def r1(self, a, w=32):
        v = self.rd(a, w); return None if v is None else v[0]

    def pc(self):
        return int(self.cmd("get_reg pc").split()[-1], 0)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--observe", type=float, default=40.0)
    ap.add_argument("--port-master", type=int, default=6666); ap.add_argument("--port-slave", type=int, default=6667)
    a = ap.parse_args()
    t0 = time.time()
    log = lambda m: print(f"[{time.time() - t0:6.2f}s {time.strftime('%H:%M:%S')}] {m}", flush=True)
    hx = lambda v: "None" if v is None else f"{v:x}"
    T = collections.OrderedDict(slave=O("slave", a.port_slave), master=O("master", a.port_master))
    halted_by_us = False
    try:
        for n, o in T.items():                                   # 0. role, before touching anything
            v = None
            for _ in range(40):
                v = o.r1(SYSCON)
                if v is not None:
                    break
                time.sleep(0.1)
            if v is None or role_of(v) != n:
                raise Abort(f"{n}: role register 0x{hx(v)} does not identify this port as the {n}")
            log(f"{n}: syscon 0x{v:08x} role ok, curstate {o.state()}")
        for n, o in T.items():                                   # 1. reset-halt both
            r = o.cmd("reset halt"); time.sleep(0.3)
            if o.state() != "halted":
                o.cmd("halt"); time.sleep(0.2)
                raise Abort(f"{n}: reset halt did not leave the core halted ({r!r}); stopping, nothing resumed")
            p = o.pc()
            if p >> 24 != 0x10:
                raise Abort(f"{n}: after reset halt pc=0x{p:08x} is not in the boot ROM; nothing resumed")
            log(f"{n}: reset-halted at 0x{p:08x}")
        halted_by_us = True
        for n, o in T.items():                                   # 2. run both to boot_seq entry
            o.cmd(f"bp 0x{BOOT_SEQ:08x} 2 hw"); o.cmd("resume")
        for n, o in T.items():
            w = o.cmd("wait_halt 20000")
            if o.state() != "halted":
                o.cmd("halt"); time.sleep(0.2)
            p = o.pc(); o.cmd(f"rbp 0x{BOOT_SEQ:08x}")
            if p != BOOT_SEQ:
                raise Abort(f"{n}: did not stop at boot_seq (pc=0x{p:08x}, wait_halt {w!r})")
        for n, o in T.items():                                   # 3. BL1 verdict and image check
            sel = o.r1(SELECTOR)
            log(f"{n}: stopped at boot_seq entry; BL1 slot selector = 0x{hx(sel)} "
                f"({'FW#1 accepted' if sel == 0xA else 'FW#1 REJECTED, running FW#2' if sel == 0xB else 'unexpected'})")
            if sel != 0xA:
                raise Abort(f"{n}: BL1 did not accept FW#1; not continuing")
            ref = reference_body(n); ram = bytearray()
            while len(ram) < CODE_SIZE:
                k = min(0x400, (CODE_SIZE - len(ram) + 3) // 4)
                v = o.rd(len(ram), 32, k)
                if v is None:
                    raise Abort(f"{n}: RAM read failed at 0x{len(ram):x}")
                ram += struct.pack(f"<{k}I", *v)
            diff = {i: ram[i] for i in range(CODE_SIZE) if ram[i] != ref[i]}
            perm = diff == {0x640C: 0x70, 0x640D: 0x47, 0x640E: 0xF1}
            log(f"{n}: RAM image (FW#1 as loaded by BL1) vs reference build: {len(diff)} differing bytes"
                + (" = exactly the permanent self-erase patch" if perm else ""))
            if diff and not perm:
                raise Abort(f"{n}: FW#1 image in RAM differs from the reference build")
        for n, o in T.items():                                   # 4. disarm the failure consequences (RAM only)
            for addr, orig, new in PATCHES:
                if o.r1(addr, 16) not in (orig, new):
                    raise Abort(f"{n}: 0x{addr:04x} holds neither the original 0x{orig:04x} nor the patched value")
            for addr, orig, new in PATCHES:
                o.cmd(f"write_memory 0x{addr:08x} 16 {{0x{new:04x}}}")
                if o.r1(addr, 16) != new:
                    raise Abort(f"{n}: RAM patch at 0x{addr:04x} did not stick")
            log(f"{n}: 4 RAM-only patches applied and read back")
            for site in FAIL_SITES:
                r = o.cmd(f"bp 0x{site:08x} 2 hw")
                if "breakpoint set" not in r and r:
                    raise Abort(f"{n}: could not set the failure-site breakpoint at 0x{site:x}: {r!r}")
            log(f"{n}: failure-site breakpoints armed at " + ", ".join(f"0x{x:x}" for x in FAIL_SITES))
        tr = time.time()                                         # 5. resume slave, then master
        for n, o in T.items():
            o.cmd("resume"); log(f"{n}: resumed")
        halted_by_us = False
        last = {}; trouble = None; nxt = 0.0                     # 6. observe without halting
        pcs = {n: collections.Counter() for n in T}
        while time.time() - tr < a.observe and not trouble:
            for n, o in T.items():
                st = o.state()
                if last.get((n, "st")) != st:
                    log(f"{n}: curstate -> {st}"); last[(n, "st")] = st
                if st == "halted":
                    p = o.pc()
                    trouble = f"{n}: halted at 0x{p:08x}: " + FAIL_SITES.get(p, "unexpected halt")
                    break
                for _ in range(3):
                    p = o.r1(0xE000101C)
                    if p not in (None, 0xFFFFFFFF):
                        pcs[n][p & ~0x3F] += 1
            if time.time() - tr >= nxt:
                nxt += 0.5
                for n, o in T.items():
                    st = o.rd(STRUCT, 32, 2); p1 = o.r1(0x40131018); mux = o.r1(0x40131000); ffc = o.rd(0x20004596, 16, 5)
                    snap = dict(sel=o.r1(SELECTOR), fw=None if st is None else st[0], cfg=None if st is None else st[1],
                                gpio20_mux=None if mux is None else (mux >> 16) & 0xF, gpio5=None if (g := o.r1(0x40130018)) is None else (g >> 5) & 1,
                                gpio16=None if p1 is None else p1 & 1, gpio17=None if p1 is None else (p1 >> 1) & 1,
                                gpio20=None if p1 is None else (p1 >> 4) & 1, ffc_fail=None if ffc is None else ffc[4], p277e=o.r1(0x277E, 16))
                    key = tuple(snap.values())
                    if last.get((n, "snap")) != key:
                        log(f"{n}: " + " ".join(f"{k}={hx(v)}" for k, v in snap.items())); last[(n, "snap")] = key
                    last[(n, "last")] = snap
                    if snap["gpio20_mux"] == 0xE:
                        last[(n, "ready_seen")] = True
                    if snap["p277e"] == 0xB918:
                        trouble = f"{n}: a reset happened (RAM patches gone)"
            time.sleep(0.03)
        res = {n: last.get((n, "last"), {}) for n in T}
        for n in T:
            log(f"{n}: top PC buckets: " + ", ".join(f"{x:#x}:{k}" for x, k in pcs[n].most_common(8)))
        hs = {n: bool(last.get((n, "ready_seen"))) for n in T}
        fw1 = all(res[n].get("fw") == 0 and res[n].get("cfg") == 0 and res[n].get("sel") == 0xA for n in T)
        log(f"summary: FW#1/CFG0 on both = {fw1}; no failure site reached = {not trouble}; "
            f"'ready' seen on GPIO20 (supporting only): slave={hs['slave']} master={hs['master']}; trouble={trouble}")
        if trouble or not fw1:
            for n, o in T.items():
                log(f"{n}: halt -> {o.cmd('halt')!r}")
            time.sleep(0.3)
            log("NOT HEALTHY: both cores halted. Sector 0 cannot have been blanked by this boot (blank routine disarmed) unless a reset occurred.")
            return 1
        for n, o in T.items():          # boot-only addresses; harmless if they cannot be removed while running
            for site in FAIL_SITES:
                o.cmd(f"rbp 0x{site:08x}")
        log("HEALTHY so far: both cores LEFT RUNNING on FW#1 with the RAM patches still in place.")
        return 0
    except Abort as e:
        log(f"ABORT: {e}")
        if halted_by_us:
            for n, o in T.items():
                try:
                    if o.state() != "halted":
                        o.cmd("halt")
                    log(f"{n}: curstate {o.state()}")
                except Exception:      # noqa: BLE001
                    pass
            log("both cores were halted by this tool and are left halted")
        else:
            for n, o in T.items():
                try:
                    log(f"{n}: curstate {o.state()}")
                except Exception:      # noqa: BLE001
                    pass
        return 2


if __name__ == "__main__":
    sys.exit(main())
