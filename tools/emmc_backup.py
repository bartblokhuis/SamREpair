#!/usr/bin/env python3
"""emmc_backup.py - READ-ONLY eMMC backup of one G93SC T-CON SoC (Stage B).

Talks to an already-running OpenOCD over its TCL port (master 6666, slave 6667).
It reads eMMC by calling the firmware's own read routine emmc_read (0x6A98).

THIS TOOL CONTAINS NO eMMC WRITE PATH. The only target function it can call is
0x6A98 (asserted). It never references the firmware write routines.

Write classes used:
  plan      READ-ONLY, non-halting (role check only).
  gate      TRANSIENT: `reset halt` (SYSRESETREQ), hw breakpoint at the boot gate
            0x2778, run to it, compare the RAM image with the reference body, then two
            RAM-only safety patches so an accidental resume can neither blank LBA 0
            nor reset: 0x277E B918->E003 and 0x640C B510->4770. Lost at reset/power-off.
  smoke     TRANSIENT: six firmware emmc_read calls (LBA 0 twice, FW#2 header twice, first
            body sector of each slot) as a first test on real hardware.
  dump      TRANSIENT: firmware emmc_read calls (clobbers registers; the core can NOT
            be resumed afterwards, power-cycle it). eMMC itself is only read.
  validate  HOST-ONLY: hashes, comparison with the 2026-09 dumps, BL1 header checks.

Usage:
  emmc_backup.py plan     --target master
  emmc_backup.py gate     --target master --out DIR
  emmc_backup.py smoke    --target master --out DIR
  emmc_backup.py dump     --target master --out DIR [--quick]
  emmc_backup.py validate --out DIR [--ref-dir analysis/dumps/emmc_master]
"""
import argparse, hashlib, json, pathlib, socket, struct, sys, time

REPO = pathlib.Path(__file__).resolve().parent.parent
PORTS = {"master": 6666, "slave": 6667}
FN_EMMC_READ = 0x00006A98          # the ONLY function this tool may call
GATE, SCRATCH = 0x00002778, 0x2021C000
# Return trap. 0x41C holds `b .` (0xE7FE) in this build, so if the hardware breakpoint is
# ever lost (OpenOCD clears FPB comparators when it re-examines the target after an SWD
# glitch) a returning call just spins there instead of running into the reset handler.
TRAP, OLD_TRAP = 0x0000041C, 0x00000414
FP_COMP0, FP_NUM = 0xE0002008, 8
CODE_SIZE = 0x3C6D4
SYSCON, SELECTOR, STRUCT = 0x5830017C, 0x40100094, 0x200016B4
SAFETY = [(0x277E, 0xB918, 0xE003, "gate wrapper: skip blank+reset on GPIO5 timeout"),
          (0x640C, 0xB510, 0x4770, "LBA0 blank routine returns immediately (bx lr)")]
CRITICAL = [("lba0", 0x000000), ("fw2hdr", 0x500000), ("fw1core1hdr", 0x040000), ("fw2core1hdr", 0x540000)]
REGIONS_CORE = [("slot1_000000_0b0000", 0x000000, 0x0B0000), ("slot2_500000_5b0000", 0x500000, 0x5B0000)]
REGIONS_FULL = [("cfg0_0b0000_500000", 0x0B0000, 0x500000), ("cfg1_5b0000_a00000", 0x5B0000, 0xA00000),
                ("gmculog_4600000", 0x4600000, 0x4600200), ("resetdata_4700000", 0x4700000, 0x4701000)]
REF = {  # sha256 of the 2026-09-03 dumps (identical for master and slave)
    "body": "c5402c866efad60ddf784cfee327f2c9715831a6ccd6b8e07ca1dab7e82fca2b",
    "rest": "999ef0f5ddd4671eb4c08dcddae3d5cd060b63c08c88493fa714245427f8d0e4",
    "fw2hdr": "7b690e053c29d82cbbdfe1c209cf68d9ce81054ea1b987ff593235beffcb06c9",
    "zero512": "076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560",
}


class Abort(Exception):
    pass


class Transient(Abort):
    """A debug-link hiccup that is safe to retry once the core is confirmed halted."""


class OCD:
    def __init__(self, port, log):
        self.k = socket.create_connection(("127.0.0.1", port), timeout=30)
        self.k.settimeout(30)
        self.log = log
        self.stack_slot = None

    def cmd(self, c):
        self.k.sendall(c.encode() + b"\x1a")
        b = b""
        while not b.endswith(b"\x1a"):
            d = self.k.recv(65536)
            if not d:
                raise ConnectionError("OpenOCD closed the connection")
            b += d
        return b[:-1].decode("utf-8", "replace").strip()

    def state(self):
        return self.cmd("chip.cpu curstate").strip()

    def reg(self, name):
        out = self.cmd(f"get_reg {name}")
        try:
            return int(out.split()[-1], 0)
        except (ValueError, IndexError):
            raise Transient(f"get_reg {name} failed: {out!r}")

    def rd(self, addr, width=32, n=1):
        out = self.cmd(f"read_memory 0x{addr:08x} {width} {n}")
        try:
            v = [int(t, 0) for t in out.split()]
        except ValueError:
            raise Transient(f"read_memory 0x{addr:08x} failed: {out!r}")
        if len(v) != n:
            raise Transient(f"read_memory 0x{addr:08x}: wanted {n} values, got {len(v)}: {out[:120]!r}")
        return v

    def wr(self, addr, width, values):
        """RAM-only writes, restricted to: the two safety patch sites, the firmware
        scratch buffer, and the one stack slot used for the 5th call argument."""
        ok = (width == 16 and len(values) == 1 and any(addr == a for a, _, _, _ in SAFETY)) \
            or (width == 32 and SCRATCH <= addr and addr + 4 * len(values) <= SCRATCH + 0x200) \
            or (width == 32 and len(values) == 1 and addr == self.stack_slot)
        if not ok:
            raise Abort(f"refusing write_memory to 0x{addr:08x} (not an allowed RAM location)")
        out = self.cmd(f"write_memory 0x{addr:08x} {width} {{{' '.join(f'0x{v:x}' for v in values)}}}")
        if out:
            raise Transient(f"write_memory 0x{addr:08x} failed: {out!r}")


def role_of(syscon):
    return "slave" if (syscon >> 15) & 1 else "master"


def check_role(o, target, log):
    v = o.rd(SYSCON)[0]
    log(f"syscon 0x{SYSCON:08x} = 0x{v:08x} -> multichip={(v >> 14) & 1} role={role_of(v)}")
    if role_of(v) != target:
        raise Abort(f"this port is the {role_of(v)} SoC but --target is {target}")
    return v


def check_role_retry(o, target, log, tries=40):
    """Non-halting role check. Retries because a looping core is briefly unreadable
    during its reset. A wrong role aborts immediately."""
    last = None
    for _ in range(tries):
        try:
            return check_role(o, target, log)
        except Abort as e:
            if "but --target" in str(e):
                raise
            last = e
            time.sleep(0.1)
    raise Abort(f"could not read the role register: {last}")


def reference_body(target):
    p = REPO / "analysis/dumps" / ("emmc_master" if target == "master" else "emmc") / "fw2_body_500200.bin"
    b = p.read_bytes()
    if hashlib.sha256(b).hexdigest() != REF["body"]:
        raise Abort(f"reference body {p} does not have the expected sha256")
    return b


def read_ram(o, addr, length):
    out = bytearray()
    while len(out) < length:
        n = min(0x400, (length - len(out) + 3) // 4)
        out += struct.pack(f"<{n}I", *o.rd(addr + len(out), 32, n))
    return bytes(out[:length])


def do_plan(a, log):
    o = OCD(a.port, log)
    log(f"curstate = {o.state()} (no halt issued)")
    check_role_retry(o, a.target, log)
    regs = REGIONS_CORE + ([] if a.quick else REGIONS_FULL)
    n = sum((e - s) // 512 for _, s, e in regs) + 2 * len(CRITICAL)
    log(f"plan: {len(CRITICAL)} critical sectors read twice with a fully poisoned buffer, then "
        f"{len(regs)} regions = {n} firmware emmc_read calls of 512 bytes")
    for name, s, e in regs:
        log(f"   {name}: eMMC 0x{s:07x}..0x{e:07x} ({(e - s) // 1024} KiB)")


def do_gate(a, log):
    o = OCD(a.port, log)
    out = pathlib.Path(a.out); out.mkdir(parents=True, exist_ok=True)
    ref = reference_body(a.target)
    log(f"curstate before = {o.state()}")
    check_role_retry(o, a.target, log)          # BEFORE any action on the core
    sel = None
    for _ in range(40):
        try:
            sel = o.rd(SELECTOR)[0]
            if sel in (0xA, 0xB):
                break
        except Abort:
            pass
        time.sleep(0.1)
    if sel != 0xB:
        raise Abort(f"BL1 slot selector is 0x{sel:x}, not 0xB. This single-SoC gate is ONLY safe while the unit is in "
                    "the FW#2 fallback loop. On a unit booting FW#1 it would make the slave fail its handshake and erase "
                    "its own header. Use `emmc_permpatch.py gate` (both SoCs, failure paths disarmed first). Nothing was done.")
    log("reset halt (SYSRESETREQ) ...")
    r = o.cmd("reset halt"); log(f"   -> {r!r}")
    time.sleep(0.3)
    if o.state() != "halted":
        log("   not halted after reset halt, issuing halt")
        o.cmd("halt"); time.sleep(0.2)
        if o.state() != "halted":
            raise Abort("core did not halt; nothing else was done")
        raise Abort(f"reset halt did not stop at the reset vector (pc=0x{o.reg('pc'):08x}); "
                    "core left halted, NOT resumed")
    pc = o.reg("pc")
    log(f"halted at pc=0x{pc:08x}")
    if pc >> 24 != 0x10:
        raise Abort(f"pc=0x{pc:08x} is not in the boot ROM (0x10xxxxxx); core left halted, NOT resumed")
    r = o.cmd(f"bp 0x{GATE:08x} 2 hw"); log(f"bp gate -> {r!r}")
    o.cmd("resume")
    r = o.cmd("wait_halt 20000")
    st = o.state()
    if st != "halted":
        o.cmd("halt"); time.sleep(0.2)
        o.cmd(f"rbp 0x{GATE:08x}")
        raise Abort(f"gate breakpoint not reached (wait_halt: {r!r}); core halted where it was, pc=0x{o.reg('pc'):08x}")
    pc = o.reg("pc")
    o.cmd(f"rbp 0x{GATE:08x}")
    if pc != GATE:
        raise Abort(f"halted at 0x{pc:08x}, expected gate 0x{GATE:08x}; core left halted")
    log(f"stopped at the gate 0x{pc:08x} (before the GPIO5 poll, eMMC idle)")
    sysc = check_role(o, a.target, log)
    sel = o.rd(SELECTOR)[0]; st0, st1 = o.rd(STRUCT, 32, 2)
    log(f"selector=0x{sel:x} struct=({st0},{st1})")
    ram = read_ram(o, 0, CODE_SIZE)
    (out / "ram_at_gate_000000_03c6d4.bin").write_bytes(ram)
    diff = [i for i in range(CODE_SIZE) if ram[i] != ref[i]]
    log(f"RAM image vs reference body: {len(diff)} differing bytes of {CODE_SIZE}")
    if diff:
        raise Abort(f"RAM image differs from the reference build (first at 0x{diff[0]:x}); "
                    "not calling any firmware routine. Core left halted at the gate.")
    for addr, orig, new, why in SAFETY:
        got = o.rd(addr, 16)[0]
        if got != orig:
            raise Abort(f"0x{addr:04x} = 0x{got:04x}, expected original 0x{orig:04x}")
        o.wr(addr, 16, [new])
        got = o.rd(addr, 16)[0]
        if got != new:
            raise Abort(f"safety patch at 0x{addr:04x} did not stick (0x{got:04x})")
        log(f"RAM safety patch 0x{addr:04x}: 0x{orig:04x} -> 0x{new:04x}  ({why})")
    state = {"target": a.target, "sp": o.reg("sp"), "pc": pc, "syscon": sysc, "selector": sel,
             "struct": [st0, st1], "gated_at": time.strftime("%Y-%m-%d %H:%M:%S")}
    (out / "state.json").write_text(json.dumps(state, indent=1))
    log(f"gated. sp=0x{state['sp']:08x}. Core is HALTED and must stay halted.")


def open_session(a, log):
    """Common entry for smoke/dump. Requires the core halted in the gated state."""
    o = OCD(a.port, log)
    out = pathlib.Path(a.out)
    if not (out / "state.json").exists():
        raise Abort("no state.json in --out; run `gate` first")
    state = json.loads((out / "state.json").read_text())
    if state["target"] != a.target:
        raise Abort("state.json belongs to the other target")
    if o.state() != "halted":
        raise Abort("core is not halted; run `gate` first")
    check_role(o, a.target, log)
    pc = o.reg("pc")
    if pc not in (GATE, TRAP, OLD_TRAP, FN_EMMC_READ):
        raise Abort(f"pc=0x{pc:08x} is not the gate, a return trap or an unstarted emmc_read call")
    if reference_body(a.target)[TRAP:TRAP + 2] != b"\xfe\xe7" or o.rd(TRAP, 16)[0] != 0xE7FE:
        raise Abort(f"0x{TRAP:x} does not hold `b .`; refusing to use it as the return trap")
    for addr, _, new, _ in SAFETY:
        if o.rd(addr, 16)[0] != new:
            raise Abort(f"safety patch at 0x{addr:04x} is missing; run `gate` again")
    sp_call = (state["sp"] & ~7) - 0x100
    o.stack_slot = sp_call
    calls = [0]
    retries = [0]

    def trap_armed():
        return (TRAP | 1) in o.rd(FP_COMP0, 32, FP_NUM)

    def arm():
        o.cmd(f"rbp 0x{OLD_TRAP:08x}"); o.cmd(f"rbp 0x{TRAP:08x}")
        r = o.cmd(f"bp 0x{TRAP:08x} 2 hw")
        if not trap_armed():
            raise Transient(f"return-trap breakpoint not present in the FPB after bp ({r!r})")
        return r
    log(f"return trap bp at 0x{TRAP:x} -> {arm()!r}")

    def read_sector(addr, full_poison=False):
        """Retry wrapper. Retries only when the core is confirmed halted at a known place."""
        for attempt in range(1, 6):
            try:
                return read_once(addr, full_poison)
            except Transient as e:
                for _ in range(30):
                    if o.state() == "halted":
                        break
                    time.sleep(0.1)
                else:
                    raise Abort(f"{e}; core did not report halted afterwards")
                try:
                    pc = o.reg("pc")
                except Transient:
                    time.sleep(0.5); pc = o.reg("pc")
                if pc not in (GATE, TRAP, OLD_TRAP, FN_EMMC_READ):
                    raise Abort(f"{e}; core halted at unexpected pc=0x{pc:08x}")
                retries[0] += 1
                log(f"   transient at eMMC 0x{addr:x} (attempt {attempt}): {e}; core halted at pc=0x{pc:08x}, retrying")
                time.sleep(0.3)
                try:
                    arm()
                except Transient:
                    time.sleep(0.5); arm()
        raise Abort(f"eMMC 0x{addr:x}: still failing after 5 attempts")

    def read_once(addr, full_poison=False):
        m1, m2 = 0xDEAD0000 | ((addr >> 9) & 0xFFFF), 0xBEEF0000 | ((addr >> 25) & 0xFFFF)
        o.wr(sp_call, 32, [0])                      # 5th argument (flag) = 0
        if full_poison:
            o.wr(SCRATCH, 32, [m1] + [0xDEADBEEF] * 126 + [m2])
        else:
            o.wr(SCRATCH, 32, [m1]); o.wr(SCRATCH + 0x1FC, 32, [m2])
        func = FN_EMMC_READ
        assert func == 0x6A98, "only emmc_read may be called"
        r = o.cmd(f"set_reg {{r0 0 r1 0x{SCRATCH:08x} r2 0x{addr:08x} r3 0x200 sp 0x{sp_call:08x} "
                  f"lr 0x{TRAP | 1:08x} pc 0x{func:08x} xPSR 0x01000000}}")
        if r:
            raise Transient(f"set_reg failed: {r!r}")
        if not trap_armed():
            raise Transient("return-trap breakpoint missing before resume")
        rr = o.cmd("resume")
        w = o.cmd("wait_halt 3000")
        if o.state() != "halted":
            o.cmd("halt"); time.sleep(0.2)
            if o.state() != "halted":
                raise Abort(f"emmc_read(0x{addr:x}) did not return and the core would not halt (wait_halt {w!r})")
            if o.reg("pc") != TRAP:
                raise Abort(f"emmc_read(0x{addr:x}) did not return (resume {rr!r}, wait_halt {w!r}); "
                            f"core halted at pc=0x{o.reg('pc'):08x}")
            log(f"   eMMC 0x{addr:x}: core was spinning at the trap (breakpoint had been lost); re-arming")
            arm()
        pc, r0 = o.reg("pc"), o.reg("r0")
        if pc == FN_EMMC_READ:
            raise Transient(f"emmc_read(0x{addr:x}) did not start (resume {rr!r})")
        if pc != TRAP:
            raise Abort(f"emmc_read(0x{addr:x}) returned to 0x{pc:08x}, not the trap")
        if r0 != 0:
            raise Abort(f"emmc_read(0x{addr:x}) rc=0x{r0:x}")
        words = o.rd(SCRATCH, 32, 128)
        if words[0] == m1 and words[127] == m2:
            raise Abort(f"emmc_read(0x{addr:x}) rc=0 but the buffer was not filled")
        calls[0] += 1
        return struct.pack("<128I", *words)

    def finish():
        o.cmd(f"rbp 0x{TRAP:08x}")
        log(f"{calls[0]} emmc_read calls done, {retries[0]} retries. curstate={o.state()} pc=0x{o.reg('pc'):08x}. "
            "Core left HALTED; do not resume it.")
    return o, out, read_sector, finish


def do_smoke(a, log):
    """Small first test on real hardware: six reads only. LBA0 twice and the FW#2 header
    twice (fully poisoned buffer each time), then the first body sector of each slot."""
    o, out, read_sector, finish = open_session(a, log)
    ref = reference_body(a.target)
    sha = lambda b: hashlib.sha256(b).hexdigest()
    ok = True
    try:
        t0 = time.time()
        a1 = read_sector(0x000000, True); a2 = read_sector(0x000000, True)
        (out / "smoke_lba0_read1.bin").write_bytes(a1); (out / "smoke_lba0_read2.bin").write_bytes(a2)
        same = a1 == a2; ok &= same
        kind = ("all zero" if sha(a1) == REF["zero512"] else
                "equals the FW#2 header" if sha(a1) == REF["fw2hdr"] else "OTHER content")
        log(f"[{'ok ' if same else 'BAD'}] LBA0 read twice: {'identical' if same else 'DIFFERENT'}; "
            f"{sum(1 for x in a1 if x)} non-zero bytes ({kind}); first 16 bytes {a1[:16].hex()}; sha256 {sha(a1)[:16]}")
        b1 = read_sector(0x500000, True); b2 = read_sector(0x500000, True)
        (out / "smoke_fw2hdr_read1.bin").write_bytes(b1); (out / "smoke_fw2hdr_read2.bin").write_bytes(b2)
        same, known = b1 == b2, sha(b1) == REF["fw2hdr"]; ok &= same and known
        log(f"[{'ok ' if same and known else 'BAD'}] FW#2 header 0x500000 read twice: {'identical' if same else 'DIFFERENT'}; "
            f"{'matches' if known else 'DOES NOT match'} the September header; magic {b1[:4].hex()} trailer {b1[0x1F8:].hex()}")
        for label, addr in (("FW#1 body first sector 0x000200", 0x000200), ("FW#2 body first sector 0x500200", 0x500200)):
            d = read_sector(addr); good = d == ref[:512]; ok &= good
            log(f"[{'ok ' if good else 'BAD'}] {label}: {'matches' if good else 'DOES NOT match'} the reference body")
        log(f"6 reads in {time.time() - t0:.2f} s ({(time.time() - t0) / 6 * 1000:.0f} ms per read)")
    finally:
        finish()
    log("SMOKE TEST " + ("PASSED" if ok else "FAILED"))
    return 0 if ok else 1


def do_dump(a, log):
    o, out, read_sector, finish = open_session(a, log)
    try:
        for name, addr in CRITICAL:
            d1 = read_sector(addr, True); d2 = read_sector(addr, True)
            (out / f"{name}_{addr:07x}_read1.bin").write_bytes(d1)
            (out / f"{name}_{addr:07x}_read2.bin").write_bytes(d2)
            if d1 != d2:
                raise Abort(f"{name}: two reads of eMMC 0x{addr:x} differ")
            nz = sum(1 for x in d1 if x)
            log(f"{name} 0x{addr:07x}: 2 identical reads, {nz} non-zero bytes, sha256 {hashlib.sha256(d1).hexdigest()[:16]}")
        (out / "lba0_ORIGINAL_for_rollback.bin").write_bytes((out / "lba0_0000000_read1.bin").read_bytes())
        for name, start, end in REGIONS_CORE + ([] if a.quick else REGIONS_FULL):
            p = out / f"{name}.bin"
            have = p.stat().st_size if p.exists() else 0
            if have % 512 or have > end - start:
                raise Abort(f"{p} has an unexpected size {have}")
            t0 = time.time()
            with open(p, "ab") as f:
                for addr in range(start + have, end, 512):
                    f.write(read_sector(addr))
                    done = (addr + 512 - start) // 512
                    if done % 512 == 0:
                        f.flush()
                        log(f"   {name}: {done}/{(end - start) // 512} sectors, {(time.time() - t0) / max(1, done - have // 512) * 1000:.1f} ms/sector")
            log(f"{name}: complete, {(end - start)} bytes, sha256 {hashlib.sha256(p.read_bytes()).hexdigest()[:16]}")
    finally:
        finish()


def crc8(data, table):
    c = 0
    for b in data:
        c = table[c ^ b]
    return c


def bl1_check(hdr, body, core, table):
    """Reproduce BL1's acceptance test. core0: magic+type+size+crc. core1: type+size+crc."""
    res = []
    if core == 0:
        res.append(("magic 5A5AA5A5", hdr[:4] == bytes.fromhex("5a5aa5a5"), hdr[:4].hex()))
    res.append(("type 0x42", hdr[0x1F8] == 0x42, f"0x{hdr[0x1F8]:02x}"))
    size = (hdr[0x1FC] << 16) | (hdr[0x1FD] << 8) | hdr[0x1FE]
    lim = 0x3FE00 if core == 0 else 0x1FE00
    res.append((f"size 0<n<=0x{lim:x}", 0 < size <= lim, f"0x{size:x}"))
    if 0 < size <= lim and len(body) >= size:
        c = crc8(body[:size], table)
        res.append(("crc8(body)", c == hdr[0x1FB], f"computed 0x{c:02x}, header 0x{hdr[0x1FB]:02x}"))
    else:
        res.append(("crc8(body)", False, "not computable"))
    return all(ok for _, ok, _ in res), res


def do_validate(a, log):
    out = pathlib.Path(a.out)
    table = (REPO / "tools/bl1_crc8_table.bin").read_bytes()
    sha = lambda b: hashlib.sha256(b).hexdigest()
    s1 = (out / "slot1_000000_0b0000.bin").read_bytes()
    s2 = (out / "slot2_500000_5b0000.bin").read_bytes()
    if len(s1) != 0xB0000 or len(s2) != 0xB0000:
        raise Abort("slot files are incomplete")
    ok = True
    ref_rest = (REPO / "analysis/dumps/emmc/fw1_rest_040000.bin").read_bytes()   # slave, 2026-09-03
    if sha(ref_rest) != REF["rest"]:
        raise Abort("September reference fw1_rest_040000.bin has an unexpected sha256")
    lba0 = (out / "lba0_0000000_read1.bin").read_bytes()
    log(f"LBA0 (FW#1 header) as found: {sum(1 for x in lba0 if x)} non-zero bytes, sha256 {sha(lba0)}")
    log("   -> " + ("all zero" if sha(lba0) == REF["zero512"] else
                    "equals the FW#2 header" if sha(lba0) == REF["fw2hdr"] else "NEITHER zero NOR the FW#2 header: inspect before any write"))
    for label, got, want in [
            ("slot1 first sector == separate LBA0 read", sha(s1[:512]), sha(lba0)),
            ("slot2 first sector == separate FW#2 header read", sha(s2[:512]), sha((out / "fw2hdr_0500000_read1.bin").read_bytes())),
            ("FW#1 core0 body 0x000200..0x040200 vs Sept", sha(s1[0x200:0x40200]), REF["body"]),
            ("FW#2 core0 body 0x500200..0x540200 vs Sept", sha(s2[0x200:0x40200]), REF["body"]),
            ("FW#1 core1 header+body 0x040000..0x060000 vs Sept", sha(s1[0x40000:0x60000]), sha(ref_rest[:0x20000])),
            ("FW#2 core1 header+body 0x540000..0x560000 vs Sept", sha(s2[0x40000:0x60000]), sha(ref_rest[:0x20000])),
            ("slot 2 mirrors slot 1 (everything after the header sector)", sha(s2[0x200:]), sha(s1[0x200:])),
            ("FW#2 header 0x500000 vs Sept", sha(s2[:512]), REF["fw2hdr"])]:
        good = got == want; ok &= good
        log(f"[{'ok ' if good else 'BAD'}] {label}: {got[:16]}{'' if good else ' != ' + want[:16]}")
    for label, hdr, body, core, must in [
            ("FW#2 core0 header (0x500000) vs FW#2 body", s2[:512], s2[0x200:0x40200], 0, True),
            ("FW#2 core1 header (0x540000) vs FW#2 core1 body", s2[0x40000:0x40200], s2[0x40200:], 1, True),
            ("FW#1 core1 header (0x040000) vs FW#1 core1 body", s1[0x40000:0x40200], s1[0x40200:], 1, True),
            ("FW#1 core0 header AS FOUND (LBA0) vs FW#1 body", s1[:512], s1[0x200:0x40200], 0, False),
            ("CANDIDATE: FW#2 header from THIS backup vs FW#1 body", s2[:512], s1[0x200:0x40200], 0, True)]:
        good, res = bl1_check(hdr, body, core, table)
        if must:
            ok &= good
        log(f"[{'PASS' if good else 'FAIL'}] BL1 check: {label}" + ("" if must else "   (informational)"))
        for n, g, d in res:
            log(f"        [{'ok ' if g else 'BAD'}] {n}: {d}")
    # Per-panel calibration table ("makersheet") at slot offset 0x60000. It is SoC-specific, so it
    # is checked by its own CRCs: +0xE = CRC8(hdr[0:0xE]), +0xC = CRC8(data[0x10:0x10+len]).
    for label, slot in (("slot 1 makersheet 0x060000", s1), ("slot 2 makersheet 0x560000", s2)):
        m = slot[0x60000:]
        ln = int.from_bytes(m[8:12], "little")
        good = m[0] == 0x54 and 0 < ln <= len(m) - 0x10 and crc8(m[:0xE], table) == m[0xE] \
            and crc8(m[0x10:0x10 + ln], table) == m[0xC]
        ok &= good
        log(f"[{'ok ' if good else 'BAD'}] {label}: 'T' header, len 0x{ln:x}, header CRC 0x{m[0xE]:02x}, data CRC 0x{m[0xC]:02x}")
    same = sha(s1[0x40000:]) == REF["rest"]
    log(f"[info] slot 1 0x040000..0x0b0000 {'equals' if same else 'differs from'} the SLAVE's September dump "
        "(expected to differ on the master: its calibration table is its own)")
    # Config blobs A..D: header magic CFCFCFCF and +0x60 == -sum32(payload of 0x10FE00 bytes).
    for name in ("cfg0_0b0000_500000", "cfg1_5b0000_a00000"):
        f = out / f"{name}.bin"
        if not f.exists():
            log(f"[info] {name}: not dumped"); continue
        c = f.read_bytes()
        if len(c) != 0x450000:
            ok = False; log(f"[BAD] {name}: incomplete ({len(c)} bytes)"); continue
        for blob, off in (("A", 0x0), ("B", 0x120000), ("C", 0x230000), ("D", 0x340000)):
            h = c[off:off + 0x200]
            want = int.from_bytes(h[0x60:0x64], "little")
            pay = c[off + 0x200: off + 0x200 + 0x10FE00]
            got = (-sum(struct.unpack(f"<{len(pay) // 4}I", pay))) & 0xFFFFFFFF
            good = h[0x28:0x2C] == b"\xcf" * 4 and got == want
            ok &= good
            log(f"[{'ok ' if good else 'BAD'}] {name} blob {blob}: magic {h[0x28:0x2C].hex()}, checksum stored 0x{want:08x} computed 0x{got:08x}")
    if (out / "cfg0_0b0000_500000.bin").exists() and (out / "cfg1_5b0000_a00000.bin").exists():
        eq = (out / "cfg0_0b0000_500000.bin").read_bytes() == (out / "cfg1_5b0000_a00000.bin").read_bytes()
        log(f"[info] cfg1 area {'is identical to' if eq else 'differs from'} cfg0 area")
    sums = "".join(f"{sha(p.read_bytes())}  {p.name}\n" for p in sorted(out.glob("*.bin")))
    (out / "SHA256SUMS.txt").write_text(sums)
    log(f"wrote {out / 'SHA256SUMS.txt'}")
    log("VALIDATION " + ("PASSED" if ok else "FAILED"))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["plan", "gate", "smoke", "dump", "validate"])
    ap.add_argument("--target", choices=["master", "slave"])
    ap.add_argument("--out")
    ap.add_argument("--quick", action="store_true", help="firmware slots only, skip config areas and runtime sectors")
    ap.add_argument("--port", type=int, help="override the TCL port (testing against a mock)")
    a = ap.parse_args()
    if a.action != "validate":
        if not a.target:
            ap.error("--target is required")
        a.port = a.port or PORTS[a.target]
    if a.action != "plan" and not a.out:
        ap.error("--out is required")
    logf = open(pathlib.Path(a.out) / "backup.log", "a") if a.out and pathlib.Path(a.out).is_dir() else None

    def log(msg):
        line = f"[{time.strftime('%H:%M:%S')}] [{a.target or 'host'}] {msg}"
        print(line, flush=True)
        if logf:
            logf.write(line + "\n"); logf.flush()
    try:
        if a.action == "gate":
            pathlib.Path(a.out).mkdir(parents=True, exist_ok=True)
            logf = open(pathlib.Path(a.out) / "backup.log", "a")
        log(f"=== {a.action} ===")
        return {"plan": do_plan, "gate": do_gate, "smoke": do_smoke, "dump": do_dump, "validate": do_validate}[a.action](a, log) or 0
    except Abort as e:
        log(f"ABORT: {e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
