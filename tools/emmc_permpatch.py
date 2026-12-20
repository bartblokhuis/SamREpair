#!/usr/bin/env python3
"""emmc_permpatch.py - permanently disable the firmware's self-erase of the FW#1 header.

PERSISTENT eMMC WRITE (apply / rollback). Run those only with the owner's explicit approval.

The change, per SoC, is 3 bytes in ONE sector of the FW#1 body (eMMC 0x6600, LBA 0x33):
  body 0x640C  10 B5 -> 70 47   emmc_blank_fw1_header_retry10 becomes `bx lr`
  body 0x640E  00    -> F1      compensating byte in the now unreachable code, chosen so that
                                BL1's CRC-8 over the body stays 0xF1
Because the CRC is unchanged, sector 0 (the header) is NOT touched and stays a plain copy of
the FW#2 header. The FW#2 slot is never written: it remains the pristine reference, and its
twin sector (eMMC 0x506600) is the rollback source.

Effect: after a failed boot handshake the firmware still resets and retries, but it can no
longer blank its own header. Only this one sector is writable by this tool (asserted).

Actions (both SoCs at once):
  gate      TRANSIENT. Safe way to stop a unit that boots FW#1: halt both, reset-halt both,
            stop both at boot_seq entry (before the handshake), disarm the failure
            consequences in RAM, let both run to the boot gate 0x2778, leave both halted.
  precheck  eMMC read-only.
  apply     PERSISTENT: patch the sector on both SoCs, each verified by read-back, neighbours,
            and a full re-read of the FW#1 body checked with BL1's algorithm.
  rollback  PERSISTENT: copy the pristine twin sector from the FW#2 slot back.
"""
import argparse, json, pathlib, struct, sys, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from emmc_backup import (OCD, Abort, REPO, PORTS, GATE, SCRATCH, SELECTOR, STRUCT, SYSCON, CODE_SIZE,  # noqa: E402
                         role_of, reference_body, read_ram, bl1_check)
from emmc_restore import Soc, LBA0, sha  # noqa: E402

PATCH_SECTOR, TWIN_SECTOR = 0x006600, 0x506600
PATCH_BYTES = {0x0C: (0x10, 0x70), 0x0D: (0xB5, 0x47), 0x0E: (0x00, 0xF1)}     # in-sector offset: (original, patched)
BODY_PATCH = {0x640C: 0x70, 0x640D: 0x47, 0x640E: 0xF1}
BOOT_SEQ = 0x29B8
RAM_PATCHES = [(0x640C, (0xB510, 0x4770), 0x4770), (0x2A02, (0xF000,), 0xBF00), (0x2A04, (0xF80D,), 0xBF00),
               (0x277E, (0xB918,), 0xE003)]


class PSoc(Soc):
    WRITE_DESTS = (PATCH_SECTOR,)

    def precheck(self, table, out):
        self.precond()
        if (self.o.rd(0xE000ED14)[0] >> 16) & 1:
            raise Abort("D-cache is enabled; the debug-written buffer may not be what gets written. Not continuing.")
        self.hdr = self.read2(LBA0, "sector 0")
        if self.hdr != self.bk_fw2hdr:
            raise Abort("sector 0 is not the FW#2 header copy; restore the header first")
        self.orig = self.bk_slot1[PATCH_SECTOR:PATCH_SECTOR + 512]
        if any(self.orig[o] != a for o, (a, _) in PATCH_BYTES.items()):
            raise Abort("backup sector does not hold the expected original bytes")
        t = bytearray(self.orig)
        for o, (_, b) in PATCH_BYTES.items():
            t[o] = b
        self.intended = bytes(t)
        cur = self.read2(PATCH_SECTOR, "patch sector")
        self.state = "original" if cur == self.orig else "patched" if cur == self.intended else None
        if self.state is None:
            raise Abort("patch sector is neither the original nor the patched content; stop and examine")
        if self.read2(TWIN_SECTOR, "twin sector") != self.orig:
            raise Abort("FW#2 twin sector differs from the original; no rollback source")
        body = bytearray(self.bk_slot1[0x200:0x40200])
        for a, v in BODY_PATCH.items():
            body[a] = v
        self.pbody = bytes(body)
        good, res = bl1_check(self.hdr, self.pbody, 0, table)
        if not good:
            raise Abort(f"patched body would NOT pass BL1's check: {res}")
        self.log(f"sector 0 is the FW#2 header copy; patch sector currently {self.state.upper()}; twin sector pristine; "
                 f"patched body passes BL1's check (CRC-8 stays 0x{self.hdr[0x1FB]:02x}); pre-checks PASSED")

    def apply(self, table, out):
        if self.state == "patched":
            self.log("already patched; nothing to write")
            return
        if self.read(PATCH_SECTOR) != self.orig:                 # firmware fetches the sector into its buffer
            raise Abort("patch sector changed since the pre-check; not writing")
        self.o.wr(SCRATCH + 0x0C, 32, [struct.unpack_from("<I", self.intended, 0x0C)[0]])
        if self.scratch() != self.intended:
            raise Abort("buffer does not hold the intended sector after the 3-byte edit; not writing")
        self.log(f"WRITING eMMC 0x{PATCH_SECTOR:x} (3 bytes changed) via firmware emmc_write_retry3 ...")
        rc = self.write_sector(PATCH_SECTOR, self.intended)
        back = self.read2(PATCH_SECTOR, "patch sector read-back")
        (out / f"{self.name}_sector6600_after_apply.bin").write_bytes(back)
        if rc != 0 or back != self.intended:
            raise Abort(f"verification FAILED (rc={rc}, read-back {'matches' if back == self.intended else 'DIFFERS'})")
        for a in (PATCH_SECTOR - 512, PATCH_SECTOR + 512):
            if self.read(a) != self.bk_slot1[a:a + 512]:
                raise Abort(f"neighbouring sector 0x{a:x} changed")
        if self.read(LBA0) != self.hdr or self.read(TWIN_SECTOR) != self.orig:
            raise Abort("sector 0 or the FW#2 twin sector changed")
        self.log("read back twice and matches; neighbours, sector 0 and FW#2 twin untouched. Re-reading the whole FW#1 body ...")
        size = (self.hdr[0x1FC] << 16) | (self.hdr[0x1FD] << 8) | self.hdr[0x1FE]
        body = b"".join(self.read(0x200 + i) for i in range(0, (size + 511) // 512 * 512, 512))
        (out / f"{self.name}_fw1_body_after_apply.bin").write_bytes(body)
        good, res = bl1_check(self.hdr, body, 0, table)
        if body[:size] != self.pbody[:size] or not good:
            raise Abort("full FW#1 body re-read does not match the intended patched body / BL1 check failed")
        self.log(f"full FW#1 body re-read from eMMC ({len(body)} bytes): equals the intended patched body, BL1 check PASS "
                 f"(sha {sha(body[:size])[:16]})")

    def rollback(self, out):
        if self.read(TWIN_SECTOR) != self.orig:
            raise Abort("twin sector is not the original; cannot roll back from it")
        self.log(f"ROLLBACK: writing eMMC 0x{PATCH_SECTOR:x} from the FW#2 twin sector ...")
        rc = self.write_sector(PATCH_SECTOR, self.orig)
        back = self.read2(PATCH_SECTOR, "patch sector read-back")
        (out / f"{self.name}_sector6600_after_rollback.bin").write_bytes(back)
        if rc != 0 or back != self.orig:
            raise Abort(f"rollback verification FAILED (rc={rc})")
        self.log("rollback verified: patch sector is the original again")


def do_gate(a, log):
    T = {"slave": OCD(a.port_slave, log), "master": OCD(a.port_master, log)}
    for n, o in T.items():
        v = o.rd(SYSCON)[0]
        if role_of(v) != n:
            raise Abort(f"{n}: role register 0x{v:08x} says this port is the {role_of(v)}")
    for n, o in T.items():                       # freeze both first, so neither reacts to the other's reset
        o.cmd("halt")
    time.sleep(0.2)
    for n, o in T.items():
        if o.state() != "halted":
            raise Abort(f"{n}: did not halt")
    for n, o in T.items():
        o.cmd("reset halt"); time.sleep(0.3)
        pc = o.reg("pc")
        if o.state() != "halted" or pc >> 24 != 0x10:
            raise Abort(f"{n}: reset halt did not stop in the boot ROM (pc=0x{pc:08x}); nothing resumed")
    for n, o in T.items():
        o.cmd(f"bp 0x{BOOT_SEQ:08x} 2 hw"); o.cmd("resume")
    for n, o in T.items():
        o.cmd("wait_halt 20000")
        if o.state() != "halted":
            o.cmd("halt"); time.sleep(0.2)
        pc = o.reg("pc"); o.cmd(f"rbp 0x{BOOT_SEQ:08x}")
        if pc != BOOT_SEQ:
            raise Abort(f"{n}: did not stop at boot_seq entry (pc=0x{pc:08x})")
    for n, o in T.items():
        sel = o.rd(SELECTOR)[0]
        ref = reference_body(n); ram = read_ram(o, 0, CODE_SIZE)
        diff = {i: ram[i] for i in range(CODE_SIZE) if ram[i] != ref[i]}
        if diff and diff != BODY_PATCH:
            raise Abort(f"{n}: RAM image differs from the reference build in {len(diff)} bytes")
        for addr, olds, new in RAM_PATCHES:      # disarm blank + boot-failure resets BEFORE the handshake runs
            if o.rd(addr, 16)[0] not in olds:
                raise Abort(f"{n}: unexpected halfword at 0x{addr:04x}")
            r = o.cmd(f"write_memory 0x{addr:08x} 16 {{0x{new:04x}}}")
            if r or o.rd(addr, 16)[0] != new:
                raise Abort(f"{n}: RAM patch at 0x{addr:04x} failed ({r!r})")
        log(f"[{n}] at boot_seq entry: selector 0x{sel:x}, image {'= permanent-patch variant' if diff else '= reference'}, "
            "4 RAM-only safety patches in place")
    for n, o in T.items():                       # now let the real handshake run, consequences disarmed
        o.cmd(f"bp 0x{GATE:08x} 2 hw")
    for n, o in T.items():
        o.cmd("resume")
    for n, o in T.items():
        o.cmd("wait_halt 20000")
        if o.state() != "halted":
            o.cmd("halt"); time.sleep(0.2)
        pc = o.reg("pc"); o.cmd(f"rbp 0x{GATE:08x}")
        if pc != GATE:
            raise Abort(f"{n}: did not reach the boot gate (pc=0x{pc:08x}); core is halted")
        d = pathlib.Path(getattr(a, f"gate_{n}")); d.mkdir(parents=True, exist_ok=True)
        st = o.rd(STRUCT, 32, 2)
        (d / "state.json").write_text(json.dumps({"target": n, "sp": o.reg("sp"), "pc": pc, "selector": o.rd(SELECTOR)[0],
                                                  "struct": st, "gated_at": time.strftime("%Y-%m-%d %H:%M:%S")}, indent=1))
        log(f"[{n}] halted at the boot gate 0x{pc:08x}, struct={tuple(st)}; state saved")
    log("GATED: both cores halted at the boot gate with the failure paths disarmed in RAM.")


def do_park(a, log):
    """Use the state both cores are left in by a core-only reset from full runtime: waiting in the
    boot ROM at 0x100001E6 for syscon bit 28 to clear. No firmware runs. The firmware image is still
    in RAM, so its eMMC routines can be called. Read-only checks plus, if needed, one `halt`."""
    T = {"master": OCD(a.port_master, log), "slave": OCD(a.port_slave, log)}
    allowed = {}
    for addr, _olds, new in RAM_PATCHES:
        allowed[addr], allowed[addr + 1] = new & 0xFF, new >> 8
    for n, o in T.items():
        v = o.rd(SYSCON)[0]
        if role_of(v) != n:
            raise Abort(f"{n}: role register 0x{v:08x} says this port is the {role_of(v)}")
        if o.state() != "halted":
            o.cmd("halt"); time.sleep(0.2)
        pc = o.reg("pc")
        if o.state() != "halted" or not (0x100001E0 <= pc < 0x100001F4):
            raise Abort(f"{n}: not parked in the ROM wait loop (state {o.state()}, pc=0x{pc:08x})")
        ref = reference_body(n); ram = read_ram(o, 0, CODE_SIZE)
        diff = {i: ram[i] for i in range(CODE_SIZE) if ram[i] != ref[i]}
        vec = [i for i in diff if i < 0x30]                      # vector area is rewritten by the runtime firmware
        bad = [i for i in diff if i >= 0x30 and allowed.get(i) != diff[i]]
        if bad:
            raise Abort(f"{n}: RAM image differs from the reference outside the known RAM patches, first at 0x{bad[0]:x} ({len(bad)} bytes)")
        d = pathlib.Path(getattr(a, f"gate_{n}")); d.mkdir(parents=True, exist_ok=True)
        (d / "state.json").write_text(json.dumps({"target": n, "sp": 0x2001FFE8, "pc": pc, "parked_in_rom": True, "syscon": v,
                                                  "gated_at": time.strftime("%Y-%m-%d %H:%M:%S")}, indent=1))
        log(f"[{n}] parked in ROM at 0x{pc:08x} (syscon 0x{v:08x}, bit28={(v >> 28) & 1}); RAM image intact: "
            f"{len(diff) - len(vec)} bytes = the known RAM patches, {len(vec)} bytes in the runtime-rewritten vector area")
    log("PARKED: both cores halted in the boot ROM, firmware image intact in RAM.")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["gate", "park", "precheck", "apply", "rollback"])
    for t in ("master", "slave"):
        ap.add_argument(f"--gate-{t}", required=True); ap.add_argument(f"--backup-{t}")
        ap.add_argument(f"--port-{t}", type=int, default=PORTS[t])
    ap.add_argument("--out", required=True)
    ap.add_argument("--confirm-persistent-write", action="store_true")
    a = ap.parse_args()
    out = pathlib.Path(a.out); out.mkdir(parents=True, exist_ok=True)
    logf = open(out / "permpatch.log", "a")

    def log(m):
        line = f"[{time.strftime('%H:%M:%S')}] {m}"
        print(line, flush=True); logf.write(line + "\n"); logf.flush()
    log(f"=== {a.action} ===")
    if a.action in ("apply", "rollback") and not a.confirm_persistent_write:
        log("ABORT: this action writes eMMC; it needs --confirm-persistent-write (owner's explicit approval)")
        return 2
    socs, rc = [], 0
    try:
        if a.action in ("gate", "park"):
            (do_gate if a.action == "gate" else do_park)(a, log)
            return 0
        table = (REPO / "tools/bl1_crc8_table.bin").read_bytes()
        socs = [PSoc("master", a.port_master, a.gate_master, a.backup_master, log),
                PSoc("slave", a.port_slave, a.gate_slave, a.backup_slave, log)]
        for s in socs:                           # everything checked on BOTH before any write
            s.precheck(table, out)
        if a.action == "precheck":
            log("PRECHECK PASSED on both SoCs. Nothing was written.")
        elif a.action == "apply":
            for s in socs:
                try:
                    s.apply(table, out)
                except Abort as e:
                    log(f"[{s.name}] APPLY FAILED: {e}")
                    rc = 3
                    if s.written:
                        try:
                            s.rollback(out)
                        except Abort as e2:
                            log(f"[{s.name}] ROLLBACK FAILED: {e2} -> re-read this sector before any power cycle")
                            rc = 4
                    break
            log("PERMANENT PATCH VERIFIED on both SoCs. Both cores halted." if rc == 0 else
                "NOT COMPLETE: see above for the state of each SoC. Both cores halted.")
        else:
            for s in socs:
                s.rollback(out)
            log("ROLLBACK VERIFIED on both SoCs.")
    except Abort as e:
        log(f"ABORT: {e}")
        rc = rc or 2
    finally:
        for s in socs:
            s.finish()
    return rc


if __name__ == "__main__":
    sys.exit(main())
