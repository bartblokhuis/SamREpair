#!/usr/bin/env python3
"""emmc_restore.py - Stage C: restore the FW#1 header (eMMC sector 0) on BOTH T-CON SoCs.

PERSISTENT eMMC WRITE. Run `restore`/`rollback` only with the owner's explicit approval.

What it can write: exactly one thing, 512 bytes to eMMC byte offset 0 (LBA 0), through the
firmware's own emmc_write_retry3 (0x6DD4) with arguments (0, 0x2021C000, 0x000000, 0x200, 0).
Destination, length and buffer are constants and asserted. Nothing else is writable.

The data written is never loaded from the host. The firmware fetches it from its own eMMC
into its scratch buffer (emmc_read), the host only compares it, then the firmware writes it:
  restore : source = this SoC's own FW#2 header sector (eMMC 0x500000)
  rollback: source = an all-zero sector of this SoC (0x4700000), only valid because the
            as-found sector 0 was all zero on both SoCs (checked against the backup)

Both cores must already be halted at the boot gate by `emmc_backup.py gate` (RAM image
verified, RAM safety patches present). Sequence of `restore`:
  1. pre-checks on BOTH SoCs before any write: role, gated state, sector 0 == backup's
     as-found image, FW#2 header == backup and passes BL1's check against this SoC's own
     FW#1 body, rollback source verified.
  2. per SoC: fetch header -> compare -> write -> poison buffer -> read sector 0 back twice
     -> compare -> confirm sector 1 and the FW#2 header are untouched.
  3. if anything fails after a write, roll back every SoC that was written, verify, report.
Both cores are left halted.

Usage:
  emmc_restore.py precheck --gate-master D --gate-slave D --backup-master D --backup-slave D --out D
  emmc_restore.py restore  (same) --confirm-persistent-write
  emmc_restore.py rollback (same) --confirm-persistent-write
"""
import argparse, hashlib, json, pathlib, struct, sys, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from emmc_backup import (OCD, Abort, Transient, REPO, PORTS, FN_EMMC_READ, GATE, TRAP, OLD_TRAP,  # noqa: E402
                         SCRATCH, SAFETY, REF, FP_COMP0, FP_NUM, check_role, reference_body, read_ram, bl1_check)

FN_EMMC_WRITE_RETRY3 = 0x00006DD4
LBA0, FW2_HDR, LBA1, ZERO_SRC = 0x000000, 0x500000, 0x000200, 0x4700000
sha = lambda b: hashlib.sha256(b).hexdigest()


class NotStarted(Transient):
    """The call was set up but the core never left the function entry. Safe to re-issue."""


class Soc:
    WRITE_DESTS = (LBA0,)          # the only eMMC byte offsets this class may write (one 512-byte sector each)

    def __init__(self, name, port, gate_dir, backup_dir, log):
        self.name, self.o = name, OCD(port, lambda m: log(f"[{name}] {m}"))
        self.log = lambda m: log(f"[{name}] {m}")
        st = json.loads((pathlib.Path(gate_dir) / "state.json").read_text())
        if st["target"] != name:
            raise Abort(f"{gate_dir}/state.json belongs to {st['target']}")
        self.parked = bool(st.get("parked_in_rom"))      # cores parked in the boot ROM wait loop (see emmc_permpatch.py park)
        self.sp_call = (st["sp"] & ~7) - 0x100
        self.o.stack_slot = self.sp_call
        b = pathlib.Path(backup_dir)
        self.orig_lba0 = (b / "lba0_ORIGINAL_for_rollback.bin").read_bytes()
        self.bk_fw2hdr = (b / "fw2hdr_0500000_read1.bin").read_bytes()
        self.bk_slot1 = (b / "slot1_000000_0b0000.bin").read_bytes()
        self.written = False

    # ---- call machinery -------------------------------------------------------------
    def trap_armed(self):
        return (TRAP | 1) in self.o.rd(FP_COMP0, 32, FP_NUM)

    def arm(self):
        self.o.cmd(f"rbp 0x{OLD_TRAP:08x}"); self.o.cmd(f"rbp 0x{TRAP:08x}")
        self.o.cmd(f"bp 0x{TRAP:08x} 2 hw")
        if not self.trap_armed():
            raise Transient("return-trap breakpoint not present in the FPB")

    def settle(self):
        """After a resume: wait until the core is halted and return (pc, r0). Never re-issues the call."""
        o = self.o
        w = o.cmd("wait_halt 12000")
        for _ in range(40):
            if o.state() == "halted":
                break
            time.sleep(0.1)
        else:
            o.cmd("halt"); time.sleep(0.3)
            if o.state() != "halted":
                raise Abort(f"core did not come back and would not halt (wait_halt {w!r})")
            self.log("   core had to be halted by request after the call")
        for attempt in range(10):
            try:
                return o.reg("pc"), o.reg("r0")
            except Transient:
                time.sleep(0.3)
        raise Abort("could not read pc/r0 after the call")

    def call(self, func, addr):
        ok = (func == FN_EMMC_READ and addr % 512 == 0) or (func == FN_EMMC_WRITE_RETRY3 and addr in self.WRITE_DESTS)
        if not ok:
            raise Abort(f"refusing call 0x{func:x}(addr=0x{addr:x}): not an allowed operation")
        o = self.o
        o.wr(self.sp_call, 32, [0])
        r = o.cmd(f"set_reg {{r0 0 r1 0x{SCRATCH:08x} r2 0x{addr:08x} r3 0x200 sp 0x{self.sp_call:08x} "
                  f"lr 0x{TRAP | 1:08x} pc 0x{func:08x} xPSR 0x01000000}}")
        if r:
            raise NotStarted(f"set_reg failed: {r!r}")
        if not self.trap_armed():
            raise NotStarted("return-trap breakpoint missing before resume")
        o.cmd("resume")
        pc, r0 = self.settle()                 # from here on the call may have executed
        if pc == func:
            raise NotStarted(f"call 0x{func:x} did not start")
        if pc != TRAP:
            raise Abort(f"call 0x{func:x}(0x{addr:x}) ended at pc=0x{pc:08x}, not the trap")
        if not self.trap_armed():
            self.arm()
        return r0

    def scratch(self):
        return struct.pack("<128I", *self.o.rd(SCRATCH, 32, 128))

    def read(self, addr):
        """emmc_read into a fully poisoned scratch buffer; retried on link hiccups (reads are idempotent)."""
        for attempt in range(1, 6):
            try:
                m1, m2 = 0xDEAD0000 | ((addr >> 9) & 0xFFFF), 0xBEEF0000 | ((addr >> 25) & 0xFFFF)
                self.o.wr(SCRATCH, 32, [m1] + [0xDEADBEEF] * 126 + [m2])
                rc = self.call(FN_EMMC_READ, addr)
                if rc != 0:
                    raise Abort(f"emmc_read(0x{addr:x}) rc=0x{rc:x}")
                d = self.scratch()
                w = struct.unpack("<128I", d)
                if w[0] == m1 and w[127] == m2:
                    raise Abort(f"emmc_read(0x{addr:x}) rc=0 but the buffer was not filled")
                return d
            except Transient as e:
                self.log(f"   transient on read 0x{addr:x} (attempt {attempt}): {e}")
                time.sleep(0.4)
                for _ in range(30):
                    if self.o.state() == "halted":
                        break
                    time.sleep(0.1)
                else:
                    raise Abort(f"{e}; core not halted afterwards")
                try:
                    self.arm()
                except Transient:
                    time.sleep(0.5); self.arm()
        raise Abort(f"read 0x{addr:x}: still failing after 5 attempts")

    def read2(self, addr, label):
        a, b = self.read(addr), self.read(addr)
        if a != b:
            raise Abort(f"{label}: two reads of eMMC 0x{addr:x} differ")
        return a

    def write_lba0(self, expect):
        return self.write_sector(LBA0, expect)

    def write_sector(self, dest, expect):
        """Write the scratch buffer to one allowed sector. The buffer must already hold `expect`."""
        if dest not in self.WRITE_DESTS:
            raise Abort(f"0x{dest:x} is not an allowed write destination")
        if len(expect) != 512 or self.scratch() != expect:
            raise Abort("scratch buffer does not hold the expected 512 bytes; not writing")
        for attempt in range(1, 4):
            try:
                self.written = True            # from this point sector 0 must be treated as possibly changed
                return self.call(FN_EMMC_WRITE_RETRY3, dest)
            except NotStarted as e:            # provably never executed: safe to set up again
                self.log(f"   write call not started (attempt {attempt}): {e}")
                time.sleep(0.4); self.arm()
                if self.scratch() != expect:
                    raise Abort("scratch buffer changed before the write could start; not writing")
        raise Abort("write call could not be started")

    # ---- checks ---------------------------------------------------------------------
    def precond(self):
        o = self.o
        if o.state() != "halted":
            raise Abort("core is not halted; run `emmc_backup.py gate` first")
        check_role(o, self.name, self.log)
        pc = o.reg("pc")
        if pc not in (GATE, TRAP, OLD_TRAP, FN_EMMC_READ) and not (self.parked and 0x100001E0 <= pc < 0x100001F4):
            raise Abort(f"pc=0x{pc:08x} is not a gated position")
        for addr, _, new, _ in SAFETY:
            if o.rd(addr, 16)[0] != new:
                raise Abort(f"RAM safety patch at 0x{addr:04x} missing; run `gate` again")
        ref = reference_body(self.name)
        lo, hi = 0x6A00, 0x7000                # emmc_read / emmc_write / retry wrappers
        if read_ram(o, lo, hi - lo) != ref[lo:hi] or o.rd(TRAP, 16)[0] != 0xE7FE:
            raise Abort("eMMC routines in RAM do not match the reference build")
        self.arm()
        self.log("gated, safety patches present, eMMC routines match the reference build")

    def precheck(self, table, out):
        self.precond()
        cur = self.read2(LBA0, "sector 0")
        (out / f"{self.name}_lba0_before.bin").write_bytes(cur)
        if cur != self.orig_lba0:
            raise Abort("sector 0 no longer equals the as-found image in the backup; stop and re-examine")
        self.log(f"sector 0 == backup's as-found image ({sum(1 for x in cur if x)} non-zero bytes, sha {sha(cur)[:16]})")
        hdr = self.read2(FW2_HDR, "FW#2 header")
        if hdr != self.bk_fw2hdr or sha(hdr) != REF["fw2hdr"]:
            raise Abort("FW#2 header differs from the backup / September reference")
        body = self.bk_slot1[0x200:0x40200]
        if sha(body) != REF["body"]:
            raise Abort("backup FW#1 body does not have the expected sha256")
        good, res = bl1_check(hdr, body, 0, table)
        for n, g, d in res:
            self.log(f"   BL1 [{'ok ' if g else 'BAD'}] {n}: {d}")
        if not good:
            raise Abort("FW#2 header does not pass BL1's check against this SoC's FW#1 body")
        if self.read(LBA1) != self.bk_slot1[0x200:0x400]:
            raise Abort("sector 1 (first FW#1 body sector) differs from the backup")
        if any(self.orig_lba0):
            raise Abort("as-found sector 0 is not all zero: this tool cannot roll back; do not write")
        if self.read(ZERO_SRC) != self.orig_lba0:
            raise Abort(f"rollback source 0x{ZERO_SRC:x} is not all zero")
        self.log("FW#2 header verified; rollback source verified; pre-checks PASSED")
        self.hdr = hdr

    def copy_to_lba0(self, src, expect, what, out):
        got = self.read(src)                   # firmware fetches the data into its own buffer
        if got != expect:
            raise Abort(f"{what}: source sector 0x{src:x} is not what was expected; not writing")
        self.log(f"{what}: WRITING sector 0 from eMMC 0x{src:x} via firmware emmc_write_retry3 ...")
        rc = self.write_lba0(expect)
        self.log(f"{what}: write returned rc={rc}")
        back = self.read2(LBA0, "sector 0 read-back")
        (out / f"{self.name}_lba0_after_{what}.bin").write_bytes(back)
        if rc != 0 or back != expect:
            raise Abort(f"{what}: verification FAILED (rc={rc}, read-back {'matches' if back == expect else 'DIFFERS'})")
        if self.read(LBA1) != self.bk_slot1[0x200:0x400] or self.read(FW2_HDR) != self.bk_fw2hdr:
            raise Abort(f"{what}: a neighbouring sector changed; investigate")
        self.log(f"{what}: sector 0 read back twice and matches (sha {sha(back)[:16]}); sector 1 and FW#2 header untouched")

    def finish(self):
        try:
            self.o.cmd(f"rbp 0x{TRAP:08x}")
            self.log(f"curstate={self.o.state()} pc=0x{self.o.reg('pc'):08x}; left HALTED")
        except Exception as e:                 # noqa: BLE001
            self.log(f"could not read final state: {e}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["precheck", "restore", "rollback"])
    for t in ("master", "slave"):
        ap.add_argument(f"--gate-{t}", required=True); ap.add_argument(f"--backup-{t}", required=True)
        ap.add_argument(f"--port-{t}", type=int, default=PORTS[t])
    ap.add_argument("--out", required=True)
    ap.add_argument("--confirm-persistent-write", action="store_true")
    a = ap.parse_args()
    out = pathlib.Path(a.out); out.mkdir(parents=True, exist_ok=True)
    logf = open(out / "restore.log", "a")

    def log(m):
        line = f"[{time.strftime('%H:%M:%S')}] {m}"
        print(line, flush=True); logf.write(line + "\n"); logf.flush()
    log(f"=== {a.action} ===")
    if a.action != "precheck" and not a.confirm_persistent_write:
        log("ABORT: this action writes eMMC; it needs --confirm-persistent-write (owner's explicit approval)")
        return 2
    table = (REPO / "tools/bl1_crc8_table.bin").read_bytes()
    socs, rc = [], 0
    try:
        socs = [Soc("master", a.port_master, a.gate_master, a.backup_master, log),
                Soc("slave", a.port_slave, a.gate_slave, a.backup_slave, log)]
        for s in socs:                         # everything is checked on BOTH before any write
            s.precheck(table, out)
        if a.action == "precheck":
            log("PRECHECK PASSED on both SoCs. Nothing was written.")
        elif a.action == "restore":
            try:
                for s in socs:
                    s.copy_to_lba0(FW2_HDR, s.hdr, "restore", out)
                log("RESTORE VERIFIED on both SoCs. Both cores are halted. Do not resume them; power-cycle next.")
            except Abort as e:
                log(f"RESTORE FAILED: {e}")
                rc = 3
                for s in socs:
                    if s.written:
                        try:
                            s.copy_to_lba0(ZERO_SRC, s.orig_lba0, "rollback", out)
                        except Abort as e2:
                            log(f"[{s.name}] ROLLBACK FAILED: {e2}  -> sector 0 state must be re-read before power-cycling")
                            rc = 4
                log("after rollback: " + ("both SoCs are back to the as-found state" if rc == 3 else "STATE UNCERTAIN, see above"))
        else:                                  # rollback
            for s in socs:
                s.written = True
                s.copy_to_lba0(ZERO_SRC, s.orig_lba0, "rollback", out)
            log("ROLLBACK VERIFIED on both SoCs (sector 0 back to the as-found image).")
    except Abort as e:
        log(f"ABORT: {e}")
        rc = rc or 2
    finally:
        for s in socs:
            s.finish()
    return rc


if __name__ == "__main__":
    sys.exit(main())
