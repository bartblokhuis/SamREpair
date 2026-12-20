# G93SC T-CON: restoring the FW#1 header and disabling the self-erase

Tested on one unit only: Samsung Odyssey OLED G9 G93SC (LS49CG934SUXEN), T-CON
BN96-56364B, T-CON firmware build 230423A ("Apr 23 2023 14:06:03"). Everything here is
specific to that build. Use at your own risk.

## The fault

The T-CON has two SoCs (master and slave), each with its own eMMC holding two firmware
slots, FW#1 and FW#2.

- After a single failed boot handshake between the two SoCs, the firmware overwrites its
  own FW#1 header (eMMC sector 0) with zeros and resets.
- The bootloader then rejects FW#1 (`FW#1_CORE0 magickey error(0x0)`) and loads FW#2.
- FW#2 never performs the handshake, so both SoCs time out (`Boot GPIO CNT Over`),
  reset, and loop about once a second. The panel stays black.

The FW#1 body is not damaged. Only the 512-byte header is lost.

## The fix

1. Restore sector 0 on both SoCs from each SoC's own FW#2 header. The two slots hold the
   same build, and the bootloader only checks a magic word, a type byte, the body size and
   a CRC-8 of the body, so the FW#2 header is a valid FW#1 header.
2. Disable the self-erase routine in the stored FW#1 body, so a future failed handshake
   only resets and retries. This is three bytes in one sector (eMMC 0x6600); one of them
   is a compensating byte so the body CRC-8, and therefore the header, stays unchanged.

FW#2 is never written. It remains the reference and the rollback source.

## Requirements

- Two CMSIS-DAP probes on the two SWD ports, one OpenOCD instance per SoC
  (`tcon_m.cfg` on TCL port 6666, `tcon_s.cfg` on 6667). Set your own probe serials.
- The role of each port is read from the hardware by the tools; they abort if a probe is
  on the other SoC.
- A local reference dump of the firmware body under `analysis/dumps/` (not part of this
  repository). The tools compare the image in RAM with it before calling anything.

## Tools

All tools talk to the running OpenOCD instances. All eMMC access goes through the
firmware's own read and write routines.

| Tool | Purpose | Writes eMMC |
|---|---|---|
| `tools/emmc_backup.py` | `plan`, `gate`, `smoke`, `dump`, `validate`: back up and validate both slots | no |
| `tools/emmc_restore.py` | `precheck`, `restore`, `rollback`: sector 0 only | sector 0 |
| `tools/emmc_permpatch.py` | `gate`, `park`, `precheck`, `apply`, `rollback`: sector 0x6600 only | sector 0x6600 |
| `tools/supervised_boot.py` | first boot with the failure paths disarmed in RAM | no |
| `tools/verify_fw_header.py` | host-side copy of the bootloader's header check | no |
| `tools/mock_ocd.py` | simulated OpenOCD for dry runs | no |

Each write is restricted to one fixed sector, needs `--confirm-persistent-write`, is
verified by reading back twice with a poisoned buffer, and has a tested rollback.

## Order of work on a unit stuck in the FW#2 loop

1. `emmc_backup.py gate` on the master, then the slave.
2. `emmc_backup.py smoke`, then `dump`, then `validate` for each. Keep the backup.
3. `emmc_restore.py precheck`, then `restore`.
4. `supervised_boot.py`, and check for a picture.
5. To apply the permanent patch, the cores must be stopped again; see the hazards below.
6. Power-cycle. The bootloader should select FW#1 on both SoCs.

## Hazards found the hard way

- **Never run `emmc_backup.py gate` on a unit that boots FW#1.** It stops one SoC at a
  time, so the other would fail its handshake and erase its own header. The tool refuses
  unless the unit is in the FW#2 loop.
- **A debugger reset (`reset halt`) from full runtime does not reboot the SoC.** Both
  boot ROMs then wait forever on a status bit. `reset halt` only works from the boot loop
  or from a core halted early in boot. In that parked state the firmware image is still
  in RAM and its eMMC routines work (`emmc_permpatch.py park`); leaving it needs a power
  cycle.
- **OpenOCD clears all hardware breakpoints when it re-examines a target** after a debug
  link glitch. The tools check the breakpoint before every call and use a return address
  that parks the core if the breakpoint is lost.
- **Master and slave are not interchangeable.** Their calibration tables and a few config
  bytes differ. Only ever restore an SoC from its own backup.

## Not established

- Why the handshake fails in the first place.
- How the two SoCs behave after a failed handshake now that they only reset and retry.
  This has not been exercised.
