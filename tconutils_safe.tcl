# NOTE (2026-12): `cortex_m vector_catch reset` does NOT fire on this SoC (its self-reset is a
# vendor register). tcon_halt_at_reset / tcon_halt_at_scan2 therefore do not work as intended.
# Use the Python tools in tools/ instead (see docs/TCON_FW1_HEADER_FIX.md).
# ---------------------------------------------------------------------------
# tconutils_safe.tcl - READ-MOSTLY TCON helpers for OpenOCD
#
#   source /path/to/tconutils_safe.tcl     (telnet localhost 4445 for slave)
#
# Write classification of every proc in this file:
#   tcon_verify_originals   READ-ONLY   (read_memory only)
#   tcon_dump_ram           READ-ONLY   (read_memory via dump_image)
#   tcon_read_diags         READ-ONLY   (read_memory of MMIO - see caveat)
#   tcon_read_debugregs     READ-ONLY   (read_memory of DHCSR/DEMCR/FP_CTRL)
#   tcon_halt_at_reset      TRANSIENT   (halt + DEMCR.VC_CORERESET, no mem write)
#   tcon_vc_off             TRANSIENT   (clears DEMCR.VC_CORERESET)
#   tcon_halt_at_scan2      TRANSIENT   (vector-catch reset, then FPB bp, resume)
#
# NONE of these write eMMC. NONE write firmware RAM. `halt` and vector-catch
# perturb timing of the running system but change no memory.
# ---------------------------------------------------------------------------

# Expected original halfwords for the running FW2 build (Apr 23 2023 14:06:03).
# ALL SEVEN HARDWARE-VERIFIED on 2026-09-02 against the slave RAM dump
# analysis/dumps/slave_fw2_running_2026-09-02.bin (sha256 9650a876...). They
# were first derived from the package FW2 (sub.bin, -0x18 caller-region /
# -0x8 wrapper-region shift) and then confirmed byte-for-byte on hardware.
set ::TCON_ORIG {
    {0x0000277E 0xB918 "cbnz r0,<pop>   GPIO5 timeout gate    (HW-VERIFIED)"}
    {0x000029E6 0xB97C "cbnz r4,<reset> ignore struct[0]      (HW-VERIFIED)"}
    {0x000029E8 0xB975 "cbnz r5,<reset> ignore CFG/MS         (HW-VERIFIED)"}
    {0x000029FE 0xF003 "bl 0x640c lo    eMMC-blank call       (HW-VERIFIED)"}
    {0x00002A00 0xFD05 "bl 0x640c hi                          (HW-VERIFIED)"}
    {0x00002A02 0xF000 "bl 0x2a20 lo    system_reset call     (HW-VERIFIED)"}
    {0x00002A04 0xF80D "bl 0x2a20 hi                          (HW-VERIFIED)"}
}

# Patched values patch2.py / tconutils.tcl would write (for "already patched").
set ::TCON_PATCHED {
    0x0000277E 0xE003 0x000029E6 0xBF00 0x000029E8 0xBF00
    0x000029FE 0xBF00 0x00002A00 0xBF00 0x00002A02 0xBF00 0x00002A04 0xBF00
}

proc tcon_rd16 {addr} { return [lindex [read_memory $addr 16 1] 0] }
proc tcon_rd32 {addr} { return [lindex [read_memory $addr 32 1] 0] }

# READ-ONLY. Read the 7 patch addresses, compare to derived originals.
# Call while the target is HALTED (ideally after tcon_halt_at_reset).
proc tcon_verify_originals {} {
    array set patched $::TCON_PATCHED
    set allok 1
    echo "addr        got     expected  status   note"
    foreach e $::TCON_ORIG {
        lassign $e addr exp note
        if {[catch {tcon_rd16 $addr} got]} {
            echo [format "0x%08x  <read error: %s>" $addr $got]
            set allok 0
            continue
        }
        set pv $patched($addr)
        if {$got == $exp} {
            set st "ORIG-OK"
        } elseif {$got == $pv} {
            set st "PATCHED"
        } else {
            set st "MISMATCH"
            set allok 0
        }
        echo [format "0x%08x  0x%04x  0x%04x    %-8s %s" $addr $got $exp $st $note]
    }
    if {$allok} {
        echo "=> all 7 match derived originals (or already patched)."
    } else {
        echo "=> MISMATCH: running build differs from platinum95's, or target"
        echo "   was caught mid-reset. Re-run after tcon_halt_at_reset."
    }
    return $allok
}

# READ-ONLY. Dump the FW2 RAM image 0x0..0x60000 for offline diff vs package.
proc tcon_dump_ram {{file ram_0_60000.bin}} {
    dump_image $file 0x0 0x60000
    echo "dumped 0x0..0x60000 -> $file"
    echo "offline: cmp / diff against sub.bin FW2 (file base 0x478200, mem=file-0x478200)"
}

# READ-ONLY (MMIO reads; GPIO/syscon inputs are normally side-effect free but
# not guaranteed on every peripheral - do not assume for FIFO/clear-on-read regs).
proc tcon_read_diags {} {
    foreach {addr desc} {
        0x5830017C "syscon cfg/status (b14 multichip, b15 slave, b28 BUS_RELHI)"
        0x40100094 "scan start selector"
        0x200016B4 "config struct +0"
        0x200016B8 "config struct +4"
        0x40130018 "GPIO port0 input (bit5 = handshake in)"
        0x40131018 "GPIO port1 input (bit4 = GPIO20 ready out)"
    } {
        if {[catch {tcon_rd32 $addr} v]} {
            echo [format "  0x%08x = <err %s>  %s" $addr $v $desc]
        } else {
            echo [format "  0x%08x = 0x%08x  %s" $addr $v $desc]
        }
    }
}

# READ-ONLY. Core debug registers.
proc tcon_read_debugregs {} {
    foreach {addr name} {
        0xE000EDF0 "DHCSR"
        0xE000EDFC "DEMCR"
        0xE0002000 "FP_CTRL"
        0x00000000 "VT[0] initial SP"
        0x00000004 "VT[1] reset vector"
    } {
        if {[catch {tcon_rd32 $addr} v]} {
            echo [format "  %-14s 0x%08x = <err %s>" $name $addr $v]
        } else {
            echo [format "  %-14s 0x%08x = 0x%08x" $name $addr $v]
        }
    }
}

# TRANSIENT. Halt at the reset vector on the NEXT self-reset, using
# DEMCR.VC_CORERESET (vector catch). DEMCR lives in the debug power domain and
# is NOT cleared by the firmware's SYSRESETREQ, so this survives the ~1 Hz loop.
# No memory is written.
proc tcon_halt_at_reset {{timeout 3000}} {
    catch {halt}
    cortex_m vector_catch reset
    catch {resume}
    set to [catch {wait_halt $timeout} msg]
    if {$to} {
        echo "wait_halt timed out ($msg) - firmware may not have self-reset yet;"
        echo "increase timeout or check it is really in the reset loop."
        return 0
    }
    set pc [expr {[dict get [get_reg pc] pc] + 0}]
    echo [format "halted at pc 0x%08x (reset vector is ~0x00000414)" $pc]
    return 1
}

# TRANSIENT. Turn vector catch back off.
proc tcon_vc_off {} { cortex_m vector_catch none ; echo "vector_catch cleared" }

# TRANSIENT. Fixed halt-at-scan: stop at reset via vector catch (so FPB is armed
# from a known-good, freshly-loaded state), THEN set the hw breakpoint and run
# forward within the SAME boot cycle - no self-reset wipes it before we arrive.
# Default scan addr is platinum95's 0x29C2; override for the running build.
proc tcon_halt_at_scan2 {{bpaddr 0x000029C2} {timeout 5000}} {
    if {![tcon_halt_at_reset]} { return 0 }
    catch {rbp $bpaddr}
    bp $bpaddr 2 hw
    cortex_m vector_catch none   ;# don't re-catch the reset we're trying to pass
    catch {resume}
    set to [catch {wait_halt $timeout} msg]
    set pc [expr {[dict get [get_reg pc] pc] + 0}]
    catch {rbp $bpaddr}
    if {$to} {
        echo [format "wait_halt failed (%s); pc 0x%08x - bp addr may be wrong for this build" $msg $pc]
        return 0
    }
    if {$pc != $bpaddr} {
        echo [format "halted at 0x%08x, expected 0x%08x" $pc $bpaddr]
        return 0
    }
    echo [format "stopped at 0x%08x (post config-scan)" $pc]
    return 1
}

echo "tconutils_safe.tcl loaded. READ-ONLY: tcon_verify_originals, tcon_dump_ram,"
echo "  tcon_read_diags, tcon_read_debugregs.  TRANSIENT: tcon_halt_at_reset,"
echo "  tcon_vc_off, tcon_halt_at_scan2.  None write eMMC or firmware RAM."
