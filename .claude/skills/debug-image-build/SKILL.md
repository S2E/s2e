---
name: debug-image-build
description: Stress-test and debug the S2E emulation engine by rebuilding guest image snapshots (s2e image_build) in a loop. Use when asked to check that images build reliably, to reproduce a guest crash, hang, blue screen or triple fault during image creation, to investigate a failed "Creating ready snapshot" step, or to diagnose why a guest misbehaves under libs2e (KVM emulation mode). Covers the per-image rebuild loops, safe process control, failure triage from screenshots, serial logs and libcpu reports, gdb inspection of a hung guest, and mapping a Windows kernel address to ntoskrnl code.
---

# Debugging guest image builds

`s2e image_build` creates each image in steps. Its last step, the ready
snapshot (`image.raw.s2e.ready`), boots the finished image under QEMU with
`LD_PRELOAD=libs2e-<arch>.so` and `-accel kvm`. libs2e emulates `/dev/kvm` with
libcpu, so this step runs the S2E emulation engine, not hardware KVM. The guest
then runs a startup script that tells QEMU over the serial port to save the
snapshot and exit (`?!?MAGIC?!?s ready`). On Windows this is
`guest-images/Windows/install_scripts/10_setup_finalize/snapshot.bat`, which
first waits 600 s of guest time.

Rebuilding only the ready snapshots, in a loop, is a cheap way to run every
guest through boot, logon and idle time on the engine, and to catch failures
that happen only once in a while.

## Rules

- **Delete only `*.ready` files.** The earlier steps (`image.raw.s2e`, the
  install stages in `images/.tmp-output`) use hardware KVM and take hours to
  rebuild. A deleted `.ready` file is recreated by the next run.
- **Stop processes by PID, for your own user only.** Use `scripts/stop_all.sh`.
  `pkill -f <pattern>` also matches the shell that runs it and kills it (exit
  code 144). `pkill -x qemu-system-x86` matches every QEMU on the host, because
  process names are truncated to 15 characters, including libvirt VMs that
  belong to other users.
- **Stop the workers before installing a new build.** `s2e build` overwrites
  `install/share/libs2e/*.so` while running QEMUs have them mapped. Compile
  first in `$S2EDIR/build/libs2e-release` (`make -j$(nproc)`) to catch errors
  while the loops still run, then stop, `s2e build`, and restart.
- **Before a launch, tell the user what runs, the timeout, and where every log
  goes.** Run many parallel loops headless. With one window per guest, all
  windows draw through one X server, and QEMU draws while holding its global
  lock. When the X server is at 100% CPU, every guest slows down (about 3x
  was measured with 19 windows on an Xvfb server). A single run that the user
  wants to watch can use `GUI=1`.
- **Prefer libcpu logging and the reports below over gdb.** gdb is fine for
  reading the state of a process that is already hung. Do not use it to change
  guest or device state.

## Environment

The scripts need `S2EDIR`, which `s2e_activate` in the S2E environment sets.
The `s2e` command comes from the Python environment of s2e-env. Ask the user
where both are if `S2EDIR` is not set and `s2e` is not on the `PATH`.

```bash
source <s2e-env virtualenv>/bin/activate    # provides the s2e command
source <S2E environment>/s2e_activate       # sets S2EDIR
cat $S2EDIR/install/share/libs2e/git-sha1; git -C $S2EDIR/source/s2e rev-parse HEAD
```

The two hashes must match, or the loops test an older build. Run `s2e build`
first if they differ.

Windows images also need `ISODIR`, the folder that was given to
`s2e image_build --iso-dir`: make checks that the installation ISO exists even
for the ready step. Ask the user for it.

- `$S2EDIR/images` may be a symlink to another disk. Make prints the resolved
  path in its error messages and commands.
- Per-image temporary files: `images/.tmp-output/<image>/`. For Windows, the
  ready step writes `ready_serial.txt` and `ready_screenshots/N.png` (one every
  5 s, plus one when QEMU exits). For Linux, the serial console goes to
  `images/<image>/serial_ready.txt` and there are no screenshots.
- `s2e image_build` with `-g` passes `GRAPHICS=` to make. Without `-g` the
  Makefile default `-nographic -monitor null` applies.

## Running the loops

The full `s2e image_build all` waits for the slowest image (Windows 10, about
20 to 25 minutes) before it can start over. The bundled scripts instead run
one loop per image, which restarts an image as soon as its snapshot is done.
They call make directly with the variables that `s2e image_build` sets.
`DEBUG_INTERMEDIATE_RULES=1` is required, otherwise make rebuilds the Windows
install chain. The ready step does not use the FTP server that `image_build`
starts.

```bash
S=$S2EDIR/source/s2e/.claude/skills/debug-image-build/scripts
export ISODIR=<iso folder>    # for Windows images
$S/run_all.sh                 # in the background; all existing .ready targets
$S/run_all.sh debian-12.5-i386/image.raw.s2e.ready   # or a subset
$S/events.sh                  # as a Monitor command: FAIL, faults, stalls
$S/stop_all.sh
```

`run_all.sh` deletes the `.ready` file of every target, so that make rebuilds
the snapshot, and dry-runs every target. It refuses to start if one would run
more than one QEMU command. Each worker stops after `MAX_ITER` passing runs
(default 10) or at its first failure. Results go to `$S2EDIR/ready-loop/`:

| File | Content |
|---|---|
| `workers.log` | one PASS or FAIL line per run |
| `libcpu-diagnostics.log` | every `libcpu:` line of every run, passing or not |
| `workers/<image>/iterN.log` | make and QEMU output of the run in progress, kept on failure |
| `workers/<image>/failed-iterN/` | serial logs and the last 60 screenshots of a failed run |

A failed worker stops. The others keep going. Move `workers/`, `workers.log`
and `libcpu-diagnostics.log` aside before a new round, so that the new runs do
not overwrite the evidence.

Durations depend on the host and on how many loops run in parallel. Note the
PASS times of the first runs and use them as the reference. As an example, with
19 headless loops on a 64-core host, Linux images took 1 to 5 min, Windows XP
and 7 about 12 min, and Windows 10 about 20 to 25 min. `events.sh` reports a
run as stalled after 10 min (Linux) or 45 min (Windows) by default. Pass other
limits in seconds as arguments.

## Triage of a failed run

Read the end of `iterN.log` first, then the screenshots
(`scripts/montage.sh <dir> <out.png>` and Read the PNG), then the serial log.

| What the log shows | Meaning |
|---|---|
| `qemu: terminating on signal 15 from pid <pid> (.../qemu-system-...)`, sent by QEMU itself | `exit()` was called on the vCPU thread. libs2e turns it into a SIGTERM to its own process (`VCPU::interrupt_exiting_process()`). The lines before it in the log should give the reason. If they do not, find the `exit()` call on the vCPU path that exits without a message and make it print one. |
| `libcpu: double fault: ...` / `libcpu: triple fault: ...` followed by a register dump and `libcpu: tb ...` lines | Nested exception. See below. |
| QEMU exits normally, no snapshot, last screenshot shows a blue screen or restart | The guest rebooted or crashed and `-no-reboot` ended QEMU. |
| No exit, run exceeds the usual duration | Hang. See below. |

The `libcpu:` reports come from `x86_report_nested_fault()`
(`libcpu/src/target-i386/helper.c`) and the TB history in `ArchCPU::tb_trace`
(`libcpu/include/cpu/state.h`). If the tree does not have them, add an
equivalent report before rerunning the loops.

### Nested exceptions and triple faults

The report names the exception that was being delivered and the one raised
during delivery. The error code of a #GP raised while reading an IDT entry has
bit 1 set and holds the vector: `vector * 16 + 2` in 64-bit mode (libcpu's
`do_interrupt64()`), `vector * 8 + 2` otherwise. For example `0xe2` is the page
fault gate (vector 0xe) and `0x82` is the double fault gate.

A small IDT (Windows 10 uses limit `0x12f`, 19 entries, instead of `0xfff`) means
the guest installed a temporary IDT to test the CPU. Only the vectors it expects
have valid gates, so any other exception escalates to a triple fault. These
tests run at random times, which makes the failures nondeterministic.

The `libcpu: tb` lines list the last 64 TBs that `cpu_tb_exec()` entered, oldest
first, with the guest bytes now at each address. Disassemble the bytes to see
what the guest did just before the fault:

```bash
echo 4c870098c3 | xxd -r -p > x.bin
objdump -D -b binary -mi386:x86-64 x.bin    # GNU objdump; llvm-objdump has no -b
```

TBs reached through a direct jump from another TB are not recorded, but S2E
builds set `CF_NO_GOTO_PTR`, so every indirect jump and return is. The `phys`
column is a RAM offset, not a guest physical address: it differs from
`phys_now` by a constant (for example 0x20000). Only a
difference that is not constant across entries would point to a stale mapping.

### Mapping a Windows kernel address to ntoskrnl code

The guest files are in `images/<image>/guestfs/`. ntoskrnl is loaded at a
randomized base, but the page offset of an address does not change.

```bash
K=$S2EDIR/images/windows-10pro1909-x86_64/guestfs/windows/system32/ntoskrnl.exe
llvm-objdump -d --no-show-raw-insn $K > ntos.dis     # image base 0x140000000
```

Try candidate bases (2 MB aligned, and steps of 1 MB around them): the right
one turns the faulting RIP into an instruction start and the handler addresses
from the IDT gates (visible in XMM registers or the dump) into function starts.
For example, RIP `0xfffff8067b7d2643` became `0x1401d2643`, the
`movq %rsp, %gs:0x10` after `swapgs` in the 64-bit system call entry.

### Hangs

A hung guest keeps one thread (`CPU 0/KVM`) at 100% CPU. If `perf` is allowed
(`/proc/sys/kernel/perf_event_paranoid` is 1 or less, or the user has the
capability), `perf record -g -t <tid>` shows where the thread spins. The
per-thread `utime`/`stime` in `/proc` can be misleading for this thread (all
time was reported as system time on one host), so compare them with a healthy
instance before drawing conclusions. Otherwise, use gdb on the hung process.
It is already lost, so a short stop does no harm:

```bash
gdb -p $PID -batch -ex "thread apply all bt 20"            # take 2-3 samples
gdb -p $PID -batch -ex "thread 2" -ex "frame function cpu_exec_loop" \
  -ex "p/x ((ArchCPU*)cpu)->env.eip" -ex "p/x ((ArchCPU*)cpu)->env.mflags" \
  -ex "p/x cpu->interrupt_request" -ex "p cpu->halted" \
  -ex "p ((ArchCPU*)cpu)->tb_trace_next" -ex "p/x ((ArchCPU*)cpu)->tb_trace"
gdb -p $PID -batch -ex "p cpu_get_clock()" -ex "p *vm_clock->active_timers"
```

Read CPU fields through the typed `cpu` variable of a libcpu frame. A cast of a
raw address from another frame printed garbage. `cpu_get_clock()` only reads
the clock when the clock scale factor is 1.

If the first timer in `vm_clock->active_timers` is far in the past while the
vCPU keeps running, the guest is not getting timer interrupts. Then check how
libs2e runs the libcpu timers (`libcpu_run_all_timers()`) and what makes the
CPU loop return to it.

## Writing up findings

Each debugging round gets one file, `docs/bugs-<n>.md` at the root of the S2E
source tree, where `<n>` is the round number (1, 2, 3, ...). Use the next
unused number for a new round. A round usually has several findings, each in
its own section of that file.

Before investigating a failure, read the existing `docs/bugs-*.md` files: the
failure may already be known.

Write each finding following the comment and documentation rules in
`CLAUDE.md`: the symptom, the evidence with numbers, the cause with file and
line references, what was not verified, a proposed fix, and how to reproduce.
Ask the user before implementing a fix in libs2e or libcpu.
