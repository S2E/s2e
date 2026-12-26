# Audit of the native code that runs while registers are symbolic

This document answers item 11 of section 7.1 of `frontend-prep.md`: which
native code can run while an S2E state has symbolic registers or runs in KLEE,
and whether each path reads and writes the symbolic part of the CPU state
correctly. It checks the hypothesis of `frontend-prep.md` section 3.3 and gives
the list of functions that phase 6 of `PORTING.md` has to audit.

Checked on 2026-12-13 at `c516066a`, with the uncommitted changes of the
working tree at that time. The bitcode was the x86_64 and i386
`op_helper.bc` of `$S2EDIR/build/libs2e-release`, built at 08:42 the same day.
References to upstream point to QEMU v11.1.0 in `/home/s2e/qemu`.

Every verdict comes from code read for this audit. Claims that could not be
checked are marked *unverified*.

## 1. Terms and the rule that decides each verdict

The **symbolic prefix** is the part of `CPUX86State` before `eip`
(`libcpu/include/cpu/i386/cpu.h:64-94`): the GPRs, `cc_op`, `cc_src`,
`cc_dst`, `cc_src2`, the FPU state (`fpstt`, `fpus`, `fpuc`, `fptags`,
`fpregs`), the three `float_status` fields (`fp_status`, `mmx_status`,
`sse_status`), `ft0`, `mxcsr` and the XMM registers.

Each part of the prefix exists twice:

- The **native copy** is the memory of the global `CPUX86State`.
- The **KLEE copy** is the KLEE object `SymbolicCpuRegisters`. It has its own
  buffer (`isSharedConcrete = false`, `S2EExecutor.cpp:526-528`) and can hold
  symbolic bytes.

The rest of `CPUX86State`, from `eip` on, is a shared concrete object
(`S2EExecutor.cpp:531-534`). KLEE reads and writes it in place, so native code
and KLEE always see the same bytes. Direct accesses to it are correct for the
active state, and this audit ignores them.

**Running concretely** means `S2EExecutionState::m_runningConcrete`. Which
copy holds the current value depends on it:

- While a state runs concretely, the native copy holds the value of every byte
  that is concrete in the KLEE copy. `switchToConcrete()` copies the KLEE copy
  to the native copy (`S2EExecutionState.cpp:240`,
  `S2EExecutionStateRegisters.cpp:89-101`).
- Otherwise, the KLEE copy holds every value and the native copy is stale.
  `switchToSymbolic()` copies the native copy to the KLEE copy
  (`S2EExecutionState.cpp:253`).

The accessors of `S2EExecutionStateRegisters` choose the copy by these rules
(`readSymbolicRegion()` at `S2EExecutionStateRegisters.cpp:179`,
`writeSymbolicRegion()` at `:244` and `:293`).

`RR_cpu`/`WR_cpu` in native code (`libcpu/src/target-i386/cpu.h:64-200`) read
the native copy directly when `g_s2e_fast_concrete_invocation` is true and go
through `s2e_read_register_concrete()`/`s2e_write_register_concrete()`
otherwise (`S2EExecutionState.cpp:798-804`), which call the accessors above.
The read concretizes a symbolic value. `updateConcreteFastPath()` sets the flag
only when all registers are concrete, the state runs concretely and KLEE is
not running (`S2EExecutor.cpp:1014-1023`).

The rule used for every verdict below:

> Native code may access the symbolic prefix directly only when the state runs
> concretely and the bytes it touches are concrete in the KLEE copy. Otherwise
> it must use `RR_cpu`/`WR_cpu` (with the flag false) or the accessors of
> `S2EExecutionStateRegisters`.

A direct read that breaks the rule returns a stale value. A direct write that
breaks it is lost, because the next `switchToConcrete()` overwrites the native
copy.

## 2. Paths

### 2.1 Native TBs and the helpers they call

**Verdict: safe.** A TB runs natively only when all registers are concrete and
the state runs concretely:

- `se_tb_exec()` calls `tcg_qemu_tb_exec()` directly only when the flag is true
  (`libcpu/src/s2e/cpu-exec-symbex.c.inc:118-120`).
- Otherwise `executeTranslationBlock()` sends the TB to KLEE when any register
  is symbolic (`S2EExecutor.cpp:1142-1145`) and calls `switchToConcrete()`
  before a native run (`:1158-1165`).

While the TB runs, a register can only become symbolic through
`writeSymbolicRegionUnsafe()` (`S2EExecutionStateRegisters.cpp:322`). The
public `write()` with an expression asserts when a symbolic value reaches a
concrete register of a state that runs concretely (`:310-311`).
`writeSymbolicRegionUnsafe()` has one caller, `s2e_expr_write_cpu()`
(`libs2ecore/src/ExprInterface.cpp:147-160`), and libcpu calls it only from
`se_load_eflags()` (`op_helper.c:127-137`) to write `cc_src`, only on the IRET
paths of `helper_ret_protected()` (`op_helper.c:2932-2977`). The old decoder
ends the TB right after IRET (`translate.c:6272`), and so does upstream's
`gen_IRET()` (`DISAS_EOB_ONLY`, `emit.c.inc:2281`).

The current helpers already depend on this. Many FPU and SSE helpers pass
`&env->fp_status` or `&env->sse_status` to softfloat directly
(`op_helper.c:3643-4341`, `ops_sse.h:543-574`), and `update_fp_status()`
reads `env->fpuc` directly (`op_helper.c:4018-4039`). These helpers are only
correct because they never run natively outside a native TB.

Consequence for phase 6: a helper that only TCG code calls needs no `RR_cpu`.
Its native copy runs inside native TBs, and KLEE runs its bitcode copy.

### 2.2 `cpu_loop_exit_restore()` and `x86_restore_state_to_opc()`

**Verdict: safe.** `x86_restore_state_to_opc()` writes `env->cc_op` directly
(`libcpu/src/target-i386/tcg-cpu.c:51`). Every path to it needs the host PC of
a native TB:

- `cpu_loop_exit_restore()` skips the restore for a PC of 0
  (`accel/cpu-exec-common.c:68-73`).
- `cpu_restore_state()` acts only on a PC inside the code buffer
  (`accel/translate-all.c:181-197`), and `tcg_tb_lookup()` returns `NULL` for
  any other address (`libtcg/src/region.c:203-216`, `:254-261`).
- `tb_check_watchpoint()` (`translate-all.c:539-559`),
  `tb_invalidate_phys_page_unwind()` (`tb-maint.c:968-1001`) and
  `tb_invalidate_phys_page_range__locked()` (`tb-maint.c:1020-1060`) also
  look the PC up first.
- In the bitcode, `GETPC()` is 0 (`libtcg/include/tcg/accel/getpc.h:17-18`),
  and the LLVM translator passes a return address of 0 to the load and store
  helpers (`libtcg/src/tcg-llvm.cpp:610`).
- A native function that KLEE calls gets a `GETPC()` inside the KLEE external
  call code, which is not in the code buffer.
- `s2e_switch_to_symbolic()` restores the state and then calls
  `jumpToSymbolic()` (`S2EExecutor.cpp:1776-1779`), which asserts that the
  state runs concretely (`S2EExecutionState.cpp:463-464`).

So the write happens inside a native TB, where 2.1 holds. `cc_op` cannot become
symbolic there: the only unsafe writer writes `cc_src`. KLEE does not need the
restore: the LLVM lowering of `insn_start` stores `eip` and `cc_op` at the
start of each instruction (`tcg-llvm.cpp:1330-1349`).

### 2.3 Native functions that the bitcode calls

`llvm-nm-19 -u` lists 71 undefined symbols in both `op_helper.bc` files (the
x86_64 and i386 lists are identical). Apart from libc, libm, glib and logging
variables, they are:

- `cpu_x86_handle_mmu_fault`, `cpu_x86_update_cr0`, `cpu_x86_update_cr3`,
  `cpu_x86_update_cr4`, `cpu_x86_cpuid` (`helper.c`, `cpuid.c`);
- `cpu_loop_exit`, `cpu_loop_exit_restore`, `cpu_loop_exit_atomic`, `cpu_exit`,
  `cpu_abort`, `cpu_dump_state`;
- `ldub_phys`, `lduw_phys`, `ldl_phys`, `ldq_phys`, `stb_phys`, `stw_phys`,
  `stl_phys`, `stq_phys`;
- `check_hw_breakpoints`, `hw_breakpoint_insert`, `hw_breakpoint_remove`,
  `cpu_check_watchpoint`;
- `cpu_apic_get_base`, `cpu_apic_set_base`, `cpu_apic_get_tpr`,
  `cpu_apic_set_tpr`, `cpu_get_tsc`;
- `cpu_inb`, `cpu_inw`, `cpu_inl`, `cpu_outb`, `cpu_outw`, `cpu_outl`,
  `do_ld_mmio_beN`, `do_ld16_mmio_beN`, `do_st_mmio_leN`, `do_st16_mmio_leN`;
- `notdirty_write`, `tlb_flush`, `tlb_flush_page`;
- the `tcg_llvm_*` functions, which KLEE handles itself.

KLEE always runs with the flag false: `executeInstructions()` asserts it
(`S2EExecutor.cpp:930`).

**Verdict: safe**, with one exception for logging. A search for direct accesses
to the prefix fields in `libcpu/src` finds none in these functions. The only
hits outside the helpers are in `helper.c`: `cpu_state_reset()` (2.6),
`cpu_init_fp_statuses()` (2.6) and `cpu_dump_state()` (2.11).
`cpu_dump_state()` reads `cc_op`, `cc_src`, `cc_dst` and the XMM registers
directly (`helper.c:409-450`) and prints stale values when KLEE calls it. In
the bitcode, `do_smm_enter()` calls it. `cpu_abort()` also calls it
(`exec.c:150-152`), and the bitcode calls `cpu_abort()` from
`get_rsp_from_tss()`, `get_ss_esp_from_tss()` and `x86_cpu_tlb_fill()`. The
process aborts right after, so only the message is wrong.

The port and MMIO functions can return to the KVM client in the middle of a
TB. 2.8 covers the register ioctls that the client can make then.

### 2.4 Calls from the bitcode through `g_sqi`

`llvm-nm` does not list functions that the bitcode calls through the function
pointers of `g_sqi`. The preprocessed bitcode sources use
`g_sqi.events.on_page_fault`, `on_privilege_change` and `on_tlb_miss`,
`g_sqi.mem.read_dirty_mask` and `write_dirty_mask`, and
`g_sqi.exec.do_interrupt_all`.

- The events reach plugins through libs2ecore. **Verdict: safe**, see 2.10.
- The dirty mask functions do not touch the CPU state. **Verdict: safe.**
- `g_sqi.exec.do_interrupt_all` is `S2EExecutor::doInterruptAll()`
  (`S2EExecutor.cpp:225`). In the bitcode, only `helper_vmrun()` reaches it,
  when the VMCB injects an external interrupt (`op_helper.c:5147`). The other
  callers of the `do_interrupt_all()` wrapper, `do_interrupt()` and
  `do_interrupt_x86_hardirq()`, have no caller in the bitcode.
  **Verdict: unsafe.** With the flag false, `doInterruptAll()` calls
  `doInterrupt()` (`S2EExecutor.cpp:1706-1722`):
  - If all registers are concrete, `doInterrupt()` calls `switchToConcrete()`
    and runs the native `se_do_interrupt_all()` (`:1676-1680`) while KLEE is in
    the middle of the TB. KLEE then continues on the KLEE copy, which misses
    the writes of the interrupt delivery, and its later writes go to the KLEE
    copy while the state is marked as running concretely.
  - Otherwise it calls `executeFunction()`, which asserts that the KLEE stack
    has one frame (`S2EExecutor.cpp:1188`). The stack has more than one
    during a TB, so the assertion fails.

  This needs a guest that runs VMRUN with event injection in a TB that KLEE
  runs. libcpu's CPU models advertise SVM (`cpuid.c:333-392`). Whether the
  KVM client passes the bit through `KVM_SET_CPUID2` is *unverified*.

### 2.5 Native helpers that KLEE calls instead of their bitcode

With `--use-fast-helpers` (off by default, `S2EExecutor.cpp:145-147`):

- `disableConcreteLLVMHelpers()` removes `helper_load_seg` and
  `helper_iret_protected` from the KLEE module (`MMUFunctionHandlers.cpp:278-291`),
  so KLEE calls the native functions with the flag false.
- `replaceExternalFunctionsWithSpecialHandlers()` replaces the load and store
  helpers with C++ handlers (`MMUFunctionHandlers.cpp:255-276`). These call
  the native `x86_cpu_tlb_fill()`, `cpu_check_watchpoint()`, `notdirty_write()`
  and the MMIO path (`:180`, `:189`, `:195`, `:202`).

**Verdict: safe on the current tree, unsafe after the switch unless phase 6
covers them.** The old `helper_load_seg()`, `helper_iret_protected()` and their
callees use the register macros, which expand to `RR_cpu`/`WR_cpu`
(`cpu.h:371-436`). The IRET path writes symbolic flags with
`s2e_expr_write_cpu()`, which writes the KLEE copy. `x86_cpu_tlb_fill()`
(`op_helper.c:4917`) and `cpu_x86_handle_mmu_fault()` have no direct prefix
access.

Upstream's `helper_iret_protected()` loads the flags through
`cpu_load_eflags()`, which writes `CC_SRC` and `CC_OP` directly
(`target/i386/tcg/misc_helper.c:32-38`, with `CC_SRC` defined as
`env->cc_src` at `target/i386/cpu.h:2835`). Whether upstream's
`x86_cpu_tlb_fill()` and its callees touch the prefix is *unverified*.

### 2.6 The CPU loop

After a TB that KLEE ran, the state does not run concretely until the next
native TB or until the engine switches it (`switchToConcrete()` has four
callers, all in `S2EExecutor.cpp`). The CPU loop runs natively in between and
calls the target hooks of `s_x86_tcg_ops` (`tcg-cpu.c:182-204`).

| Hook | What it touches | Verdict |
|---|---|---|
| `x86_get_tb_cpu_state()`, `x86_cpu_synchronize_from_tb()`, `x86_cpu_get_pc()` (`tcg-cpu.c:29-43`, `:210-215`) | `eip`, `segs`, `hflags`, `eflags` | safe |
| `x86_cpu_exec_halt()` (`tcg-cpu.c:147-149`) | `cpu_has_work()`: `interrupt_request`, `eflags` (`cpu/i386/cpu.h:217-221`) | safe |
| `se_interrupt_window_opened()` (`cpu-exec-symbex.c.inc:59-70`) | `eflags`, `hflags` | safe |
| `x86_cpu_do_interrupt()` (`tcg-cpu.c:80-82`) | `do_interrupt()` calls `g_sqi.exec.do_interrupt_all` (`op_helper.c:1450-1452`, `:1514-1520`). `doInterruptAll()` and `doInterrupt()` run the native `se_do_interrupt_all()` only after `switchToConcrete()` with all registers concrete, and run its bitcode in KLEE otherwise (`S2EExecutor.cpp:1674-1722`). | safe |
| `x86_cpu_exec_exit()` (`tcg-cpu.c:60-78`) | `g_sqi.regs.set_cc_op_eflags`, see 2.7 | safe |
| `x86_cpu_exec_interrupt()` (`tcg-cpu.c:86-145`) | Reads `eflags` and `hflags`. NMI, MCE and external interrupts go through `do_interrupt_x86_hardirq()` and the dispatch above. The SVM intercepts can call `helper_vmexit()` (`op_helper.c:5338-5345`, `:5361`), which uses the register macros. SMI calls `do_smm_enter()`, which aborts in `cpu_smm_update()` (`op_helper.c:1615-1616`, `:1632`; the release build does not define `NDEBUG`). The libs2e local APIC raises SMIs (`libs2e/src/hw/lapic.cpp:234`, `:587`, `:608`). | safe, except that an SMI aborts the process |
| `x86_cpu_exec_reset()` (`tcg-cpu.c:152-158`) | `do_cpu_init()` calls `cpu_state_reset()`, which clears the native copy with `memset()` (`helper.c:166`) and writes `regs[R_EDX]` and the `float_status` fields directly (`helper.c:119-156`, `:203`). With symbolic registers or a state that does not run concretely, these writes are lost and the old (possibly symbolic) values stay in the KLEE copy. No code in libcpu, libs2e or libs2ecore raises `CPU_INTERRUPT_INIT`. | unsafe, not reachable |
| `breakpoint_handler()` (`helper.c:1057`) | Debug registers and `eip`. It raises #DB through `raise_exception()`, whose SVM check can call `helper_vmexit()` (macros). | safe |
| `x86_restore_state_to_opc()` | see 2.2 | safe |

`do_cpu_init()` also runs when libs2e creates the VCPU
(`libs2e/src/s2e-kvm-vcpu.cpp:161`). The state runs concretely at that point
(`m_runningConcrete(true)` in the constructor, `S2EExecutionState.cpp:78`) and
has no symbolic register, so that call is safe.

Upstream differs in ways that matter for the port:

- Upstream's `x86_cpu_exec_enter()` and `x86_cpu_exec_exit()` write `CC_SRC`
  and `CC_OP` and call `cpu_compute_eflags()` directly
  (`target/i386/tcg/tcg-cpu.c:32-49`). S2E has no `cpu_exec_enter` hook and
  routes `cpu_exec_exit` through `set_cc_op_eflags`. The port must keep S2E's
  hooks.
- Upstream's `x86_cpu_do_interrupt()` calls `do_vmexit()` directly for
  `EXCP_VMEXIT` (`target/i386/tcg/system/seg_helper.c:113-128`), without going
  through `do_interrupt_all()`. `do_vmexit()` reads `regs[R_ESP]`,
  `regs[R_EAX]` and `cpu_compute_eflags()` directly
  (`target/i386/tcg/system/svm_helper.c:810-816`) and calls
  `cpu_load_eflags()` (`:873`). The S2E dispatch must cover it, or
  `do_vmexit()` needs the discipline.
- Upstream's `do_smm_enter()` reads the GPRs directly
  (`target/i386/tcg/system/smm_helper.c:66-68` and after). It runs from
  `x86_cpu_exec_interrupt()` with no mode switch.

### 2.7 The helpers of `frontend-prep.md` 3.2

| Helper | Native run | Verdict |
|---|---|---|
| `helper_set_cc_op_eflags` | `setCCOpEflags()` runs the native helper only when `cc_op`, `cc_src`, `cc_dst` and `cc_src2` are concrete, after `switchToConcrete()` (`S2EExecutor.cpp:1644-1672`, `flagsRegistersAreSymbolic()` at `S2EExecutionStateRegisters.cpp:156-178`). It runs the bitcode in KLEE otherwise. The helper only touches these four fields (`op_helper.c:5864-5868`). | safe without `RR_cpu` |
| `se_do_interrupt_all` | Native only after `switchToConcrete()` with all registers concrete (2.6), except for the reentry of 2.4 | safe without `RR_cpu`, apart from 2.4 |
| `helper_load_seg` | Native from KLEE with `--use-fast-helpers` (2.5) | needs the discipline, with its callees |
| `helper_iret_protected` | Same | needs the discipline, with its callees |

### 2.8 The KVM register ioctls of libs2e

The ioctl handlers are in `libs2e/src/s2e-kvm-vcpu.cpp:800-980`. They run
outside `cpu_x86_exec()` (after a KVM exit) or while the CPU loop is suspended
in an I/O exit, from a native TB or from KLEE.

- **Normal calls.** `s2e-kvm-state.cpp` defines its own `RR_cpu`/`WR_cpu`,
  which always call `g_sqi.regs.read_concrete`/`write_concrete`, whatever the
  flag (`libs2e/src/s2e-kvm-state.cpp:37-45`). The GPRs, FPU and SSE registers
  go through them in `setRegisters()`, `setFPU()`, `setXSAVE()`,
  `getRegisters()`, `getFPU()` and `getXSAVE()` (`:145-266`, `:331-450`).
  `cpu_set_eflags()` (`op_helper.c:163-168`), `cpu_get_eflags()` and
  `cpu_restore_eflags()` (`helper.c:98-106`) use libcpu's `RR_cpu`/`WR_cpu`
  through the flag. `helper_rdmsr_v()` and `helper_wrmsr_v()`
  (`op_helper.c:3208`, `:3343`) do not touch the prefix. **Verdict: safe.**
  A read of a symbolic register concretizes it.
- **During an I/O exit.** `m_handlingKvmCallback` is set
  (`s2e-kvm-vcpu.cpp:464-467`), and the same functions run. When the exit
  comes from KLEE, the state does not run concretely and the accessors use the
  KLEE copy. **Verdict: safe** for the register values. `KVM_GET_REGS`
  concretizes symbolic GPRs. Whether QEMU reads the registers on I/O exits is
  *unverified*. Coherence between a KVM write and the values that the running
  TB keeps in host registers or LLVM values is a separate question, not
  covered here.
- **During a state switch** (`m_handlingDeviceState`). The getters of the
  prefix return poison and the setters are ignored or only compared
  (`s2e-kvm-vcpu.cpp:820-930`). **Verdict: safe.**

### 2.9 State switches

`doStateSwitch()` (`S2EExecutor.cpp:726-849`) calls `switchToSymbolic()` on the
old state (`:754-756`) and asserts that the new state does not run concretely
(`:730`). After the switch, the native copy still holds the old state's
registers until the new state's next `switchToConcrete()`. The accessors use
the KLEE copy of the new state, so the switch itself is safe.

**Verdict: unsafe in one window.** `selectNextState()` emits `onStateSwitch`
(`S2EExecutor.cpp:902`) before it calls `updateConcreteFastPath()` for the new
state (`:905`), and `doStateSwitch()` does not update the flag. If the old
state ran concretely with concrete registers, the flag is still true during
`onStateSwitch` and during the device restore. Code that uses libcpu's
`RR_cpu` then reads the native copy, which holds the old state's registers.
`S2EExecutionStateRegisters::getFlags()` is such code
(`S2EExecutionStateRegisters.cpp:509-513`, through `cpu_restore_eflags()` and
`cpu_get_eflags()`). Whether one of the four `onStateSwitch` handlers in
libs2eplugins reaches it is *unverified*. The device restore does not reach
it: the ioctls of 2.8 poison or ignore the prefix there.

Forks are safe: `doFork()` and `forkAndConcretize()` assert that the state does
not run concretely (`S2EExecutor.cpp:1412`, `:1255`).

### 2.10 Plugins and the engine

Plugins read and write registers through `S2EExecutionStateRegisters`, which
picks the copy as section 1 describes. A search of `libs2eplugins`,
`libs2ecore` and `libvmi` finds direct `env->` accesses only in the concrete
region (`CFIChecker.cpp:496`, `DecreeMonitor.cpp:451`). **Verdict: safe**,
apart from `getFlags()` in the window of 2.9.

`getFlags()` also writes `cc_src` and `cc_op` (`cpu_restore_eflags()`), so
calling it changes the state that the running TB sees. That is outside the
question of this audit.

### 2.11 Timers and logging

- Timers run only from `coroutineFcn()` before `cpu_x86_exec()`
  (`libcpu_run_all_timers()` at `s2e-kvm-vcpu.cpp:339`). The callbacks are the
  local APIC timer, the plugin timer (`CorePluginInterface.cpp:332-336`) and
  the state switch timer (`S2EExecutor.cpp:700-715`), which leads to 2.9.
  **Verdict: safe**, apart from 2.9.
- `dump_regs()` (`cpu-exec-symbex.c.inc:72-87`, with `CPU_LOG_EXEC`) reads the
  GPRs through `read_concrete`, which concretizes symbolic registers.
  **Verdict: unsafe when the log is on**: enabling the log adds constraints.
- `cpu_dump_state()` (`helper.c:330-450`, also reached through `log_cpu_state`)
  reads the GPRs through `RR_cpu`, which concretizes, and the flag registers and
  XMM registers directly, which can be stale. **Verdict: unsafe when the log is
  on**, for the same reasons.
- `generate_crashdump()` in `libs2e/src/crashdump.cpp` reads the GPRs directly
  (`:50-110`). It has no caller in libs2e, libcpu, libs2ecore or
  libs2eplugins. **Verdict: unsafe, not reachable.**

## 3. Corrections to `frontend-prep.md` section 3.3

1. The hypothesis is too narrow. Besides (a) and (b), native code runs with the
   flag false or with a stale native copy in these places:
   - the target hooks of the CPU loop (2.6), which run between TBs after KLEE
     ran a TB, with no mode switch;
   - the libs2e entry points `cpu_get_eflags()`, `cpu_set_eflags()` and
     `cpu_restore_eflags()`, and `getFlags()` of the engine (2.8, 2.10);
   - the native functions that the KLEE handlers of `MMUFunctionHandlers.cpp`
     call with `--use-fast-helpers` (2.5);
   - the functions that the bitcode calls through `g_sqi`, which `llvm-nm`
     does not list (2.4).
2. The hypothesis is too broad for (b). The native `helper_set_cc_op_eflags()`
   and `se_do_interrupt_all()` run only after the engine has switched the state
   to concrete with the registers they read concrete (2.7). Only
   `helper_load_seg()` and `helper_iret_protected()` need the discipline, and
   only with `--use-fast-helpers`.
3. For (a), no function of the current undefined symbol list touches the
   prefix except `cpu_dump_state()` (2.3). The list must be redone on the new
   bitcode, because upstream's helper files call other native functions.
4. The `x86_restore_state_to_opc()` example is safe (2.2). It only writes
   `cc_op` for the host PC of a native TB, where the state runs concretely and
   `cc_op` is concrete.
5. The rule that settles each case is the one of section 1. The value of the
   flag is not the right test: the flag stays false after `switchToConcrete()`
   in `setCCOpEflags()` and `doInterrupt()`, and stays true during the window
   of 2.9.

## 4. Functions that phase 6 must audit

Phase 6 can drop the plan to put `RR_cpu`/`WR_cpu` into every imported helper
file. Helpers that only TCG code calls need nothing (2.1). The discipline, or a
route through the S2E dispatch, is needed for the following functions and the
native functions they call:

1. **CPU loop hooks** (2.6): `x86_cpu_exec_interrupt()` and its callees
   (`cpu_svm_check_intercept_param()`, `cpu_vmexit()`, `do_smm_enter()`,
   `do_interrupt_x86_hardirq()`), `x86_cpu_exec_reset()` with `do_cpu_init()`
   and `cpu_state_reset()`, `x86_cpu_do_interrupt()` with `do_vmexit()`,
   `breakpoint_handler()` with `raise_exception()`. `x86_cpu_exec_enter()` and
   `x86_cpu_exec_exit()` must stay S2E's.
2. **libs2e entry points** (2.8): `cpu_get_eflags()`, `cpu_set_eflags()`,
   `cpu_restore_eflags()`, `helper_rdmsr_v()`, `helper_wrmsr_v()` and the
   replacement of `s2e-kvm-state.cpp`'s copy of the register file. Upstream's
   `cpu_compute_eflags()` and `cpu_load_eflags()` access `CC_SRC` directly and
   cannot replace them as they are.
3. **Engine entry points** (2.7, 2.10): `helper_set_cc_op_eflags()` (no
   discipline needed, as long as `setCCOpEflags()` keeps its checks),
   `se_do_interrupt_all()`/`do_interrupt_all()` (same), and `getFlags()`.
4. **Fast helpers** (2.5): `helper_load_seg()`, `helper_iret_protected()`,
   `x86_cpu_tlb_fill()`, `cpu_check_watchpoint()`, `notdirty_write()` and the
   MMIO path, with all their callees. Dropping `--use-fast-helpers` removes
   this group.
5. **Native functions that the new bitcode calls**: the undefined symbols of
   the new `op_helper.bc`, and the functions it calls through `g_sqi`.
6. **Logging**: `cpu_dump_state()` and `dump_regs()`, if logging must not
   change the state.

## 5. Problems found (not fixed)

1. VMRUN with event injection in a TB that KLEE runs reenters the engine and
   either corrupts the register state or fails an assertion (2.4).
2. During `onStateSwitch`, the flag can still describe the old state, so
   `RR_cpu` reads the old state's registers (2.9).
3. Logging with `CPU_LOG_EXEC`, or any `log_cpu_state()`, concretizes
   symbolic registers (2.11).
4. `setFPU()` and `setXSAVE()` write `fpuc` and `mxcsr` but do not update the
   rounding mode, rounding precision and flush-to-zero settings of
   `fp_status` and `sse_status` (`s2e-kvm-state.cpp:190-266`). `helper_fldcw()`
   and `helper_ldmxcsr()` do (`op_helper.c:4041-4044`, `:5537-5540`). A guest
   state loaded through these ioctls with a non-default rounding control runs
   its FPU and SSE instructions with the old settings until the guest writes
   the control words again. This is not an `RR_cpu` problem. Whether QEMU's
   snapshot restore goes through these ioctls before the guest runs is
   *unverified*.
