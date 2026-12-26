# Work that shrinks the switch to the QEMU 11.1 i386 frontend

`cpu-exec.md` moved the execution layer to QEMU `v11.1.0` and put the QEMU 1.0
decoder on `translator_loop()`. Phase 3 of `PORTING.md` still has to replace
the decoder, the helpers and the CPUID model with upstream's
`target/i386/tcg`. This document lists what stands between the two decoders
and what can be done before the switch, while the old decoder still runs, so
that the switch itself is mostly the exchange of `translate.c` and the helper
files.

Measured against QEMU `v11.1.0` (`/home/s2e/qemu`) and this tree at
`f8d0fe11`. Upstream paths below are relative to the QEMU tree, libcpu,
libtcg and libs2ecore paths to the S2E source root. Section 0 lists what
has landed since, and section 7 what is left.

Terms used below:

- *Old decoder*: `libcpu/src/target-i386/translate.c`, the QEMU 1.0 frontend.
- *New decoder*: upstream's `target/i386/tcg/translate.c`,
  `decode-new.c.inc` and `emit.c.inc`.
- *LLVM path*: `libtcg/src/tcg-llvm.cpp`, which turns the TCG ops of a TB into
  an LLVM function that KLEE interprets. It reads the same op list as the host
  backend, after `tcg_gen_code()` (`libcpu/src/accel/translate-all.c:393`).
- *Symbolic prefix*: the part of `CPUX86State` before `eip`, the only part that
  may hold symbolic data (`PORTING.md` section 7).

The sections are in the order in which the work should be done. Sections 1
and 2 break the first symbolic run on the new decoder. Item 1.4 and section 2
can be tested on the old decoder. The fixes of 1.1 to 1.3 change nothing
there, because the old decoder has no `eip` global and its `CC_OP_DYNAMIC` is
0. Only a test that emits such ops itself can check them, for example the
libtcg test of section 2.


## 0. Status

### 0.1 What landed

| Item | Commit |
|---|---|
| 1.2 `CC_OP_DYNAMIC` comes from `TCGContext::cc_op_dynamic` | `05272ee9` |
| 1.3, the store in `s2e_tcg_instrument_code()`: the instruction end event writes the PC through `s2e_gen_pc_update()` | `609fa26a` |
| 1.4 register masks from the GPR offsets, in 64 bits (`env_offset_regs`, `env_sizeof_reg`, `env_nb_regs`) | `b6046cae` |
| 3.1 step 1: S2E helpers in `libcpu/include/cpu/se_helper.h`, declared on their own by `cpu/se_helper-gen.h` | `d4829de8` |
| 3.1 step 2: target list and `ops_sse_header.h` in `libcpu/src/target-i386`, `regs.h` in `libcpu/include/cpu/i386`, `HELPER_H` is `"helper.h"` | `83289aba`, `ab488b2f` |
| 4.1 `mflags` renamed `eflags`, `cc_tmp` renamed `cc_src2` | `4d2d1f5e` |
| 4.1 `cc_op` is `uint32_t` | `567588cf` |
| the unused `_M_*` constants of `cpu/i386/helper.h` deleted | `b599ba26` |
| 7.1 item 1: a DMA write invalidates the code of every page it covers, test `basic20-dma-code` | `c516066a` |
| 7.1 item 5: the i386 helpers that libs2e and libs2ecore call directly are declared only in `cpu/se_libcpu.h` | `0f17dba2` |
| 7.1 item 9 (4.2): `cpuid_t` replaced with upstream's feature words and CPUID fields in `CPUX86State` | `197cddeb` |
| 7.1 item 2: upstream's AES and carry-less multiply code in libutils, the x86 headers of upstream's `cpu.h` in libcpu, `guest-random.h` implemented with `getrandom()` | `d574ad9a`, `d2ec966f`, `6d560d78` |
| 7.1 item 8 (1.1 and section 2, without the vector ops): the libtcg test `check-tcg-llvm`, the missing integer, condition, carry and 128-bit ops, the fork on a symbolic `eip` global, the TCG runtime helpers in `op_helper.bc` | `a539b1d7` to `46ef758d` |
| 7.1 item 10 (4.1): `regs` sized for the APX registers, `ZMMReg` vector registers, the opmask registers, the fields that upstream's TCG code reads, `KVM_GET_XCRS`/`KVM_SET_XCRS` | `f98cd42e` to `a24b4bc9` |
| 7.1 item 13 (3.4): the S2E code of the old decoder is in `libcpu/src/s2e/translate-events.c` | `2a91bf90` |
| 7.1 item 15: the bugs found during this work and those of 6.2 that the user chose to fix, tests `basic21-addr32` and `basic22-reg-concretize` | `10882b23` to `bfa8d946` |
| 7.1 item 12 (4.3, 4.4): upstream's eight MMU indexes and page walker | `bf61d432`, `a55e93eb` |
| 6.2: the pc of the instruction end handlers, the second instruction end event on `DISAS_TOO_MANY`, the register masks of instructions with S2E instrumentation, test `basic23-translation-events` | `f97f5c9f`, `2e084b84`, `51e8e81e` |
| item 13 (0.4): `se_tr_jump_start()` sets `TB_RET` | `e121b9d3` |

`instr_gen_pc_update()` in the old decoder still writes `eip` with
`tcg_gen_st_tl()`. 1.3 is done once the new decoder implements
`s2e_gen_pc_update()` with `cpu_eip`.

Tests, all with 24 instances: `basic0-singlepath`, `basic1-twopaths`,
`basic5-solver`, `basic10-fork-no-constraint`, `basic11-icount`,
`basic6-funcmon`, `pov-demo0` and `pov-cgc-cadet0` (the last two enable
StackMonitor, which reads the register mask) passed on a build of 1.2 to 1.4
(83 of 83). The same tests plus `basic4-xmm` and `basic17-debug-exceptions`
passed on a build of `b599ba26` (108 of 109). The one failure is the 32-bit
`basic1-twopaths` project on Windows 7 SP1 Enterprise, which stalled and was
stopped (see 5.3). In six alternating runs of both Windows 7 SP1 Enterprise
`basic1-twopaths` projects with an 8-minute limit, `f8d0fe11` stalled twice
(64-bit program) and `b599ba26` did not stall.

### 0.2 What did not land, and why

- Section 2, the vector ops: not implemented. Vectors are off in libs2e
  builds (see 0.4, item 8), so the gvec expanders emit 64-bit ops or call the
  `helper_gvec_*` functions, which are now in `op_helper.bc`.
- 3.2: moving the list of four names to libcpu has little value on its own.
  The signatures change with the helpers, so the list is best rewritten then.
- 3.3: an analysis, not a change.
- 3.4: the larger part of the work is converting the old decoder, which the
  switch deletes. The event API should be designed with the new decoder's
  call sites in view (see the third item of 6.2).
- 4.1, the register files (`regs[CPU_NB_EREGS]`, `ZMMReg`, `opmask_regs`) and
  the new fields: not started. They touch the KVM register ioctls of libs2e
  and the fork cost, and need their own measurement.
- 4.3 to 4.6 and the rest of 7.1: see 0.4 and 0.5. 5.1 is dropped.

### 0.3 Corrections to this document

- The introduction says that section 2 can be tested on the old decoder.
  It cannot: the old decoder emits none of the missing ops, as item 4 of
  section 2 says.
- 1.4: on the old decoder the new mask has the same bits as the old one, so
  the testsuite only shows that nothing regressed.
- 3.1: libtcg's own sources (`tcg-op.c`, `tcg-op-gvec.c`,
  `tcg-rt/tcg-runtime.c`, `tcg-rt/tcg-runtime-gvec.c`) also included the
  target's list through `helper-proto.h` and `helper-gen.h`. Upstream includes
  only the common headers there. This had to change before the list could
  move.
- 4.1: `cc_src2` keeps the use of `cc_tmp`, the temporary of `rcl` and
  `rcr`, until the helpers change. Upstream passes it as the third input of
  the flag computation (`helper_cc_compute_all(dst, src1, src2, op)`).
- `PORTING.md` lines 220 and 493 still name `libtcg/include/tcg/helper.h`.
- 0.2 says that moving the names of 3.2 to libcpu has little value on its
  own, while 7.1 item 5 asks for it. Item 5 only moved the declarations. The
  name strings are still spelled out in `MMUFunctionHandlers.cpp` and in
  `helper_register_symbols()` of `op_helper.c`.
- 7.1 item 1: transparent huge pages cannot place a test page across a page
  boundary in the test guests. The Linux kernel disables them below 512 MB of
  RAM, and the guests have 256 MB. `basic20-dma-code` reserves a hugetlb page
  instead (`fix-config.sh`).
- 5.3: the DMA invalidation bug is fixed (`c516066a`).
- 4.3: the helpers that read kernel structures (GDT, LDT, IDT, TSS) must use
  `cpu_mmu_index_kernel()`. In upstream's numbering, index 0 is
  `MMU_KSMAP64_IDX`, not the kernel index of libcpu.
- 4.3 and 4.4 do not say that upstream's walker reads and writes the page
  tables through `MMU_PHYS_IDX`. S2E's slow path reported these accesses,
  and the TLB misses of that index, to plugins as guest accesses, with
  physical addresses. `a55e93eb` filters them out.
- 6.2 names `gen_instr_end()` and `gen_eob_event()`, which item 13 replaced
  with `se_tr_insn_end()` and `se_tr_block_end()`. The all-ones masks also
  came from the call and return instrumentation, and the second instruction
  end event hit 77 instructions in one run of the `basic23` program on
  Debian 12.5 i386, most of them in glibc at page boundaries.
- Section 1 misses a bug: `__ARITH_OP_ROT_GENERIC` in `tcg-llvm.cpp` lowers
  `rotl`/`rotr` as `(x << n) | (x >> (bits - n))`. For a count of 0 the
  second shift is by the full width, which is poison in LLVM. The old decoder
  never emits a rotate with a variable count (`gen_rot_rm_T1()` builds
  rotates from shifts and skips a count of 0, and `tcg_gen_rotli_*()` turns a
  count of 0 into a move). Upstream's `gen_ROL()`/`gen_ROR()` emit `rotl` and
  `rotr` directly. The fix (`llvm.fshl`/`llvm.fshr`, which the KLEE executor
  implements) is postponed until after the switch.

### 0.4 Results of section 7.1

**Item 3, the performance baseline.** A full run of all tests except
`basic2-maze` on `c516066a`: 233 projects, 31 in parallel on 64 CPUs. The
per-project times are in `$S2EDIR/perf/baseline71-times.txt` (minutes,
sorted), and the runner log is `$S2EDIR/perf/ts-baseline71.log`. 211
projects took less than 5 minutes. Outliers and failures, all on Windows:

- `basic12-256paths` on Windows 10 (32-bit and 64-bit programs) and the
  32-bit `basic18-multiprocess` on Windows 10 were stopped for their memory
  use (12.9 to 15.2 GB and growing, and 78.7 GB over four processes). They are
  not failures of the code.
- The 32-bit `basic8-tracers` on Windows 10 failed in the guest: the MSYS
  shell could not fork (`fork: Resource temporarily unavailable`) under the
  load, so the program never ran.
- The 64-bit `pov-demo0` on Windows 7 SP1 Enterprise ended with an uncaught
  `z3::exception`.
- The 32-bit `basic7-instmon` (246 min, stopped, the guest screen was black)
  and the 64-bit `basic8-tracers` (215 min) on Windows 10 took far longer
  than in earlier runs (4 to 19 minutes for `basic7-instmon`).

A second run on `0f17dba2` (item 5) with a rebuilt Windows 10 ready snapshot
(`$S2EDIR/perf/ts-entry1.log`, 91 projects) repeated the Windows projects
above and `basic1-twopaths`. All the projects above passed: `basic12-256paths`
on Windows 10 in 32 and 36 minutes (about 19 GB at 121 of 256 paths, growing
steadily), `basic18-multiprocess` in 8 minutes, `basic7-instmon` in 8 minutes,
`pov-demo0` in 2 minutes, and the 32-bit `basic8-tracers` in 116 minutes. The
one failure is the 32-bit `basic1-twopaths` project on Windows 7 SP1 Pro
(i386), which stalled in Z3 after a state switch and was stopped after 49
minutes. The cause is unknown.

**Item 4, the question of 4.4.** `probe_access_internal()` folds `TLB_SYMB`,
`TLB_NOT_OURS`, `TLB_MEM_TRACE` and `TLB_SYMB_MMIO` into `TLB_MMIO` and
returns no host pointer. Upstream's walker then reads and writes through
`cpu_ld*_mmuidx_ra()` and `ptw_setl_slow()`, which take S2E's slow path.
Without these flags, the function returns `addr + addend`, the QEMU RAM
address. In multi-path builds `S2EExecutionState::registerRam()` unmaps that
memory for RAM that is not shared and concrete, and the active state's copy
is reached through `se_addend`. Item 12 therefore needs an S2E deviation in
multi-path builds: use `se_addend`, or return no host pointer. Single-path
builds are not affected. `atomic_mmu_lookup()` has the same problem but only
runs with `CF_PARALLEL`, which libcpu never sets.

**Item 7, the instruction baseline.** The programs, their sources and the
outputs on the host and on the old decoder are in
`$S2EDIR/perf/insn-baseline` (built statically, run in a Debian 12.5 x86_64
guest). Differences between the old decoder and the host:

- `test-i386`: 77 of 4825 lines. `shld`/`shrd` of 16-bit operands with a
  count above 16 (undefined), float to integer conversions that overflow
  (0x7fffffff instead of 0x80000000), `lzcnt`/`tzcnt` run as `bsr`/`bsf`
  (correct, since CPUID advertises neither BMI1 nor ABM), and `fbld`/`fbstp`
  lose the sign of negative values.
- `test-x86_64`: 144 of 10003 lines. The same, plus the C1 bit of the FPU
  status word, and `lea` with an address size prefix in 64-bit mode, which
  the old decoder does not truncate to 32 bits (a bug).
- `test-mmx`: stops with #UD at `pabsb`, because the program uses SSSE3
  without checking CPUID. Built without SSSE3, all 1519 tests match the host
  (`compare_mmx.py` skips the registers that hold stack addresses).
- `test-i386-fprem`: 675,208 of 1,679,696 lines differ (missing invalid
  operation flag, sign and payload of NaNs), as `PORTING.md` section 8
  expects for softfloat. It takes 168 s in the guest and 5.6 s on the host.
- `test-avx` was not run: the old decoder implements no AVX.

**Items not done.**

- Item 6: the conversion of the physical memory accessors and the
  breakpoint API touches the old helpers that the switch deletes. The
  breakpoint API is only called from `helper.c` (six sites), and
  `cpu_x86_free_hw_breakpoints()`/`cpu_x86_arm_hw_breakpoints()` are already
  declared in `cpu/i386/cpu.h`. It fits better into the switch.
- Item 10 edits the same files as item 9 and comes after it.
- Items 12 and 13 need design decisions first (paging deviation of item 4,
  event API of 3.4). Item 14 was dropped later (5.1).

**Item 2, the upstream headers.** `crypto/aes.c` and `crypto/clmul.c` are in
libutils (`utils/aes.c`, `utils/clmul.c`) with their headers. The headers of
upstream's `cpu.h` are in libcpu (`cpu/exec/target_page.h`,
`cpu/exec/watchpoint.h`, the two `hyperv-proto.h`, `topology.h`,
`kvm_para.h`), with `cpu/qapi-deps.h` for the QAPI types that QEMU's build
generates. `cpu/apic.h` now has upstream's declarations. libcpu builds with
`-Wno-shift-negative-value`, because the imported headers shift -1 to the left.
`accel/tcg/cpu-mmu-index.h` was already there (`cpu/accel/cpu-mmu-index.h`).
`qemu_guest_getrandom()` calls `getrandom()`, the simplest implementation. The
`qemu_guest_random_seed_*()` functions, which make the values reproducible in
upstream, are not implemented. At the switch, the AES, CLMUL and
`qemu_guest_getrandom()` code must be compiled into `op_helper.bc` or
registered with `__DEFINE_EXT_FUNCTION`.

**Item 8, the LLVM path.** `check-tcg-llvm` (libtcg) builds each TCG op in a
translation block, runs it as host code and through the LLVM translator, and
compares the results: 147 cases pass, with and without the host's optional
instructions (`--host-features`), in the i386 and x86_64 builds. Findings:

- The plan missed the test conditions `TCG_COND_TSTEQ` and `TCG_COND_TSTNE`,
  on which `brcond` aborted.
- `config-host.h` of libutils leaves `CONFIG_CPUID_H` off, so libs2e's TCG
  backend sees no optional host instruction (`cpuinfo` is
  `CPUINFO_ALWAYS`). Then `andc` and `ctpop` are not in the op list (`ctpop`
  becomes a call to `helper_ctpop_i64()`), there are no `qemu_ld2`/`qemu_st2`
  ops (TCG calls `helper_ld_i128()`/`helper_st_i128()`), and the vector types
  are off (`TCG_TARGET_HAS_v*` follow AVX). The comment in `config-host.h`
  that names `clz` and `ctz` is inaccurate: the backend supports both in any
  case. The test covers both configurations.
- The x86_64 backend does not implement `muluh`, `mulsh`, `orc`, `eqv`,
  `nand` and `nor`, so they are never in the op list. The translator handles
  them anyway.
- `goto_ptr` is not needed: libcpu sets `CF_NO_GOTO_PTR`.
- The test does not cover execution in KLEE, symbolic values, the handlers
  of `MMUFunctionHandlers.cpp`, calls to the gvec helpers or big-endian
  memory operations. The new 128-bit handlers in `MMUFunctionHandlers.cpp`
  are only built, not run.

**Item 9, feature words.** `CPUX86State` holds upstream's `FeatureWordArray`
and the CPUID fields of upstream (`cpuid_level`, `cpuid_vendor1`, ...).
`cpu_x86_init()` takes the model name. libs2e keeps a zero-initialized
`CPUX86State` that holds only the model, for `KVM_GET_SUPPORTED_CPUID`. The
CPUID results of all 15 built-in models are the same before and after. The
structure grows from 2016 to 2384 bytes (x86_64) and from 1600 to 1952 bytes
(i386). The growth is after `eip`, so the symbolic part is unchanged. The
model table (`x86_def_t`) is unchanged: it fills the first words only.
`cpuid_vendor_override` was removed (unused). The line numbers of 4.2 for
`translate.c` are 7745 to 7748.

**Item 11, the `RR_cpu` audit.** See `rr-cpu-audit.md`. It corrects 3.3
(its section 3) and lists the functions that phase 6 must audit (its section
4). Its section 5 lists the problems that it found.

**Tests of the merged result** (`46ef758d`): the four Linux ready snapshots
build (70 to 126 s), and 159 of 159 testsuite projects pass
(`$S2EDIR/perf/ts-merged71.log`, 5.5 minutes at most per project). The run
covered `basic0`, `basic3` to `basic6`, `basic9` (both variants), `basic10`,
`basic11`, `basic13` to `basic17`, `basic19`, `basic20`, `coreutils-echo`
and `pov-cgc-cadet0`. `basic1-twopaths` and `basic2-maze` were left out, as
were the slow Windows tests of item 3 (`basic7`, `basic8`, `basic12`,
`basic18`, `pov-demo0`) and the Office tests.


**Item 10, the register files.** `regs` has `CPU_NB_EREGS` entries (32 in
x86_64 builds), `xmm_regs` and `xmm_t0` are `ZMMReg`, and `opmask_regs`
follows `mmx_t0`, all before `eip`. `bnd_regs` is also before `eip`, with an
S2E comment: upstream's decoder keeps the bound registers in TCG globals that
`bndmov` loads from guest memory, so they can be symbolic. The other new
fields (`fpcs`, `fpds`, `bndcs_regs`, `msr_bndcfgs`, `pkru`, `pkrs`,
`msr_smi_count`, `nested_cr3`, `nested_pg_mode`, `int_ctl`) follow `eip`, as
in upstream. The part before `eip`, which every fork and state switch copies,
grows from 632 to 2728 bytes (x86_64) and from 392 to 952 bytes (i386).
`CPUX86State` grows from 2384 to 4544 and from 1952 to 2576 bytes. The fork
cost was not measured separately. Left out:

- libs2e's XSAVE code still copies only the legacy area (no YMMH, opmask,
  ZMM, bound registers or PKRU). libcpu advertises none of these features, so
  this comes with the import of the feature model.
- The AMX fields `xtilecfg` and `xtiledata` (about 8 KB in x86_64 builds).
- Upstream's `XMMReg`/`MMXReg` field names. The old `ops_sse.h` uses
  libcpu's names, and the switch replaces it.
- `KVM_SET_XCRS` accepts any `xcr0` value. Nothing in libcpu reads it yet.
- `helper_wrpkru()` of upstream writes `pkru`, which follows `eip`, from
  registers that can be symbolic. This is for the `RR_cpu` audit of phase 6.

**Item 13, the event API.** The S2E fields of `DisasContext` are in
`SEDisasContext se`, and the old decoder calls only the `se_tr_*()`
functions of `libcpu/src/s2e/translate-events.c`, whose comments state where
each one emits its instrumentation. `SET_TB_TYPE()` and `SET_TB_CALL_EIP()`
call these functions, so their 21 sites did not change. The behavior was
checked by reading the diff. The differences: the TB pointer store and the
call and return instrumentation use their own temporaries instead of
`cpu_tmp1_i64` and `cpu_T[1]`, the operand of the custom instruction is read
before the `eip` write, and `TB_EXCP` is set after the debug logging. The
always-1 `instrument` field and the unused `cpuState` and `enable_jmp_im`
fields were removed. The 6.2 event bugs were kept as they are. Open
questions:

- `se_tr_jump_start()` sets `TB_RET` (`e121b9d3`). The return instructions
  call only this function.
- `se_tr_insn_start()` fires before `insn_start`. In the new decoder, the call
  must come after `prev_insn_end` is taken (3.4).

**Item 15, the bugs.** The user chose to fix the `lea` bug, the rounding
settings of `KVM_SET_FPU`/`KVM_SET_XSAVE`, the three register-copy problems of
the audit and the 6.2 bugs of `readSymbolicRegion()` and
`MergingSearcher::mergeEnd()`. Notes:

- The `lea` bug was wider: `gen_op_movl_A0_reg()` kept the upper half of
  the register for any 32-bit address made of a base register alone in
  64-bit mode (loads, stores, string instructions, `maskmovq`, `monitor`).
  64-bit `enter` relied on it and now uses `gen_op_movq_A0_reg()`. Upstream
  fixed this in QEMU 2.6 with `gen_lea_v_seg()` (commits `ca2f29f555` and
  `d6a2914984`).
- Only the `lea` and `readSymbolicRegion()` fixes have tests. The others need
  a snapshot taken with non-default control words, a guest hypervisor that
  injects events with `VMRUN`, `CPU_LOG_EXEC` output, or a merged state, which
  the testsuite does not provide. `basic22-reg-concretize` also passes
  without the offset fix, because QEMU writes the registers back with
  `KVM_SET_XSAVE` before the guest resumes.

**Tests of the merged result** (`bfa8d946`): 164 of 165 testsuite projects
pass (`$S2EDIR/perf/ts-m71b.log`), the same tests as for `46ef758d` plus
`basic21-addr32` and `basic22-reg-concretize`. The 32-bit
`basic17-debug-exceptions` project on Windows 7 SP1 Pro (i386) stalled for
25 minutes and was stopped. It passed in three reruns (54 to 58 seconds).
The cause is unknown. `check-tcg-llvm` passed 147 of 147 on each of the three
branches before the merge. The Linux ready snapshots were not rebuilt, because
an image build was using `libs2e-x86_64.so`.

**Item 12, MMU indexes and page walker.** libcpu has upstream's eight MMU
indexes (`bf61d432`). `NB_MMU_MODES` is 8, not upstream's 22, because the TLB
tables are static arrays per mode. `CPUTLB` grows from 231,344 to 925,280
bytes. Nothing sets `HF_SMAP_MASK` and CPUID advertises neither SMAP nor
SMEP, so the SMAP indexes are unused. The walker is upstream's
`excp_helper.c` (`a55e93eb`), with these S2E deviations:

- `se_x86_tlb_fill()` is upstream's `x86_cpu_tlb_fill()` without the final
  exception. It runs natively, also when KLEE runs `x86_cpu_tlb_fill()` from
  `op_helper.c`, which keeps the S2E events and raises the exception.
  Probes now return false instead of aborting.
- The page table accesses take a return address of 0, so the softmmu
  concretizes symbolic page table entries (`se_mmu_resolve()`).
- The answer to item 4: in multi-path builds, `probe_access_internal()`
  returns the host pointer of the current state's copy (`se_addend`) for data
  accesses, as `mmu_lookup1()` does. Pages with `TLB_SYMB` or `TLB_NOT_OURS`
  still get no host pointer, so the walker reads them, and updates their
  A/D bits, through the slow path. With temporary counters in multi-path
  builds (basic0, basic5 and basic10 on all images, `$S2EDIR/perf/mmu-perf-p1`),
  a TLB fill took 497 ns (Linux) and 451 ns (Windows) with `se_addend`, 583
  and 510 ns without a host pointer, and 507 and 473 ns with the old walker.
  Fills of `MMU_PHYS_IDX` are about 19% of the fills on Windows and 4% on
  Linux. The ready snapshots of the four Linux images took between 1.6 s
  less and 1.3 s more than with the old walker (70 to 125 s,
  `$S2EDIR/perf/ready-results.txt`).
- No exclusive section around the A/D bit update of `ptw_setl_slow()`, and a
  nested page fault calls `helper_vmexit()`. Nested paging is not advertised,
  so that path is unreachable.

`cpu_get_phys_page_debug()` keeps libcpu's walker. ArchCPU has `phys_bits`,
set with upstream's rule.

**The 6.2 event bugs and `TB_RET`.** The instruction end handlers get
`pc - cs_base` like the other handlers (`f97f5c9f`), the last instruction of
a `DISAS_TOO_MANY` TB gets one instruction end event (`2e084b84`), and
`tcg_calc_regmask()` ignores the calls of the S2E instrumentation helpers and
counts `qemu_ld`/`qemu_st` ops as memory accesses (`51e8e81e`). Calls of other
helpers still give all-ones masks. The `TranslationEventChecker` test plugin
and `basic23-translation-events` (32-bit Linux, an LDT code segment with base
0x1000) check all three. Without the fixes, all 4 projects of the test fail.
`se_tr_jump_start()` now sets `TB_RET` (`e121b9d3`), because `JumpType` only
describes returns.

**Tests of the merged result** (`e121b9d3`): 193 of 193 testsuite projects
pass (`$S2EDIR/perf/ts-m12.log`): the tests of `bfa8d946`, plus
`basic18-multiprocess`, `basic23-translation-events`, and `basic8-tracers` on
every image but Windows 10, where it takes 26 to 215 minutes. The ready
snapshots of the four Linux images pass (68 to 119 s). `check-tcg-llvm` passes
147 of 147 for x86_64 and i386, with and without `--host-features`.

### 0.5 Next steps

Section 7.1 is done. The `crashdump.cpp` bug of 6.2 is not fixed, because
`generate_crashdump()` has no caller. The rest is the switch itself (7.2).

## 1. Bugs that the new decoder would trigger in the LLVM path

None of these fails at build time, and none reports an error at run time.

### 1.1 A symbolic PC written to the `eip` global does not fork

Upstream keeps `eip` in a TCG global, `cpu_eip`
(`target/i386/tcg/translate.c:3411`). An indirect jump writes the target into
it: `gen_op_jmp_v()` does `tcg_gen_mov_tl(cpu_eip, dest)` (`:473`). The old
decoder stores the target with `tcg_gen_st_tl()` at
`offsetof(CPUX86State, eip)` instead.

The LLVM path forks and concretizes a symbolic PC only for a store op at
`env_offset_eip` (`handleSymbolicPcAssignment()`, called from
`generateQemuCpuStore()`, `tcg-llvm.cpp:581`). A write to a global goes
through `setValue()`, which stores the value without that check
(`tcg-llvm.cpp:421`). With the new decoder, `jmp *%rax` with a symbolic `rax`
would write a symbolic value to `eip`, which is in the concrete part of the
CPU state. KLEE concretizes such a write: `ExecutionState::toConstant()`
replaces the value with its concolic value, adds a constraint and logs a
"silently concretizing" warning with "write to always concrete memory" as the
reason. The state continues with that one target and does not fork on the
others.

Fix: in `setValue()`, apply `handleSymbolicPcAssignment()` when the global's
`mem_offset` is `env_offset_eip`.

### 1.2 `CC_OP_DYNAMIC` is hard-coded in the LLVM path

`tcg-llvm.cpp:84` defines `CC_OP_DYNAMIC` as 0, the value of the old
decoder's enum. The lowering of `insn_start` stores the `cc_op` argument into
`env->cc_op` unless it equals `CC_OP_DYNAMIC` (`tcg-llvm.cpp:1346`).
Upstream's `CCOp` starts with `CC_OP_EFLAGS = 0` and puts `CC_OP_DYNAMIC`
last. With the new decoder, the LLVM path would skip the store for
`CC_OP_EFLAGS` and store `CC_OP_DYNAMIC` into `env->cc_op`.

Fix: give `TCGContext` a field for the value, set in `cpu_gen_init()`
(`libcpu/src/s2e/tcg-init.c`) next to `env_offset_ccop`.

### 1.3 S2E writes `eip` with direct stores

Two places write `eip` with `tcg_gen_st` at `offsetof(CPUX86State, eip)`:

- `s2e_tcg_instrument_code()` in `libs2ecore/src/CorePluginInterface.cpp:101`,
  when it is given the PC of the next instruction.
- `instr_gen_pc_update()` in `libcpu/src/target-i386/translate.c:4071`, which
  libs2ecore calls as `s2e_gen_pc_update()`.

Once `eip` is a TCG global, TCG does not know that these stores change it. TCG
can keep the global in a host register and write it back later, over the value
that S2E stored. The LLVM path has half of the problem. It writes a global
through to the CPU state at once (`setValue()`), but `getValue()` caches the
loaded value of a global, and a store op to the same offset does not
invalidate it.

Fix: libs2ecore writes the PC only through a frontend callback, which the new
decoder implements with `cpu_eip`. `s2e_gen_pc_update()` already has that
shape. The store in `s2e_tcg_instrument_code()` has to move behind it too.

### 1.4 The register-access mask depends on the order of the TCG globals

`tcg_calc_regmask()` (`libtcg/src/tcg-s2e.c:26`) sets bit `idx` of the mask
for each global that the last instruction reads or writes, where `idx` is the
global's creation index. The old decoder then shifts the mask right by 6
(`libcpu/src/target-i386/translate.c:212`) to skip the two globals that libtcg creates (`env`,
`_frame`) and the four that `optimize_flags_init()` creates before the GPRs
(`cc_op`, `cc_src`, `cc_dst`, `cc_tmp`).

Upstream's `tcg_x86_init()` creates five globals before the GPRs (`cc_op`,
`cc_dst`, `cc_src`, `cc_src2`, `eip`) and fourteen after them (six segment
bases and eight bound registers). In x86_64 builds that makes 37 globals, so:

- After the shift, bit `R_ESP` would describe another register.
  `StackMonitor` reads that bit.
- `1 << idx` is an `int` shift (`tcg-s2e.c:63` and `:73`), which is undefined
  for `idx` above 30.

Fix: build the mask from each global's `mem_offset`, mapped to the GPR index
through `offsetof(CPUX86State, regs[i])`, and compute it in 64 bits.


## 2. TCG ops that the LLVM path cannot translate

`tcg-llvm.cpp` handles 51 of the 125 opcodes in `tcg-opc.h` and aborts on the
others (`tcg-llvm.cpp:1150`). The old decoder never emits the missing ones.
The new decoder does, and since the host backend and the LLVM path share one
op list, every op that the x86_64 backend accepts reaches the LLVM path.

| Ops | Lines in the new decoder | When the op list contains them |
|---|---:|---|
| `setcond`, `negsetcond`, `movcond` | 32 | Always. The expanders in `tcg-op.c` have no fallback. |
| `mulu2`, `muls2`, `clz`, `ctz`, `extract2`, the carry ops (`addco`, `addci`, ...) | 12 | Always: the x86_64 backend accepts them on any host. |
| `andc` | 4 | With BMI1 on the host (`cset_andc()`). |
| `ctpop` | 2 | With POPCNT on the host (`cset_ctpop()`). |
| `qemu_ld2`, `qemu_st2` | 8 | With `CPUINFO_ATOMIC_VMOVDQA` (`TCG_TARGET_HAS_qemu_ldst_i128`). |
| `extrh_i64_i32` | 4 | In i386 builds, where `tcg_gen_extr_i64_tl()` splits a 64-bit value into two 32-bit ones. |
| `*_vec` | 84 lines of `tcg_gen_gvec_*` | With AVX (`TCG_TARGET_HAS_v64`, `v128`) or AVX2 (`v256`). |

The table counts lines of the three decoder files that call an expander
emitting the op. These include one `tcg_gen_umax_tl()` line, which expands to
`movcond`, and the two `cmpxchg16b` lines (`emit.c.inc:1824` and `:1826`).
libcpu never sets `CF_PARALLEL`, so `cmpxchg16b` expands to a 128-bit load and
store. Because some ops depend on the host, a test can pass on one machine
and abort on another.

Related gaps:

- `generateQemuMemOp()` aborts for 128-bit accesses, with a comment that says
  the frontend emits none (`tcg-llvm.cpp:596`). The new decoder emits them for
  SSE moves and `cmpxchg16b`. The handler table of
  `libs2ecore/src/MMUFunctionHandlers.cpp` (around line 255) has no entry for
  `helper_ld16_mmu` or `helper_st16_mmu` either.
- Without `TCG_TARGET_HAS_qemu_ldst_i128`, a 128-bit access becomes a call to
  `helper_ld_i128` or `helper_st_i128` (`libtcg/src/tcg-op-ldst.c:575` and
  `:681`). The `Int128` return value of `helper_ld_i128` takes two TCG outputs
  on an x86_64 host (`libtcg/src/tcg.c:1474`), and the lowering of `call` in
  the LLVM path asserts that a helper has at most one (`tcg-llvm.cpp:685`).
- When the backend does not accept an op, `tcg-op.c` calls a helper of
  `libtcg/src/tcg-rt/tcg-runtime.c` instead (`helper_ctpop_i64`,
  `helper_muluh_i64`, ...), and gvec calls the out-of-line helpers of
  `tcg-runtime-gvec.c`. Neither file is in `op_helper.bc`
  (`libcpu/src/CMakeLists.txt:56`). KLEE would call them as native functions,
  and the gvec helpers take pointers into the CPU state.

What to do:

1. Implement the integer ops and `qemu_ld2`/`qemu_st2` in `tcg-llvm.cpp`,
   support `Int128` values in the lowering of `call`, and add the two 128-bit
   handlers to `MMUFunctionHandlers.cpp`.
2. For vectors, either implement the `*_vec` ops or set `TCG_TARGET_HAS_v64`,
   `v128` and `v256` to 0 in symbex builds. In the second case gvec expands
   to 64-bit integer ops or calls the out-of-line helpers. Disabling vectors
   is a deviation in a mapped libtcg file and changes the native code, so it
   needs a measurement.
3. Link `tcg-runtime.c` and `tcg-runtime-gvec.c` into `op_helper.bc`.
4. Add a libtcg test that emits each opcode, runs the TB natively and through
   the LLVM path, and compares the results. The old decoder cannot exercise
   these ops, so without such a test they are first run by the new decoder.


## 3. Interfaces to separate before the switch

### 3.1 The helper list

`libtcg/include/tcg/exec/helper-gen.h:12` and `helper-proto.h:12` define
`HELPER_H` as `"tcg/helper.h"`, where upstream uses `"helper.h"`, resolved in
the target directory. The target's helper list
(`libtcg/include/tcg/helper.h`), `ops_sse_header.h` and `regs.h` (the
`MMXReg`, `XMMReg` and `ZMMReg` types) live in libtcg. `PORTING.md` decision
3.4 already says that the helper list belongs in libcpu. Phase 3 of
`PORTING.md` replaces `ops_sse_header.h` with upstream's
`ops_sse_header.h.inc`.

The same list also declares the five S2E helpers: `se_opcode`, `se_call`,
`se_ret`, `s2e_tcg_execution_handler` and
`s2e_tcg_custom_instruction_handler` (`helper.h:224-232`). libs2ecore
generates calls to the last two (`CorePluginInterface.cpp:94` and `:114`).

Suggested order:

1. Move the S2E helpers into their own header with their own `HELPER_H`, the
   way `tcg-runtime.h` is handled (`helper-gen-common.h`). libs2ecore then
   depends on that header only.
2. Restore upstream's `"helper.h"` in the two mapped libtcg files, and move
   the target list and `regs.h` to libcpu. `ops_sse_header.h` moves with the
   list until upstream's `.h.inc` replaces it.

Upstream's `target/i386/helper.h` can then be imported with one added line,
the include of the S2E list.

### 3.2 Helpers that libs2ecore calls by name

libs2ecore refers to four helpers by name, with the old signatures:

| Helper | Where | Old signature | Upstream |
|---|---|---|---|
| `helper_set_cc_op_eflags` | `S2EExecutor.cpp:1657` | `(void)` | none; the new frontend computes EFLAGS with `helper_cc_compute_all(dst, src1, src2, op)` |
| `se_do_interrupt_all` | `S2EExecutor.cpp:1692` | `(intno, is_int, error_code, next_eip, is_hw)` | none; in symbex builds it is the body of libcpu's `do_interrupt_all()` under another name (`op_helper.c:1455`). Upstream has `do_interrupt_all(X86CPU *, ...)`. |
| `helper_load_seg` | `MMUFunctionHandlers.cpp:279` | `(seg_reg, selector)` | `(env, seg_reg, selector)` |
| `helper_iret_protected` | `MMUFunctionHandlers.cpp:280` | `(shift, next_eip)` | `(env, shift, next_eip)` |

`disableConcreteLLVMHelpers()` removes the last two from the KLEE module, so
KLEE calls their native versions. The list of these entry points should live
in one place in libcpu before the helpers change.

### 3.3 Where `RR_cpu` is needed *(unverified)*

`PORTING.md` phase 6 plans to put `RR_cpu`/`WR_cpu` back into all imported
helper files, with a checker. The macros only differ from a plain access in
native code: in the bitcode library (`SYMBEX_LLVM_LIB`) they expand to
`cpu->reg` (`libcpu/src/target-i386/cpu.h:201`). In native code, they read
through `g_sqi.regs.read_concrete()` when `fast_concrete_invocation` is false.

`g_s2e_fast_concrete_invocation` is only true when all registers are concrete
(`S2EExecutor.cpp:1016`). If the native code that runs with the flag false is
only (a) the functions that the bitcode
calls and (b) the helpers of 3.2, then only those need the discipline. The
undefined symbols of `op_helper.bc` list (a). On the current build they
include `cpu_x86_handle_mmu_fault`, `cpu_x86_update_cr0/3/4`,
`cpu_x86_cpuid`, `cpu_loop_exit_restore`, the `ld*_phys`/`st*_phys`
functions and the breakpoint functions. Phase 6 would then audit those
instead of rewriting twelve helper files.

This has to be checked against every native path that can run while a state
has symbolic registers. One example to look at: `x86_restore_state_to_opc()`
writes `env->cc_op`, which is in the symbolic prefix, directly
(`libcpu/src/target-i386/tcg-cpu.c:51`), and `cpu_loop_exit_restore()` can
reach it.

### 3.4 S2E code in the decoder

The S2E code of the old decoder is spread over `translate.c`: the
`DisasContext` fields (`insPc`, `useNextPc`, `nextPc`, `instrument`,
`done_instr_end`, `done_reg_access_end`, `retim_value`, ...), `SET_TB_TYPE()`
at 21 sites, the `g_sqi.events` calls and `instr_gen_call_ret()`. Moving it
into a frontend-independent file before the switch would leave the new
decoder with call sites to add rather than code to port:

- The S2E fields go into a sub-structure of `DisasContext`.
- Each event becomes a function with a stated contract: which TB type it sets,
  and where its instrumentation goes relative to the ops of the guest
  instruction. Examples: instruction start and end, block end with its static
  target, jump start with its `JT_*` kind, indirect call or jump, RIP-relative
  LEA, special instructions (`RDTSC`, `SYSENTER`, `SYSCALL`, `PUSHIM`),
  software interrupts and the custom instruction.
- The old decoder is converted to call only these functions. Its behavior
  does not change.

The event API sits between the decoder and libs2ecore. The plugin APIs (the
signals of `CorePlugin`) do not change.

Two points that the new decoder adds:

- **Rewind.** `i386_tr_translate_insn()` abandons an instruction that is not
  the first of its TB and crosses into a new page. It calls
  `tcg_remove_ops_after(dc->prev_insn_end)`, where `i386_tr_insn_start()`
  takes `prev_insn_end` just before `tcg_gen_insn_start()`. The S2E start
  events must therefore fire after `prev_insn_end` is taken, or their
  instrumentation survives the rewind. The ops are not the only state that
  survives: plugins have already seen `onTranslateInstructionStart` for an
  instruction that the TB will not contain, and libs2ecore has already pushed
  its `ExecutionSignal`. This is acceptable. A plugin may instrument an
  instruction and have that instrumentation thrown away when the decoder
  abandons the instruction, so the event API needs no way to cancel an
  instruction.
- **The custom instruction.** S2E's opcode `0f 3f` with an 8-byte operand has
  no counterpart in upstream. The slot is free in `opcodes_0F`
  (`decode-new.c.inc:1259`), so it needs one entry there, marked as an S2E
  deviation.


## 4. CPU state and model changes that can land first

Each item below can be tested with the old decoder. Landing them first
separates their regressions (KLEE object sizes, fork cost, KVM ioctls) from
those of the decoder.

### 4.1 `CPUX86State` fields and types

Fields that the new decoder reads and libcpu does not have: `cc_src2`,
`eflags`, `features`, `fpcs`, `fpds` and `bnd_regs`. The other files of
`target/i386/tcg` also read `bndcs_regs`, `msr_bndcfgs`, `pkru`, `pkrs`,
`int_ctl`, `nested_cr3`, `nested_pg_mode` and `msr_smi_count`.

Fields whose name or type changes:

| libcpu | Upstream |
|---|---|
| `cc_tmp` | `cc_src2` |
| `mflags` | `eflags`, with the same meaning (`PORTING.md` phase 3) |
| `target_ulong cc_op` | `uint32_t cc_op` |
| `target_ulong regs[CPU_NB_REGS]` | `regs[CPU_NB_EREGS]`, 32 entries in x86_64 builds |
| `XMMReg xmm_regs[CPU_NB_REGS]` (16 bytes each) | `ZMMReg xmm_regs[CPU_NB_EREGS]` (64 bytes each) |
| `XMMReg xmm_t0` | `ZMMReg xmm_t0` |
| none | `uint64_t opmask_regs[NB_OPMASK_REGS]` |

The new register files grow the symbolic prefix by about 2 KB in x86_64
builds, which every fork and state switch copies. The order of the symbolic
prefix stays S2E's (`PORTING.md` section 7).

Few files outside libcpu use the fields that change: `mflags` in three files
of libs2e, `cc_tmp` in two of libs2ecore and two plugins
(`BaseInstructions.cpp`, `MergingSearcher.cpp`), and `xmm_regs` in one file of
libs2e.

### 4.2 Feature words

The new decoder reads `env->features[FEAT_1_EDX]`, `FEAT_7_0_EBX`,
`FEAT_XSAVE` and other feature words in `i386_tr_init_disas_context()`.
libcpu keeps the features in `cpuid_t` (`libcpu/include/cpu/i386/cpuid.h`).
The old decoder reads them at `libcpu/src/target-i386/translate.c:7749-7752`,
and it reads `cpuid.cpuid_vendor1` at `:6935` and `:6953`.

Replace `cpuid_t` with `uint64_t features[FEATURE_WORDS]` and upstream's
`FeatureWord` enum, but keep the old model data and leaf code. The import of
upstream's feature model (`PORTING.md` decision 3.5) can then come before or
after the decoder. Either way, the advertised features must stay within what
the active decoder implements, or a guest would use instructions that raise
#UD.

### 4.3 MMU indexes

libcpu has two MMU modes (`NB_MMU_MODES` in
`libcpu/include/cpu/i386/defs.h:31`, `x86_mmu_index()` in
`libcpu/include/cpu/i386/cpu.h:230`). The old decoder encodes
the index as `(mode + 1) * 4` and decodes it with `(idx >> 2) - 1`
(`libcpu/src/target-i386/translate.c:638`). Upstream x86 uses eight modes (`MMU_KSMAP64_IDX` to
`MMU_NESTED_IDX`), which the helpers name directly, and which the page walker
of 4.4 interprets.

libs2ecore mostly passes the index through. `ExprInterface.cpp:184` calls
`x86_mmu_index()`, and `S2EExecutionStateTlb.cpp` loops over `NB_MMU_MODES`.
The pinned TLB size of `tlb-update.md` section 5 applies per mode, so its
memory cost grows with the number of modes.

### 4.4 Page walker

The old page walker (`libcpu/src/target-i386/helper.c`,
`cpu_x86_handle_mmu_fault()`) reads page table entries with `ldq_phys()`.
Upstream's (`target/i386/tcg/system/excp_helper.c`) reads them through a host pointer that `probe_access_full_mmu()` returns for
`MMU_PHYS_IDX` (`ptw_translate()`, `ptw_ldl()`, `ptw_ldq()`), and updates the
accessed and dirty bits with `start_exclusive()`.

This raises the question that deviation D9 of `cpu-exec.md` answered for code
fetches: in multi-path builds the active state's copy of a page is reached
through `se_addend`, not `addend`, and a page with symbolic bytes is marked
`TLB_SYMB`. Whether `probe_access_full_mmu()` returns a host pointer in those
cases has to be checked before the import. The walker can be imported on its
own, together with the MMU indexes of 4.3, so that the decoder switch does
not also change paging.

### 4.5 QEMU 1.0 interfaces that upstream's helpers call

- Physical memory: upstream calls `x86_ld*_phys(cs, addr)` and
  `x86_st*_phys(cs, addr, val)` at about 250 sites in `target/i386/tcg` and
  `target/i386/helper.c`. libcpu has `ld*_phys(addr)` in
  `libcpu/src/exec.c`.
- Breakpoints: upstream's `bpt_helper.c` calls
  `cpu_breakpoint_insert(CPUState *, vaddr, int, CPUBreakpoint **)` and
  `cpu_watchpoint_insert(CPUState *, vaddr, vaddr, ...)`.
  `libcpu/src/exec-bp.c` has the QEMU 1.0 signatures with `CPUArchState *`.
- Phase 2 of `PORTING.md` still has to delete `exec.c`, `exec-bp.c`,
  `cpu-all.h`, `cpu-defs.h` and `exec-all.h` from `libcpu/src`. The imported helpers would
  otherwise have to compile next to them.

### 4.6 Small differences

- `CCOp`: upstream renumbers it (`CC_OP_EFLAGS` = 0, `CC_OP_DYNAMIC` last) and
  adds `ADCX`, `ADOX`, `ADCOX`, `BMILG`, `BLSI`, `POPCNT` and `SBB_SELF`.
  libs2ecore uses the values by name. Apart from 1.2, the change comes with
  the cc helpers.
- HF bits: the positions shared by both trees agree. `HF_SOFTMMU` (bit 2) is
  gone upstream, and `HF_SVMI` is named `HF_GUEST`. Upstream adds `HF_AC`,
  `HF_SMAP`, `HF_IOBPT`, `HF_MPX_EN`, `HF_MPX_IU`, `HF_UMIP` and `HF_AVX_EN`,
  which the helpers that update CR4, XCR0 and EFLAGS must compute.


## 5. Baselines to record with the old decoder

### 5.1 Translation events

No baseline of the translation events is recorded. The translation events of
a TB or an instruction may fire more than once, and plugins must not assume
anything about their order. The switch is judged on the correct translation
of guest code (5.2 and the testsuite), as `cpu-exec.md` 10.4 already decided
for TB traces.

### 5.2 Instruction behavior

Upstream's `tests/tcg/i386` contains guest programs that print the results
and flags of many instructions: `test-i386.c`, `test-mmx.c`, `test-avx.c`
(SSE and AVX) and `test-i386-fprem.c`. Running them in a guest on the old and
the new decoder and comparing the outputs would show where the decoders
differ. The other tests, `test-flags.c` and most of the FPU tests among them,
check their own results and print only failures. Some differences
are expected, because upstream fixed bugs that libcpu still has
(`PORTING.md` section 8, "Softfloat and decoder changes are guest-visible").

### 5.3 Open items of `cpu-exec.md` section 11

These are documented there and are still open at `f8d0fe11`:

- The `LLVMInstructions` and `translatedBlocksCount` numbers of step 1 are
  not in `cpu-exec.md`, and no copy of them was found. They are not needed:
  the end-to-end time of each testsuite project is the baseline (7.1 item
  3).
- The stalls of symbolic Windows 7 x64 runs in `cng.sys` are out of scope.
  They come from symbolic expressions that cannot be fixed at the moment.
  `f8d0fe11` stalls too: `basic1-twopaths` on Windows 7 SP1 Enterprise
  stopped translating new blocks after the fork in 2 of 6 runs, with the vCPU
  thread in KLEE's expression simplifier.
- The DMA invalidation bug of `cpu_host_memory_rw()`: `exec-memdbg.c` has not
  changed since before step 3.

## 6. Found while implementing

### 6.1 `CF_PCREL` changes the `insn_start` argument

`cpu-exec.md` section 8 already requires `CF_PCREL` to stay off, for this
reason among others. With it, `i386_tr_insn_start()` passes only the page
offset of the PC (`target/i386/tcg/translate.c:3501`), and the LLVM path
would store that into `eip`. Upstream sets the flag in
`x86_cpu_realizefn()` (`target/i386/cpu.c:10075`), which belongs to the QOM
part of `cpu.c` that decision 3.5 of `PORTING.md` does not import. libcpu
sets it nowhere.

### 6.2 Pre-existing bugs in S2E code

All bugs but the last are fixed: those of `readSymbolicRegion()` and
`MergingSearcher::mergeEnd()` in 7.1 item 15, the others in `f97f5c9f`,
`2e084b84` and `51e8e81e` (0.4). The last one is not fixed, because nothing
calls `generate_crashdump()`.

- `s2e_on_translate_instruction_end()` passes `pc` to
  `s2e_tcg_instrument_code()`, while every other event passes
  `pc - tb->cs_base`. With a nonzero `cs_base`, the handlers of the instruction
  end event receive a different PC from the other handlers.
- On a TB that ends with `DISAS_TOO_MANY`, the old decoder emits the
  instruction end event twice for the last instruction:
  `i386_tr_translate_insn()` calls `gen_instr_end()` without setting
  `done_instr_end`, and `i386_tr_tb_stop()` calls `gen_eob_event()`, which
  calls it again.
- `tcg_calc_regmask()` walks back to `insn_start` and returns all ones as
  soon as it finds a call. The S2E instrumentation is a helper call, so an
  instruction gets an all-ones mask whenever an event inside the instruction
  added instrumentation before the mask is computed, for example the
  end-of-block instrumentation of `gen_eob_event()`. The instruction start
  event is not affected, because the old decoder emits it before
  `insn_start`.
  `tcg_calc_regmask()` also sets `accesses_mem` only for calls, not for
  `qemu_ld`/`qemu_st` ops.
- `S2EExecutionStateRegisters::readSymbolicRegion()` writes the concrete
  value of each 8-byte chunk back at `offset`, not at `offset + i`. Fixed in
  `15f61dff`.
- `MergingSearcher::mergeEnd()` clears `cc_src`, `cc_dst` and `cc_src2` with
  `write(..., 0)`, which writes 4 bytes. On x86_64 the upper halves stay.
  Fixed in `bfa8d946`.
- `readSymbolicRegion()` names registers by `offset / sizeof(target_ulong)`
  from a table of 8 GPRs and the cc fields. On x86_64, `r8` to `r11` are
  reported as `cc_op` to `cc_src2`. Fixed in `15f61dff`.
- `crashdump.cpp` copies `env->eflags` into the dump's `EFlags`, without the
  arithmetic flags and DF.

### 6.3 Difference from upstream in libcpu (not fixed)

- `do_hlt()` clears only `HF_INHIBIT_IRQ_MASK`. Upstream's `helper_hlt()`
  calls `do_end_instruction()`, which also clears RF.
- `cpu_x86_update_cr4()` accepts SMEP, PKE and LA57 without checking CPUID,
  and flushes the TLB only when PGE, PAE or PSE change. Upstream's walker,
  which libcpu now has, honors SMEP and PKE.
- CPUID leaf 0x80000008 reports 32 physical address bits for 32-bit models
  that have PAE but not PSE36. `phys_bits`, which the walker uses, is 36 for
  them, as upstream computes it.


## 7. Remaining work before the switch

Updated on 2026-12-13 at `11051f4c`. Section 7.1 lists the work that can
land while the old decoder still runs. Section 7.2 lists the work that only
exists as part of the switch.

### 7.1 Work that can land first

The items keep the numbers that sections 0.1 to 0.4 use. All items are
done, except item 6, which moved to 7.2, and item 14, which was dropped:

- Item 1, the DMA invalidation bug (`cpu-exec.md` 11 item 3): done, see 0.1.
- Item 2, the upstream headers that libcpu did not provide: done, see 0.4.
- Item 3, the performance baseline: done, see 0.4.
- Item 4, the open question of 4.4: answered in 0.4. The answer decides how
  item 12 handles paging in multi-path builds.
- Item 5, the S2E entry points (3.2): done, see 0.1 and 0.3.
- Item 6, the QEMU 1.0 interfaces of 4.5: moved to 7.2, see 0.4.
- Item 7, the instruction baseline of 5.2: done, see 0.4.
- Item 8, the LLVM path (1.1 and section 2) without the vector ops: done, see
  0.4.
- Item 9, feature words (4.2): done, see 0.4.
- Item 10, the rest of 4.1: done, see 0.4.
- Item 11, the scope of the `RR_cpu` audit (3.3): done, see `rr-cpu-audit.md`.
- Item 12, MMU indexes and page walker (4.3, 4.4): done, see 0.4.
- Item 13, the event API (3.4): done, see 0.4.
- Item 14, the event recorder of 5.1: dropped, see 5.1.
- Item 15, the bugs found during this work: the ones that the user chose are
  fixed, see 0.4.

The vector ops of section 2 are left out. Vectors are off in libs2e builds
because `CONFIG_CPUID_H` is undefined (0.4, item 8). If it is ever defined, an
S2E deviation that sets `TCG_TARGET_HAS_v64`, `v128` and `v256` to 0 in
symbolic execution builds keeps the LLVM path working.

### 7.2 Work that is part of the switch

- Import the decoder (`translate.c`, `decode-new.c.inc`, `decode-new.h`,
  `emit.c.inc`) and the helper files of `PORTING.md` phase 3.
- Place the S2E hooks in the new decoder. The old decoder has 36 calls of the
  `se_tr_*()` functions, 16 uses of `SET_TB_TYPE()`, the custom instruction
  (`0f 3f`, which needs an entry in `opcodes_0F`) and `se_opcode` in builds
  without symbolic execution.
- Add `AC_MASK` to the TB flags (`tcg-cpu.c`), as upstream does, before
  anything sets `HF_SMAP_MASK`: the MMU index of the old and new decoders
  depends on AC when SMAP is on.
- Port the S2E code of the old helpers to the new ones. `op_helper.c` alone
  has about 60 uses of `g_sqi`: privilege change events, symbolic port I/O and
  its tracing, the TLB miss and page fault events, the symbolic flag
  expressions (`g_sqi.expr`), and the switch to symbolic execution. `helper.c`
  raises the page directory change event, and `tcg-cpu.c` calls
  `set_cc_op_eflags` and `is_runnable`.
- Convert the callers of the QEMU 1.0 interfaces of 4.5 (item 6 of 7.1).
  Upstream's helpers call `x86_ld*_phys()`, `x86_st*_phys()` and the
  `CPUState` breakpoint functions at about 250 sites. `exec.c` (physical
  memory accessors, `cpu_exec_init()`, `cpu_interrupt()`, ...), `exec-bp.c`
  (breakpoints and watchpoints on `CPUArchState *`), `cpu-all.h`, `cpu-defs.h`
  and `exec-all.h` are still in `libcpu/src`. libs2ecore calls the `ld*_phys`
  functions in `S2EExecutor.cpp`, and libs2e and libs2ecore call
  `cpu_x86_free_hw_breakpoints()` and `cpu_x86_arm_hw_breakpoints()`.
- Compile the helper files into one `op_helper.bc` (`llvm-link` or a unity
  file), and register with `__DEFINE_EXT_FUNCTION` the native functions that
  the new bitcode calls. The undefined symbols of the new bitcode list them.
  They include the AES and CLMUL code of libutils and
  `qemu_guest_getrandom()`, unless these are compiled into `op_helper.bc`. As
  a native call, `qemu_guest_getrandom()` gives each state its own `RDRAND`
  values, unless S2E decides otherwise.
- Apply the `RR_cpu` discipline to the functions of section 4 of
  `rr-cpu-audit.md`. Helpers that only TCG code calls need nothing.
- Fix `rotl` and `rotr` in `tcg-llvm.cpp` with `llvm.fshl` and `llvm.fshr`
  (0.3), because the new decoder emits them with variable counts.
- Import the feature model (decision 3.5) with `CPUID_EXT_S2E`. Item 9 kept
  the QEMU 1.0 model table (`x86_def_t` in `cpuid.c`), which fills only the
  first feature words.
- Keep the constraints of `cpu-exec.md` section 8: `CF_PCREL` off, `goto_ptr`
  disabled, no stale instrumentation after a rewind, the delayed debug
  exception after `mov ss`, the rebuild of the hardware breakpoints on state
  switches, and the new `basic19-insn-length` case.
- Rebuild the ready snapshots and re-baseline the guest images (`PORTING.md`
  section 8). The decoder change is guest-visible.
- Run the symbolic tests early. They are the first runs of the new LLVM ops
  and of the 128-bit handlers of `MMUFunctionHandlers.cpp` in KLEE, which
  `check-tcg-llvm` does not cover.
