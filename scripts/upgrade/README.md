# Upgrading vendored QEMU code to a new QEMU release

Three S2E components carry code vendored from QEMU:

- **libtcg** is a fork of QEMU's TCG, de-QEMU-ified (headers moved out of
  `qemu/`, `exec/` and `accel/tcg/` into `tcg/utils/`, `tcg/exec/` and
  `tcg/accel/`) and reformatted with the S2E `.clang-format` style. It also
  carries `fpu/` (softfloat) and the three target-dependent utilities
  `utils/bswap.h`, `utils/cpu-float.h` and `utils/log.*`.
- **libutils** carries QEMU's platform-independent utilities under
  `include/utils/` and `src/utils/` (`util/`, `include/qemu/` and
  `host/include/` upstream). They moved out of libtcg because they depend on no
  target macro, and libtcg is configured once per target, so keeping them there
  compiled every object six times per build type.
- **libcpu** carries the softmmu and the execution loop (`accel/tcg/` upstream,
  `src/accel/` here) and the x86 decoder, helpers and CPUID model
  (`target/i386/` upstream, `src/target-i386/` here). The files under `src/s2e/`
  and `include/cpu/state.h` are S2E-original. They replace the QEMU subsystems
  that the vendored files expect, see `src/s2e/accel-deps.h`.

A plain `git cherry-pick` or `patch` against upstream never applies to them:
every line differs because of reformatting alone. The trick that makes upgrades
tractable is to *normalize the formatting first*. Running an upstream file
through `clang-format` with the S2E style reduces the difference against its
S2E counterpart to the genuine S2E delta. For `libtcg/src/tcg.c` that is the
difference between a 6800-line diff and a 79-line one.

The upgrade is then an ordinary three-way merge:

    base    = clang-formatted upstream file at the OLD tag
    theirs  = clang-formatted upstream file at the NEW tag
    ours    = the current S2E file

    git merge-file ours base theirs

## Files

The driver lives here and is shared. Each component keeps its own data under
`<component>/scripts/upgrade/`:

- `normalize.sh` (here): extract one file from a QEMU tag and clang-format it.
- `merge.sh` (here): normalize every mapped file of one component at both tags
  and three-way merge. Output goes to `scripts/upgrade/out/<component>/`.
- `<component>/scripts/upgrade/mapping.tsv`: component path -> upstream QEMU
  path, one pair per line, tab separated. Only files that track upstream are
  listed; S2E-original files are deliberately absent. A `# upstream-dirs:`
  header names the upstream directories the component draws from, which
  `merge.sh` scans for files added since the old tag.
- `<component>/scripts/upgrade/BASELINE`: the QEMU tag `mapping.tsv` paths and
  the current tree correspond to. Update it (and any renamed paths in
  `mapping.tsv`) once an upgrade lands.

## Running an upgrade

    export QEMU_SRC=~/qemu
    ./merge.sh libutils v10.2.0 v11.1.0            # dry run, reports conflicts
    ./merge.sh libtcg   v10.2.0 v11.1.0
    ./merge.sh libcpu   v10.2.0 v11.1.0
    ./merge.sh libtcg   v10.2.0 v11.1.0 --apply    # same, but writes back into the tree

A QEMU tag bump always covers the three components. The merged code of libtcg may
call utility APIs that only arrive with the libutils merge, and libcpu uses both.
Merge libutils first, then libtcg, then libcpu.

`merge.sh` resolves upstream renames with the rename limit lifted (`git diff
-M -l0`), and reports every row that changed upstream or was renamed. A pure
rename is reported even when the content did not change, because its
`mapping.tsv` row has to be updated. Files deleted upstream, files added since
the old tag, and mapping rows whose S2E file is missing are reported too; all
of those need a human decision. `--apply` writes conflicted files with their
conflict markers and lists them at the end, so the tree does not build until
they are resolved.

## Hand-written subsets and pruned copies

Not every file tracks upstream closely:

- libtcg's `utils/log.{h,c}` are heavily reduced S2E-specific subsets rather
  than vendored copies, still v8.1.0-era. They are listed in `mapping.tsv` for
  reference but want a manual look rather than a mechanical merge.
- `include/qemu/bswap.h` is split: the host-only half is libutils'
  `utils/bswap.h`, the `MemOp` and target-endian half is libtcg's
  `utils/bswap.h`. Both rows map to the same upstream file, so each merge
  reports the other half's upstream changes as a conflict in a deleted
  section; delete it again. libtcg's `utils/target-info.h` answers
  `target_big_endian()` with `TARGET_BIG_ENDIAN` under `COMPILING_PER_TARGET`,
  and `exec/tswap.h` drops the `CPUState`-based `cpu_internal_tswap*`.
- libutils' `utils/cutils.h`, `utils/osdep.h`, `src/utils/cutils.c`,
  `src/utils/osdep.c` and `src/utils/oslib-posix.c` are pruned copies: upstream
  text with whole sections deleted because they need meson configuration,
  `os-posix.h`, the `Error` API, `error_report()` or sockets. The kept sections
  are verbatim, so they merge mechanically; a conflict inside a deleted section
  is resolved by deleting it again. `merge.sh` reports them like any other row.
  `cutils.h` drops the prototypes (`qemu_init_exec_dir`, `get_relocated_path`,
  `parse_debug_env`) whose bodies `cutils.c` prunes.

- libcpu's `target-i386/helper.c` and `target-i386/tcg-cpu.c` take single functions
  from several upstream files, so they have no row in `mapping.tsv`. Compare them
  by hand with upstream's `target/i386/helper.c` and `target/i386/tcg/tcg-cpu.c`.

## Deviations that must survive every merge

### libutils

- `host/generic/atomic128-cas.h` renames the `new` parameter to `_new`, since
  these headers are included from C++.
- `utils/bitops.h` wraps `#define BIT(nr)` in `#ifndef BIT`, because
  `libcpu/include/cpu/kvm.h` also defines it.
- `utils/compiler.h` includes `<stdbool.h>` and `<stddef.h>` itself and, in
  C++, defines `typeof` as `__typeof__`: upstream's `container_of`,
  `QEMU_ALIGN_PTR_*` and `MIN`/`MAX` use GNU C `typeof`, which strict
  `-std=c++20` does not have. `utils/osdep.h` additionally redefines `MIN`,
  `MAX` and `ARRAY_SIZE` for C++ with the plain forms, since upstream's use
  statement expressions and `__builtin_types_compatible_p`, and drops
  upstream's `#error` on `NDEBUG` because libtcg and libcpu build with it in
  release.
- `utils/int128.h` and `utils/osdep.h` include `<utils/config-host.h>`, the
  S2E-original header that defines the host configuration macros
  (`CONFIG_INT128`, `CONFIG_MADVISE` and the rest) from compiler builtins.
  Upstream gets them from meson through `qemu/osdep.h`; here the header is
  what keeps every translation unit, in every component, on the same
  definitions. `int128.h` also includes `<utils/compiler.h>` for
  `HOST_BIG_ENDIAN`.
- `utils/cutils.h` spells `restrict` as `__restrict` in
  `qemu_hexdump_to_buffer()` and casts the `buffer_is_zero()` argument, so
  the header compiles as C++ behind its `extern "C"` guard.
- `src/utils/osdep.c` reports `mprotect` failures with `fprintf(stderr)`,
  since libutils has no `error_report()`.
- `utils/madvise.h` includes `<utils/osdep.h>` for `CONFIG_MADVISE` and the
  `MADV_*` constants; every other vendored header likewise includes what it
  needs, because S2E has no `qemu/osdep.h` prelude.
- `src/utils/cpuinfo-i386.c` includes `<utils/cpuid.h>` where upstream
  includes `qemu/cpuid.h`.

### libtcg

- `float_status.float_rounding_mode` is a plain field rather than a bitfield.
  S2E addresses the CPU state by (offset, size) so helpers running as bitcode
  inside KLEE can read it back, which `offsetof`/`sizeof` on a bitfield cannot
  express.
- `utils/cpu-float.h` holds the float/integer reinterpretation unions that
  upstream keeps in `include/qemu/cpu-float.h`. Leaving them in `bswap.h`, as
  older libtcg did, creates an include cycle through `softfloat-types.h` ->
  `registerfields.h` -> `bitops.h` -> `host-utils.h` -> `bswap.h`.
- `accel/getpc.h` drops upstream's `#ifndef CONFIG_TCG #error` guard.
- `exec/helper-head.h.inc` keeps its `#ifdef TARGET_LONG_BITS` guard instead of
  including `exec/target_long.h`.
- `x86_64/tcg-target-has.h` turns vector types off for TBs that are also
  translated to LLVM, because `tcg-llvm.cpp` does not translate vector ops. It
  also sets `have_movbe` to 0 in symbolic execution builds.
- `exec/tlb-common.h` adds `se_addend` to `CPUTLBEntry`. In multi-path builds
  (`CONFIG_SYMBEX_MP`), the TLB hit path in `x86_64/tcg-target.c.inc` must load
  `se_addend` instead of `addend`. A merge can attach that change to the wrong
  `tcg_out_ld()`.
- `tlb_mask_table_ofs()` in `tcg.c` computes the offset of a `CPUTLBDescFast` from
  its plain MMU index, while upstream inverts the index. `cpu_tlb_fast()` in
  libcpu's `cpu/state.h` must use the same convention. A mismatch compiles, but
  generated code then reads the TLB of another MMU mode.

### libcpu

Most deviations have an `S2E:` comment that gives the reason. List them with
`git grep -n 'S2E:' libcpu`. The following ones have no comment, or involve more
than one file:

- **`CF_PCREL` must stay off.** Upstream's `target/i386/cpu.c` sets it for system
  emulation. A TB with this flag does not store its program counter in `tb->pc`,
  which plugins such as `TranslationBlockTracer` read.
- **`CF_NO_GOTO_PTR` must stay set** in symbolic execution builds, see
  `s2e/tcg-init.c`. `tcg-llvm.cpp` does not translate `goto_ptr` either.
- **The TLB has a fixed size and no victim entries**, see `accel/tlb-bounds.h` and
  `tlb_set_page_full()`.
- **The S2E flags `TLB_SYMB`, `TLB_NOT_OURS` and `TLB_MEM_TRACE` must stay in the
  TLB comparator**, and `TLB_SYMB_MMIO` in the slow flags. If upstream adds a flag,
  check `cpu/exec/tlb-flags.h` for collisions.
- **The fields of `CPUX86State` before `eip` can be symbolic, the others
  cannot.** A new upstream field that generated code or a helper can load from
  guest memory belongs before `eip`. S2E addresses these fields by offset and
  size, so none of them can be a bitfield.
- **Native code that can run while a register is symbolic must use `RR_cpu()` and
  `WR_cpu()`** for the fields before `eip`, see `target-i386/cpu.h`. Upstream code
  accesses them directly. A direct access compiles but can read a stale value.
  Check the functions that the CPU loop and libs2e call.
- **The helpers must compile to one bitcode file**, `op_helper.bc`, without inline
  assembly. `src/check-no-inline-asm.cmake` checks this. A native function that a
  helper calls must be registered with `__DEFINE_EXT_FUNCTION` in
  `S2EExecutor.cpp`.
- **`cpu_state_reset()` clears the softfloat settings**, so it must call
  `cpu_init_fp_statuses()`. Softfloat asserts at run time if a NaN rule is not
  set. Check that this function has all the setters that upstream calls.
- **`CPUID_EXT_S2E` must stay in `TCG_EXT_FEATURES`** in `target-i386/cpu.c`. It
  tells the guest that it runs in S2E. The comment there lists the upstream
  features that S2E leaves out.
- **A #DB after `mov ss` or `pop ss` is delayed** until the next instruction
  completes, see `breakpoint_handler()` and `x86_cpu_delay_debug_excp()`.
- **System management mode is not supported.** `do_smm_enter()` aborts the
  process.

## After merging

Re-run `run-clang-format.sh` from the S2E source root so the tree stays
normalized for the next upgrade, update each component's `BASELINE`, and check
that every mapping row still resolves by merging the new tag onto itself:

    ./merge.sh libutils <new-tag> <new-tag>
    ./merge.sh libtcg   <new-tag> <new-tag>
    ./merge.sh libcpu   <new-tag> <new-tag>

A same-tag run cannot conflict, because base and theirs are identical, so zero
conflicts here proves only that the mapping resolves at the tag and that the
normalize pipeline runs. Whether the S2E deviations (including pruned sections)
merge cleanly is only tested by a real upgrade to a different tag.
