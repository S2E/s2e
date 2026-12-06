# CLAUDE.md - S2E Project Guidelines

## Project Overview

S2E is a symbolic execution platform. This repository builds `libs2e.so`, a shared library preloaded into QEMU to enable symbolic execution. Documentation: https://s2e.systems/docs

## Repository Structure

- `libs2e/` - Core KVM interface library (preloaded into QEMU)
- `libs2ecore/` - S2E core engine
- `libs2eplugins/` - S2E analysis plugins
- `libcpu/` - CPU emulation library
- `libtcg/` - TCG (Tiny Code Generator) library
- `klee/` - KLEE symbolic execution engine (fork)
- `libvmi/` - Virtual machine introspection
- `libutils/` - Utility library (QObject/QAPI, signal/slot, coroutines)
- `guest/` - Guest-side tools and libraries
- `tools/` - Offline analysis tools
- `lua/` - Lua headers (for plugin configuration)

## Build System

- Use the existing S2E environment for building. Its base path is typically ~/s2e/env.
- cd ~/s2e/env/build/libs2e-release && make

## General Code Style
- Use C++20 in all components.
- **Header guards**: `#ifndef S2E_*_H` / `#define` / `#endif`
- Use `///` for license headers
- Use braces for all if/for/while, etc. blocks, even when there is only a single instructions.
- **Member variables**:
   - `m_` prefix + `snake_case` (e.g., `m_devices`)
   - Class member variables should go at the beginning of the class.
- **Namespaces**: lowercase (e.g., `s2e::kvm`)
- **Class names**: `PascalCase` (e.g., `VirtualDeviceManager`)

## Code Style for `libs2e/*`
- **Method/function names**: `snake_case` (e.g., `mmio_read`, `find_device`)


## Commit Messages

Follow the existing convention: `component: short description` in lowercase.
Examples:
- `libs2e: implemented basic device manager`
- `libcpu: removed unused ymm fields`
- `libs2ecore: allow any sizes for read/writes from/to concrete regions`

## Comments and Documentation
- Write accurate and concise comments. Conciseness does not mean loss of important information and should not make readability worse.
- Comments are accurate first. Verify every claim a comment makes against the code it describes. A comment that promises behavior ("retried later", "cannot happen") must name the mechanism, and the mechanism must exist. Re-derive constants that carry units in their comment (a timeout "in seconds" computed in the wrong unit is a live bug the comment helps find).
- A comment may only state what you checked by reading code in this session. This matters most for claims about code outside the commented function: callers, other modules, the translator, KLEE, upstream QEMU, or hardware. If you cannot verify a claim, leave it out.
- Review findings and your own hypotheses are not facts. Trace a finding through the code before acting on it, and before repeating it in a comment, a commit message or a summary.
- Do not list the callers of a function or describe other functions' behavior in its comment. Name the function that holds the explanation ("see breakpoint_handler()") instead. Such lists go stale when the callers change.
- Prefer one reason per comment. Every extra claim is another thing that can be wrong.
- Before handing over a change, reread every comment in the final diff against the final code. Earlier iterations of a change leave claims that no longer hold. Search for the names of functions or behaviors that the change removed.
- After a scripted or partial edit of a comment, rewrap the whole paragraph.
- When shortening or rewording a comment, every fact in the old text is either kept or consciously discarded as wrong.
- Do not use "we" in comments. Be specific (e.g., the driver, the caller, etc.).
- Do not overuse semicolons or em-dashes.
- Use doxygen-style comments where appropriate (`///`, `@param`, `@return`). Use proper markers for parameters, etc. Every file starts (after the license header) with a `/// @file` block saying what the module does.
- Comments should be easy to read and sound natural.
- Do not use passive voice when the subject would actually convey additional information.
- In a multi-line comment, do not leave one or two words alone on the last line.
- Do not overuse the word "classic" (e.g., classic cause), "load bearing", "bearing", "seam", "wedged", "latch", "worth stating plainly", "full stop", "carry the argument", "the trap", "isn't just X — it's Y". and other LLMisms.
- Do not use adjectives and other words that bring no value (e.g., honest).
- Minimize jargon and uncommon words. Non-experts should be able to read and understand everything reasonably well.
- When introducing a new term or abbreviation for the first time, define it, especially if it is driver-specific. Common knowledge does not need to be defined (e.g., any standard driver terminology).
- Use plain English in comments and documentation. Do not coin aphorisms or metaphor slogans. A documentation heading must state its point plainly and be understandable before reading the body.
- No punchy fragments for drama. Write complete sentences.
- You are writing technical documentation, not marketing material.
- Some comments are functional and must keep their exact form: formatter on/off markers, and similar tool-consumed comments. Never restyle them.
- Comments justify designs on technical grounds. They do not narrate history, compare against previous implementations, reference external documentation, or paraphrase the code.
- An "S2E:" comment on a deviation from upstream states the technical reason for S2E's behavior. It does not describe what upstream does or does not do.
- Use American English.

## Changes to Upstream-Derived Code (libcpu, libtcg)
- Behave like upstream QEMU by default. Deviate only where the bug being fixed requires it. Do not fix upstream bugs or add refinements beyond the bug without asking.
- Before you change shared CPU state, list every path that reads or writes it, and check the change against each one: the guest instructions and helpers, interrupts and exceptions, halt, single step, CPU reset, the KVM ioctls that QEMU calls (KVM_SET_*, also in the middle of an instruction during an I/O exit), S2E forks and state switches, and helpers that run in KLEE.

## S2E Execution States
- The CPU state (all of CPUX86State, and CPUState before neg) belongs to each S2E state. Objects on the host heap are shared by all states. A pointer from saved state to a heap object goes stale when another state frees the object. A fork copies the state while it is active (S2EExecutionState::clone()), so the child's copy points to the parent's objects.
- In S2EExecutor::doStateSwitch(), code that reads guest memory or the CPU caches must run after g_s2e_state points to the new state and its memory is restored.
- Helpers in op_helper.c and cputlb.c also run as LLVM bitcode in KLEE. libs2e.so exports only the functions listed in libs2e/src/mapfile, so KLEE cannot look up other native functions by name. A native function that these helpers call must be registered with __DEFINE_EXT_FUNCTION in S2EExecutor.cpp.
