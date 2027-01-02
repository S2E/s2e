/*
 * Redirects calls to exit() to s2e_exit(), which libs2e defines.
 *
 * On Linux, libs2e overrides exit() for the KVM client and for itself, in order
 * to leave the CPU coroutine before the process exits. On macOS, the dynamic
 * linker does not redirect the calls that libs2e makes. The build includes this
 * header before all others there, in the libraries that have CPU loop callbacks.
 *
 * This works at the symbol level, so std::exit() and pointers to exit() are
 * covered. The underscore is the C symbol prefix of macOS.
 */

#ifndef S2E_EXIT_HOOK_H
#define S2E_EXIT_HOOK_H

#ifdef __APPLE__
#pragma redefine_extname exit _s2e_exit
#endif

#endif
