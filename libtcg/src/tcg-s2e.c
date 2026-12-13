///
/// Copyright (C) 2015-2024, Cyberhaven
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy
/// of this software and associated documentation files (the "Software"), to deal
/// in the Software without restriction, including without limitation the rights
/// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
/// copies of the Software, and to permit persons to whom the Software is
/// furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in all
/// copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
/// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
/// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
/// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
/// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
/// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
/// SOFTWARE.
///

/// @file
/// Register masks of translated instructions for the S2E translation events.

#include <tcg/tcg-s2e.h>

#include <tcg/tcg-internal.h>

/// Finds the general-purpose register that a global holds.
///
/// @param s the context, which holds the register layout that cpu_gen_init()
///          records
/// @param ts the temporary to look up
/// @return the index of the register in the CPU state, or -1 if @p ts is not a
///         global in the CPU state or holds something else
static int temp_reg_index(const TCGContext *s, const TCGTemp *ts) {
    intptr_t off;

    if (ts->kind != TEMP_GLOBAL || ts->mem_base->kind != TEMP_FIXED || ts->mem_base->reg != TCG_AREG0) {
        return -1;
    }

    off = ts->mem_offset - (intptr_t) s->env_offset_regs;
    if (off < 0 || off % s->env_sizeof_reg != 0 || off / s->env_sizeof_reg >= s->env_nb_regs) {
        return -1;
    }

    return off / s->env_sizeof_reg;
}

/// Checks whether a call op calls one of the given helpers.
///
/// @param op the call op
/// @param helpers a list of helper functions that ends with NULL, or NULL
static bool is_call_to(const TCGOp *op, const void *const *helpers) {
    if (!helpers) {
        return false;
    }

    for (; *helpers; ++helpers) {
        if (tcg_call_func(op) == *helpers) {
            return true;
        }
    }

    return false;
}

void tcg_calc_regmask(TCGContext *s, uint64_t *rmask, uint64_t *wmask, uint64_t *accesses_mem,
                      const void *const *ignored_helpers) {
    const TCGOp *op;
    const TCGOpDef *def;
    int c, i, reg, nb_oargs, nb_iargs;

    *rmask = *wmask = *accesses_mem = 0;

    // Only the ops after the last insn_start belong to the instruction.
    QTAILQ_FOREACH_REVERSE(op, &s->ops, link) {
        c = op->opc;
        def = &tcg_op_defs[c];

        if (c == INDEX_op_insn_start) {
            break;
        }

        if (c == INDEX_op_call) {
            if (is_call_to(op, ignored_helpers)) {
                continue;
            }

            // A helper can read and write any register and memory.
            *rmask |= -1;
            *wmask |= -1;
            *accesses_mem |= 1;
            return;
        }

        if (c == INDEX_op_qemu_ld || c == INDEX_op_qemu_st || c == INDEX_op_qemu_ld2 || c == INDEX_op_qemu_st2) {
            *accesses_mem = 1;
        }

        nb_oargs = def->nb_oargs;
        nb_iargs = def->nb_iargs;

        for (i = 0; i < nb_iargs; i++) {
            reg = temp_reg_index(s, arg_temp(op->args[nb_oargs + i]));
            if (reg >= 0) {
                *rmask |= 1ULL << reg;
            }
        }

        for (i = 0; i < nb_oargs; i++) {
            reg = temp_reg_index(s, arg_temp(op->args[i]));
            if (reg >= 0) {
                *wmask |= 1ULL << reg;
            }
        }
    }
}
