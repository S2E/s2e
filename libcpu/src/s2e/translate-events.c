/// Copyright (C) 2010  Dependable Systems Laboratory, EPFL
/// Copyright (C) 2016  Cyberhaven
/// Copyrights of all contributions belong to their respective owners.
///
/// This library is free software; you can redistribute it and/or
/// modify it under the terms of the GNU Library General Public
/// License as published by the Free Software Foundation; either
/// version 2 of the License, or (at your option) any later version.
///
/// This library is distributed in the hope that it will be useful,
/// but WITHOUT ANY WARRANTY; without even the implied warranty of
/// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
/// Library General Public License for more details.
///
/// You should have received a copy of the GNU Library General Public
/// License along with this library; if not, see <http://www.gnu.org/licenses/>.

/// @file
/// The translation events that the x86 decoder sends to S2E. See
/// translate-events.h for the contract of each function.

#ifdef CONFIG_SYMBEX

#include <cpu/config.h>
#include <cpu/types.h>

// clang-format off
#include "cpu.h"
#include <tcg/tcg.h>
#include <tcg/tcg-op.h>
#include <tcg/tcg-s2e.h>
#include <cpu/se_helper-gen.h>
// clang-format on

#include "s2e/translate-events.h"

void *g_invokeCallRetInstrumentation __attribute__((weak));

void se_tr_init(SEDisasContext *se, void *context, TranslationBlock *tb) {
    se->context = context;
    se->tb = tb;
    tb->se_tb_type = TB_DEFAULT;
    tb->se_tb_call_eip = 0;
}

void se_tr_tb_start(SEDisasContext *se, target_ulong pc) {
    TranslationBlock *tb = se->tb;
    TCGv_i64 t = tcg_temp_new_i64();

    /* Make sure to refer to the original TB instead of the
       temporary one in case we regenerate LLVM bitcode */
    tcg_gen_movi_i64(t, (uint64_t) tb);
    tcg_gen_st_i64(t, tcg_env, (int) offsetof(ArchCPU, parent_obj.se_current_tb) - (int) offsetof(ArchCPU, env));

    if (unlikely(*g_sqi.events.on_translate_block_start_signals_count)) {
        g_sqi.events.on_translate_block_start(se->context, tb, pc);
    }
}

void se_tr_insn_start(SEDisasContext *se, target_ulong pc) {
    se->saved_tb_type = se->tb->se_tb_type;
    se->saved_call_eip = se->tb->se_tb_call_eip;
    se->saved_last_pc = se->tb->pcOfLastInstr;
    se->saved_ins_pc = se->ins_pc;
    se->saved_done_instr_end = se->done_instr_end;

    se->ins_pc = pc;
    se->done_instr_end = false;
    se->done_block_end = false;
    se->done_reg_access_end = false;

    if (unlikely(*g_sqi.events.on_translate_instruction_start_signals_count)) {
        g_sqi.events.on_translate_instruction_start(se->context, se->tb, pc);
    }

    se->tb->pcOfLastInstr = pc;
}

void se_tr_insn_undo(SEDisasContext *se) {
    se->tb->se_tb_type = se->saved_tb_type;
    se->tb->se_tb_call_eip = se->saved_call_eip;
}

void se_tr_insn_rewind(SEDisasContext *se) {
    se_tr_insn_undo(se);
    se->tb->pcOfLastInstr = se->saved_last_pc;
    se->ins_pc = se->saved_ins_pc;
    se->done_instr_end = se->saved_done_instr_end;
}

/// The helpers that the instrumentation of the S2E events calls. These calls are
/// not part of the instruction, so the register masks ignore them.
static const void *const se_instrumentation_helpers[] = {
    helper_s2e_tcg_execution_handler,
    helper_se_call,
    helper_se_ret,
    NULL,
};

static void se_tr_reg_access_end(SEDisasContext *se) {
    uint64_t rmask, wmask, accesses_mem;

    if (se->done_reg_access_end) {
        return;
    }

    tcg_calc_regmask(tcg_ctx, &rmask, &wmask, &accesses_mem, se_instrumentation_helpers);

    g_sqi.events.on_translate_register_access(se->tb, se->ins_pc, rmask, wmask, (int) accesses_mem);

    se->done_reg_access_end = true;
}

/// @param next_eip the eip of the next instruction, or -1 when the instruction
///        ends the TB
static void se_tr_instr_end(SEDisasContext *se, uint64_t next_eip) {
    if (unlikely(*g_sqi.events.on_translate_instruction_end_signals_count)) {
        g_sqi.events.on_translate_instruction_end(se->context, se->tb, se->ins_pc, next_eip);
    }
}

void se_tr_insn_end(SEDisasContext *se, bool ends_tb, target_ulong next_eip) {
    if (unlikely(*g_sqi.events.on_translate_register_access_signals_count)) {
        se_tr_reg_access_end(se);
    }

    // An instruction that ends the TB got its instruction end event from
    // se_tr_block_end().
    if (!ends_tb) {
        se_tr_instr_end(se, next_eip);
        se->done_instr_end = true;
    }
}

/// Emits a call to helper_se_call() or helper_se_ret() that runs when
/// g_invokeCallRetInstrumentation is not null.
static void se_tr_call_ret(SEDisasContext *se, bool is_call, target_ulong next_pc) {
    if (likely(!*g_sqi.events.on_call_return_signals_count)) {
        return;
    }

    // Ignore 16-bit mode
    if ((se->tb->flags >> VM_SHIFT) & 1) {
        return;
    }

    if (!g_sqi.events.on_call_return_translate(next_pc, is_call)) {
        return;
    }

    TCGLabel *clabel = gen_new_label();
    TCGv_ptr ptr = tcg_constant_ptr(&g_invokeCallRetInstrumentation);
    TCGv_i64 enabled = tcg_temp_new_i64();
    TCGv pc = tcg_temp_new();

    tcg_gen_ld_i64(enabled, ptr, 0);

    tcg_gen_brcondi_i64(TCG_COND_EQ, enabled, 0, clabel);

    tcg_gen_movi_tl(pc, se->ins_pc);

    if (is_call) {
        gen_helper_se_call(pc);
    } else {
        gen_helper_se_ret(pc, tcg_constant_i32(se->ret_imm));
    }

    gen_set_label(clabel);
}

void se_tr_block_end(SEDisasContext *se, int static_target, target_ulong target_eip, target_ulong next_pc) {
    // In a TB that ends with DISAS_TOO_MANY, se_tr_insn_end() already sent the
    // event of the last instruction.
    if (!se->done_instr_end) {
        se_tr_instr_end(se, -1);
    }

    if (unlikely(*g_sqi.events.on_translate_block_end_signals_count)) {
        g_sqi.events.on_translate_block_end(se->tb, se->ins_pc, static_target, target_eip);
    }

    if (unlikely(*g_sqi.events.on_call_return_signals_count)) {
        if (se->tb->se_tb_type == TB_CALL || se->tb->se_tb_type == TB_CALL_IND) {
            se_tr_call_ret(se, true, next_pc);
        } else if (se->tb->se_tb_type == TB_RET) {
            se_tr_call_ret(se, false, next_pc);
        }
    }

    se->done_block_end = true;
}

void se_tr_block_end_default(SEDisasContext *se, target_ulong next_pc) {
    if (!se->done_block_end) {
        se_tr_block_end(se, 0, 0, next_pc);
    }
}

void se_tr_set_tb_type(SEDisasContext *se, enum ETranslationBlockType type) {
    se->tb->se_tb_type = type;
}

void se_tr_set_call_target(SEDisasContext *se, uint64_t eip) {
    se->tb->se_tb_call_eip = eip;
}

void se_tr_jump_start(SEDisasContext *se, target_ulong pc, enum JumpType type) {
    se_tr_set_tb_type(se, TB_RET);

    if (unlikely(*g_sqi.events.on_translate_jump_start_signals_count)) {
        g_sqi.events.on_translate_jump_start(se->context, se->tb, pc, type);
    }
}

void se_tr_set_ret_imm(SEDisasContext *se, int value) {
    se->ret_imm = value;
}

void se_tr_indirect_cti_start(SEDisasContext *se, int rm, int op, int offset) {
    g_sqi.events.on_translate_indirect_cti_start(se->context, se->tb, se->ins_pc, rm, op, offset);
}

void se_tr_lea_rip_relative(SEDisasContext *se, uint64_t addr) {
    if (unlikely(*g_sqi.events.on_translate_lea_rip_relative_signals_count)) {
        g_sqi.events.on_translate_lea_rip_relative(se->context, se->tb, se->tb->pcOfLastInstr, addr);
    }
}

void se_tr_special_instruction_end(SEDisasContext *se, target_ulong pc, enum special_instruction_t type,
                                   const struct special_instruction_data_t *data) {
    if (unlikely(*g_sqi.events.on_translate_special_instruction_end_signals_count)) {
        g_sqi.events.on_translate_special_instruction_end(se->context, se->tb, pc, type, data, 0);
    }
}

void se_tr_soft_interrupt(SEDisasContext *se, target_ulong pc, unsigned vector) {
    if (unlikely(*g_sqi.events.on_translate_soft_interrupt_signals_count)) {
        g_sqi.events.on_translate_soft_interrupt_start(se->context, se->tb, pc, vector);
    }
}

void se_tr_exception(SEDisasContext *se, bool invalid_opcode, target_ulong next_pc) {
    if (invalid_opcode) {
        se->invalid_opcode = true;
    }
    se_tr_block_end(se, 0, 0, next_pc);
}

void se_tr_interrupt(SEDisasContext *se, target_ulong next_pc) {
    se_tr_set_tb_type(se, TB_INTERRUPT);
    se_tr_block_end(se, 0, 0, next_pc);
}

bool se_tr_custom_instruction_allowed(void) {
    return *g_sqi.mode.allow_custom_instructions;
}

void se_tr_custom_instruction(SEDisasContext *se, target_ulong pc, uint64_t arg) {
    instr_gen_pc_update(se->context, pc, se->tb->cs_base);
    g_sqi.events.tcg_emit_custom_instruction(arg);
}

void se_tr_tb_complete(SEDisasContext *se) {
    if (se->invalid_opcode) {
        se->tb->se_tb_type = TB_EXCP;
    }

    if (unlikely(*g_sqi.events.on_translate_block_complete_signals_count)) {
        g_sqi.events.on_translate_block_complete(se->tb, se->ins_pc);
    }
}

#endif
