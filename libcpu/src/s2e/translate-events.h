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
/// The translation events that the x86 decoder sends to S2E.
///
/// The decoder calls these functions while it translates a TB. They set the
/// S2E type of the TB (TranslationBlock::se_tb_type), call the handlers of
/// libs2ecore (g_sqi.events), and emit the TCG ops that S2E needs at block
/// boundaries. The handlers may emit instrumentation: it goes into the op
/// stream at the point where the decoder calls the function. Each function
/// states where the decoder must call it relative to the ops of the guest
/// instruction.
///
/// An event may fire more than once for the same instruction or TB, for
/// example when a TB is translated again. Plugins must not rely on the order
/// of the events beyond what each function states.
///
/// Program counters named "pc" include the CS base. Those named "eip" do not.
///
/// The decoder provides instr_gen_pc_update() and instr_gen_flags_update(),
/// which the handlers call through the context pointer of SEDisasContext.

#ifndef S2E_LIBCPU_TRANSLATE_EVENTS_H
#define S2E_LIBCPU_TRANSLATE_EVENTS_H

#include <stdbool.h>
#include <stdint.h>

#include "cpu.h"

#include <cpu/se_libcpu.h>
#include <tcg/tb-s2e.h>

/// The S2E part of the decoder's context. The decoder zero-initializes it,
/// then calls se_tr_init().
typedef struct SEDisasContext {
    /// The decoder's context, which libs2ecore passes back to
    /// instr_gen_pc_update() and instr_gen_flags_update().
    void *context;

    TranslationBlock *tb;

    /// The pc of the instruction being translated.
    target_ulong ins_pc;

    /// The immediate operand of the last "ret imm16", which helper_se_ret()
    /// receives.
    int ret_imm;

    /// Set when se_tr_insn_end() sent the instruction end event of the current
    /// instruction. se_tr_block_end() then does not send it again.
    bool done_instr_end;

    /// Set when se_tr_block_end() ran for the current instruction.
    bool done_block_end;

    /// Set when the register access event was sent for the current instruction.
    bool done_reg_access_end;

    /// Set when the TB raises #UD. se_tr_tb_complete() then sets TB_EXCP.
    bool invalid_opcode;

    /// The state before the current instruction, which se_tr_insn_start() saves.
    /// se_tr_insn_undo() and se_tr_insn_rewind() restore it.
    enum ETranslationBlockType saved_tb_type;
    uint64_t saved_call_eip;
    uint64_t saved_last_pc;
    target_ulong saved_ins_pc;
    bool saved_done_instr_end;
} SEDisasContext;

/// Generates the write of pc - cs_base to eip, then calls
/// instr_gen_flags_update(). The decoder defines it. libs2ecore calls it as
/// s2e_gen_pc_update().
void instr_gen_pc_update(void *context, target_ulong pc, target_ulong cs_base);

/// Generates the write of the decoder's pending condition code operation
/// (cc_op) to the CPU state, so that the instrumentation sees the flags of
/// the guest. The decoder defines it. libs2ecore calls it as
/// s2e_gen_flags_update().
void instr_gen_flags_update(void *context);

/// Prepares a new TB. Sets the TB type to TB_DEFAULT and its call target to 0.
/// Emits no ops.
void se_tr_init(SEDisasContext *se, void *context, TranslationBlock *tb);

/// Emits the store of the TB pointer to CPUState::se_current_tb, then sends the
/// block start event. The decoder calls it before the first instruction.
void se_tr_tb_start(SEDisasContext *se, target_ulong pc);

/// Saves the state of the previous instruction, then sends the instruction
/// start event. The decoder calls it before it emits the insn_start
/// op of the instruction, so that the instrumentation comes before the op.
void se_tr_insn_start(SEDisasContext *se, target_ulong pc);

/// Restores the TB type and call target, which the decoder may change while it
/// reads the instruction. The decoder calls it when it removes the ops of the
/// current instruction and emits other ops for the same instruction.
void se_tr_insn_undo(SEDisasContext *se);

/// Makes the previous instruction the last one of the TB again. The decoder calls
/// it when it removes the ops of the current instruction to end the TB before
/// it. The instruction start event of the abandoned instruction has already
/// been sent.
void se_tr_insn_rewind(SEDisasContext *se);

/// Sends the register access event, then, if the instruction does not end
/// the TB, the instruction end event with the eip of the next instruction. The
/// decoder calls it after the ops of the instruction. An instruction that ends
/// the TB gets its instruction end event from se_tr_block_end().
void se_tr_insn_end(SEDisasContext *se, bool ends_tb, target_ulong next_eip);

/// Sends the instruction end event, unless se_tr_insn_end() sent it, then the
/// block end event. Emits the call and return instrumentation for TBs of type
/// TB_CALL, TB_CALL_IND and TB_RET. The decoder calls it on each path that
/// leaves the TB, after the write of the new eip and before the exit op.
///
/// @param static_target 1 when the target is known at translation time
/// @param target_eip the eip of the target, when static_target is 1
/// @param next_pc the pc that follows the last byte of the instruction
void se_tr_block_end(SEDisasContext *se, int static_target, target_ulong target_eip, target_ulong next_pc);

/// Calls se_tr_block_end() with an unknown target, unless it already ran for the
/// current instruction.
void se_tr_block_end_default(SEDisasContext *se, target_ulong next_pc);

/// Sets the type of the TB. The decoder calls it for the instruction that
/// ends the TB, before any event of that instruction.
void se_tr_set_tb_type(SEDisasContext *se, enum ETranslationBlockType type);

/// Sets the eip of the target of a direct call.
void se_tr_set_call_target(SEDisasContext *se, uint64_t eip);

/// Sets the type of the TB to TB_RET, then sends the jump start event of a
/// return (JT_RET or JT_LRET). The decoder calls it before the ops of the
/// instruction.
void se_tr_jump_start(SEDisasContext *se, target_ulong pc, enum JumpType type);

/// Records the immediate operand of "ret imm16" for the return
/// instrumentation. Emits no ops.
void se_tr_set_ret_imm(SEDisasContext *se, int value);

/// Sends the indirect call or jump event. The decoder calls it after the
/// ops that compute the memory operand's address and before the load.
///
/// @param rm, op the fields of the ModRM byte
/// @param offset the displacement of the memory operand
void se_tr_indirect_cti_start(SEDisasContext *se, int rm, int op, int offset);

/// Sends the event of a RIP-relative memory operand, with the address it
/// computes. Called while the decoder decodes the operand.
void se_tr_lea_rip_relative(SEDisasContext *se, uint64_t addr);

/// Sends the special instruction end event. The decoder calls it after the
/// ops of the instruction and before the end of the TB, if the instruction
/// ends it.
void se_tr_special_instruction_end(SEDisasContext *se, target_ulong pc, enum special_instruction_t type,
                                   const struct special_instruction_data_t *data);

/// Sends the software interrupt event (int3, int N). The decoder calls it
/// before the ops of the instruction.
void se_tr_soft_interrupt(SEDisasContext *se, target_ulong pc, unsigned vector);

/// Ends the TB at an exception: records a #UD for se_tr_tb_complete(), then
/// calls se_tr_block_end() with an unknown target. The decoder calls it after
/// the write of eip and before the op that raises the exception.
void se_tr_exception(SEDisasContext *se, bool invalid_opcode, target_ulong next_pc);

/// Sets TB_INTERRUPT and calls se_tr_block_end() with an unknown target. The
/// decoder calls it after the write of eip and before the op that raises the
/// interrupt.
void se_tr_interrupt(SEDisasContext *se, target_ulong next_pc);

/// Returns true when S2E accepts its custom instruction (0f 3f). Otherwise
/// the decoder raises #UD.
bool se_tr_custom_instruction_allowed(void);

/// Emits the custom instruction with its 8-byte operand: the write of pc to
/// eip and the call to the custom instruction handler.
void se_tr_custom_instruction(SEDisasContext *se, target_ulong pc, uint64_t arg);

/// Sets TB_EXCP when the TB raises #UD, then sends the block complete event.
/// The decoder calls it after the TB is fully translated.
void se_tr_tb_complete(SEDisasContext *se);

#endif
