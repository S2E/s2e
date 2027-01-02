/*
 * Tiny Code Generator for QEMU - LLVM Backend
 *
 * Copyright (c) 2017, Cyberhaven
 * Copyright (c) 2010, Dependable Systems Laboratory, EPFL
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

// Enforce include order
// clang-format off
#include <tcg/tcg.h>
#include <tcg/tcg-internal.h>
#include <tcg/insn-start-words.h>
extern "C" {
#include <tcg/exec/translation-block.h>
}
// clang-format on

#include <tcg/tcg-llvm.h>
#include <tcg/utils/log.h>

#include <llvm/Bitcode/BitcodeReader.h>
#include <llvm/ExecutionEngine/ExecutionEngine.h>
#include <llvm/ExecutionEngine/MCJIT.h>
#include <llvm/IR/DataLayout.h>
#include <llvm/IR/DerivedTypes.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/Intrinsics.h>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/LegacyPassManager.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Verifier.h>
#include <llvm/Support/TargetSelect.h>
#include <llvm/Support/Threading.h>
#include <llvm/Transforms/InstCombine/InstCombine.h>
#include <llvm/Transforms/Scalar.h>
#include <llvm/Transforms/Scalar/ADCE.h>
#include <llvm/Transforms/Scalar/EarlyCSE.h>
#include <llvm/Transforms/Scalar/GVN.h>
#include <llvm/Transforms/Scalar/InstSimplifyPass.h>
#include <llvm/Transforms/Scalar/SROA.h>
#include <llvm/Transforms/Scalar/SimplifyCFG.h>
#include <llvm/Transforms/Utils.h>
#include <llvm/Transforms/Utils/BasicBlockUtils.h>
#include <llvm/Transforms/Utils/Local.h>

#include <llvm/Support/DynamicLibrary.h>
#include <llvm/Support/FileSystem.h>
#include <llvm/Support/raw_ostream.h>

#include <llvm-c/Core.h>
#include <llvm/ADT/DenseMap.h>

#include <iostream>
#include <sstream>
#include <sys/types.h>
#include <unistd.h>
#include <unordered_map>

#if TARGET_LONG_BITS == 32
typedef uint32_t target_ulong;
#else
typedef uint64_t target_ulong;
#endif

extern "C" {
// TODO: get rid of this global var
void *tcg_llvm_translator = 0;
}

using namespace llvm;

uint64_t TCGLLVMTranslator::m_eip_byte_offset = 0;

/*
 * Removes the memory effects that the compiler inferred for the functions of
 * the helper library, such as memory(none) on helper_lzcnt(). Without them,
 * the optimizer of the translation blocks treats every helper call as a
 * possible read and write of the CPU state. KLEE can fork inside a helper that
 * branches on a symbolic argument, and the plugins then read the CPU state,
 * so the stores before the call must not be removed or moved past it.
 */
static void dropHelperMemoryEffects(Module &module) {
    for (Function &f : module) {
        if (!f.isDeclaration()) {
            f.removeFnAttr(Attribute::Memory);
        }
    }
}

TCGLLVMTranslator::TCGLLVMTranslator(const std::string &bitcodeLibraryPath, std::unique_ptr<Module> module)
    : m_bitcodeLibraryPath(bitcodeLibraryPath), m_module(std::move(module)), m_builder(m_module->getContext()),
      m_tbCount(0), m_tcgContext(NULL), m_tbFunction(NULL), m_tbType(NULL) {
    std::memset(m_values, 0, sizeof(m_values));
    std::memset(m_memValuesPtr, 0, sizeof(m_memValuesPtr));
    std::memset(m_globalsIdx, 0, sizeof(m_globalsIdx));

    m_cpuState = NULL;
    m_eip = NULL;
    m_ccop = NULL;

    m_passBuilder.registerModuleAnalyses(m_mam);
    m_passBuilder.registerCGSCCAnalyses(m_cgam);
    m_passBuilder.registerFunctionAnalyses(m_fam);
    m_passBuilder.registerLoopAnalyses(m_lam);
    m_passBuilder.crossRegisterProxies(m_lam, m_fam, m_cgam, m_mam);

    /*
     * KLEE interprets every instruction of a translation block, so each one
     * removed saves time on every execution of the block. SROA turns the TCG
     * local temps from allocas into registers, which also saves the memory
     * object that KLEE allocates for each alloca. EarlyCSE removes repeated
     * loads of the CPU state. Only a helper call can set se_tb_abort, so the
     * check of a guest instruction becomes a constant when no call ran since
     * the previous check. SimplifyCFG then removes the branches whose
     * condition became constant, and merges the blocks.
     *
     * The pipeline must keep the shape of the code that KLEE and S2E depend on:
     * - SimplifyCFG does not speculate blocks and does not simplify
     *   conditional branches. Both turn branches into selects or merge the
     *   conditions of several branches into one. KLEE forks the state on a
     *   branch with a symbolic condition, while a select merges both paths
     *   into one symbolic value, which can be the guest PC. The branch
     *   simplifications also merge conditional stores into a store of a
     *   select, and turn chains of comparisons into a switch preceded by a
     *   freeze instruction, which the KLEE executor does not implement.
     *   SimplifyCFG still folds the branches whose condition is a constant.
     *   EarlyCSE already replaces a condition with a constant in a block whose
     *   only predecessor branches on the same condition, which covers the
     *   repeated se_tb_abort checks.
     * - InstSimplify replaces InstCombine. InstCombine can create intrinsics,
     *   such as llvm.ctpop or llvm.usub.sat, that the KLEE executor does not
     *   implement. KLEE lowers them when it loads the bitcode library. The
     *   translation blocks only go through the KFunction constructor, which
     *   lowers bswap and nothing else.
     * - There is no dead store elimination pass. KLEE reads the CPU state where
     *   LLVM sees no read: when KLEE forks the state, on a branch of the block
     *   or inside a helper that the block calls, plugins read the guest PC and
     *   registers. Such a pass could remove a store before the branch if all
     *   paths after it overwrite the same location. EarlyCSE only removes a
     *   store that a later store in the same block overwrites with nothing in
     *   between that may read memory. A branch ends its block, and every helper
     *   call may read memory because dropHelperMemoryEffects() removes the
     *   memory effects of the helpers.
     * SimplifyCFG also merges all returns into one block, which
     * splitCommonReturn() undoes.
     */
    m_fpm.addPass(llvm::SROAPass(llvm::SROAOptions::PreserveCFG));
    m_fpm.addPass(llvm::EarlyCSEPass(/* UseMemorySSA */ true));
    m_fpm.addPass(llvm::InstSimplifyPass());
    m_fpm.addPass(
        llvm::SimplifyCFGPass(llvm::SimplifyCFGOptions().speculateBlocks(false).setSimplifyCondBranch(false)));
    m_fpm.addPass(llvm::ADCEPass());

    dropHelperMemoryEffects(*m_module);
    initializeNativeCpuState();
    initializeHelpers();
}

TCGLLVMTranslator *TCGLLVMTranslator::create(const std::string &bitcodeLibraryPath) {
    if (!llvm_is_multithreaded()) {
        fprintf(stderr, "Could not initialize LLVM threading\n");
        exit(-1);
    }

    auto ctx = unwrap(LLVMGetGlobalContext());

    // Read the helper bitcode file
    auto ErrorOrMemBuff = MemoryBuffer::getFile(bitcodeLibraryPath);
    if (std::error_code EC = ErrorOrMemBuff.getError()) {
        llvm::errs() << "Reading " << bitcodeLibraryPath << " failed: " << EC.message() << "\n";
        return nullptr;
    }

    auto ErrorOrMod = parseBitcodeFile(ErrorOrMemBuff.get()->getMemBufferRef(), *ctx);
    if (!ErrorOrMod) {
        llvm::errs() << "Parsing " << bitcodeLibraryPath << " failed: " << llvm::toString(ErrorOrMod.takeError())
                     << "\n";
        return nullptr;
    }

    auto ret = new TCGLLVMTranslator(bitcodeLibraryPath, std::move(ErrorOrMod.get()));

    tcg_llvm_translator = ret;
    return ret;
}

TCGLLVMTranslator::~TCGLLVMTranslator() {
}

llvm::FunctionType *TCGLLVMTranslator::tbType() {
    if (m_tbType) {
        return m_tbType;
    }
    llvm::SmallVector<Type *, 1> args;
    args.push_back(llvm::PointerType::getUnqual(getContext()));
    m_tbType = llvm::FunctionType::get(wordType(), args, false);
    return m_tbType;
}

void TCGLLVMTranslator::adjustTypeSize(unsigned target, llvm::Value **v1) {
    Value *va = *v1;
    if (target == 32) {
        if (va->getType() == intType(64)) {
            *v1 = m_builder.CreateTrunc(va, intType(target));
        } else if (va->getType() != intType(32)) {
            assert(false);
        }
    }
}

llvm::Value *TCGLLVMTranslator::handleSymbolicPcAssignment(llvm::Value *orig) {
#if defined(CONFIG_SYMBEX)
    if (isa<ConstantInt>(orig)) {
        return orig;
    }
    std::vector<Value *> argValues;
    Type *t = intType(TARGET_LONG_BITS);
    argValues.push_back(orig);
    argValues.push_back(ConstantInt::get(t, 0));
    argValues.push_back(ConstantInt::get(t, (target_ulong) -1));
    argValues.push_back(ConstantInt::get(t, 1));
    Value *valueToStore = m_builder.CreateCall(m_helperForkAndConcretize, ArrayRef<Value *>(argValues));

    valueToStore = m_builder.CreateTrunc(valueToStore, intType(TARGET_LONG_BITS));
    return valueToStore;
#else
    return orig;
#endif
}

uint64_t TCGLLVMTranslator::toInteger(llvm::Value *v) const {
    if (ConstantInt *cste = dyn_cast<ConstantInt>(v)) {
        return *cste->getValue().getRawData();
    }

    llvm::errs() << *v << '\n';
    assert(false && "Not a constant");
    abort();
}

#ifdef CONFIG_SYMBEX

void TCGLLVMTranslator::initializeNativeCpuState() {
}

void TCGLLVMTranslator::initializeHelpers() {
    m_helperForkAndConcretize = nullptr;
    m_helperForkAndConcretize = m_module->getFunction("tcg_llvm_fork_and_concretize");
    if (!m_helperForkAndConcretize) {
        abort();
    }

    m_qemu_ld_helpers[0] = m_module->getFunction("helper_ldub_mmu");
    m_qemu_ld_helpers[1] = m_module->getFunction("helper_lduw_mmu");
    m_qemu_ld_helpers[2] = m_module->getFunction("helper_ldul_mmu");
    m_qemu_ld_helpers[3] = m_module->getFunction("helper_ldq_mmu");
    m_qemu_ld_helpers[4] = m_module->getFunction("helper_ldq_mmu");

    m_qemu_st_helpers[0] = m_module->getFunction("helper_stb_mmu");
    m_qemu_st_helpers[1] = m_module->getFunction("helper_stw_mmu");
    m_qemu_st_helpers[2] = m_module->getFunction("helper_stl_mmu");
    m_qemu_st_helpers[3] = m_module->getFunction("helper_stq_mmu");
    m_qemu_st_helpers[4] = m_module->getFunction("helper_stq_mmu");

    m_qemu_ld16_helper = m_module->getFunction("helper_ld16_mmu");
    m_qemu_st16_helper = m_module->getFunction("helper_st16_mmu");
    if (!m_qemu_ld16_helper || !m_qemu_st16_helper) {
        abort();
    }

    for (int i = 0; i < 5; ++i) {
        if (!m_qemu_ld_helpers[i]) {
            abort();
        }

        if (!m_qemu_st_helpers[i]) {
            abort();
        }
    }
}
#endif

Value *TCGLLVMTranslator::attachCurrentPc(Value *v) {
    return v;
}

Value *TCGLLVMTranslator::getPtrForValue(int idx) {
    TCGContext *s = m_tcgContext;
    TCGTemp &temp = s->temps[idx];

    assert(idx < s->nb_globals || (s->temps[idx].kind == TEMP_TB));

    if (m_memValuesPtr[idx] == NULL) {
        assert(idx < s->nb_globals);

        if (temp.kind == TEMP_FIXED) {
            assert(idx == 0); // Assume we access CPUState
            Value *v = &*m_tbFunction->arg_begin();

            m_memValuesPtr[idx] = v;
        } else {
            m_memValuesPtr[idx] = generateCpuStatePtr(temp.mem_offset, tcgType(temp.type)->getScalarSizeInBits() / 8);
        }
    }

    return m_memValuesPtr[idx];
}

void TCGLLVMTranslator::delValue(int idx) {
    assert(idx >= 0 && idx < TCG_MAX_TEMPS);
    m_values[idx] = NULL;
}

void TCGLLVMTranslator::delPtrForValue(int idx) {
    assert(idx >= 0 && idx < TCG_MAX_TEMPS);
    m_memValuesPtr[idx] = NULL;
}

unsigned TCGLLVMTranslator::getValueBits(int idx) {
    assert(idx >= 0 && idx < TCG_MAX_TEMPS);

    switch (m_tcgContext->temps[idx].type) {
        case TCG_TYPE_I32:
            return 32;
        case TCG_TYPE_I64:
            return 64;
        default:
            assert(false && "Unknown size");
    }
    return 0;
}

Value *TCGLLVMTranslator::getValue(TCGArg arg) {
    int idx = temp_idx(arg_temp(arg));
    assert(idx >= 0 && idx < TCG_MAX_TEMPS);

    const TCGTemp &temp = m_tcgContext->temps[idx];

    if (m_values[idx] == NULL) {
        switch (temp.kind) {
            case TEMP_GLOBAL: {
                assert(idx < m_tcgContext->nb_globals);
                auto ptr = getPtrForValue(idx);
                m_values[idx] = m_builder.CreateLoad(tcgType(temp.type), ptr, StringRef(temp.name) + "_v");
            } break;

            case TEMP_FIXED: {
                assert(idx == 0);
                Value *v = &*m_tbFunction->arg_begin();
                m_values[idx] = m_builder.CreatePtrToInt(v, tcgType(temp.type), StringRef(temp.name) + "_v");
            } break;

            case TEMP_TB: {
                auto ptr = getPtrForValue(idx);
                m_values[idx] = m_builder.CreateLoad(tcgType(temp.type), ptr);
                std::ostringstream name;
                name << "loc" << (idx - m_tcgContext->nb_globals) << "_v";
                m_values[idx]->setName(name.str());
            } break;

            case TEMP_CONST: {
                if (temp.val_type == TEMP_VAL_CONST) {
                    assert(temp.type == temp.base_type);
                    m_values[idx] = ConstantInt::get(tcgType(temp.type), temp.val);
                } else {
                    abort();
                }
            } break;

            default: {
                // Temp value was not previousely assigned
                abort();
            } break;
        }
    }

    return m_values[idx];
}

void TCGLLVMTranslator::setValue(TCGArg arg, Value *v) {
    int idx = temp_idx(arg_temp(arg));
    assert(idx >= 0 && idx < TCG_MAX_TEMPS);

    const TCGTemp *tmp = &m_tcgContext->temps[idx];

    // A write to the eip global sets the PC, as a store at env_offset_eip
    // does in generateQemuCpuStore().
    if (tmp->kind == TEMP_GLOBAL && tmp->mem_offset == m_tcgContext->env_offset_eip &&
        getValueBits(idx) == TARGET_LONG_BITS) {
        v = handleSymbolicPcAssignment(v);
    }

    delValue(idx);
    m_values[idx] = v;

    if (!v->hasName() && !isa<Constant>(v)) {
        if (tmp->kind == TEMP_GLOBAL) {
            v->setName(StringRef(tmp->name) + "_v");
        } else if (tmp->kind == TEMP_TB) {
            std::ostringstream name;
            name << "loc" << (idx - m_tcgContext->nb_globals) << "_v";
            v->setName(name.str());
        } else {
            std::ostringstream name;
            name << "tmp" << (idx - m_tcgContext->nb_globals) << "_v";
            v->setName(name.str());
        }
    }

    if (tmp->kind == TEMP_GLOBAL) {
        assert(idx < m_tcgContext->nb_globals);
        // We need to save a global copy of a value
        m_builder.CreateStore(v, getPtrForValue(idx));

        if (tmp->kind == TEMP_FIXED) {
            /* Invalidate all dependent global vals and pointers */
            assert(false);
            for (int i = 0; i < m_tcgContext->nb_globals; ++i) {
                if (i != idx && !(tmp->kind == TEMP_FIXED) && m_globalsIdx[i] == idx) {
                    delValue(i);
                    delPtrForValue(i);
                }
            }
        }
    } else if (tmp->kind == TEMP_TB) {
        // We need to save an in-memory copy of a value
        auto ptr = getPtrForValue(idx);
        m_builder.CreateStore(v, ptr);
    } else {
        // We don't need to save the temp value anywhere, it will be
        // dead at the end of the basic block. We just keep it in m_values
        // in case some other instruction references it.
    }
}

void TCGLLVMTranslator::initGlobalsAndLocalTemps() {
    TCGContext *s = m_tcgContext;

    int reg_to_idx[TCG_TARGET_NB_REGS];

    for (int i = 0; i < TCG_TARGET_NB_REGS; ++i) {
        reg_to_idx[i] = -1;
    }

    int argNumber = 0;
    for (int i = 0; i < s->nb_globals; ++i) {
        if (s->temps[i].kind == TEMP_FIXED) {
            // This global is in fixed host register. We are
            // mapping such registers to function arguments
            m_globalsIdx[i] = argNumber++;
            reg_to_idx[s->temps[i].reg] = i;

        } else {
            // This global is in memory at (mem_reg + mem_offset).
            // Base value is not known yet, so just store mem_reg
            m_globalsIdx[i] = s->temps[i].mem_base->reg;
        }
    }

    // Map mem_reg to index for memory-based globals
    for (int i = 0; i < s->nb_globals; ++i) {
        if (!(s->temps[i].kind == TEMP_FIXED)) {
            assert(reg_to_idx[m_globalsIdx[i]] >= 0);
            m_globalsIdx[i] = reg_to_idx[m_globalsIdx[i]];
        }
    }

    // Allocate local temps
    for (int i = s->nb_globals; i < TCG_MAX_TEMPS; ++i) {
        if (s->temps[i].kind == TEMP_TB) {
            std::ostringstream pName;
            pName << "loc_" << (i - s->nb_globals) << "ptr";
            m_memValuesPtr[i] = m_builder.CreateAlloca(tcgType(s->temps[i].type), 0, pName.str());
        }
    }
}

void TCGLLVMTranslator::loadNativeCpuState(Function *f) {
    m_cpuState = &*(f->arg_begin());

    auto ci = ConstantInt::get(wordType(), 0);
    auto add = BinaryOperator::Create(Instruction::Add, ci, ci, "");
    m_noop = m_builder.Insert(add);

    m_eip = generateCpuStatePtr(m_tcgContext->env_offset_eip, m_tcgContext->env_sizeof_eip);
    m_ccop = generateCpuStatePtr(m_tcgContext->env_offset_ccop, m_tcgContext->env_sizeof_ccop);

    if (m_eip_byte_offset == 0) {
        m_eip_byte_offset = m_tcgContext->env_offset_eip;
    }
}

BasicBlock *TCGLLVMTranslator::getLabel(TCGArg i) {
    TCGLabel *label = arg_label(i);

    auto it = m_labels.find(label);
    if (it != m_labels.end()) {
        return it->second;
    }

    std::ostringstream bbName;
    bbName << "label_" << label->id;
    auto bb = BasicBlock::Create(getContext(), bbName.str());
    m_labels[label] = bb;
    return bb;
}

void TCGLLVMTranslator::startNewBasicBlock(BasicBlock *bb) {
    if (!bb) {
        bb = BasicBlock::Create(getContext());
    } else {
        assert(bb->getParent() == 0);
    }

    if (!m_builder.GetInsertBlock()->getTerminator()) {
        m_builder.CreateBr(bb);
    }

    bb->insertInto(m_tbFunction);
    m_builder.SetInsertPoint(bb);

    // No carry is live across basic blocks (see the carry ops).
    m_carry = nullptr;

    /* Invalidate all temps */
    for (int i = 0; i < TCG_MAX_TEMPS; ++i) {
        const TCGTemp &temp = m_tcgContext->temps[i];
        if (temp.kind != TEMP_EBB) {
            delValue(i);
        }
    }

    /* Invalidate all pointers to globals */
    for (int i = 0; i < m_tcgContext->nb_globals; ++i) {
        delPtrForValue(i);
    }
}

Value *TCGLLVMTranslator::generateCpuStatePtr(uint64_t registerOffset, unsigned sizeInBytes) {
    auto regsz = std::make_pair(registerOffset, sizeInBytes);

    auto it = m_registers.find(regsz);
    if (it != m_registers.end()) {
        return it->second;
    }

    auto i8Ty = Type::getInt8Ty(getContext());
    auto offsetVal = ConstantInt::get(wordType(), registerOffset);
    Instruction *ret = GetElementPtrInst::Create(i8Ty, m_cpuState, {offsetVal});
    ret->insertBefore(m_noop);
    m_registers[regsz] = ret;

    return ret;
}

/// Splits the address of a host memory access into the CPU state and an offset.
///
/// The base of the access is usually the CPU state itself. The frontend can also
/// add a constant offset to it first, for example to get the address of a vector
/// register.
///
/// @param base the base address argument of the TCG load or store
/// @param offset the constant offset argument. On success, it is updated to be
/// relative to the CPU state.
/// @return true if the address is at a constant offset from the CPU state
bool TCGLLVMTranslator::getCpuStateOffset(TCGArg base, tcg_target_long &offset) {
    if (arg_temp(base)->kind == TEMP_FIXED) {
        return true;
    }

    auto value = getValue(base);
    auto constant = tcg_target_long(0);
    while (auto add = dyn_cast<BinaryOperator>(value)) {
        auto operand = dyn_cast<ConstantInt>(add->getOperand(1));
        if (add->getOpcode() != Instruction::Add || !operand) {
            return false;
        }
        constant += operand->getSExtValue();
        value = add->getOperand(0);
    }

    auto cast = dyn_cast<PtrToIntInst>(value);
    if (!cast || cast->getPointerOperand() != m_cpuState) {
        return false;
    }

    offset += constant;
    return true;
}

/// @return the pointer for a host memory access whose base is only known at run
/// time
Value *TCGLLVMTranslator::generateHostPtr(TCGArg base, tcg_target_long offset, unsigned bits) {
    auto addr = m_builder.CreateAdd(getValue(base), ConstantInt::get(wordType(), offset));
    return m_builder.CreateIntToPtr(addr, intPtrType(bits));
}

void TCGLLVMTranslator::generateQemuCpuLoad(const TCGArg *args, unsigned memBits, unsigned regBits, bool signExtend) {
    assert(getValue(args[1])->getType() == wordType());
    assert(memBits <= regBits);
    tcg_target_long offset = args[2];
    Value *ptr;

    if (getCpuStateOffset(args[1], offset)) {
        ptr = generateCpuStatePtr(offset, memBits / 8);
    } else {
        ptr = generateHostPtr(args[1], offset, memBits);
    }

    Value *v = m_builder.CreateLoad(intType(memBits), ptr);
    v = m_builder.CreateTrunc(v, intType(memBits));

    if (signExtend) {
        setValue(args[0], m_builder.CreateSExt(v, intType(regBits)));
    } else {
        setValue(args[0], m_builder.CreateZExt(v, intType(regBits)));
    }
}

void TCGLLVMTranslator::generateQemuCpuStore(const TCGArg *args, unsigned memBits, Value *valueToStore) {
    tcg_target_long offset = args[2];

    if (!getCpuStateOffset(args[1], offset)) {
        auto ptr = generateHostPtr(args[1], offset, memBits);
        m_builder.CreateStore(m_builder.CreateTrunc(valueToStore, intType(memBits)), ptr);
        return;
    }

    if (memBits == TARGET_LONG_BITS && offset == m_tcgContext->env_offset_eip) {
        valueToStore = handleSymbolicPcAssignment(valueToStore);
    }

    Value *gep = generateCpuStatePtr(offset, memBits / 8);
    m_builder.CreateStore(m_builder.CreateTrunc(valueToStore, intType(memBits)), gep);
}

/// @return the i1 value of the TCG condition (a cond b)
Value *TCGLLVMTranslator::generateCondition(TCGCond cond, Value *a, Value *b) {
    assert(a->getType() == b->getType());

    switch (cond) {
        case TCG_COND_NEVER:
            return m_builder.getFalse();
        case TCG_COND_ALWAYS:
            return m_builder.getTrue();
        case TCG_COND_EQ:
            return m_builder.CreateICmpEQ(a, b);
        case TCG_COND_NE:
            return m_builder.CreateICmpNE(a, b);
        case TCG_COND_LT:
            return m_builder.CreateICmpSLT(a, b);
        case TCG_COND_GE:
            return m_builder.CreateICmpSGE(a, b);
        case TCG_COND_LE:
            return m_builder.CreateICmpSLE(a, b);
        case TCG_COND_GT:
            return m_builder.CreateICmpSGT(a, b);
        case TCG_COND_LTU:
            return m_builder.CreateICmpULT(a, b);
        case TCG_COND_GEU:
            return m_builder.CreateICmpUGE(a, b);
        case TCG_COND_LEU:
            return m_builder.CreateICmpULE(a, b);
        case TCG_COND_GTU:
            return m_builder.CreateICmpUGT(a, b);
        case TCG_COND_TSTEQ:
            return m_builder.CreateICmpEQ(m_builder.CreateAnd(a, b), Constant::getNullValue(a->getType()));
        case TCG_COND_TSTNE:
            return m_builder.CreateICmpNE(m_builder.CreateAnd(a, b), Constant::getNullValue(a->getType()));
        default:
            tcg_abort();
    }
}

/// Counts the bits that are set in @p x with additions and masks. KLEE lowers
/// llvm.ctpop in the bitcode library, but not in the functions of translation
/// blocks (see the KFunction constructor).
Value *TCGLLVMTranslator::generateCtpop(Value *x) {
    unsigned bits = x->getType()->getIntegerBitWidth();
    auto mask = [&](uint64_t m) { return ConstantInt::get(x->getType(), APInt(64, m).trunc(bits)); };

    // Sum adjacent groups of 1, 2 and 4 bits. Each byte then holds the
    // number of bits that were set in it.
    x = m_builder.CreateSub(x, m_builder.CreateAnd(m_builder.CreateLShr(x, 1), mask(0x5555555555555555ull)));
    x = m_builder.CreateAdd(m_builder.CreateAnd(x, mask(0x3333333333333333ull)),
                            m_builder.CreateAnd(m_builder.CreateLShr(x, 2), mask(0x3333333333333333ull)));
    x = m_builder.CreateAnd(m_builder.CreateAdd(x, m_builder.CreateLShr(x, 4)), mask(0x0f0f0f0f0f0f0f0full));

    // Add the bytes together. The result fits in the low byte.
    for (unsigned shift = 8; shift < bits; shift *= 2) {
        x = m_builder.CreateAdd(x, m_builder.CreateLShr(x, shift));
    }
    return m_builder.CreateAnd(x, mask(0x7f));
}

/// @return the result of clz (count leading zeros) or ctz (count trailing
/// zeros) on @p x, or @p zeroValue when @p x is 0.
Value *TCGLLVMTranslator::generateCountZeros(bool leading, Value *x, Value *zeroValue) {
    unsigned bits = x->getType()->getIntegerBitWidth();
    Value *ones;
    if (leading) {
        // Set all the bits below the most significant set bit. The number of
        // bits that remain clear is the count of leading zeros.
        ones = x;
        for (unsigned shift = 1; shift < bits; shift *= 2) {
            ones = m_builder.CreateOr(ones, m_builder.CreateLShr(ones, shift));
        }
        ones = m_builder.CreateNot(ones);
    } else {
        // Keep only the bits below the least significant set bit.
        ones = m_builder.CreateAnd(m_builder.CreateNot(x), m_builder.CreateSub(x, ConstantInt::get(x->getType(), 1)));
    }

    Value *isZero = m_builder.CreateICmpEQ(x, Constant::getNullValue(x->getType()));
    return m_builder.CreateSelect(isZero, zeroValue, generateCtpop(ones));
}

/// Computes a + b + carryIn and sets m_carry to the carry out of the
/// addition. @p carryIn is an i1 value or nullptr for no carry in.
Value *TCGLLVMTranslator::generateAddWithCarry(Value *a, Value *b, Value *carryIn) {
    Value *sum = m_builder.CreateAdd(a, b);
    Value *carry = m_builder.CreateICmpULT(sum, a);
    if (carryIn) {
        Value *sum2 = m_builder.CreateAdd(sum, m_builder.CreateZExt(carryIn, a->getType()));
        carry = m_builder.CreateOr(carry, m_builder.CreateICmpULT(sum2, sum));
        sum = sum2;
    }
    m_carry = carry;
    return sum;
}

/// Computes a - b - borrowIn and sets m_carry to the borrow out of the
/// subtraction. @p borrowIn is an i1 value or nullptr for no borrow in.
Value *TCGLLVMTranslator::generateSubWithBorrow(Value *a, Value *b, Value *borrowIn) {
    Value *diff = m_builder.CreateSub(a, b);
    Value *borrow = m_builder.CreateICmpULT(a, b);
    if (borrowIn) {
        Value *in = m_builder.CreateZExt(borrowIn, a->getType());
        borrow = m_builder.CreateOr(borrow, m_builder.CreateICmpULT(diff, in));
        diff = m_builder.CreateSub(diff, in);
    }
    m_carry = borrow;
    return diff;
}

/// @return the carry that the previous carry-out operation produced
Value *TCGLLVMTranslator::getCarry() {
    assert(m_carry && "carry-in without a carry-out");
    return m_carry;
}

Value *TCGLLVMTranslator::generateQemuMemOp(bool ld, Value *value, Value *addr, int mem_index, int bits) {
    assert(addr->getType() == intType(TARGET_LONG_BITS));
    assert(ld || value->getType() == intType(bits));
    assert(TCG_TARGET_REG_BITS == 64); // XXX
    MemOp memop = get_memop(mem_index);
    unsigned helper_size = memop & MO_SIZE;
    if (helper_size > MO_64) {
        // The i386 frontend emits no 128-bit memory operations.
        abort();
    }

#ifdef CONFIG_SOFTMMU
#if defined(CONFIG_SYMBEX)
    // The argument types come from the helper's prototype in the bitcode
    // library: helper_ld*_mmu(env, addr, oi, retaddr) and
    // helper_st*_mmu(env, addr, val, oi, retaddr). The address is 64 bits
    // wide whatever the target is, and the return address is an integer. It
    // is zero because the caller is not natively generated code.
    Function *helper = ld ? m_qemu_ld_helpers[helper_size] : m_qemu_st_helpers[helper_size];
    FunctionType *helperType = helper->getFunctionType();
    unsigned oiIndex = ld ? 2 : 3;

    addr = m_builder.CreateZExt(addr, helperType->getParamType(1));
    auto oi = ConstantInt::get(helperType->getParamType(oiIndex), mem_index);
    auto retAddr = Constant::getNullValue(helperType->getParamType(oiIndex + 1));

    if (ld) {
        Value *v = attachCurrentPc(m_builder.CreateCall(helper, {m_cpuState, addr, oi, retAddr}));

        // The load helpers return a zero-extended register-sized value.
        v = m_builder.CreateTrunc(v, intType((1 << helper_size) * 8));

        if (memop & MO_SIGN) {
            v = m_builder.CreateSExt(v, intType(bits));
        } else {
            v = m_builder.CreateZExt(v, intType(bits));
        }

        return v;
    } else {
        // The store helpers take the value in the type of their third
        // parameter, which is wider than the access for the small sizes.
        auto new_bits = (1 << helper_size) * 8;
        if (new_bits < bits) {
            value = m_builder.CreateTrunc(value, intType(new_bits));
        }
        value = m_builder.CreateZExt(value, helperType->getParamType(2));

        attachCurrentPc(m_builder.CreateCall(helper, {m_cpuState, addr, value, oi, retAddr}));
        return NULL;
    }
#endif
#else  // CONFIG_SOFTMMU
    abort();
    addr = m_builder.CreateZExt(addr, wordType());
    addr = m_builder.CreateAdd(addr, ConstantInt::get(wordType(), GUEST_BASE));
    addr = m_builder.CreateIntToPtr(addr, intPtrType(bits));
    if (ld) {
        return m_builder.CreateLoad(addr);
    } else {
        m_builder.CreateStore(value, addr);
        return NULL;
    }
#endif // CONFIG_SOFTMMU
}

/// Builds an Int128 argument from its two halves
Value *TCGLLVMTranslator::joinInt128(Value *lo, Value *hi) {
    Type *i128 = intType(128);
    Value *shiftedHi = m_builder.CreateShl(m_builder.CreateZExt(hi, i128), 64);
    return m_builder.CreateOr(shiftedHi, m_builder.CreateZExt(lo, i128));
}

/// Assigns an Int128 result to the first two outputs of op, low half first.
/// @param value the result of a helper. The calling convention of the host decides
/// its type in the bitcode: {i64, i64} on x86_64, i128 on AArch64.
void TCGLLVMTranslator::setInt128Values(const TCGOp *op, Value *value) {
    Value *lo, *hi;

    if (value->getType()->isStructTy()) {
        lo = m_builder.CreateExtractValue(value, 0);
        hi = m_builder.CreateExtractValue(value, 1);
    } else {
        lo = m_builder.CreateTrunc(value, intType(64));
        hi = m_builder.CreateTrunc(m_builder.CreateLShr(value, 64), intType(64));
    }

    setValue(op->args[0], lo);
    setValue(op->args[1], hi);
}

/// Generates a 16-byte guest memory access, as qemu_ld2 and qemu_st2 do.
///
/// @param lo the low 64 bits of the value to store; unused for loads
/// @param hi the high 64 bits of the value to store; unused for loads
/// @param oi the memory operation and MMU index of the access
/// @return the Int128 that helper_ld16_mmu() returns, see setInt128Values(),
/// or nullptr for stores
Value *TCGLLVMTranslator::generateQemuMemOp128(bool ld, Value *lo, Value *hi, Value *addr, MemOpIdx oi) {
    assert(addr->getType() == intType(TARGET_LONG_BITS));
    assert((get_memop(oi) & MO_SIZE) == MO_128);

#if defined(CONFIG_SOFTMMU) && defined(CONFIG_SYMBEX)
    // helper_ld16_mmu(env, addr, oi, retaddr) and
    // helper_st16_mmu(env, addr, val, oi, retaddr), where val is an Int128
    // that the bitcode passes as two 64-bit arguments, low half first, or as
    // one i128 argument, depending on the calling convention of the host.
    Function *helper = ld ? m_qemu_ld16_helper : m_qemu_st16_helper;
    FunctionType *helperType = helper->getFunctionType();
    bool splitValue = !ld && helperType->getParamType(2)->isIntegerTy(64);
    unsigned oiIndex = ld ? 2 : (splitValue ? 4 : 3);

    addr = m_builder.CreateZExt(addr, helperType->getParamType(1));
    auto oiValue = ConstantInt::get(helperType->getParamType(oiIndex), oi);
    auto retAddr = Constant::getNullValue(helperType->getParamType(oiIndex + 1));

    if (ld) {
        return attachCurrentPc(m_builder.CreateCall(helper, {m_cpuState, addr, oiValue, retAddr}));
    }

    if (splitValue) {
        attachCurrentPc(m_builder.CreateCall(helper, {m_cpuState, addr, lo, hi, oiValue, retAddr}));
    } else {
        attachCurrentPc(m_builder.CreateCall(helper, {m_cpuState, addr, joinInt128(lo, hi), oiValue, retAddr}));
    }
    return nullptr;
#else
    abort();
#endif
}

int TCGLLVMTranslator::generateOperation(const TCGOp *op) {
    Value *v = NULL;
    const TCGOpDef &def = tcg_op_defs[op->opc];
    int nb_args = def.nb_args;

    switch (op->opc) {
        case INDEX_op_insn_start:
            break;

        case INDEX_op_discard:
            delValue(temp_idx(arg_temp(op->args[0])));
            break;

        case INDEX_op_call: {
            int nb_oargs = TCGOP_CALLO(op);
            int nb_iargs = TCGOP_CALLI(op);
            int nb_cargs = def.nb_cargs;

            nb_args = nb_oargs + nb_iargs + nb_cargs + 1;

            std::vector<Value *> argValues;
            std::vector<Type *> argTypes;

            for (int i = 0; i < nb_iargs; ++i) {
                TCGArg arg = op->args[nb_oargs + i];
                Value *v = getValue(arg);
                argValues.push_back(v);
                argTypes.push_back(v->getType());
            }

            assert(nb_oargs >= 0 && nb_oargs <= 2);

            Type *retType;
            if (nb_oargs == 0) {
                retType = Type::getVoidTy(getContext());
            } else if (nb_oargs == 1) {
                int retIdx = temp_idx(arg_temp(op->args[0]));
                retType = wordType(getValueBits(retIdx));
            } else {
                // An Int128 result, see setInt128Values()
#if defined(__aarch64__)
                retType = intType(128);
#else
                Type *i64 = intType(64);
                retType = StructType::get(getContext(), {i64, i64});
#endif
            }

            auto helperAddress = tcg_call_func(op);
            assert(helperAddress);

            const auto helperInfo = tcg_call_info(op);
            assert(helperInfo->name);

            std::string funcName = std::string("helper_") + helperInfo->name;
            Function *helperFunc = m_module->getFunction(funcName);

            if (!helperFunc) {
                helperFunc = Function::Create(FunctionType::get(retType, argTypes, false), Function::ExternalLinkage,
                                              funcName, m_module.get());
                /* XXX: Why do we need this ? */
                sys::DynamicLibrary::AddSymbol(funcName, (void *) helperAddress);
            }

            FunctionType *FTy = helperFunc->getFunctionType();

            // TCG passes an Int128 as two arguments. Join them if the helper has only one.
            for (unsigned i = 0; i < FTy->getNumParams(); ++i) {
                if (FTy->getParamType(i)->isIntegerTy(128)) {
                    argValues[i] = joinInt128(argValues[i], argValues[i + 1]);
                    argTypes[i] = argValues[i]->getType();
                    argValues.erase(argValues.begin() + i + 1);
                    argTypes.erase(argTypes.begin() + i + 1);
                }
            }

            /**
             * Cast arguments to target function type.
             * Types may differ, e.g., when calling mmx functions.
             * XXX: why didn't this crash in S2E mode?
             */
            for (unsigned i = 0; i < FTy->getNumParams(); ++i) {
                if (FTy->getParamType(i) != argTypes[i]) {
                    if (FTy->getParamType(i)->isPointerTy()) {
                        argValues[i] = m_builder.CreateIntToPtr(argValues[i], FTy->getParamType(i));
                    } else {
                        assert(false && "Not supported cast");
                    }
                }
            }

            Value *result = m_builder.CreateCall(helperFunc, ArrayRef<Value *>(argValues));

            for (int i = 0; i < m_tcgContext->nb_globals; ++i) {
                // Invalidate in-memory values because
                // function might have changed them
                delValue(i);

                // Invalidate all pointers to globals
                delPtrForValue(i);
            }

            for (int i = m_tcgContext->nb_globals; i < TCG_MAX_TEMPS; ++i) {
                if (m_tcgContext->temps[i].kind == TEMP_TB) {
                    delValue(i);
                }
            }

            if (nb_oargs == 1) {
                setValue(op->args[0], result);
            } else if (nb_oargs == 2) {
                // TCG splits an Int128 result into two outputs, the low half
                // first (TCG_CALL_RET_NORMAL on a little endian host).
                setInt128Values(op, result);
            }
        } break;

        case INDEX_op_br:
            m_builder.CreateBr(getLabel(op->args[0]));
            startNewBasicBlock();
            break;

        case INDEX_op_brcond: {
            Value *cond = generateCondition((TCGCond) op->args[2], getValue(op->args[0]), getValue(op->args[1]));
            BasicBlock *bb = BasicBlock::Create(getContext());
            m_builder.CreateCondBr(cond, getLabel(op->args[3]), bb);
            startNewBasicBlock(bb);
        } break;

        case INDEX_op_setcond: {
            Value *cond = generateCondition((TCGCond) op->args[3], getValue(op->args[1]), getValue(op->args[2]));
            setValue(op->args[0], m_builder.CreateZExt(cond, getValue(op->args[1])->getType()));
        } break;

        case INDEX_op_negsetcond: {
            Value *cond = generateCondition((TCGCond) op->args[3], getValue(op->args[1]), getValue(op->args[2]));
            setValue(op->args[0], m_builder.CreateSExt(cond, getValue(op->args[1])->getType()));
        } break;

        case INDEX_op_movcond: {
            // A select does not fork the state in KLEE when the condition is
            // symbolic, as a branch would.
            Value *cond = generateCondition((TCGCond) op->args[5], getValue(op->args[1]), getValue(op->args[2]));
            setValue(op->args[0], m_builder.CreateSelect(cond, getValue(op->args[3]), getValue(op->args[4])));
        } break;

        case INDEX_op_set_label: {
            assert(getLabel(op->args[0])->getParent() == 0);
            startNewBasicBlock(getLabel(op->args[0]));
        } break;

        case INDEX_op_mov: {
            // Generic mov - handles both 32-bit and 64-bit
            // May perform truncation if destination is smaller than source
            int destIdx = temp_idx(arg_temp(op->args[0]));
            unsigned destBits = getValueBits(destIdx);
            Value *src = getValue(op->args[1]);
            unsigned srcBits = src->getType()->getIntegerBitWidth();

            if (srcBits > destBits) {
                // Truncate if source is larger than destination
                setValue(op->args[0], m_builder.CreateTrunc(src, intType(destBits)));
            } else if (srcBits == destBits) {
                // Direct copy if same size
                setValue(op->args[0], src);
            } else {
                // This shouldn't happen in well-formed TCG, but handle it
                setValue(op->args[0], m_builder.CreateZExt(src, intType(destBits)));
            }
        } break;

/* size extensions */
#define __EXT_OP(opc_name, truncBits, opBits, signE)                    \
    case opc_name: {                                                    \
        /*                                                              \
        assert(getValue(op->args[1])->getType() == intType(opBits) ||   \
               getValue(op->args[1])->getType() == intType(truncBits)); \
        */                                                              \
        auto source = getValue(op->args[1]);                            \
        auto tb = intType(truncBits);                                   \
        auto ob = intType(opBits);                                      \
        auto trunc = m_builder.CreateTrunc(source, tb);                 \
        auto sext = m_builder.Create##signE##Ext(trunc, ob);            \
        setValue(op->args[0], sext);                                    \
    } break;

        /* extract ops */
#define __EXTR_OP(opc_name, sourceBits, truncBits)      \
    case opc_name: {                                    \
        auto source = getValue(op->args[1]);            \
        auto tb = intType(truncBits);                   \
        auto trunc = m_builder.CreateTrunc(source, tb); \
        setValue(op->args[0], trunc);                   \
    } break;

#if TCG_TARGET_REG_BITS == 64
            __EXT_OP(INDEX_op_ext_i32_i64, 32, 64, S)
            __EXT_OP(INDEX_op_extu_i32_i64, 32, 64, Z)

            __EXTR_OP(INDEX_op_extrl_i64_i32, 64, 32)
#endif

#undef __EXT_OP
#undef __EXTR_OP

        /* Generic load/store opcodes - determine register size from operands */
        case INDEX_op_ld8u: {
            int destIdx = temp_idx(arg_temp(op->args[0]));
            unsigned regBits = getValueBits(destIdx);
            generateQemuCpuLoad(op->args, 8, regBits, false);
        } break;

        case INDEX_op_ld8s: {
            int destIdx = temp_idx(arg_temp(op->args[0]));
            unsigned regBits = getValueBits(destIdx);
            generateQemuCpuLoad(op->args, 8, regBits, true);
        } break;

        case INDEX_op_ld16u: {
            int destIdx = temp_idx(arg_temp(op->args[0]));
            unsigned regBits = getValueBits(destIdx);
            generateQemuCpuLoad(op->args, 16, regBits, false);
        } break;

        case INDEX_op_ld16s: {
            int destIdx = temp_idx(arg_temp(op->args[0]));
            unsigned regBits = getValueBits(destIdx);
            generateQemuCpuLoad(op->args, 16, regBits, true);
        } break;

        case INDEX_op_ld32u: {
            int destIdx = temp_idx(arg_temp(op->args[0]));
            unsigned regBits = getValueBits(destIdx);
            generateQemuCpuLoad(op->args, 32, regBits, false);
        } break;

        case INDEX_op_ld32s: {
            int destIdx = temp_idx(arg_temp(op->args[0]));
            unsigned regBits = getValueBits(destIdx);
            generateQemuCpuLoad(op->args, 32, regBits, true);
        } break;

        case INDEX_op_ld: {
            int destIdx = temp_idx(arg_temp(op->args[0]));
            unsigned regBits = getValueBits(destIdx);
            generateQemuCpuLoad(op->args, regBits, regBits, false);
        } break;

        case INDEX_op_st8: {
            assert(getValue(op->args[1])->getType() == wordType());
            Value *valueToStore = getValue(op->args[0]);
            generateQemuCpuStore(op->args, 8, valueToStore);
        } break;

        case INDEX_op_st16: {
            assert(getValue(op->args[1])->getType() == wordType());
            Value *valueToStore = getValue(op->args[0]);
            generateQemuCpuStore(op->args, 16, valueToStore);
        } break;

        case INDEX_op_st32: {
            assert(getValue(op->args[1])->getType() == wordType());
            Value *valueToStore = getValue(op->args[0]);
            generateQemuCpuStore(op->args, 32, valueToStore);
        } break;

        case INDEX_op_st: {
            int srcIdx = temp_idx(arg_temp(op->args[0]));
            unsigned regBits = getValueBits(srcIdx);
            assert(getValue(op->args[1])->getType() == wordType());
            Value *valueToStore = getValue(op->args[0]);
            generateQemuCpuStore(op->args, regBits, valueToStore);
        } break;

/* arith - Generic macros for QEMU 10.2+ unified opcodes */
#define __ARITH_OP_GENERIC(opc_name, op1)                     \
    case opc_name: {                                          \
        Value *v1 = getValue(op->args[1]);                    \
        Value *v2 = getValue(op->args[2]);                    \
        assert(v1->getType() == v2->getType());               \
        setValue(op->args[0], m_builder.Create##op1(v1, v2)); \
    } break;

#define __ARITH_OP_DIV2_GENERIC(opc_name, signE)                                                                 \
    case opc_name: {                                                                                             \
        unsigned bits = getValue(op->args[2])->getType()->getIntegerBitWidth();                                  \
        assert(getValue(op->args[3])->getType() == intType(bits));                                               \
        assert(getValue(op->args[4])->getType() == intType(bits));                                               \
        v = m_builder.CreateShl(m_builder.CreateZExt(getValue(op->args[3]), intType(bits * 2)),                  \
                                m_builder.CreateZExt(ConstantInt::get(intType(bits), bits), intType(bits * 2))); \
        v = m_builder.CreateOr(v, m_builder.CreateZExt(getValue(op->args[2]), intType(bits * 2)));               \
        setValue(op->args[0], m_builder.Create##signE##Div(v, getValue(op->args[4])));                           \
        setValue(op->args[1], m_builder.Create##signE##Rem(v, getValue(op->args[4])));                           \
    } break;

/* The intrinsics take the count modulo the width of the value. The usual pair of
   shifts would shift by the whole width when the count is 0, which has no
   defined result in LLVM. */
#define __ARITH_OP_ROT_GENERIC(opc_name, intrinsic)                                                                 \
    case opc_name: {                                                                                                \
        v = getValue(op->args[1]);                                                                                  \
        assert(getValue(op->args[2])->getType() == v->getType());                                                   \
        setValue(op->args[0], m_builder.CreateIntrinsic(intrinsic, {v->getType()}, {v, v, getValue(op->args[2])})); \
    } break;

#define __ARITH_OP_I_GENERIC(opc_name, op1, i)                                                                   \
    case opc_name: {                                                                                             \
        unsigned bits = getValue(op->args[1])->getType()->getIntegerBitWidth();                                  \
        setValue(op->args[0], m_builder.Create##op1(ConstantInt::get(intType(bits), i), getValue(op->args[1]))); \
    } break;

#define __ARITH_OP_BSWAP_GENERIC(opc_name, sBits)                                                                \
    case opc_name: {                                                                                             \
        unsigned bits = getValue(op->args[1])->getType()->getIntegerBitWidth();                                  \
        Type *Tys[] = {intType(sBits)};                                                                          \
        Function *bswap = Intrinsic::getDeclaration(m_module.get(), Intrinsic::bswap, ArrayRef<Type *>(Tys, 1)); \
        v = m_builder.CreateTrunc(getValue(op->args[1]), intType(sBits));                                        \
        setValue(op->args[0], m_builder.CreateZExt(m_builder.CreateCall(bswap, v), intType(bits)));              \
    } break;

            /* Generic arithmetic operations */
            __ARITH_OP_GENERIC(INDEX_op_add, Add)
            __ARITH_OP_GENERIC(INDEX_op_sub, Sub)
            __ARITH_OP_GENERIC(INDEX_op_mul, Mul)

#ifdef TCG_TARGET_HAS_div_i32
            __ARITH_OP_GENERIC(INDEX_op_divs, SDiv)
            __ARITH_OP_GENERIC(INDEX_op_divu, UDiv)
            __ARITH_OP_GENERIC(INDEX_op_rems, SRem)
            __ARITH_OP_GENERIC(INDEX_op_remu, URem)
#else
            __ARITH_OP_DIV2_GENERIC(INDEX_op_divs2, S)
            __ARITH_OP_DIV2_GENERIC(INDEX_op_divu2, U)
#endif

            __ARITH_OP_GENERIC(INDEX_op_and, And)
            __ARITH_OP_GENERIC(INDEX_op_or, Or)
            __ARITH_OP_GENERIC(INDEX_op_xor, Xor)

            __ARITH_OP_GENERIC(INDEX_op_shl, Shl)
            __ARITH_OP_GENERIC(INDEX_op_shr, LShr)
            __ARITH_OP_GENERIC(INDEX_op_sar, AShr)

            __ARITH_OP_ROT_GENERIC(INDEX_op_rotl, Intrinsic::fshl)
            __ARITH_OP_ROT_GENERIC(INDEX_op_rotr, Intrinsic::fshr)

            __ARITH_OP_I_GENERIC(INDEX_op_not, Xor, (uint64_t) -1)
            __ARITH_OP_I_GENERIC(INDEX_op_neg, Sub, 0)

            __ARITH_OP_BSWAP_GENERIC(INDEX_op_bswap16, 16)
            __ARITH_OP_BSWAP_GENERIC(INDEX_op_bswap32, 32)
            __ARITH_OP_BSWAP_GENERIC(INDEX_op_bswap64, 64)

#undef __ARITH_OP_BSWAP_GENERIC
#undef __ARITH_OP_I_GENERIC
#undef __ARITH_OP_ROT_GENERIC
#undef __ARITH_OP_DIV2_GENERIC
#undef __ARITH_OP_GENERIC

            /* QEMU specific */
        case INDEX_op_qemu_st: {
            int dataIdx = temp_idx(arg_temp(op->args[0]));
            unsigned dataBits = getValueBits(dataIdx);
            generateQemuMemOp(false, m_builder.CreateIntCast(getValue(op->args[0]), intType(dataBits), false),
                              getValue(op->args[1]), op->args[2], dataBits);
        } break;

        case INDEX_op_qemu_ld: {
            int destIdx = temp_idx(arg_temp(op->args[0]));
            unsigned destBits = getValueBits(destIdx);
            v = generateQemuMemOp(true, NULL, getValue(op->args[1]), op->args[2], destBits);
            setValue(op->args[0], v);
        } break;

        case INDEX_op_qemu_ld2: {
            Value *v = generateQemuMemOp128(true, nullptr, nullptr, getValue(op->args[2]), op->args[3]);
            setInt128Values(op, v);
        } break;

        case INDEX_op_qemu_st2: {
            generateQemuMemOp128(false, getValue(op->args[0]), getValue(op->args[1]), getValue(op->args[2]),
                                 op->args[3]);
        } break;

        case INDEX_op_exit_tb: {
            m_builder.CreateRet(ConstantInt::get(wordType(), op->args[0]));
        } break;

        case INDEX_op_goto_tb:
            // tb linking is disabled
            break;

        case INDEX_op_extract: {
            // Extract a bit field: extract 'len' bits starting at bit 'ofs' from source
            // Zero-extends the extracted field to destination size
            Value *src = getValue(op->args[1]);
            int destIdx = temp_idx(arg_temp(op->args[0]));
            unsigned destBits = getValueBits(destIdx);
            unsigned srcBits = src->getType()->getIntegerBitWidth();

            uint32_t ofs = op->args[2]; // bit offset
            uint32_t len = op->args[3]; // bit length

            Value *result;
            if (ofs == 0 && len == srcBits) {
                // Extracting entire value - just copy (with potential extension)
                if (srcBits < destBits) {
                    result = m_builder.CreateZExt(src, intType(destBits));
                } else {
                    result = src;
                }
            } else {
                // Shift right to position the field, then mask to extract
                Value *shifted = m_builder.CreateLShr(src, APInt(srcBits, ofs));
                uint64_t mask = (1ULL << len) - 1;
                Value *extracted = m_builder.CreateAnd(shifted, APInt(srcBits, mask));

                // Extend to destination size if needed
                if (srcBits < destBits) {
                    result = m_builder.CreateZExt(extracted, intType(destBits));
                } else if (len < destBits) {
                    result = m_builder.CreateZExt(m_builder.CreateTrunc(extracted, intType(len)), intType(destBits));
                } else {
                    result = extracted;
                }
            }
            setValue(op->args[0], result);
        } break;

        case INDEX_op_sextract: {
            // Extract a bit field and sign-extend: extract 'len' bits starting at bit 'ofs'
            // Sign-extends the extracted field to destination size
            Value *src = getValue(op->args[1]);
            int destIdx = temp_idx(arg_temp(op->args[0]));
            unsigned destBits = getValueBits(destIdx);
            unsigned srcBits = src->getType()->getIntegerBitWidth();

            uint32_t ofs = op->args[2]; // bit offset
            uint32_t len = op->args[3]; // bit length

            Value *result;
            if (ofs == 0 && len == srcBits) {
                // Extracting entire value - just copy (with potential sign-extension)
                if (srcBits < destBits) {
                    result = m_builder.CreateSExt(src, intType(destBits));
                } else {
                    result = src;
                }
            } else {
                // Shift right to position the field, then mask to extract
                Value *shifted = m_builder.CreateLShr(src, APInt(srcBits, ofs));
                uint64_t mask = (1ULL << len) - 1;
                Value *extracted = m_builder.CreateAnd(shifted, APInt(srcBits, mask));

                // Truncate to the exact field size, then sign-extend to destination
                Value *truncated = m_builder.CreateTrunc(extracted, intType(len));
                if (len < destBits) {
                    result = m_builder.CreateSExt(truncated, intType(destBits));
                } else {
                    result = truncated;
                }
            }
            setValue(op->args[0], result);
        } break;

        case INDEX_op_deposit: {
            Value *arg1 = getValue(op->args[1]);
            Value *arg2 = getValue(op->args[2]);
            int destIdx = temp_idx(arg_temp(op->args[0]));
            unsigned bits = getValueBits(destIdx);
            arg2 = m_builder.CreateTrunc(arg2, intType(bits));

            uint32_t ofs = op->args[3];
            uint32_t len = op->args[4];

            if (ofs == 0 && len == bits) {
                setValue(op->args[0], arg2);
                break;
            }

            uint64_t mask = (1ULL << len) - 1;
            Value *t1, *ret;
            if (ofs + len < bits) {
                t1 = m_builder.CreateAnd(arg2, APInt(bits, mask));
                t1 = m_builder.CreateShl(t1, APInt(bits, ofs));
            } else {
                t1 = m_builder.CreateShl(arg2, APInt(bits, ofs));
            }

            ret = m_builder.CreateAnd(arg1, APInt(bits, ~(mask << ofs)));
            ret = m_builder.CreateOr(ret, t1);
            setValue(op->args[0], ret);
        } break;

        case INDEX_op_andc: {
            Value *b = getValue(op->args[2]);
            setValue(op->args[0], m_builder.CreateAnd(getValue(op->args[1]), m_builder.CreateNot(b)));
        } break;

        case INDEX_op_orc: {
            Value *b = getValue(op->args[2]);
            setValue(op->args[0], m_builder.CreateOr(getValue(op->args[1]), m_builder.CreateNot(b)));
        } break;

        case INDEX_op_eqv: {
            setValue(op->args[0],
                     m_builder.CreateNot(m_builder.CreateXor(getValue(op->args[1]), getValue(op->args[2]))));
        } break;

        case INDEX_op_nand: {
            setValue(op->args[0],
                     m_builder.CreateNot(m_builder.CreateAnd(getValue(op->args[1]), getValue(op->args[2]))));
        } break;

        case INDEX_op_nor: {
            setValue(op->args[0],
                     m_builder.CreateNot(m_builder.CreateOr(getValue(op->args[1]), getValue(op->args[2]))));
        } break;

        case INDEX_op_mulu2:
        case INDEX_op_muls2:
        case INDEX_op_muluh:
        case INDEX_op_mulsh: {
            // The double-width product. mulu2 and muls2 return both halves,
            // muluh and mulsh only the high half.
            bool isSigned = op->opc == INDEX_op_muls2 || op->opc == INDEX_op_mulsh;
            bool bothHalves = op->opc == INDEX_op_mulu2 || op->opc == INDEX_op_muls2;
            unsigned firstInput = bothHalves ? 2 : 1;
            Value *a = getValue(op->args[firstInput]);
            Value *b = getValue(op->args[firstInput + 1]);
            unsigned bits = a->getType()->getIntegerBitWidth();
            Type *wide = intType(bits * 2);

            a = isSigned ? m_builder.CreateSExt(a, wide) : m_builder.CreateZExt(a, wide);
            b = isSigned ? m_builder.CreateSExt(b, wide) : m_builder.CreateZExt(b, wide);
            Value *product = m_builder.CreateMul(a, b);
            Value *high = m_builder.CreateTrunc(m_builder.CreateLShr(product, bits), intType(bits));

            if (bothHalves) {
                setValue(op->args[0], m_builder.CreateTrunc(product, intType(bits)));
                setValue(op->args[1], high);
            } else {
                setValue(op->args[0], high);
            }
        } break;

        case INDEX_op_extract2: {
            // The low bits of the result come from args[1] and the high bits
            // from args[2].
            Value *low = getValue(op->args[1]);
            Value *high = getValue(op->args[2]);
            unsigned bits = low->getType()->getIntegerBitWidth();
            unsigned pos = op->args[3];
            assert(pos > 0 && pos < bits);
            setValue(op->args[0],
                     m_builder.CreateOr(m_builder.CreateLShr(low, pos), m_builder.CreateShl(high, bits - pos)));
        } break;

        case INDEX_op_extrh_i64_i32: {
            setValue(op->args[0], m_builder.CreateTrunc(m_builder.CreateLShr(getValue(op->args[1]), 32), intType(32)));
        } break;

        case INDEX_op_ctpop: {
            setValue(op->args[0], generateCtpop(getValue(op->args[1])));
        } break;

        case INDEX_op_clz:
        case INDEX_op_ctz: {
            bool leading = op->opc == INDEX_op_clz;
            setValue(op->args[0], generateCountZeros(leading, getValue(op->args[1]), getValue(op->args[2])));
        } break;

        // The carry ops pass the carry from one op to the next. TCG checks
        // that no carry is live at the end of a basic block, across a call or
        // at the start of a guest instruction, so an SSA value can hold it.
        case INDEX_op_addco: {
            setValue(op->args[0], generateAddWithCarry(getValue(op->args[1]), getValue(op->args[2]), nullptr));
        } break;

        case INDEX_op_addcio: {
            Value *carryIn = getCarry();
            setValue(op->args[0], generateAddWithCarry(getValue(op->args[1]), getValue(op->args[2]), carryIn));
        } break;

        case INDEX_op_addc1o: {
            setValue(op->args[0],
                     generateAddWithCarry(getValue(op->args[1]), getValue(op->args[2]), m_builder.getTrue()));
        } break;

        case INDEX_op_addci: {
            Value *carryIn = getCarry();
            setValue(op->args[0], generateAddWithCarry(getValue(op->args[1]), getValue(op->args[2]), carryIn));
            m_carry = nullptr;
        } break;

        case INDEX_op_subbo: {
            setValue(op->args[0], generateSubWithBorrow(getValue(op->args[1]), getValue(op->args[2]), nullptr));
        } break;

        case INDEX_op_subbio: {
            Value *borrowIn = getCarry();
            setValue(op->args[0], generateSubWithBorrow(getValue(op->args[1]), getValue(op->args[2]), borrowIn));
        } break;

        case INDEX_op_subb1o: {
            setValue(op->args[0],
                     generateSubWithBorrow(getValue(op->args[1]), getValue(op->args[2]), m_builder.getTrue()));
        } break;

        case INDEX_op_subbi: {
            Value *borrowIn = getCarry();
            setValue(op->args[0], generateSubWithBorrow(getValue(op->args[1]), getValue(op->args[2]), borrowIn));
            m_carry = nullptr;
        } break;

        case INDEX_op_mb:
            // Memory barriers not supported.
            break;

        default:
            std::cerr << "ERROR: unknown TCG micro operation '" << def.name << "'" << std::endl;
            tcg_abort();
            break;
    }

    return nb_args;
}

bool TCGLLVMTranslator::isInstrumented(llvm::Function *tb) {
    std::string name = tb->getName().str();
    return name.find("insttb") != std::string::npos;
}

std::string TCGLLVMTranslator::generateName() {
    std::ostringstream fName;

    fName << "tcg-llvm-" << m_tbCount++ << "-" << std::hex << m_tb->pc;

    return fName.str();
}

Function *TCGLLVMTranslator::createTbFunction(const std::string &name) {
    FunctionType *tbFunctionType = tbType();

    return Function::Create(tbFunctionType, Function::ExternalLinkage, name, m_module.get());
}

///
/// \brief This function removes the branch that causes an early exit from
/// a translation block when cpu_exit() requested it through icount_decr.
///
/// LLVM translation blocks are not chained, so there is no need for exit.
///
/// The following is the pattern generated by the translator frontend.
/// This function replaces the conditional branch by a direct branch to the main
/// part of the translation block.
///
/// define i64 @tcg-llvm-tb-c18f4300-1d-42a-0-4002b4(%struct.CPUX86State*) #21 {
/// entry:
///   %1 = getelementptr %struct.CPUX86State, %struct.CPUX86State* %0, i32 0, i32 18
///   %2 = getelementptr %struct.CPUX86State, %struct.CPUX86State* %0, i32 0, i32 1
///   ...
///   %5 = icmp slt i32 %tmp12_v, 0
///   br i1 %5, label %label_0, label %6
///
/// ; <label>:6:                                      ; preds = %entry
///   %env_v1 = ptrtoint %struct.CPUX86State* %0 to i64
///   %7 = add i64 %env_v1, 872
///   %8 = inttoptr i64 %7 to i64*
///   ...
/// label_0:                                          ; preds = %entry
/// ret i64 23455151949251
/// }
///
///
void TCGLLVMTranslator::removeInterruptExit() {
    auto &bb = m_tbFunction->front();
    auto br = dyn_cast<BranchInst>(bb.getTerminator());

    // The branch must be the exit check that gen_tb_start() emits:
    // icount_decr.u32 < 0, loaded from the CPU state. Anything else means that
    // the frontend emitted code before the check, and erasing the branch would
    // remove guest code instead.
    assert(br && br->isConditional());
    auto cmp = dyn_cast<ICmpInst>(br->getCondition());
    assert(cmp && cmp->getPredicate() == ICmpInst::ICMP_SLT);
    assert(isa<ConstantInt>(cmp->getOperand(1)) && cast<ConstantInt>(cmp->getOperand(1))->isZero());
    auto load = dyn_cast<LoadInst>(cmp->getOperand(0));
    assert(load && load->getType()->isIntegerTy(32));
    auto gep = dyn_cast<GetElementPtrInst>(load->getPointerOperand());
    assert(gep && gep->getPointerOperand() == m_cpuState);
    (void) gep;

    auto target = br->getSuccessor(1);
    br->eraseFromParent();
    BranchInst::Create(target, &bb);

    // Nothing uses the compare and the load once the branch is gone. The temp
    // that holds the load is only used before the first label, so
    // liveness_pass_0() makes it a TEMP_EBB, and setValue() stores no copy of
    // such a temp. Erasing them here keeps KLEE from reading icount_decr, which
    // is in the negative offset part of CPUState, without relying on the
    // optimizer. The GEP only computes an address, so it can stay.
    assert(cmp->use_empty());
    cmp->eraseFromParent();
    assert(load->use_empty());
    load->eraseFromParent();
}

/// @brief Runs the pass pipeline that the constructor sets up on the current
/// translation block.
void TCGLLVMTranslator::optimizeTbFunction() {
    m_fpm.run(*m_tbFunction, m_fam);

    // The analysis manager caches results by function address. splitCommonReturn()
    // changes the function, and the function is erased when its translation block
    // is flushed, after which a new one may get the same address.
    m_fam.clear(*m_tbFunction, m_tbFunction->getName());

    splitCommonReturn();
}

///
/// @brief Gives each exit of the translation block its own return instruction.
///
/// SimplifyCFG merges all return instructions into one block, and the exits
/// branch to it after storing their constant PC. GetStaticBranchTarget()
/// expects the store and the return in the same block, and
/// S2EExecutionState::getStaticBranchTargets() expects both successors of the
/// forking branch to be such blocks. This copies the return into each block
/// that ends in an unconditional branch to it. The blocks that reach the return
/// through a conditional branch, such as the se_tb_abort checks, keep using it.
///
void TCGLLVMTranslator::splitCommonReturn() {
    SmallVector<ReturnInst *, 4> rets;
    for (auto &bb : *m_tbFunction) {
        if (auto ret = dyn_cast<ReturnInst>(bb.getTerminator())) {
            rets.push_back(ret);
        }
    }

    for (auto ret : rets) {
        auto bb = ret->getParent();
        SmallVector<BasicBlock *, 8> preds(predecessors(bb));
        for (auto pred : preds) {
            auto br = dyn_cast<BranchInst>(pred->getTerminator());
            if (br && br->isUnconditional()) {
                FoldReturnIntoUncondBranch(ret, bb, pred);
            }
        }

        if (pred_empty(bb) && bb != &m_tbFunction->getEntryBlock()) {
            bb->eraseFromParent();
        } else {
            // Folds the phi of the returned value when the remaining predecessors
            // all return the same constant.
            SimplifyInstructionsInBlock(bb);
        }
    }
}

Function *TCGLLVMTranslator::generateCode(TCGContext *s, TranslationBlock *tb) {
    m_tcgContext = s;
    m_tb = tb;

    std::string name = generateName();

    m_registers.clear();

    Function *existingTb = m_module->getFunction(name);
    if (existingTb) {
        return existingTb;
    }

    m_tbFunction = createTbFunction(name);
    m_tbFunction->addFnAttr(Attribute::AlwaysInline);
    m_abortBB = nullptr;
    m_carry = nullptr;

    BasicBlock *basicBlock = BasicBlock::Create(getContext(), "entry", m_tbFunction);
    m_builder.SetInsertPoint(basicBlock);

    /* Prepare globals and temps information */
    initGlobalsAndLocalTemps();

    loadNativeCpuState(m_tbFunction);

    if (libcpu_loglevel_mask(CPU_LOG_LLVM_IR)) {
        fprintf(logfile, "OPS LLVM\n");
        tcg_dump_ops(s, logfile, false);
    }

    /* Generate code for each opc */
    const TCGOp *op;
    int icount = 0;
    QTAILQ_FOREACH (op, &s->ops, link) {
        int opc = op->opc;

        if (libcpu_loglevel_mask(CPU_LOG_LLVM_IR)) {
            fprintf(logfile, "%03d\n", icount++);
        }

        switch (opc) {
#if defined(CONFIG_SYMBEX)
            case INDEX_op_insn_start: {
                assert(INSN_START_WORDS == 3);
                uint64_t curpc = op->args[0] - tb->cs_base;
                uint64_t cc_op = op->args[1];

                Value *valueToStore = handleSymbolicPcAssignment(ConstantInt::get(wordType(), curpc));

                TCGArg args[3];
                args[0] = 0; // Unused
                args[1] = temp_arg(&m_tcgContext->temps[0]);
                args[2] = m_tcgContext->env_offset_eip;
                generateQemuCpuStore(args, m_tcgContext->env_sizeof_eip * 8, valueToStore);

                if (cc_op != m_tcgContext->cc_op_dynamic) {
                    args[0] = 0; // Unused
                    args[1] = temp_arg(&m_tcgContext->temps[0]);
                    args[2] = m_tcgContext->env_offset_ccop;
                    valueToStore = ConstantInt::get(wordType(m_tcgContext->env_sizeof_ccop * 8), cc_op);
                    generateQemuCpuStore(args, m_tcgContext->env_sizeof_ccop * 8, valueToStore);
                }

                // Check env->se_tb_abort: set by tb_invalidate_phys_page_range__locked() when self-modifying
                // code invalidates the currently running TB. The eip has already been stored
                // above, so returning here lets the CPU loop re-fetch at the correct PC.
                auto *abortPtr = generateCpuStatePtr(m_tcgContext->env_offset_se_tb_abort, sizeof(uint32_t));
                auto *abortVal = m_builder.CreateLoad(intType(32), abortPtr);
                auto *cond = m_builder.CreateICmpNE(abortVal, ConstantInt::get(intType(32), 0));

                if (!m_abortBB) {
                    m_abortBB = BasicBlock::Create(getContext(), "tb_abort", m_tbFunction);
                    IRBuilder<>::InsertPointGuard guard(m_builder);
                    m_builder.SetInsertPoint(m_abortBB);
                    m_builder.CreateRet(ConstantInt::get(wordType(), 0));
                }

                auto *continueBB = BasicBlock::Create(getContext(), "tb_continue", m_tbFunction);
                m_builder.CreateCondBr(cond, m_abortBB, continueBB);

                m_builder.SetInsertPoint(continueBB);
            } break;
#endif

            default:
                generateOperation(op);
        }
    }

    /* Finalize function */
    if (!isa<ReturnInst>(m_tbFunction->back().back())) {
        m_builder.CreateRet(ConstantInt::get(wordType(), 0));
    }

    /* Clean up unused m_values */
    for (int i = 0; i < TCG_MAX_TEMPS; ++i) {
        delValue(i);
    }

    /* Delete pointers after deleting values */
    for (int i = 0; i < TCG_MAX_TEMPS; ++i) {
        delPtrForValue(i);
    }

    m_labels.clear();

    if (!(tb->cflags & CF_NOIRQ)) {
        removeInterruptExit();
    }

    std::string errstr;
    llvm::raw_string_ostream erros(errstr);
    if (verifyFunction(*m_tbFunction, &erros)) {
        std::error_code error;
        std::stringstream ss;
        ss << "llvm-" << getpid() << ".log";
        llvm::raw_fd_ostream os(ss.str(), error, llvm::sys::fs::OF_None);
        os << "Dumping function:\n";
        os.flush();
        os << *m_tbFunction << "\n";
        os << errstr << "\n";
        os.close();
        abort();
    }

    optimizeTbFunction();

    if (libcpu_loglevel_mask(CPU_LOG_LLVM_IR)) {
        std::string fcnString;
        llvm::raw_string_ostream stream(fcnString);
        stream << *m_tbFunction;
        fprintf(logfile, "OUT (LLVM IR):\n");
        auto str = stream.str();
        fprintf(logfile, "%s", str.c_str());
        fprintf(logfile, "\n");
        fflush(logfile);
    }

    return m_tbFunction;
}

bool TCGLLVMTranslator::GetStaticBranchTarget(const llvm::BasicBlock *BB, uint64_t *target) {
    if (!isa<llvm::ReturnInst>(BB->getTerminator())) {
        return false;
    }

    BasicBlock::const_iterator iit;
    for (iit = BB->begin(); iit != BB->end(); ++iit) {
        const llvm::StoreInst *store = dyn_cast<llvm::StoreInst>(iit);
        if (!store) {
            continue;
        }

        const llvm::ConstantInt *pc = dyn_cast<llvm::ConstantInt>(store->getValueOperand());
        if (!pc || pc->getBitWidth() != sizeof(target_ulong) * 8) {
            continue;
        }

        const llvm::GetElementPtrInst *gep = dyn_cast<llvm::GetElementPtrInst>(store->getPointerOperand());
        if (!gep) {
            continue;
        }

        if (gep->getNumOperands() != 2) {
            continue;
        }

        const llvm::ConstantInt *offset = dyn_cast<llvm::ConstantInt>(gep->getOperand(1));
        if (!offset || offset->getZExtValue() != TCGLLVMTranslator::m_eip_byte_offset) {
            continue;
        }

        *target = pc->getZExtValue();
        return true;
    }

    return false;
}

/*****************************/
/* Functions for QEMU c code */

#include <llvm-c/Core.h>

void tcg_llvm_close(void *l) {
    auto ctx = reinterpret_cast<TCGLLVMTranslator *>(l);
    delete ctx;
    tcg_llvm_translator = nullptr;
}

void *tcg_llvm_gen_code(void *l, TCGContext *s, TranslationBlock *tb) {
    auto ctx = reinterpret_cast<TCGLLVMTranslator *>(l);
    return ctx->generateCode(s, tb);
}
