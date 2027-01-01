//===-- KFunction.cpp -----------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Module/KFunction.h"
#include "klee/Module/KInstruction.h"
#include "klee/Module/KModule.h"

#include "Passes.h"

#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/Metadata.h"

#include <cassert>
#include <map>

using namespace llvm;

namespace klee {

static int getOperandNum(Value *v, std::map<Instruction *, unsigned> &registerMap, KModule *km, KInstruction *ki) {
    if (Instruction *inst = dyn_cast<Instruction>(v)) {
        return registerMap[inst];
    } else if (Argument *a = dyn_cast<Argument>(v)) {
        return a->getArgNo();
    } else if (isa<BasicBlock>(v) || isa<InlineAsm>(v) || isa<MetadataAsValue>(v)) {
        // Metadata carries no value, so there is nothing to read at run time.
        // Intrinsics that take it (llvm.experimental.noalias.scope.decl and
        // friends) must be stripped by IntrinsicCleaner, but do not crash the
        // constant table if one slips through.
        return -1;
    } else {
        assert(isa<Constant>(v));
        Constant *c = cast<Constant>(v);
        return -(km->getConstantID(c, ki) + 2);
    }
}

KFunction::KFunction(llvm::Function *_function, KModule *km) : function(_function), numArgs(function->arg_size()) {

    legacy::FunctionPassManager pm(_function->getParent());
    pm.add(new IntrinsicFunctionCleanerPass());
    pm.run(*_function);

    unsigned numInstructions = 0;
    for (llvm::Function::iterator bbit = function->begin(), bbie = function->end(); bbit != bbie; ++bbit) {
        BasicBlock *bb = &*bbit;
        basicBlockEntry[bb] = numInstructions;
        numInstructions += bb->size();
    }

    instructions.resize(numInstructions);

    std::map<Instruction *, unsigned> registerMap;

    // The first arg_size() registers are reserved for formals.
    unsigned rnum = numArgs;
    for (llvm::Function::iterator bbit = function->begin(), bbie = function->end(); bbit != bbie; ++bbit) {
        for (llvm::BasicBlock::iterator it = bbit->begin(), ie = bbit->end(); it != ie; ++it)
            registerMap[&*it] = rnum++;
    }
    numRegisters = rnum;

    unsigned i = 0;
    for (llvm::Function::iterator bbit = function->begin(), bbie = function->end(); bbit != bbie; ++bbit) {
        for (llvm::BasicBlock::iterator it = bbit->begin(), ie = bbit->end(); it != ie; ++it) {
            KInstruction *ki;

            switch (it->getOpcode()) {
                case Instruction::GetElementPtr:
                    ki = new KGEPInstruction();
                    break;
                case Instruction::InsertValue:
                    ki = new KInsertValueInstruction();
                    break;
                case Instruction::ExtractValue:
                    ki = new KExtractValueInstruction();
                    break;

                case Instruction::Call:
                case Instruction::Invoke:
                    ki = new KCallInstruction();
                    break;

                default:
                    ki = new KInstruction();
                    break;
            }

            ki->inst = &*it;
            ki->dest = registerMap[&*it];

            if (isa<CallInst>(it) || isa<InvokeInst>(it)) {
                const CallBase &cs = cast<CallBase>(*it);
                Value *val = cs.getCalledOperand();

                unsigned numArgs = cs.arg_size();
                ki->operands = new int[numArgs + 1];
                ki->operands[0] = getOperandNum(val, registerMap, km, ki);
                for (unsigned j = 0; j < numArgs; j++) {
                    Value *v = cs.getArgOperand(j);
                    ki->operands[j + 1] = getOperandNum(v, registerMap, km, ki);
                }
            } else {
                unsigned numOperands = it->getNumOperands();
                ki->operands = new int[numOperands];
                for (unsigned j = 0; j < numOperands; j++) {
                    ki->operands[j] = getOperandNum(it->getOperand(j), registerMap, km, ki);
                }
            }

            ki->owner = this;
            instructions[i++] = ki;
            instrMap.insert(std::make_pair(&*it, ki));
        }
    }
}

KInstruction *KFunction::getInstruction(const llvm::Instruction *instr) const {
    auto it = instrMap.find(instr);
    if (it == instrMap.end()) {
        return nullptr;
    }
    return (*it).second;
}

KFunction::~KFunction() {
    for (auto it : instructions) {
        delete it;
    }
}

} // namespace klee
