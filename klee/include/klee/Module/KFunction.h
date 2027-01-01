//===-- KFunction.h ---------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_MODULE_KFUNCTION_H
#define KLEE_MODULE_KFUNCTION_H

#include <llvm/ADT/DenseMap.h>

#include <cassert>
#include <map>
#include <vector>

namespace llvm {
class BasicBlock;
class Function;
class Instruction;
} // namespace llvm

namespace klee {

struct KInstruction;
class KModule;

using KInstructions = std::vector<KInstruction *>;
using KBasicBlockEntries = std::map<llvm::BasicBlock *, unsigned>;

class KFunction {
private:
    llvm::Function *function;

    unsigned numArgs, numRegisters;

    KInstructions instructions;

    KBasicBlockEntries basicBlockEntry;
    llvm::DenseMap<const llvm::Instruction *, KInstruction *> instrMap;

    KFunction(const KFunction &);
    KFunction &operator=(const KFunction &);

public:
    explicit KFunction(llvm::Function *, KModule *);
    ~KFunction();

    unsigned getArgRegister(unsigned index) {
        return index;
    }

    unsigned getNumRegisters() const {
        return numRegisters;
    }

    KInstructions &getInstructions() {
        return instructions;
    }

    KInstruction **getInstructionPtr(unsigned num) {
        assert(num < instructions.size());
        return &instructions[num];
    }

    llvm::Function *getFunction() const {
        return function;
    }

    KInstruction *getInstruction(const llvm::Instruction *instr) const;

    unsigned getBbEntry(llvm::BasicBlock *bb) const {
        auto it = basicBlockEntry.find(bb);
        assert(it != basicBlockEntry.end());
        return (*it).second;
    }
};

} // namespace klee

#endif // KLEE_MODULE_KFUNCTION_H
