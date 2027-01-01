//===-- ExternalDispatcher.h ------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_INTERPRETER_EXTERNALDISPATCHER_H
#define KLEE_INTERPRETER_EXTERNALDISPATCHER_H

#include <map>
#include <stdint.h>
#include <string>
#include <vector>

#include <llvm/ADT/SmallVector.h>

namespace klee {
class ExternalDispatcher {
private:
public:
    /// The x86-64 calling convention returns up to 64 bits in RAX, and the upper
    /// half of a 128-bit integer in RDX. A function that returns 64 bits or less
    /// can be called through this type, but the upper half is then undefined.
    typedef unsigned __int128 result_t;
    typedef result_t (*external_fcn_t)(...);
    typedef llvm::SmallVector<uint64_t, 8> Arguments;

    ExternalDispatcher();
    virtual ~ExternalDispatcher();

    virtual void *resolveSymbol(const std::string &name);
    virtual bool call(external_fcn_t targetFunction, const Arguments &args, result_t *result, std::stringstream &err);
};
} // namespace klee

#endif
