//===-- ExternalDispatcher.cpp --------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include <klee/Interpreter/ExternalDispatcher.h>
#include <llvm/Support/DynamicLibrary.h>

#include <iostream>
#include <setjmp.h>
#include <signal.h>
#include <sstream>

namespace klee {

ExternalDispatcher::ExternalDispatcher() {
}

ExternalDispatcher::~ExternalDispatcher() {
}

void *ExternalDispatcher::resolveSymbol(const std::string &name) {
    const char *str = name.c_str();

    // We use this to validate that function names can be resolved so we
    // need to match how the JIT does it. Unfortunately we can't
    // directly access the JIT resolution function
    // JIT::getPointerToNamedFunction so we emulate the important points.

    if (str[0] == 1) { // asm specifier, skipped
        ++str;
    }

    void *addr = llvm::sys::DynamicLibrary::SearchForAddressOfSymbol(str);
    if (addr) {
        return addr;
    }

    // If it has an asm specifier and starts with an underscore we retry
    // without the underscore. I (DWD) don't know why.
    if (name[0] == 1 && str[0] == '_') {
        ++str;
        addr = llvm::sys::DynamicLibrary::SearchForAddressOfSymbol(str);
    }

    return addr;
}

/// Calls a function that takes its arguments in registers or on the stack as
/// 64-bit integers.
///
/// On Apple silicon, the caller passes all variadic arguments on the stack. A
/// function with a fixed number of arguments expects the first eight in
/// registers, so the call must go through a type without the ellipsis there.
template <typename... Args>
static ExternalDispatcher::result_t callFunction(ExternalDispatcher::external_fcn_t targetFunction, Args... args) {
#if defined(__APPLE__) && defined(__aarch64__)
    return reinterpret_cast<ExternalDispatcher::result_t (*)(Args...)>(targetFunction)(args...);
#else
    return targetFunction(args...);
#endif
}

bool ExternalDispatcher::call(external_fcn_t targetFunction, const Arguments &args, result_t *result,
                              std::stringstream &err) {

    switch (args.size()) {
        case 0:
            *result = callFunction(targetFunction);
            break;
        case 1:
            *result = callFunction(targetFunction, args[0]);
            break;
        case 2:
            *result = callFunction(targetFunction, args[0], args[1]);
            break;
        case 3:
            *result = callFunction(targetFunction, args[0], args[1], args[2]);
            break;
        case 4:
            *result = callFunction(targetFunction, args[0], args[1], args[2], args[3]);
            break;
        case 5:
            *result = callFunction(targetFunction, args[0], args[1], args[2], args[3], args[4]);
            break;
        case 6:
            *result = callFunction(targetFunction, args[0], args[1], args[2], args[3], args[4], args[5]);
            break;
        case 7:
            *result = callFunction(targetFunction, args[0], args[1], args[2], args[3], args[4], args[5], args[6]);
            break;
        case 8:
            *result =
                callFunction(targetFunction, args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7]);
            break;
        case 9:
            *result = callFunction(targetFunction, args[0], args[1], args[2], args[3], args[4], args[5], args[6],
                                   args[7], args[8]);
            break;
        case 10:
            *result = callFunction(targetFunction, args[0], args[1], args[2], args[3], args[4], args[5], args[6],
                                   args[7], args[8], args[9]);
            break;
        case 11:
            *result = callFunction(targetFunction, args[0], args[1], args[2], args[3], args[4], args[5], args[6],
                                   args[7], args[8], args[9], args[10]);
            break;
        case 12:
            *result = callFunction(targetFunction, args[0], args[1], args[2], args[3], args[4], args[5], args[6],
                                   args[7], args[8], args[9], args[10], args[11]);
            break;
        case 13:
            *result = callFunction(targetFunction, args[0], args[1], args[2], args[3], args[4], args[5], args[6],
                                   args[7], args[8], args[9], args[10], args[11], args[12]);
            break;
        case 14:
            *result = callFunction(targetFunction, args[0], args[1], args[2], args[3], args[4], args[5], args[6],
                                   args[7], args[8], args[9], args[10], args[11], args[12], args[13]);
            break;
        case 15:
            *result = callFunction(targetFunction, args[0], args[1], args[2], args[3], args[4], args[5], args[6],
                                   args[7], args[8], args[9], args[10], args[11], args[12], args[13], args[14]);
            break;
        default: {
            err << "External function has too many parameters";
            return false;
        }
    }

    return true;
}
} // namespace klee
