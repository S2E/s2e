//===-- InterpreterException.h ----------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_INTERPRETER_INTERPRETEREXCEPTION_H
#define KLEE_INTERPRETER_INTERPRETEREXCEPTION_H

#include <stdexcept>
#include <string>

namespace klee {

/// Thrown when an interpreter cannot continue the execution of a state.
class InterpreterException : public std::runtime_error {
public:
    explicit InterpreterException(const std::string &msg) : std::runtime_error(msg) {
    }
};

} // namespace klee

#endif // KLEE_INTERPRETER_INTERPRETEREXCEPTION_H
