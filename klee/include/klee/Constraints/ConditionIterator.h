/*
 * S2E Selective Symbolic Execution Platform
 *
 * Copyright (c) 2014, Dependable Systems Laboratory, EPFL
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *     * Redistributions of source code must retain the above copyright
 *       notice, this list of conditions and the following disclaimer.
 *     * Redistributions in binary form must reproduce the above copyright
 *       notice, this list of conditions and the following disclaimer in the
 *       documentation and/or other materials provided with the distribution.
 *     * Neither the name of the Dependable Systems Laboratory, EPFL nor the
 *       names of its contributors may be used to endorse or promote products
 *       derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE DEPENDABLE SYSTEMS LABORATORY, EPFL BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
 * ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#ifndef KLEE_CONSTRAINTS_CONDITIONITERATOR_H
#define KLEE_CONSTRAINTS_CONDITIONITERATOR_H

#include "klee/Constraints/ConditionNode.h"

#include <iterator>

namespace klee {
class ConditionIterator;
} // namespace klee

namespace std {
template <> struct iterator_traits<klee::ConditionIterator> {
    using value_type = klee::ConditionNode;
};
} // namespace std

namespace klee {

class ConditionIterator {
public:
    ConditionIterator(const ConditionNodeRef node) : node_(node) {
    }

    void operator++() {
        node_ = node_->parent();
    }

    void operator++(int) {
        node_ = node_->parent();
    }

    bool operator==(ConditionIterator other) const {
        return node_ == other.node_;
    }

    bool operator!=(ConditionIterator other) const {
        return node_ != other.node_;
    }

    const ref<Expr> operator*() const {
        return node_->expr();
    }

private:
    ConditionNodeRef node_;
};

} // namespace klee

#endif // KLEE_CONSTRAINTS_CONDITIONITERATOR_H
