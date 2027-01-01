//===-- Ref.h ---------------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_ADT_REF_H
#define KLEE_ADT_REF_H

#include "llvm/Support/Casting.h"
using llvm::cast;
using llvm::cast_or_null;
using llvm::dyn_cast;
using llvm::dyn_cast_or_null;
using llvm::isa;

#include <assert.h>
#include <iosfwd> // FIXME: Remove this!!!
#include <llvm/Support/raw_ostream.h>

namespace klee {

template <class T> class ref {
    T *ptr;

public:
    // default constructor: create a NULL reference
    ref() : ptr(0) {
    }
    ~ref() {
        dec();
    }

private:
    void inc() const {
        if (ptr)
            ++ptr->refCount;
    }

    void dec() const {
        if (ptr && --ptr->refCount == 0)
            delete ptr;
    }

    bool isNull() const {
        return ptr == nullptr;
    }

public:
    template <class U> friend class ref;

    // constructor from pointer
    ref(T *p) : ptr(p) {
        inc();
    }

    // normal copy constructor
    ref(const ref<T> &r) : ptr(r.ptr) {
        inc();
    }

    // normal move constructor: invoke the move assignment operator
    ref(ref<T> &&r) noexcept : ptr(nullptr) {
        *this = std::move(r);
    }

    // conversion constructor
    template <class U> ref(const ref<U> &r) : ptr(r.ptr) {
        inc();
    }

    // pointer operations
    T *get() const {
        return ptr;
    }

    /* The copy assignment operator must also explicitly be defined,
     * despite a redundant template. */
    ref<T> &operator=(const ref<T> &r) {
        r.inc();
        // Create a copy of the pointer as the
        // referenced object might get destroyed by the following dec(),
        // like in the following example:
        // ````````````````````````
        //    Expr {
        //        ref<Expr> next;
        //    }
        //
        //    ref<Expr> root;
        //    root = root->next;
        // ````````````````````````
        T *saved_ptr = r.ptr;
        dec();
        ptr = saved_ptr;

        return *this;
    }

    template <class U> ref<T> &operator=(const ref<U> &r) {
        r.inc();
        // Create a copy of the pointer as the currently
        // referenced object might get destroyed by the following dec(),
        // like in the following example:
        // ````````````````````````
        //    Expr {
        //        ref<Expr> next;
        //    }
        //
        //    ref<Expr> root;
        //    root = root->next;
        // ````````````````````````

        U *saved_ptr = r.ptr;
        dec();
        ptr = saved_ptr;

        return *this;
    }

    // Move assignment operator
    ref<T> &operator=(ref<T> &&r) noexcept {
        if (this == &r)
            return *this;
        dec();
        ptr = r.ptr;
        r.ptr = nullptr;
        return *this;
    }

    // Move assignment operator
    template <class U> ref<T> &operator=(ref<U> &&r) noexcept {
        if (static_cast<void *>(this) == static_cast<void *>(&r))
            return *this;

        // Do not swap as the types might be not compatible
        // Decrement local counter to not hold reference anymore
        dec();

        // Assign to this ref
        ptr = cast_or_null<T>(r.ptr);

        // Invalidate old ptr
        r.ptr = nullptr;

        // Return this pointer
        return *this;
    }

    T &operator*() const {
        return *ptr;
    }

    T *operator->() const {
        return ptr;
    }

    explicit operator bool() const noexcept {
        return !isNull();
    }

    // assumes non-null arguments
    int compare(const ref &rhs) const {
        assert(!isNull() && !rhs.isNull() && "Invalid call to compare()");
        if (get() == rhs.get()) {
            return 0;
        }
        return get()->compare(*rhs.get());
    }

    // assumes non-null arguments
    bool operator<(const ref &rhs) const {
        return compare(rhs) < 0;
    }
    bool operator==(const ref &rhs) const {
        return compare(rhs) == 0;
    }
    bool operator!=(const ref &rhs) const {
        return !operator==(rhs);
    }
};

template <class T> inline llvm::raw_ostream &operator<<(llvm::raw_ostream &os, const ref<T> &e) {
    os << *e;
    return os;
}

} // end namespace klee

namespace llvm {
// simplify_type implementation for ref<>, which allows dyn_cast from on a
// ref<> to apply to the wrapper type. Conceptually the result of such a
// dyn_cast should probably be a ref of the casted type, but that breaks the
// idiom of initializing a variable to the result of a dyn_cast inside an if
// condition, or we would have to implement operator(bool) for ref<> with
// isNull semantics, which doesn't seem like a good idea.
template <typename T> struct simplify_type<const ::klee::ref<T>> {
    typedef T *SimpleType;
    static SimpleType getSimplifiedValue(const ::klee::ref<T> &Ref) {
        return Ref.get();
    }
};

template <typename T> struct simplify_type<::klee::ref<T>> : public simplify_type<const ::klee::ref<T>> {};
} // namespace llvm

#endif /* KLEE_ADT_REF_H */
