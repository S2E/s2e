/// Copyright (c) 2017-2018 Cyberhaven
/// Copyright (c) 2011 Dependable Systems Lab, EPFL
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy
/// of this software and associated documentation files (the "Software"), to deal
/// in the Software without restriction, including without limitation the rights
/// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
/// copies of the Software, and to permit persons to whom the Software is
/// furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in all
/// copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
/// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
/// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
/// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
/// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
/// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
/// SOFTWARE.

#ifndef _S2E_SIGNALS_

#define _S2E_SIGNALS_

#include <algorithm>
#include <atomic>
#include <boost/container/small_vector.hpp>
#include <boost/intrusive_ptr.hpp>
#include <cassert>
#include <stdlib.h>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

// #define FASSERT assert
#define FASSERT(x)
#define fsigc sigc

namespace fsigc {

/// Tells how signals and functors pass a parameter of type T. Small trivially
/// copyable values are passed by value. Other objects, such as smart pointers and
/// strings, are passed by constant reference, so that only a handler that takes
/// them by value makes a copy.
template <typename T> struct arg {
    using type = std::conditional_t<std::is_trivially_copyable_v<T> && sizeof(T) <= 16, T, const T &>;
};

/// References stay as they are. T may be an incomplete type here.
template <typename T> struct arg<T &> {
    using type = T &;
};

template <typename T> using arg_t = typename arg<T>::type;

class signal_base {
public:
    // Indicative priority levels that can be used to connect signals
    static const int HIGHEST_PRIORITY = 10;
    static const int HIGH_PRIORITY = 5;
    static const int MEDIUM_PRIORITY = 0;
    static const int LOW_PRIORITY = -5;
    static const int LOWEST_PRIORITY = -10;

    virtual ~signal_base() {
    }

    virtual void disconnect(void *functor) = 0;
};

class functor_refcnt {
private:
    std::atomic<unsigned> m_refCount;

protected:
    functor_refcnt() : m_refCount(0) {
    }

public:
    virtual ~functor_refcnt() {
        assert(m_refCount == 0);
    }

    friend void intrusive_ptr_add_ref(functor_refcnt *ptr) {
        ++ptr->m_refCount;
    }

    friend void intrusive_ptr_release(functor_refcnt *ptr) {
        if (--ptr->m_refCount == 0) {
            delete ptr;
        }
    }
};

typedef boost::intrusive_ptr<functor_refcnt> functor_refcnt_ptr;

class connection {
private:
    functor_refcnt_ptr m_functor;
    signal_base *m_sig;
    bool m_connected;

public:
    connection() {
        m_functor = NULL;
        m_sig = NULL;
        m_connected = false;
    }

    connection(signal_base *sig, const functor_refcnt_ptr &func);
    inline bool connected() const {
        return m_connected;
    }
    void disconnect();
};

template <typename RET, typename... PARAM_TYPES> class functor_base : public functor_refcnt {
protected:
    functor_base() {
    }

public:
    typedef boost::intrusive_ptr<functor_base<RET, PARAM_TYPES...>> functor_base_ptr;

    static functor_base_ptr create() {
        return new functor_base();
    }

    virtual ~functor_base() {
    }

    virtual RET operator()(arg_t<PARAM_TYPES>... params) {
        abort();
    }
};

/// Converts a callable object to a functor that can be connected to a signal.
template <typename CALLABLE, typename RET, typename... PARAM_TYPES>
class functor_impl final : public functor_base<RET, PARAM_TYPES...> {
    CALLABLE m_callable;

public:
    explicit functor_impl(CALLABLE callable) : m_callable(std::move(callable)) {
    }

    RET operator()(arg_t<PARAM_TYPES>... params) override {
        return m_callable(static_cast<arg_t<PARAM_TYPES>>(params)...);
    }
};

/// A function or a method together with its object. It converts to a functor, and
/// bind() can store it by value, so that a bound call needs one virtual call only.
template <typename RET, typename... PARAM_TYPES> struct ptr_callable {
    using params_t = std::tuple<PARAM_TYPES...>;
    using ret_t = RET;

    RET (*func)(PARAM_TYPES...);

    RET operator()(arg_t<PARAM_TYPES>... params) const {
        return (*func)(static_cast<arg_t<PARAM_TYPES>>(params)...);
    }

    operator boost::intrusive_ptr<functor_base<RET, PARAM_TYPES...>>() const {
        return new functor_impl<ptr_callable, RET, PARAM_TYPES...>(*this);
    }
};

template <class T, typename RET, typename... PARAM_TYPES> struct mem_callable {
    using params_t = std::tuple<PARAM_TYPES...>;
    using ret_t = RET;

    T *obj;
    RET (T::*func)(PARAM_TYPES...);

    RET operator()(arg_t<PARAM_TYPES>... params) const {
        return (obj->*func)(static_cast<arg_t<PARAM_TYPES>>(params)...);
    }

    operator boost::intrusive_ptr<functor_base<RET, PARAM_TYPES...>>() const {
        return new functor_impl<mem_callable, RET, PARAM_TYPES...>(*this);
    }
};

template <typename RET, typename... PARAM_TYPES>
inline ptr_callable<RET, PARAM_TYPES...> ptr_fun(RET (*f)(PARAM_TYPES...)) {
    return {f};
}

template <class T, typename RET, typename... PARAM_TYPES>
inline mem_callable<T, RET, PARAM_TYPES...> mem_fun(T &obj, RET (T::*f)(PARAM_TYPES...)) {
    return {&obj, f};
}

/// Calls CALLABLE with the parameters of the signal followed by the bound values.
template <typename CALLABLE, typename... BOUND> class bound_callable {
    using all_params_t = typename CALLABLE::params_t;
    using ret_t = typename CALLABLE::ret_t;
    static constexpr size_t signal_params = std::tuple_size_v<all_params_t> - sizeof...(BOUND);

    CALLABLE m_callable;
    std::tuple<BOUND...> m_bound;

    template <size_t... I>
    static boost::intrusive_ptr<functor_base<ret_t, std::tuple_element_t<I, all_params_t>...>>
    make_functor(const bound_callable &self, std::index_sequence<I...>) {
        return new functor_impl<bound_callable, ret_t, std::tuple_element_t<I, all_params_t>...>(self);
    }

public:
    bound_callable(CALLABLE callable, BOUND... bound) : m_callable(callable), m_bound(std::move(bound)...) {
    }

    template <typename... ARGS> ret_t operator()(ARGS &&...args) {
        return std::apply([&](auto &...bound) { return m_callable(std::forward<ARGS>(args)..., bound...); }, m_bound);
    }

    template <typename... PARAM_TYPES> operator boost::intrusive_ptr<functor_base<ret_t, PARAM_TYPES...>>() const {
        return make_functor(*this, std::make_index_sequence<signal_params>());
    }
};

namespace detail {
template <typename CALLABLE, size_t... I, typename... ARGS>
auto bind_impl(CALLABLE f, std::index_sequence<I...>, ARGS... args) {
    using params_t = typename CALLABLE::params_t;
    constexpr size_t first = std::tuple_size_v<params_t> - sizeof...(ARGS);
    // Convert to the parameter types of the handler now, rather than on each call.
    return bound_callable<CALLABLE, std::decay_t<std::tuple_element_t<first + I, params_t>>...>(f, std::move(args)...);
}
} // namespace detail

/// Fixes the last parameters of a function or method.
template <typename CALLABLE, typename... ARGS> auto bind(CALLABLE f, ARGS... args) {
    static_assert(sizeof...(ARGS) <= std::tuple_size_v<typename CALLABLE::params_t>, "Too many bound arguments");
    return detail::bind_impl(f, std::index_sequence_for<ARGS...>(), std::move(args)...);
}

template <typename RET, typename... PARAM_TYPES> class signal : public signal_base {
public:
    typedef boost::intrusive_ptr<functor_base<RET, PARAM_TYPES...>> func_t;

private:
    unsigned m_activeSignals;
    unsigned m_deletedSignals;

    // Each signal has a priority. Any new signal will be inserted
    // in the list according to its priority.
    // Higher priorities go first in the list.
    struct entry {
        func_t func;
        int priority;
        bool connected;
    };

    // Most signals have few handlers, and S2E creates at least one signal for
    // each translation block, so keep little space inside of the object.
    boost::container::small_vector<entry, 2> m_funcs;

    void cleanup() {
        m_funcs.erase(std::remove_if(m_funcs.begin(), m_funcs.end(), [](const entry &e) { return !e.connected; }),
                      m_funcs.end());
        m_deletedSignals = 0;
    }

public:
    signal() {
        m_activeSignals = 0;
        m_deletedSignals = 0;
    }

    signal(const signal &one) {
        m_activeSignals = one.m_activeSignals;
        m_deletedSignals = one.m_deletedSignals;
        m_funcs = one.m_funcs;
    }

    virtual ~signal() {
    }

    virtual void disconnect(void *functor) {
        assert(m_activeSignals > 0);

        for (auto &e : m_funcs) {
            if (e.connected && e.func == functor) {
                --m_activeSignals;
                ++m_deletedSignals;
                // The handler may be disconnecting itself, so keep the functor
                // and its bound arguments until emit() calls cleanup().
                e.connected = false;
                break;
            }
        }
    }

    connection connect(func_t fcn, int priority = MEDIUM_PRIORITY) {
        ++m_activeSignals;
        connection ret(this, fcn);

        auto it = m_funcs.begin();
        while (it != m_funcs.end() && it->priority >= priority) {
            ++it;
        }

        m_funcs.insert(it, entry{std::move(fcn), priority, true});
        return ret;
    }

    bool empty() const {
        return m_funcs.size() == 0;
    }

    void emit(arg_t<PARAM_TYPES>... params) {
        // A handler may connect to this signal and move the array, so do not
        // keep iterators or references to its entries.
        for (size_t i = 0; i < m_funcs.size(); ++i) {
            if (m_funcs[i].connected) {
                (*m_funcs[i].func)(params...);
            }
        }

        // cleanup() is not inlined, and some signals are emitted for each translation block
        if (m_deletedSignals > 0) {
            cleanup();
        }
    }

    // This is intended for optimization purposes only.
    // The softmmu code needs to check whether there are signals registered
    // for memory tracing. To avoid going through several layers of code,
    // this function returns a pointer to the internal field.
    unsigned *getActiveSignalsPtr() {
        return &m_activeSignals;
    }
};

} // namespace fsigc
#endif
