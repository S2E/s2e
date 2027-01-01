///
/// Copyright (C) 2020, Vitaly Chipounov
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
///

#ifndef KLEE_MEMORY_PAGEPOOL_H
#define KLEE_MEMORY_PAGEPOOL_H

#include "klee/ADT/RefCount.h"
#include "klee/Memory/Pages.h"

#include <boost/intrusive_ptr.hpp>

#include <map>
#include <stdint.h>
#include <unordered_map>

namespace klee {

struct PagePoolDesc {
    static const uint64_t POOL_PAGE_COUNT;
    static const uint64_t POOL_PAGE_SIZE;

    uintptr_t addr;

    PagePoolDesc() : addr(0) {
    }

    bool operator()(uintptr_t a, uintptr_t b) const {
        return a + POOL_PAGE_SIZE <= b;
    }
};

class PagePool;
typedef boost::intrusive_ptr<PagePool> PagePoolPtr;

///
/// \brief The PagePool class manages a pool of 4KB pages
/// that can be allocated individually.
///
/// Calling mmap for single pages is inefficient. Instead, this
/// class uses mmap to allocate larger chunks at once and maintains
/// a bitmap to return individual pages to callers.
///
class PagePool : public RefCount {
    std::map<uintptr_t, PagesPtr, PagePoolDesc> m_map;
    std::unordered_map<uintptr_t, PagesPtr> m_freePages;
    PagesPtr m_cachedPages;

    PagePool() {
    }

    PagesPtr allocatePages();

public:
    static PagePoolPtr create() {
        return PagePoolPtr(new PagePool());
    }

    uint8_t *alloc();

    void free(uint8_t *_ptr);

    /// Returns the pool that ConcreteBuffer uses.
    static PagePoolPtr get();

    inline int getPoolCount() const {
        return m_map.size();
    }

    unsigned getFreePages() const;
};

} // namespace klee

#endif // KLEE_MEMORY_PAGEPOOL_H
