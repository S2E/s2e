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

#ifndef KLEE_MEMORY_PAGES_H
#define KLEE_MEMORY_PAGES_H

#include "klee/ADT/BitArray.h"
#include "klee/ADT/RefCount.h"

#include <boost/intrusive_ptr.hpp>

#include <stddef.h>
#include <stdint.h>

namespace klee {

class Pages;
typedef boost::intrusive_ptr<Pages> PagesPtr;

class Pages : public RefCount {
    static unsigned const PAGE_SIZE = 0x1000;
    BitArrayPtr m_pageStatus;
    uint8_t *m_buffer;
    size_t m_size;

private:
    Pages(unsigned numPages);
    ~Pages();

public:
    static PagesPtr create(unsigned numPages) {
        return PagesPtr(new Pages(numPages));
    }

    inline uint8_t *getBuffer() const {
        return m_buffer;
    }

    uint8_t *alloc();

    void free(uint8_t *addr);

    inline bool empty() const {
        return m_pageStatus->isAllOnes();
    }

    inline bool full() const {
        return m_pageStatus->isAllZeros();
    }

    inline unsigned getFreePagesCount() const {
        return m_pageStatus->getSetBitCount();
    }
};

} // namespace klee

#endif // KLEE_MEMORY_PAGES_H
