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

#include <klee/Memory/Pages.h>

#include <sys/mman.h>

#include <cassert>
#include <new>

namespace klee {

Pages::Pages(unsigned numPages) : m_buffer(nullptr), m_size(0) {
    assert(numPages > 0);
    m_size = numPages * PAGE_SIZE;
    m_buffer = (uint8_t *) mmap(NULL, m_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m_buffer == MAP_FAILED) {
        throw std::bad_alloc();
    }
    m_pageStatus = BitArray::create(numPages, true);
}

Pages::~Pages() {
    munmap(m_buffer, m_size);
}

uint8_t *Pages::alloc() {
    unsigned index;
    if (!m_pageStatus->findFirstSet(index)) {
        return nullptr;
    }

    m_pageStatus->unset(index);
    auto ret = getBuffer() + index * PAGE_SIZE;
    assert(ret >= getBuffer());
    return ret;
}

void Pages::free(uint8_t *addr) {
    assert(addr >= getBuffer() && addr < getBuffer() + m_size);
    ptrdiff_t offset = addr - getBuffer();
    auto page = offset / PAGE_SIZE;
    assert(!m_pageStatus->get(page));
    m_pageStatus->set(page);
}

} // namespace klee
