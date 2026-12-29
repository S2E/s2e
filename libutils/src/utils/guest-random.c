///
/// Copyright (C) 2026, Cyberhaven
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

/// @file
/// Random bytes for the guest, such as the result of the RDRAND and RDSEED
/// instructions. This replaces upstream's util/guest-random.c, which needs
/// QEMU's crypto library. The bytes come from the host's getrandom() system
/// call, or from arc4random_buf() on macOS. There is no deterministic mode
/// (upstream's -seed option), so the qemu_guest_random_seed_*() functions of
/// guest-random.h are not defined.

#include <errno.h>
#include <stdlib.h>
#include <sys/random.h>

#include <qapi/error.h>
#include <utils/guest-random.h>
#include <utils/osdep.h>

int qemu_guest_getrandom(void *buf, size_t len, Error **errp) {
#ifdef CONFIG_DARWIN
    arc4random_buf(buf, len);
    return 0;
#else
    uint8_t *p = buf;

    while (len > 0) {
        ssize_t n = getrandom(p, len, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            error_setg_errno(errp, errno, "getrandom failed");
            return -1;
        }
        p += n;
        len -= n;
    }
    return 0;
#endif
}

void qemu_guest_getrandom_nofail(void *buf, size_t len) {
    if (qemu_guest_getrandom(buf, len, NULL) < 0) {
        abort();
    }
}
