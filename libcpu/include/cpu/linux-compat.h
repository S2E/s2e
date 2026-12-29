/// Copyright (c) 2026 Vitaly Chipounov
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy
/// of this software and associated documentation files (the "Software"), to deal
/// in the Software without restriction, including without limitation the rights
/// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
/// copies of the Software, and to permit persons to whom the Software is
/// furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in
/// all copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
/// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
/// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
/// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
/// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
/// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
/// SOFTWARE.

/// @file
/// The parts of the Linux headers that the KVM interface needs, for the hosts
/// that do not have these headers.

#ifndef S2E_CPU_LINUX_COMPAT_H
#define S2E_CPU_LINUX_COMPAT_H

#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/types.h>

// The same underlying types as on 64-bit Linux
typedef int8_t __s8;
typedef uint8_t __u8;
typedef int16_t __s16;
typedef uint16_t __u16;
typedef int32_t __s32;
typedef uint32_t __u32;
typedef long long __s64;
typedef unsigned long long __u64;

typedef __u16 __le16;
typedef __u32 __le32;
typedef __u64 __le64;

#define _BITUL(x)  (1UL << (x))
#define _BITULL(x) (1ULL << (x))

#ifdef __cplusplus
#define __DECLARE_FLEX_ARRAY(type, name) type name[0]
#else
#define __DECLARE_FLEX_ARRAY(type, name) \
    struct {                             \
        struct {                         \
        } __empty_##name;                \
        type name[];                     \
    }
#endif

#endif
