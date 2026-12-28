///
/// Copyright (C) 2026, Vitaly Chipounov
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
///
/// Keeps symbolic data out of the Windows random number generator.
///
/// On Windows 7, cng.sys periodically allocates a buffer of up to 128 KB, writes system information
/// at its start, and computes the SHA-256 hash of the whole buffer. It does not initialize the rest
/// of the buffer, which may contain symbolic data from freed memory, such as the input file of a
/// process that exited. Hashing symbolic data creates expressions that are too large to process in a
/// reasonable time.
///
/// This module redirects the calls of cng.sys to ExAllocatePoolWithTag to a function that replaces
/// the symbolic bytes of new buffers with concrete values. S2E redirects the calls when they execute.
/// Guest memory does not change, because Windows may check that its code and data are not modified.

#include <ntddk.h>
#include <s2e/s2e.h>
#include <s2e/GuestCodeHooking.h>

#include "log.h"
#include "rng_hook.h"

/// HookPc is 0 if there is no hook
static S2E_GUEST_HOOK_CALLER s_Hook;

/// Replaces symbolic bytes with concrete values that satisfy the path constraints.
///
/// S2EGetExample() does not add constraints, unlike S2EConcretize(), so the other copies of the
/// symbolic data keep all their possible values. It writes every byte that it is given, so this
/// function calls it only for pages that have symbolic data.
static VOID ReplaceSymbolicData(_Inout_updates_bytes_(Size) PVOID Buffer, _In_ SIZE_T Size)
{
    UINT_PTR Address = (UINT_PTR)Buffer;
    const UINT_PTR End = Address + Size;

    while (Address < End) {
        const UINT_PTR NextPage = (Address & ~(UINT_PTR)(PAGE_SIZE - 1)) + PAGE_SIZE;
        const UINT32 Count = (UINT32)(min(NextPage, End) - Address);

        // S2E cannot access memory that is paged out
        __s2e_touch_buffer((PVOID)Address, Count);

        if (S2EIsSymbolic((PVOID)Address, Count)) {
            S2EGetExample((PVOID)Address, Count);
        }

        Address += Count;
    }
}

static PVOID NTAPI AllocateHook(POOL_TYPE PoolType, SIZE_T NumberOfBytes, ULONG Tag)
{
    // The caller decides whether the allocation must succeed
#pragma warning(suppress : 28160)
    PVOID Buffer = ExAllocatePoolWithTag(PoolType, NumberOfBytes, Tag);
    if (Buffer) {
        ReplaceSymbolicData(Buffer, NumberOfBytes);
    }
    return Buffer;
}

VOID RngHookInstall(_In_ PVOID ImageBase, _In_ ULONG ImageSize)
{
    UNICODE_STRING Name;
    PVOID Allocate;

    // Taking the address of ExAllocatePoolWithTag could give the address of a stub in this driver
    RtlInitUnicodeString(&Name, L"ExAllocatePoolWithTag");
    Allocate = MmGetSystemRoutineAddress(&Name);
    if (!Allocate) {
        LOG("Could not find ExAllocatePoolWithTag\n");
        return;
    }

    s_Hook.Pid = 0; // Kernel space
    s_Hook.CallerStart = (UINT_PTR)ImageBase;
    s_Hook.CallerSize = ImageSize;
    s_Hook.OriginalPc = (UINT_PTR)Allocate;
    s_Hook.HookPc = (UINT_PTR)AllocateHook;
    GuestCodeHookingRegisterCallerHook(&s_Hook);
}

VOID RngHookRemove(VOID)
{
    if (s_Hook.HookPc) {
        GuestCodeHookingUnregisterCallerHook(&s_Hook);
        s_Hook.HookPc = 0;
    }
}
