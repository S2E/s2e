/// Copyright (C) 2026  Vitaly Chipounov
/// Copyrights of all contributions belong to their respective owners.
///
/// This library is free software; you can redistribute it and/or
/// modify it under the terms of the GNU Library General Public
/// License as published by the Free Software Foundation; either
/// version 2 of the License, or (at your option) any later version.
///
/// This library is distributed in the hope that it will be useful,
/// but WITHOUT ANY WARRANTY; without even the implied warranty of
/// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
/// Library General Public License for more details.
///
/// You should have received a copy of the GNU Library General Public
/// License along with this library; if not, see <http://www.gnu.org/licenses/>.

/// @file
/// Declares the S2E helpers of cpu/se_helper.h and their gen_helper_*()
/// functions, without the target's helper list.
///
/// A file that includes this header must not also include
/// tcg/exec/helper-gen.h, which defines the same gen_helper_*() functions
/// through the target's list.

#ifndef S2E_CPU_SE_HELPER_GEN_H
#define S2E_CPU_SE_HELPER_GEN_H

#include <tcg/exec/helper-gen-common.h>
#include <tcg/exec/helper-proto-common.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HELPER_H "cpu/se_helper.h"
#include <tcg/exec/helper-gen.h.inc>
#include <tcg/exec/helper-proto.h.inc>
#undef HELPER_H

#ifdef __cplusplus
}
#endif

#endif
