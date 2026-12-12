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
/// The TCG helpers that S2E adds to the target's helper list.
///
/// The target's helper.h includes this list. cpu/se_helper-gen.h expands it on
/// its own, for code that generates calls to these helpers without the
/// target's list. Like any helper list, this file has no include guard.

#if !defined(CONFIG_SYMBEX)
DEF_HELPER_1(se_opcode, void, i64)
#endif

#if defined(CONFIG_SYMBEX)
DEF_HELPER_1(se_call, void, tl)
DEF_HELPER_2(se_ret, void, tl, int)

DEF_HELPER_2(s2e_tcg_execution_handler, void, ptr, i64)
DEF_HELPER_1(s2e_tcg_custom_instruction_handler, void, i64)
#endif
