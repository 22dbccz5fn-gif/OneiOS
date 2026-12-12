// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/codesign.cpp (G7): code signatures, entitlements, csops.

use core::ffi::CStr;

use crate::trap::{Ctx, Sys};

/// The value of an entitlement in a program's code signature: false when it
/// is absent or false; otherwise out gets its first string, or "true" (out.len() is the C++ cap).
pub fn entitlement(guest_path: &CStr, key: &CStr, out: &mut [u8]) -> bool {
    todo_port!("codesign.cpp: entitlement", guest_path, key, out)
}

/// csops(2) / csops_audittoken(2) (declared in bsd.cpp).
pub fn csops(c: &mut Ctx, a: &[u64]) -> Sys {
    todo_port!("codesign.cpp: csops", c, a)
}
