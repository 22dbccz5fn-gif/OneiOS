// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_misc.cpp (G1): the other BSD calls (namespace idroid::trap).

use core::ffi::c_int;

use crate::trap::{Ctx, Sys};

/// The audit user id (auid) for an audit session id, or -1 (AU_DEFAUDITID).
pub fn audit_auid_of(asid: i32) -> i32 {
    todo_port!("bsd_misc.cpp: audit_auid_of", asid)
}

/// Returns true if n is one of the calls here, with its result in *out (declared in bsd.cpp).
pub fn misc_call(c: &mut Ctx, n: c_int, a: &[u64], out: &mut Sys) -> bool {
    todo_port!("bsd_misc.cpp: misc_call", c, n, a, out)
}
