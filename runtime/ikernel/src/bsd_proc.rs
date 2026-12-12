// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_proc.cpp (G1): proc_info (namespace idroid::trap).

use crate::trap::{Ctx, Sys};

/// proc_info(2) (declared in bsd.cpp).
pub fn proc_info(c: &mut Ctx, a: &[u64]) -> Sys {
    todo_port!("bsd_proc.cpp: proc_info", c, a)
}
/// proc_info_extended_id(2) (declared in bsd.cpp).
pub fn proc_info_extended_id(c: &mut Ctx, a: &[u64]) -> Sys {
    todo_port!("bsd_proc.cpp: proc_info_extended_id", c, a)
}
