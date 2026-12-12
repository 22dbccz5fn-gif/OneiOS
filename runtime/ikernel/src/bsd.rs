// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd.cpp (G1): BSD system calls, the dispatcher `trap::bsd` for every positive call number. Its forward
//! declarations of other files' functions (sysctl, proc_info, net_*, fs_call, misc_call, csops, ...) are declared in
//! their owning modules (bsd_sysctl, bsd_proc, bsd_net, bsd_if, bsd_fs, bsd_misc, codesign).

use core::ffi::c_int;

use crate::trap::{Ctx, Sys};

/// Implemented per family: a BSD call's result. `a` is the call's arguments (9 words).
pub fn bsd(c: &mut Ctx, num: c_int, a: &[u64]) -> Sys {
    todo_port!("bsd.cpp: bsd", c, num, a)
}

/// In a forked child: forget the parent's psynch mutex handoffs.
pub fn reset_sync_after_fork() {
    todo_port!("bsd.cpp: reset_sync_after_fork")
}
