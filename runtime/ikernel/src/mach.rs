// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/mach.cpp (G3): the Mach traps (`trap::mach`) and namespace idroid::mach.

use core::ffi::c_int;

use crate::trap::Ctx;

/// Implemented per family: a Mach trap's kern_return_t. `a` is the trap's arguments (9 words).
pub fn mach(c: &mut Ctx, num: c_int, a: &[u64]) -> u64 {
    todo_port!("mach.cpp: mach", c, num, a)
}

/// namespace idroid::mach: thread ports and reply ports are allocated by the IPC layer.
pub fn new_port_name() -> u32 {
    todo_port!("mach.cpp: mach::new_port_name")
}
