// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_sysctl.cpp (G1): sysctl, sysctlbyname, and copyin/copyout (namespace idroid::trap).

use core::ffi::c_void;

use crate::trap::{Ctx, Sys};

/// The guest's memory as XNU's copyin/copyout reach it: false where the
/// bytes are not the guest's or not mapped, which is EFAULT for the caller.
pub fn copy_in(dst: *mut c_void, src: u64, n: usize) -> bool {
    todo_port!("bsd_sysctl.cpp: copy_in", dst, src, n)
}
pub fn copy_out(dst: u64, src: *const c_void, n: usize) -> bool {
    todo_port!("bsd_sysctl.cpp: copy_out", dst, src, n)
}

/// sysctl(2) (declared in bsd.cpp).
pub fn sysctl(c: &mut Ctx, a: &[u64]) -> Sys {
    todo_port!("bsd_sysctl.cpp: sysctl", c, a)
}
/// sysctlbyname(2) (declared in bsd.cpp).
pub fn sysctlbyname(c: &mut Ctx, a: &[u64]) -> Sys {
    todo_port!("bsd_sysctl.cpp: sysctlbyname", c, a)
}
