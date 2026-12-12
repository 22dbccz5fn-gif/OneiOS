// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_if.cpp (G2): network interfaces, routes, the net sysctls (namespace idroid::trap).

use core::ffi::c_int;

use crate::trap::Sys;

/// Declared in bsd_sysctl.cpp.
pub fn net_mib(name: &[c_int], oldp: u64, oldlenp: u64) -> Sys {
    todo_port!("bsd_if.cpp: net_mib", name, oldp, oldlenp)
}
/// Declared in bsd.cpp.
pub fn net_route_write(fd: c_int, buf: u64, len: usize) -> Sys {
    todo_port!("bsd_if.cpp: net_route_write", fd, buf, len)
}
/// Declared in bsd.cpp.
pub fn net_ioctl(fd: c_int, cmd: u32, arg: u64, out: &mut Sys) -> bool {
    todo_port!("bsd_if.cpp: net_ioctl", fd, cmd, arg, out)
}
