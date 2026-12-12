// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_net.cpp (G2): sockets (namespace idroid::trap). The functions below are declared in bsd.cpp,
//! bsd_sysctl.cpp or bsd_if.cpp.

use core::ffi::c_int;

use crate::trap::Sys;

/// Whether a socket address is the loopback (declared in bsd_if.cpp).
pub fn net_loopback(addr: &libc::sockaddr_storage) -> bool {
    todo_port!("bsd_net.cpp: net_loopback", addr)
}
pub fn net_route_fd(fd: c_int) -> bool {
    todo_port!("bsd_net.cpp: net_route_fd", fd)
}
pub fn net_fd_closed(fd: c_int) {
    todo_port!("bsd_net.cpp: net_fd_closed", fd)
}
pub fn net_lo_closing(fd: c_int) -> c_int {
    todo_port!("bsd_net.cpp: net_lo_closing", fd)
}
pub fn net_lo_reconnect(fd: c_int) -> bool {
    todo_port!("bsd_net.cpp: net_lo_reconnect", fd)
}
pub fn net_lo_closed(port: c_int) {
    todo_port!("bsd_net.cpp: net_lo_closed", port)
}
/// Declared in bsd_sysctl.cpp.
pub fn resolve4(a: &[u64]) -> Sys {
    todo_port!("bsd_net.cpp: resolve4", a)
}
/// Returns true if n is one of the calls here, with its result in *out.
pub fn net_call(n: c_int, a: &[u64], out: &mut Sys) -> bool {
    todo_port!("bsd_net.cpp: net_call", n, a, out)
}
