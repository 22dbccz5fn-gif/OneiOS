// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_lock.h, kernel/bsd_lock.cpp (G1): fcntl's advisory record locks (namespace idroid::trap).

use core::ffi::c_int;

use crate::trap::Sys;

/// The fcntl commands that lock: F_GETLK, F_SETLK, F_SETLKW, F_SETLKWTIMEOUT and their
/// F_OFD_* variants. arg is the guest address of Darwin's struct flock (struct
/// flocktimeout for the timed ones).
pub fn do_fcntl_lock(fd: c_int, cmd: c_int, arg: u64) -> Sys {
    todo_port!("bsd_lock.cpp: do_fcntl_lock", fd, cmd, arg)
}
