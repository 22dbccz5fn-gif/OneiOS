// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_fd.h, kernel/bsd_fd.cpp (G1): file-descriptor BSD calls, kept apart from the arm64 trap layer
//! so host tests can run them.

use core::ffi::c_int;

/// getdirentries64(2): reads fd's directory entries into out (out.len() is the C++ cap), each packed as
/// Darwin's struct dirent (64-bit inode). base, when given, is set to the directory
/// offset the block starts at - XNU's basep, which libc's telldir cookies are fixed up
/// from. Returns the byte count, or -1 with *err a Darwin errno.
pub fn getdirentries64(fd: c_int, out: &mut [u8], base: Option<&mut i64>, err: &mut c_int) -> i64 {
    todo_port!("bsd_fd.cpp: getdirentries64", fd, out, base, err)
}
