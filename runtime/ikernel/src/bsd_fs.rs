// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_fs.cpp (G2): file system calls (namespace idroid::trap).

use core::ffi::{c_int, CStr};

use crate::trap::{Ctx, Sys};

/// The device number of the volume a file is on: what stat's st_dev, the
/// first word of an fsid (statfs, getattrlist) and dyld's file identities all are, one per
/// guest mount. By host path (resolved, as path::resolve leaves it); -1 when
/// the file is outside the guest's root (pipes, sockets, the host's device nodes).
/// C++: volume_dev(const char*).
pub fn volume_dev(host_path: &CStr) -> i32 {
    todo_port!("bsd_fs.cpp: volume_dev(const char*)", host_path)
}
/// C++: volume_dev(int): by descriptor.
pub fn volume_dev_fd(fd: c_int) -> i32 {
    todo_port!("bsd_fs.cpp: volume_dev(int)", fd)
}

/// The mount point of the volume with this fsid (None: none). Declared in bsd.cpp.
pub fn mount_point(fsid: i32) -> Option<&'static CStr> {
    todo_port!("bsd_fs.cpp: mount_point", fsid)
}
/// Declared in bsd.cpp. out.len() is the C++ cap.
pub fn lookup_inode_path(fsid: i32, ino: u64, out: &mut [u8]) -> bool {
    todo_port!("bsd_fs.cpp: lookup_inode_path", fsid, ino, out)
}
/// Returns true if n is one of the calls here, with its result in *out. Declared in bsd.cpp.
pub fn fs_call(c: &mut Ctx, n: c_int, a: &[u64], out: &mut Sys) -> bool {
    todo_port!("bsd_fs.cpp: fs_call", c, n, a, out)
}
