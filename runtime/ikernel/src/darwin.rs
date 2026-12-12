// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/darwin.h, kernel/darwin.cpp (G7). Darwin ABI values the kernel speaks to the guest, and conversions from
//! Linux's.

use core::ffi::{c_int, CStr};
use core::mem::size_of;
use core::sync::atomic::AtomicBool;

// errno (Darwin values; suffixed to avoid the host's macros).
pub const EPERM_: c_int = 1;
pub const ENOENT_: c_int = 2;
pub const ESRCH_: c_int = 3;
pub const EINTR_: c_int = 4;
pub const EIO_: c_int = 5;
pub const EBADF_: c_int = 9;
pub const ECHILD_: c_int = 10;
pub const EDEADLK_: c_int = 11;
pub const ENOMEM_: c_int = 12;
pub const EACCES_: c_int = 13;
pub const EFAULT_: c_int = 14;
pub const EBUSY_: c_int = 16;
pub const EEXIST_: c_int = 17;
pub const EXDEV_: c_int = 18;
pub const ENXIO_: c_int = 6;
pub const ENOTDIR_: c_int = 20;
pub const EISDIR_: c_int = 21;
pub const EINVAL_: c_int = 22;
pub const EMFILE_: c_int = 24;
pub const ENOTTY_: c_int = 25;
pub const ENOSPC_: c_int = 28;
pub const ESPIPE_: c_int = 29;
pub const EROFS_: c_int = 30;
pub const EPIPE_: c_int = 32;
pub const ERANGE_: c_int = 34;
pub const EAGAIN_: c_int = 35;
pub const EINPROGRESS_: c_int = 36;
pub const EALREADY_: c_int = 37;
pub const ENOTSOCK_: c_int = 38;
pub const ENOPROTOOPT_: c_int = 42;
pub const EPROTONOSUPPORT_: c_int = 43;
pub const ENOTSUP_: c_int = 45;
pub const EAFNOSUPPORT_: c_int = 47;
pub const EADDRNOTAVAIL_: c_int = 49;
pub const ETIMEDOUT_: c_int = 60;
pub const ECONNREFUSED_: c_int = 61;
pub const ELOOP_: c_int = 62;
pub const ENAMETOOLONG_: c_int = 63;
pub const ENOTEMPTY_: c_int = 66;
pub const ENOLCK_: c_int = 77;
pub const ENOSYS_: c_int = 78;
pub const EOVERFLOW_: c_int = 84;
pub const ECANCELED_: c_int = 89;
pub const ENOATTR_: c_int = 93;
pub const EOPNOTSUPP_: c_int = 102;
pub const EOWNERDEAD_: c_int = 105;

/// Linux errno -> Darwin errno.
pub fn err(linux_errno: c_int) -> c_int {
    todo_port!("darwin.cpp: err", linux_errno)
}

// open(2) flags.
pub const O_RDONLY_: c_int = 0;
pub const O_WRONLY_: c_int = 1;
pub const O_RDWR_: c_int = 2;
pub const O_ACCMODE_: c_int = 3;
pub const O_NONBLOCK_: c_int = 0x4;
pub const O_APPEND_: c_int = 0x8;
pub const O_SHLOCK_: c_int = 0x10;
pub const O_EXLOCK_: c_int = 0x20;
pub const O_ASYNC_: c_int = 0x40;
pub const O_NOFOLLOW_: c_int = 0x100;
pub const O_CREAT_: c_int = 0x200;
pub const O_TRUNC_: c_int = 0x400;
pub const O_EXCL_: c_int = 0x800;
pub const O_EVTONLY_: c_int = 0x8000;
pub const O_NOCTTY_: c_int = 0x20000;
pub const O_DIRECTORY_: c_int = 0x100000;
pub const O_SYMLINK_: c_int = 0x200000;
pub const O_DSYNC_: c_int = 0x400000;
pub const O_CLOEXEC_: c_int = 0x1000000;
pub const O_CLOFORK_: c_int = 0x8000000;
pub const O_NOFOLLOW_ANY_: c_int = 0x20000000;

pub fn open_flags_to_linux(darwin_flags: c_int) -> c_int {
    todo_port!("darwin.cpp: open_flags_to_linux", darwin_flags)
}

// mmap(2).
pub const MAP_SHARED_: c_int = 0x1;
pub const MAP_PRIVATE_: c_int = 0x2;
pub const MAP_FIXED_: c_int = 0x10;
pub const MAP_NORESERVE_: c_int = 0x40;
pub const MAP_JIT_: c_int = 0x800;
pub const MAP_ANON_: c_int = 0x1000;
pub const MAP_TPRO_: c_int = 0x80000;

pub const AT_FDCWD_: c_int = -2;
pub const AT_SYMLINK_NOFOLLOW_: c_int = 0x20;
pub const AT_REMOVEDIR_: c_int = 0x80;

/// struct timespec (Darwin, 64-bit).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct timespec_ {
    pub sec: i64,
    pub nsec: i64,
}

/// struct stat64 (Darwin, 144 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct stat64_ {
    pub dev: i32,
    pub mode: u16,
    pub nlink: u16,
    pub ino: u64,
    pub uid: u32,
    pub gid: u32,
    pub rdev: i32,
    pub pad0: i32,
    pub atime: timespec_,
    pub mtime: timespec_,
    pub ctime: timespec_,
    pub birthtime: timespec_,
    pub size: i64,
    pub blocks: i64,
    pub blksize: i32,
    pub flags: u32,
    pub gen: u32,
    pub lspare: i32,
    pub qspare: [i64; 2],
}
const _: () = assert!(size_of::<stat64_>() == 144);

pub fn stat_from_linux(in_: &libc::stat, out: &mut stat64_) {
    todo_port!("darwin.cpp: stat_from_linux", in_, out)
}

pub const kBlobLinks: &CStr = c"user.idroid.bloblinks";

/// Darwin's dev_t from Linux's: the major in the top 8 bits, the minor in the low 24.
pub fn dev_from_linux(dev: u64) -> i32 {
    todo_port!("darwin.cpp: dev_from_linux", dev)
}

/// The guest runs as root, the host process as an ordinary user: permission bits that
/// would lock the owner out (a 0555 directory, a 0444 file) are kept on the host with
/// owner access added, and the guest's own mode lives in the xattr user.idroid.mode.
/// Either a host path (lchmod semantics when !follow) or an fd (host_path None).
pub fn set_guest_mode(host_path: Option<&CStr>, fd: c_int, mode: u32, follow: bool) -> c_int {
    todo_port!("darwin.cpp: set_guest_mode", host_path, fd, mode, follow)
}

/// Puts the guest's mode into a host stat result (owner/mode lookups can be skipped when unneeded).
pub fn apply_guest_mode(
    st: &mut libc::stat,
    host_path: Option<&CStr>,
    fd: c_int,
    follow: bool,
    need_owner: bool,
    need_mode: bool,
) {
    todo_port!("darwin.cpp: apply_guest_mode", st, host_path, fd, follow, need_owner, need_mode)
}

/// Guest file owner (kept in an xattr; the host's is the App's). A new file is its creator's.
/// Returns 0 or a Darwin errno when the owner could not be recorded (a symbolic link's
/// cannot: Linux gives a link no user xattrs, and answers EPERM).
pub fn set_owner(host_path: Option<&CStr>, fd: c_int, uid: u32, gid: u32, follow: bool, is_new: bool) -> c_int {
    todo_port!("darwin.cpp: set_owner", host_path, fd, uid, gid, follow, is_new)
}

/// BSD file flags (chflags/fchflags, e.g. UF_DATAVAULT), persisted in user.idroid.flags.
pub fn set_guest_flags(host_path: Option<&CStr>, fd: c_int, flags: u32, follow: bool) -> c_int {
    todo_port!("darwin.cpp: set_guest_flags", host_path, fd, flags, follow)
}

pub fn get_guest_flags(host_path: Option<&CStr>, fd: c_int, follow: bool) -> u32 {
    todo_port!("darwin.cpp: get_guest_flags", host_path, fd, follow)
}

/// True when running a macOS guest whose immutable System trees carry SF_RESTRICTED.
pub static g_macos_ssv: AtomicBool = AtomicBool::new(false);

/// True when a guest path, host path, or open fd targets the read-only sealed macOS System
/// volume (/System outside /System/Volumes/Data, /usr, /bin, /sbin).
pub fn is_macos_sealed_guest_path(guest_path: &CStr) -> bool {
    todo_port!("darwin.cpp: is_macos_sealed_guest_path", guest_path)
}

pub fn is_macos_sealed_host_path(host_path: &CStr) -> bool {
    todo_port!("darwin.cpp: is_macos_sealed_host_path", host_path)
}

pub fn is_macos_sealed_fd(fd: c_int) -> bool {
    todo_port!("darwin.cpp: is_macos_sealed_fd", fd)
}

/// darwin.cpp's external helper (not in darwin.h): the owner a file without the owner xattr has.
pub fn default_owner(host_path: Option<&CStr>, fd: c_int) -> u32 {
    todo_port!("darwin.cpp: default_owner", host_path, fd)
}

/// darwin.cpp's external helper (not in darwin.h).
pub fn is_immutable_system_path(host_path: Option<&CStr>) -> bool {
    todo_port!("darwin.cpp: is_immutable_system_path", host_path)
}
