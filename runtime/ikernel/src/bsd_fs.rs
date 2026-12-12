// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_fs.cpp (G2): file system calls beyond open/read/write.

use core::ffi::{c_char, c_int, CStr};
use core::mem::{size_of, zeroed};
use core::ptr::{null, read_unaligned, write_unaligned};
use core::sync::atomic::{fence, AtomicU32, AtomicU64, AtomicU8, Ordering::*};

use crate::darwin as d;
use crate::gen::*;
use crate::global::{cbuf, copy_cstr};
use crate::path;
use crate::sys::errno;
use crate::trap::{Ctx, Sys};

#[derive(Clone, Copy)]
struct Mount {
    on: &'static CStr,
    kind: &'static CStr,
    from: &'static CStr,
    flags: u32,
    fsid: i32,
}

const ROOT: Mount = Mount {
    on: c"/",
    kind: c"apfs",
    from: c"com.apple.os.update-0000000000000000@/dev/disk0s1s1",
    flags: 0x1 | 0x1000 | 0x4000 | 0x8000 | 0x800000 | 0x40000000,
    fsid: 0x1000001,
};
const DEV: Mount = Mount { on: c"/dev", kind: c"devfs", from: c"devfs", flags: 0x1000 | 0x100000, fsid: 0x2000002 };
const DATA: Mount = Mount {
    on: c"/private/var",
    kind: c"apfs",
    from: c"/dev/disk0s1s2",
    flags: 0x8 | 0x10 | 0x1000 | 0x8000 | 0x800000,
    fsid: 0x1000002,
};
const PREBOOT: Mount = Mount { on: c"/private/preboot", from: c"/dev/disk0s1s3", fsid: 0x1000003, ..DATA };
const CRYPTEX: Mount = Mount {
    on: c"/System/Cryptexes/OS",
    kind: c"apfs",
    from: c"/dev/disk2s1",
    flags: 0x1 | 0x8 | 0x10 | 0x1000 | 0x8000 | 0x100000,
    fsid: 0x1000004,
};
const MOUNTS: [Mount; 5] = [ROOT, DEV, DATA, PREBOOT, CRYPTEX];
const MAC_MOUNTS: [Mount; 5] = [
    Mount { from: c"/dev/disk0s1s1", flags: 0x1000 | 0x4000 | 0x8000 | 0x800000, ..ROOT },
    DEV,
    Mount { on: c"/System/Volumes/Data", flags: DATA.flags | 0x100000, ..DATA },
    Mount { on: c"/System/Volumes/Preboot", flags: PREBOOT.flags | 0x100000, ..PREBOOT },
    CRYPTEX,
];

fn active_mounts() -> &'static [Mount] {
    if d::g_macos_ssv.load(Relaxed) {
        &MAC_MOUNTS
    } else {
        &MOUNTS
    }
}

fn mount_of(guest: &[u8]) -> Mount {
    let mounts = active_mounts();
    let mut best = mounts[0];
    for &mount in &mounts[1..] {
        let prefix = mount.on.to_bytes();
        if prefix.len() > best.on.to_bytes().len()
            && guest.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
        {
            best = mount;
        }
    }
    best
}

#[repr(C)]
struct Statfs64 {
    bsize: u32,
    iosize: i32,
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    fsid: [i32; 2],
    owner: u32,
    kind: u32,
    flags: u32,
    subtype: u32,
    fstypename: [u8; 16],
    mntonname: [u8; 1024],
    mntfromname: [u8; 1024],
    reserved: [u32; 8],
}

fn statfs64(mount: Mount, hs: &libc::statfs) -> Statfs64 {
    let mut out: Statfs64 = unsafe { zeroed() };
    out.bsize = 4096;
    out.iosize = 1 << 20;
    let scale = |blocks: u64| blocks.wrapping_mul(hs.f_bsize as u64) / u64::from(out.bsize);
    out.blocks = scale(hs.f_blocks as u64);
    out.bfree = scale(hs.f_bfree as u64);
    out.bavail = scale(hs.f_bavail as u64);
    out.files = hs.f_files as u64;
    out.ffree = hs.f_ffree as u64;
    out.kind = if mount.kind == c"apfs" { 0x1a } else { 0x13 };
    out.fsid = [mount.fsid, out.kind as i32];
    out.flags = mount.flags;
    copy_cstr(&mut out.fstypename, mount.kind.to_bytes());
    copy_cstr(&mut out.mntonname, mount.on.to_bytes());
    copy_cstr(&mut out.mntfromname, mount.from.to_bytes());
    out
}

unsafe fn fill_statfs(mount: Mount, host_path: &CStr, out: u64) {
    let mut hs = zeroed();
    libc::statfs(host_path.as_ptr(), &mut hs);
    write_unaligned(out as *mut Statfs64, statfs64(mount, &hs));
}

type PathBuf = [u8; path::kMax];

fn fd_host_path(fd: c_int, out: &mut PathBuf) -> bool {
    let mut proc = [0u8; 64];
    unsafe {
        libc::snprintf(proc.as_mut_ptr().cast(), proc.len(), c"/proc/self/fd/%d".as_ptr(), fd);
        let len = libc::readlink(proc.as_ptr().cast(), out.as_mut_ptr().cast(), out.len() - 1);
        if len <= 0 {
            return false;
        }
        out[len as usize] = 0;
    }
    true
}

fn fd_guest_path(fd: c_int, out: &mut PathBuf) -> c_int {
    let mut host = [0; path::kMax];
    if !fd_host_path(fd, &mut host) {
        return d::EBADF_;
    }
    let host = cbuf(&host).to_bytes();
    let guest = host.strip_prefix(path::root().to_bytes()).unwrap_or(host);
    copy_cstr(out, if guest.is_empty() { b"/" } else { guest });
    0
}

fn at_path(dirfd: c_int, guest: &CStr, follow: bool, host: &mut PathBuf, resolved: Option<&mut PathBuf>) -> c_int {
    if guest.to_bytes().first() == Some(&b'/') || dirfd == d::AT_FDCWD_ {
        return path::resolve(guest, follow, host, resolved, None);
    }
    let mut base = [0; path::kMax];
    let error = fd_guest_path(dirfd, &mut base);
    if error != 0 {
        return error;
    }
    path::resolve(guest, follow, host, resolved, Some(cbuf(&base)))
}

unsafe fn at(dirfd: c_int, addr: u64, follow: bool, host: &mut PathBuf, resolved: Option<&mut PathBuf>) -> c_int {
    if addr == 0 {
        return d::EFAULT_;
    }
    at_path(dirfd, CStr::from_ptr(addr as *const c_char), follow, host, resolved)
}

const INO_CACHE_SIZE: usize = 512;

struct InoCacheSlot {
    seq: AtomicU32,
    key: AtomicU64,
    path: [AtomicU8; 256],
}

static INO_CACHE: [InoCacheSlot; INO_CACHE_SIZE] = [const {
    InoCacheSlot { seq: AtomicU32::new(0), key: AtomicU64::new(0), path: [const { AtomicU8::new(0) }; 256] }
}; INO_CACHE_SIZE];

fn ino_key(fsid: i32, ino: u64) -> u64 {
    (u64::from(fsid as u32) << 48) ^ ino
}

fn record_inode_path(fsid: i32, ino: u64, guest: &CStr) {
    let bytes = guest.to_bytes_with_nul();
    if ino <= 2 || bytes[0] != b'/' || bytes.len() > 256 {
        return;
    }
    let key = ino_key(fsid, ino);
    let slot = &INO_CACHE[key as usize % INO_CACHE_SIZE];
    let seq = slot.seq.load(Relaxed);
    if seq & 1 != 0 || slot.seq.compare_exchange(seq, seq.wrapping_add(1), Acquire, Relaxed).is_err() {
        return;
    }
    fence(Release);
    slot.key.store(key, Relaxed);
    for (dst, &byte) in slot.path.iter().zip(bytes) {
        dst.store(byte, Relaxed);
    }
    slot.seq.store(seq.wrapping_add(2), Release);
}

pub fn mount_point(fsid: i32) -> Option<&'static CStr> {
    active_mounts().iter().find(|m| m.fsid == fsid).map(|m| m.on)
}

pub fn lookup_inode_path(fsid: i32, ino: u64, out: &mut [u8]) -> bool {
    if ino <= 2 {
        return false;
    }
    let key = ino_key(fsid, ino);
    let slot = &INO_CACHE[key as usize % INO_CACHE_SIZE];
    let seq = slot.seq.load(Acquire);
    if seq & 1 != 0 || slot.key.load(Relaxed) != key {
        return false;
    }
    let mut tmp = [0; 256];
    for (dst, src) in tmp.iter_mut().zip(&slot.path) {
        *dst = src.load(Relaxed);
    }
    fence(Acquire);
    let len = tmp[..255].iter().position(|&b| b == 0).unwrap_or(255);
    if slot.seq.load(Relaxed) != seq || len == 0 || len >= out.len() {
        return false;
    }
    out[..=len].copy_from_slice(&tmp[..=len]);
    true
}

pub fn volume_dev(host_path: &CStr) -> i32 {
    let mut root = path::root().to_bytes();
    while root.len() > 1 && root.last() == Some(&b'/') {
        root = &root[..root.len() - 1];
    }
    let host = host_path.to_bytes();
    if let Some(rest) = host.strip_prefix(root) {
        if rest.is_empty() || rest[0] == b'/' {
            return mount_of(rest).fsid;
        }
    }
    if host.strip_prefix(b"/dev").is_some_and(|rest| rest.is_empty() || rest[0] == b'/') {
        return DEV.fsid;
    }
    -1
}

pub fn volume_dev_fd(fd: c_int) -> i32 {
    let mut host = [0; path::kMax];
    if fd_host_path(fd, &mut host) {
        volume_dev(cbuf(&host))
    } else {
        -1
    }
}

pub fn fs_call(_c: &mut Ctx, n: c_int, a: &[u64], out: &mut Sys) -> bool {
    let mut hp = [0; path::kMax];
    let mut guest = [0; path::kMax];
    *out = unsafe {
        match n {
            B_statfs64 | B_fstatfs64 => {
                let e = if n == B_statfs64 {
                    at(d::AT_FDCWD_, a[0], true, &mut hp, Some(&mut guest))
                } else {
                    let e = fd_guest_path(a[0] as c_int, &mut guest);
                    if e == 0 {
                        path::resolve(cbuf(&guest), true, &mut hp, None, None);
                    }
                    e
                };
                if e != 0 {
                    Sys::fail(e)
                } else {
                    let mut mount = mount_of(cbuf(&guest).to_bytes());
                    if mount.on == c"/" && d::is_macos_sealed_guest_path(cbuf(&guest)) {
                        mount.flags |= 0x1 | 0x40000000;
                    }
                    fill_statfs(mount, cbuf(&hp), a[1]);
                    Sys::ok(0)
                }
            }
            B_getfsstat64 => {
                let mounts = active_mounts();
                if a[0] == 0 {
                    Sys::ok(mounts.len() as u64)
                } else {
                    let count = ((a[1] / size_of::<Statfs64>() as u64) as i32).clamp(0, mounts.len() as i32);
                    for (i, &mount) in mounts[..count as usize].iter().enumerate() {
                        path::resolve(mount.on, true, &mut hp, None, None);
                        fill_statfs(mount, cbuf(&hp), a[0] + (i * size_of::<Statfs64>()) as u64);
                    }
                    Sys::ok(count as u64)
                }
            }
            _ => return false,
        }
    };
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::offset_of;

    #[test]
    fn statfs64_layout_and_conversion() {
        assert_eq!(size_of::<Statfs64>(), 2168);
        assert_eq!(offset_of!(Statfs64, fsid), 48);
        assert_eq!(offset_of!(Statfs64, kind), 60);
        assert_eq!(offset_of!(Statfs64, fstypename), 72);
        assert_eq!(offset_of!(Statfs64, mntonname), 88);
        assert_eq!(offset_of!(Statfs64, mntfromname), 1112);
        let mut host: libc::statfs = unsafe { zeroed() };
        host.f_bsize = 8192;
        host.f_blocks = 25;
        host.f_bfree = 9;
        host.f_bavail = 7;
        host.f_files = 50;
        host.f_ffree = 20;
        let out = statfs64(DEV, &host);
        assert_eq!((out.blocks, out.bfree, out.bavail), (50, 18, 14));
        assert_eq!((out.files, out.ffree), (50, 20));
        assert_eq!(out.fsid, [DEV.fsid, 0x13]);
        assert_eq!(cbuf(&out.fstypename), c"devfs");
        assert_eq!(cbuf(&out.mntonname), c"/dev");
        assert_eq!(out.reserved, [0; 8]);
    }
}
