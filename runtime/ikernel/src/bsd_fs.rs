// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_fs.cpp (G2): file system calls beyond open/read/write.

use core::ffi::{c_char, c_int, CStr};
use core::mem::{size_of, size_of_val, zeroed};
use core::ptr::{null_mut, read_unaligned, write_unaligned};
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering::*};

use crate::darwin as d;
use crate::gen::*;
use crate::global::{cbuf, copy_cstr};
use crate::path;
use crate::proc;
use crate::sys::errno;
use crate::trap::{bsd_name, copy_in, Ctx, Sys};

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
    let mut hp2 = [0; path::kMax];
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
            B_clonefileat | B_fclonefileat => {
                // clonefileat(src_dirfd, src, dst_dirfd, dst, flags); fclonefileat(srcfd, dst_dirfd,
                // dst, flags). Flags: CLONE_NOFOLLOW 1, CLONE_NOOWNERCOPY 2, CLONE_ACL 4.
                let byfd = n == B_fclonefileat;
                let fl = a[if byfd { 3 } else { 4 }] as u32;
                let e = if byfd {
                    let mut g = [0; path::kMax];
                    let e = fd_guest_path(a[0] as c_int, &mut g);
                    if e != 0 {
                        e
                    } else {
                        path::resolve(cbuf(&g), true, &mut hp, None, None)
                    }
                } else {
                    at(a[0] as c_int, a[1], fl & 1 == 0, &mut hp, None)
                };
                let e = if e != 0 {
                    e
                } else {
                    at(a[if byfd { 1 } else { 2 }] as c_int, a[if byfd { 2 } else { 3 }], false, &mut hp2, None)
                };
                if e != 0 {
                    Sys::fail(e)
                } else if d::is_macos_sealed_host_path(cbuf(&hp2)) {
                    Sys::fail(d::EROFS_)
                } else {
                    let mut st = zeroed::<libc::stat>();
                    if libc::lstat(hp2.as_ptr().cast(), &mut st) == 0 {
                        Sys::fail(d::EEXIST_)
                    } else {
                        // Only root keeps the source's owners; anyone else owns the copy.
                        let own = (fl & 2) != 0 || (*proc::cred()).euid != 0;
                        let e = clone_tree(cbuf(&hp), cbuf(&hp2), own, 0);
                        ilog!(kLoad, "clonefile %s -> %s flags %#x: %d", hp.as_ptr(), hp2.as_ptr(), fl, e);
                        if e != 0 {
                            Sys::fail(e)
                        } else {
                            Sys::ok(0)
                        }
                    }
                }
            }
            B_getattrlist | B_getattrlistat | B_fgetattrlist => {
                if n == B_fgetattrlist {
                    let fd = a[0] as c_int;
                    let e = fd_guest_path(fd, &mut guest);
                    if e != 0 {
                        Sys::fail(e)
                    } else {
                        path::resolve(cbuf(&guest), true, &mut hp, None, None);
                        do_getattrlist(cbuf(&hp), cbuf(&guest), a[1], a[2], a[3], a[4], fd)
                    }
                } else {
                    let i = usize::from(n == B_getattrlistat);
                    let fd = if i == 0 { d::AT_FDCWD_ } else { a[0] as c_int };
                    let options = a[i + 4];
                    let e = at(fd, a[i], options & 1 == 0, &mut hp, Some(&mut guest));
                    if e != 0 {
                        Sys::fail(e)
                    } else {
                        do_getattrlist(cbuf(&hp), cbuf(&guest), a[i + 1], a[i + 2], a[i + 3], options, -1)
                    }
                }
            }
            B_setattrlist | B_setattrlistat | B_fsetattrlist => do_setattrlist_call(n, a, &mut hp),
            B_getattrlistbulk => do_getattrlistbulk(a),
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

fn host(result: impl Into<i64>) -> Sys {
    let result = result.into();
    if result < 0 {
        Sys::fail(d::err(errno()))
    } else {
        Sys::ok(result as u64)
    }
}

#[repr(C)]
struct AttrList {
    bitmap_count: u16,
    reserved: u16,
    common: u32,
    volume: u32,
    directory: u32,
    file: u32,
    fork: u32,
}

#[repr(C)]
struct AttrReference {
    offset: i32,
    length: u32,
}

struct AttrOut {
    buf: *mut u8,
    cap: u32,
    fixed: u32,
    var: u32,
    overflow: bool,
}

impl AttrOut {
    unsafe fn put(&mut self, bytes: &[u8]) {
        let n = bytes.len() as u32;
        if self.fixed + n <= self.cap {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.buf.add(self.fixed as usize), bytes.len());
        } else {
            self.overflow = true;
        }
        self.fixed += align4(n);
    }

    unsafe fn put32(&mut self, v: u32) {
        self.put(&v.to_ne_bytes());
    }
    unsafe fn put64(&mut self, v: u64) {
        self.put(&v.to_ne_bytes());
    }
    unsafe fn words(&mut self, v: &[u32]) {
        self.put(core::slice::from_raw_parts(v.as_ptr().cast(), core::mem::size_of_val(v)));
    }
    unsafe fn time(&mut self, sec: i64, nsec: i64) {
        let pair = [sec, nsec];
        self.put(core::slice::from_raw_parts(pair.as_ptr().cast(), 16));
    }

    unsafe fn reference(&mut self, bytes: &[u8]) {
        let n = bytes.len() as u32;
        let reference = AttrReference { offset: self.var.wrapping_sub(self.fixed) as i32, length: n };
        self.words(&[reference.offset as u32, reference.length]);
        if self.var + n <= self.cap {
            if n != 0 {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.buf.add(self.var as usize), bytes.len());
            }
        } else {
            self.overflow = true;
        }
        self.var += align4(n);
    }
}

const fn align4(n: u32) -> u32 {
    (n + 3) & !3
}

fn cmn_size(bit: u32) -> u32 {
    const SIZES: [u8; 32] =
        [8, 4, 8, 4, 4, 8, 8, 8, 4, 16, 16, 16, 16, 16, 32, 4, 4, 4, 4, 4, 4, 4, 8, 16, 16, 8, 8, 8, 16, 4, 4, 20];
    u32::from(SIZES[bit as usize])
}

fn attr_bits(mask: u32) -> impl Iterator<Item = u32> {
    (0..32).filter(move |&bit| mask & (1 << bit) != 0)
}

fn vnode_type(mode: libc::mode_t) -> u32 {
    match mode & libc::S_IFMT {
        libc::S_IFREG => 1,
        libc::S_IFDIR => 2,
        libc::S_IFBLK => 3,
        libc::S_IFCHR => 4,
        libc::S_IFLNK => 5,
        libc::S_IFSOCK => 6,
        libc::S_IFIFO => 7,
        _ => 0,
    }
}

unsafe fn parent_inode(guest: &CStr, mount: Mount) -> u64 {
    if let Some(slash) = guest.to_bytes().iter().rposition(|&b| b == b'/') {
        if slash > 0 && slash < path::kMax && &guest.to_bytes()[..slash] != mount.on.to_bytes() {
            let mut parent = [0; path::kMax];
            let mut host = [0; path::kMax];
            copy_cstr(&mut parent, &guest.to_bytes()[..slash]);
            let parent = cbuf(&parent);
            let mut st = zeroed::<libc::stat>();
            if path::resolve(parent, true, &mut host, None, None) == 0 && libc::stat(host.as_ptr().cast(), &mut st) == 0
            {
                record_inode_path(mount.fsid, st.st_ino as u64, parent);
                return st.st_ino as u64;
            }
        }
    }
    2
}

unsafe fn dir_entry_count(host: &CStr) -> u32 {
    let dir = libc::opendir(host.as_ptr());
    if dir.is_null() {
        return 0;
    }
    let mut count = 0u32;
    loop {
        let entry = libc::readdir(dir);
        if entry.is_null() {
            break;
        }
        if !matches!(CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes(), b"." | b"..") {
            count = count.wrapping_add(1);
        }
    }
    libc::closedir(dir);
    count
}

unsafe fn do_getattrlist(
    host_path: &CStr,
    guest: &CStr,
    alist: u64,
    buf: u64,
    size: u64,
    options: u64,
    fd: c_int,
) -> Sys {
    let AttrList { common, volume: vol, directory: dir, file, fork, .. } = read_unaligned(alist as *const AttrList);
    ilog!(
        kTrap,
        "  getattrlist %s common %#x vol %#x dir %#x file %#x fork %#x opts %#llx size %llu",
        guest.as_ptr(),
        common,
        vol,
        dir,
        file,
        fork,
        options,
        size
    );
    let follow = options & 1 == 0;
    let mut st = zeroed::<libc::stat>();
    let result = if fd >= 0 {
        libc::fstat(fd, &mut st)
    } else if follow {
        libc::stat(host_path.as_ptr(), &mut st)
    } else {
        libc::lstat(host_path.as_ptr(), &mut st)
    };
    if result != 0 {
        return Sys::fail(d::err(errno()));
    }
    d::apply_guest_mode(&mut st, Some(host_path), fd, follow, common & 0x18000 != 0, common & 0x20000 != 0);

    const CMN_KNOWN: u32 = 0x7fffffff;
    const VOL_KNOWN: u32 = 0xf0ffffff;
    const DIR_KNOWN: u32 = 0x3f;
    const FILE_KNOWN: u32 = 0x37ff & !0x800;
    let returned = common & 0x80000000 != 0;
    if !returned && (common & !CMN_KNOWN | vol & !VOL_KNOWN | dir & !DIR_KNOWN | file & !FILE_KNOWN) != 0 {
        ilog!(
            kMissing,
            "getattrlist %s: unsupported attrs common %#x vol %#x dir %#x file %#x",
            guest.as_ptr(),
            common & !CMN_KNOWN,
            vol & !VOL_KNOWN,
            dir & !DIR_KNOWN,
            file & !FILE_KNOWN
        );
        return Sys::fail(d::EINVAL_);
    }
    let is_dir = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
    let rc = common & CMN_KNOWN;
    let rv = vol & VOL_KNOWN;
    let rd = if is_dir { dir & DIR_KNOWN } else { 0 };
    let rf = if is_dir { 0 } else { file & FILE_KNOWN };
    const VOL: [u32; 31] =
        [4, 4, 8, 8, 8, 8, 8, 4, 4, 4, 4, 4, 8, 8, 4, 8, 8, 32, 16, 4, 8, 4, 4, 8, 0, 0, 0, 0, 8, 8, 40];
    const DIR: [u32; 6] = [4, 4, 4, 8, 4, 8];
    const FILE: [u32; 14] = [4, 8, 8, 4, 4, 4, 4, 4, 8, 8, 8, 0, 8, 8];
    let fixed = 4
        + if returned { 20 } else { 0 }
        + attr_bits(rc).map(|b| align4(cmn_size(b))).sum::<u32>()
        + attr_bits(rv & 0x7fffffff).map(|b| VOL[b as usize]).sum::<u32>()
        + attr_bits(rd).map(|b| DIR[b as usize]).sum::<u32>()
        + attr_bits(rf).map(|b| FILE[b as usize]).sum::<u32>();
    let mut o = AttrOut { buf: buf as *mut u8, cap: size as u32, fixed: 4, var: fixed, overflow: false };
    let error_packed = rc & 0x20000000 != 0 && (!returned || options & 8 != 0);
    if returned {
        let cmn = if error_packed { rc } else { rc & !0x20000000 };
        o.words(&[cmn | 0x80000000, rv, rd, rf, 0]);
    }
    if error_packed {
        o.put32(0);
    }
    let bytes = guest.to_bytes_with_nul();
    let name = match guest.to_bytes().iter().rposition(|&b| b == b'/') {
        Some(i) if i + 2 < bytes.len() => &bytes[i + 1..],
        _ => bytes,
    };
    let mut mnt = mount_of(guest.to_bytes());
    let sealed = mnt.on == c"/" && d::is_macos_sealed_guest_path(guest);
    if sealed {
        mnt.flags |= 0x1 | 0x40000000;
    }
    let vol_root = guest == mnt.on || (guest == c"" && mnt.on == c"/");
    let ino = if vol_root { 2 } else { st.st_ino as u64 };
    if !vol_root {
        record_inode_path(mnt.fsid, ino, guest);
    }
    let parent = if vol_root {
        1
    } else if rc & (0x80 | 0x4000000) != 0 {
        parent_inode(guest, mnt)
    } else {
        2
    };
    for bit in attr_bits(rc) {
        match 1 << bit {
            0x1 => o.reference(name),
            0x2 => o.put32(mnt.fsid as u32),
            0x4 => o.words(&[mnt.fsid as u32, 0x1a]),
            0x8 => o.put32(vnode_type(st.st_mode)),
            0x10 => o.put32(29),
            0x20 | 0x40 | 0x2000000 => o.put64(ino),
            0x80 | 0x4000000 => o.put64(parent),
            0x100 | 0x80000 | 0x100000 => o.put32(0),
            0x200 | 0x800 | 0x10000000 => o.time(st.st_ctime as i64, st.st_ctime_nsec as i64),
            0x400 => o.time(st.st_mtime as i64, st.st_mtime_nsec as i64),
            0x1000 => o.time(st.st_atime as i64, st.st_atime_nsec as i64),
            0x2000 => o.time(0, 0),
            0x4000 => o.put(&[0; 32]),
            0x8000 => o.put32(st.st_uid),
            0x10000 => o.put32(st.st_gid),
            0x20000 => o.put32(st.st_mode as u32 & 0o177777),
            0x40000 => o.put32(d::get_guest_flags((fd < 0).then_some(host_path), fd, follow)),
            0x200000 => o.put32(7),
            0x400000 => o.reference(&[]),
            0x800000 | 0x1000000 => o.put(&[0; 16]),
            0x8000000 => o.reference(bytes),
            0x20000000 => (), // Already placed after the returned set.
            0x40000000 => o.put32(4),
            _ => unreachable!(),
        }
    }
    if rv != 0 {
        let mut hs = zeroed::<libc::statfs>();
        libc::statfs(host_path.as_ptr(), &mut hs);
        let scale = |blocks: u64| blocks.wrapping_mul(hs.f_bsize as u64);
        let (total, free, avail) = (scale(hs.f_blocks as u64), scale(hs.f_bfree as u64), scale(hs.f_bavail as u64));
        let macos = d::g_macos_ssv.load(Relaxed);
        const ORDER: [u32; 27] =
            [0, 1, 2, 3, 4, 23, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 28, 29, 30, 20, 22, 21];
        for bit in ORDER {
            if rv & (1 << bit) == 0 {
                continue;
            }
            match 1 << bit {
                0x1 => o.put32(0x1a),
                0x2 => o.put32(0x4244),
                0x4 => o.put64(total),
                0x8 => o.put64(free),
                0x10 => o.put64(avail),
                0x20 | 0x40 => o.put64(4096),
                0x80 => o.put32(1 << 20),
                0x100 | 0x200 | 0x400 | 0x800 | 0x80000 | 0x200000 | 0x400000 => o.put32(0),
                0x1000 => o.reference(mnt.on.to_bytes_with_nul()),
                0x2000 => o.reference(if macos && mnt.fsid == ROOT.fsid { b"Macintosh HD\0" } else { b"Data\0" }),
                0x4000 => o.put32(mnt.flags),
                0x8000 => o.reference(mnt.from.to_bytes_with_nul()),
                0x10000 | 0x10000000 | 0x20000000 => o.put64(0),
                0x20000 => {
                    let fmt = 0x1
                        | 0x2
                        | 0x4
                        | 0x40
                        | 0x80
                        | 0x100
                        | 0x200
                        | 0x400
                        | 0x800
                        | 0x2000
                        | if macos { 0 } else { 0x4000 }
                        | 0x10000
                        | 0x20000
                        | if sealed { 0x02000000 } else { 0 };
                    let interfaces =
                        0x2 | 0x8 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800 | 0x4000 | 0x10000 | 0x40000 | 0x80000;
                    o.words(&[fmt, interfaces, 0, 0, u32::MAX, u32::MAX, 0, 0]);
                }
                0x40000 => {
                    let mut uuid = [0; 16];
                    uuid[0] = mnt.fsid as u8;
                    o.put(&uuid);
                }
                0x100000 => o.reference(b"apfs\0"),
                0x800000 => o.put64(total.wrapping_sub(free)),
                0x40000000 => o.words(&[
                    CMN_KNOWN, VOL_KNOWN, DIR_KNOWN, FILE_KNOWN, 0, CMN_KNOWN, VOL_KNOWN, DIR_KNOWN, FILE_KNOWN, 0,
                ]),
                _ => unreachable!(),
            }
        }
    }
    let blocks = (st.st_blocks as u64).wrapping_mul(512);
    for bit in attr_bits(rd) {
        match 1 << bit {
            0x1 => o.put32(st.st_nlink as u32),
            0x2 => o.put32(dir_entry_count(host_path)),
            0x4 => o.put32(u32::from(vol_root)),
            0x8 => o.put64(blocks),
            0x10 => o.put32(4096),
            0x20 => o.put64(st.st_size as u64),
            _ => unreachable!(),
        }
    }
    for bit in attr_bits(rf) {
        match 1 << bit {
            0x1 => o.put32(st.st_nlink as u32),
            0x2 | 0x200 => o.put64(st.st_size as u64),
            0x4 | 0x400 => o.put64(blocks),
            0x8 | 0x10 => o.put32(4096),
            0x20 => o.put32(d::dev_from_linux(st.st_rdev as u64) as u32),
            0x40 => o.put32(0),
            0x80 => o.put32(1),
            0x100 => o.reference(&[]),
            0x1000 | 0x2000 => o.put64(0),
            _ => unreachable!(),
        }
    }
    if size >= 4 {
        let total = if o.overflow && options & 4 == 0 { size as u32 } else { o.var };
        write_unaligned(buf as *mut u32, total);
    }
    Sys::ok(0)
}

#[repr(C, packed)]
struct LinuxDirent64 {
    ino: u64,
    offset: i64,
    reclen: u16,
    kind: u8,
}

fn dirent64(entry: &[u8]) -> Option<(i64, usize, &CStr)> {
    let header_len = size_of::<LinuxDirent64>();
    if entry.len() <= header_len {
        return None;
    }
    let header = unsafe { read_unaligned(entry.as_ptr().cast::<LinuxDirent64>()) };
    let len = usize::from(header.reclen);
    let name = CStr::from_bytes_until_nul(entry.get(header_len..len)?).ok()?;
    Some((header.offset, len, name))
}

unsafe fn do_getattrlistbulk(a: &[u64]) -> Sys {
    let fd = a[0] as c_int;
    let mut guest = [0; path::kMax];
    let e = fd_guest_path(fd, &mut guest);
    if e != 0 {
        return Sys::fail(e);
    }
    if a[4] & 0x40 != 0 {
        return Sys::ok(0);
    }
    let guest = cbuf(&guest);
    let mut host = [0; path::kMax];
    path::resolve(guest, true, &mut host, None, None);
    let mut used = 0;
    let mut count = 0;
    let mut dbuf = [0u8; 4096];
    loop {
        let mut pos = libc::lseek(fd, 0, libc::SEEK_CUR);
        let nb = libc::syscall(libc::SYS_getdents64, fd, dbuf.as_mut_ptr(), dbuf.len());
        if nb <= 0 {
            break;
        }
        let mut full = false;
        let mut entries = &dbuf[..nb as usize];
        while let Some((offset, len, name)) = dirent64(entries) {
            entries = &entries[len..];
            if matches!(name.to_bytes(), b"." | b"..") {
                pos = offset;
                continue;
            }
            let mut ch = [0; path::kMax];
            let mut cg = [0; path::kMax];
            let prefix = if guest == c"/" { c"" } else { guest };
            libc::snprintf(ch.as_mut_ptr().cast(), ch.len(), c"%s/%s".as_ptr(), host.as_ptr(), name.as_ptr());
            libc::snprintf(cg.as_mut_ptr().cast(), cg.len(), c"%s/%s".as_ptr(), prefix.as_ptr(), name.as_ptr());
            let mut rec = [0u8; 8192];
            let r = do_getattrlist(cbuf(&ch), cbuf(&cg), a[1], rec.as_mut_ptr() as u64, 8184, 1 | (a[4] & 8), -1);
            let len = u32::from_ne_bytes(rec[..4].try_into().unwrap()) as usize;
            if r.err != 0 || !(4..=8184).contains(&len) {
                pos = offset;
                continue;
            }
            let aligned = (len + 7) & !7;
            if aligned as u64 > a[3] - used {
                full = true;
                break;
            }
            rec[..4].copy_from_slice(&(aligned as u32).to_ne_bytes());
            rec[len..aligned].fill(0);
            core::ptr::copy_nonoverlapping(rec.as_ptr(), (a[2] + used) as *mut u8, aligned);
            used += aligned as u64;
            count += 1;
            pos = offset;
        }
        libc::lseek(fd, pos, libc::SEEK_SET);
        if full {
            break;
        }
    }
    Sys::ok(count)
}

const K_DARWIN_PATH_MAX: usize = 1024;

/// A path of the guest's as XNU's copyinstr takes it: EFAULT where it cannot be read,
/// ENAMETOOLONG where it does not end within MAXPATHLEN (1024).
fn copy_in_path(p: u64, out: &mut [u8; K_DARWIN_PATH_MAX]) -> c_int {
    let mut len = 0usize;
    while len < K_DARWIN_PATH_MAX {
        let addr = p.wrapping_add(len as u64);
        let n = (K_DARWIN_PATH_MAX - len).min((4096 - (addr & 4095)) as usize);
        if !copy_in(unsafe { out.as_mut_ptr().add(len).cast() }, addr, n) {
            return d::EFAULT_;
        }
        if out[len..len + n].contains(&0) {
            return 0;
        }
        len += n;
    }
    d::ENAMETOOLONG_
}

static G_FICLONE_UNSUPPORTED: AtomicBool = AtomicBool::new(false);

/// clonefile: dst becomes a copy of src, a file, a symbolic link or a whole directory tree,
/// with the guest's modes, extended attributes and (unless the caller is to own the copy)
/// owners. APFS shares the blocks; here a reflink is tried and otherwise the data is
/// copied. Returns a Darwin errno.
unsafe fn clone_tree(src: &CStr, dst: &CStr, own: bool, depth: c_int) -> c_int {
    let mut st = zeroed::<libc::stat>();
    if libc::lstat(src.as_ptr(), &mut st) != 0 {
        return d::err(errno());
    }
    let mut guest = st;
    d::apply_guest_mode(&mut guest, Some(src), -1, false, true, true);
    let kind = st.st_mode & libc::S_IFMT;
    if kind == libc::S_IFLNK {
        let mut target = [0u8; path::kMax];
        let n = libc::readlink(src.as_ptr(), target.as_mut_ptr().cast(), target.len() - 1);
        if n < 0 {
            return d::err(errno());
        }
        target[n as usize] = 0;
        if libc::symlink(target.as_ptr().cast(), dst.as_ptr()) != 0 {
            return d::err(errno());
        }
    } else if kind == libc::S_IFDIR {
        if depth > 64 {
            return d::ELOOP_;
        }
        if libc::mkdir(dst.as_ptr(), ((st.st_mode as u32 & 0o7777) | 0o700) as libc::mode_t) != 0 {
            return d::err(errno());
        }
        let dir = libc::opendir(src.as_ptr());
        if dir.is_null() {
            return d::err(errno());
        }
        let mut e = 0;
        loop {
            let de = libc::readdir(dir);
            if de.is_null() {
                break;
            }
            let dname = CStr::from_ptr((*de).d_name.as_ptr());
            if matches!(dname.to_bytes(), b"." | b"..") {
                continue;
            }
            let mut s2 = [0u8; path::kMax];
            let mut d2 = [0u8; path::kMax];
            if libc::snprintf(s2.as_mut_ptr().cast(), s2.len(), c"%s/%s".as_ptr(), src.as_ptr(), dname.as_ptr())
                >= s2.len() as c_int
                || libc::snprintf(d2.as_mut_ptr().cast(), d2.len(), c"%s/%s".as_ptr(), dst.as_ptr(), dname.as_ptr())
                    >= d2.len() as c_int
            {
                e = d::ENAMETOOLONG_;
                break;
            }
            e = clone_tree(cbuf(&s2), cbuf(&d2), own, depth + 1);
            if e != 0 {
                break;
            }
        }
        libc::closedir(dir);
        if e != 0 {
            return e;
        }
    } else if kind == libc::S_IFREG {
        let in_fd = libc::open(src.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        if in_fd < 0 {
            return d::err(errno());
        }
        let mode = ((st.st_mode as u32 & 0o7777) | 0o600) as libc::c_uint;
        let out_fd = libc::open(dst.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, mode);
        if out_fd < 0 {
            let e = d::err(errno());
            libc::close(in_fd);
            return e;
        }
        let mut e = 0;
        let mut cloned = false;
        if !G_FICLONE_UNSUPPORTED.load(Relaxed) {
            if libc::ioctl(out_fd, 0x40049409u32 as _, in_fd) == 0 {
                cloned = true;
            } else if matches!(errno(), libc::EOPNOTSUPP | libc::ENOTTY | libc::EINVAL | libc::ENOSYS) {
                G_FICLONE_UNSUPPORTED.store(true, Relaxed);
            }
        }
        if !cloned {
            let mut left = st.st_size;
            while left > 0 && e == 0 {
                let k = libc::syscall(
                    libc::SYS_copy_file_range,
                    in_fd,
                    null_mut::<libc::off_t>(),
                    out_fd,
                    null_mut::<libc::off_t>(),
                    left as usize,
                    0usize,
                );
                if k > 0 {
                    left -= k as libc::off_t;
                    continue;
                }
                if k == 0 {
                    break;
                }
                if errno() == libc::EINTR {
                    continue;
                }
                // (not across these file systems, or not this kernel): by hand
                let mut buf = [0u8; 1 << 16];
                let mut r;
                loop {
                    r = libc::read(in_fd, buf.as_mut_ptr().cast(), buf.len());
                    if r <= 0 {
                        break;
                    }
                    if libc::write(out_fd, buf.as_ptr().cast(), r as usize) != r {
                        e = d::err(errno());
                        break;
                    }
                }
                if r < 0 {
                    e = d::err(errno());
                }
                break;
            }
        }
        libc::close(in_fd);
        libc::close(out_fd);
        if e != 0 {
            libc::unlink(dst.as_ptr());
            return e;
        }
    } else {
        return d::ENOTSUP_;
    }
    if kind != libc::S_IFLNK {
        // The firmware's own attributes (not the ones the mode and owner are kept in).
        let mut names = [0u8; 4096];
        let mut value = [0u8; 8192];
        let n = libc::llistxattr(src.as_ptr(), names.as_mut_ptr().cast(), names.len());
        let mut i = 0isize;
        while i < n {
            let name = CStr::from_ptr(names.as_ptr().add(i as usize).cast());
            let nb = name.to_bytes();
            i += nb.len() as isize + 1;
            if !nb.starts_with(b"user.") || nb.starts_with(b"user.idroid.") {
                continue;
            }
            let v = libc::lgetxattr(src.as_ptr(), name.as_ptr(), value.as_mut_ptr().cast(), value.len());
            if v >= 0 {
                libc::lsetxattr(dst.as_ptr(), name.as_ptr(), value.as_ptr().cast(), v as usize, 0);
            }
        }
        let gperms = guest.st_mode as u32 & 0o7777;
        let hperms = (st.st_mode as u32 & 0o7777) | if kind == libc::S_IFDIR { 0o700 } else { 0o600 };
        if gperms != hperms {
            d::set_guest_mode(Some(dst), -1, gperms, false);
        }
        let fl = d::get_guest_flags(Some(src), -1, false);
        if fl != 0 {
            d::set_guest_flags(Some(dst), -1, fl, false);
        }
    }
    if own {
        let cr = *proc::cred();
        d::set_owner(Some(dst), -1, cr.euid, cr.egid, false, true);
    } else {
        d::set_owner(Some(dst), -1, guest.st_uid, guest.st_gid, false, true);
    }
    0
}

// ---- setattrlist ------------------------------------------------------------------------

const K_CMN_SET: u32 = 0x51c7ff00;
const K_CMN_VOL_SET: u32 = 0x00006700;
const K_VOL_SET: u32 = 0x80002000;
const K_FILE_SET: u32 = 0x20;
const K_ATTR_MAX_BUFFER: u64 = 8192;
const K_FSOPT_NO_FOLLOW: u64 = 0x1;
const K_FSOPT_UTIMES_NULL: u64 = 0x400;
const K_FSOPT_NO_FOLLOW_ANY: u64 = 0x800;
const K_FSOPT_RESOLVE_BENEATH: u64 = 0x1000;
const K_FSOPT_RESTRICTED_LOOKUP: u64 = K_FSOPT_NO_FOLLOW_ANY | K_FSOPT_RESOLVE_BENEATH;

fn guest_may_write(st: &libc::stat, cr: &proc::Cred) -> bool {
    if cr.euid == 0 {
        return true;
    }
    if st.st_uid == cr.euid {
        return (st.st_mode as u32 & 0o200) != 0;
    }
    if st.st_gid == cr.egid {
        return (st.st_mode as u32 & 0o020) != 0;
    }
    (st.st_mode as u32 & 0o002) != 0
}

fn normalize_timespec(sec_in: i64, nsec_in: i64) -> libc::timespec {
    let mut carry = nsec_in / 1_000_000_000;
    let mut nsec = nsec_in % 1_000_000_000;
    if nsec < 0 {
        nsec += 1_000_000_000;
        carry -= 1;
    }
    let (sec, nsec) = match sec_in.checked_add(carry) {
        Some(s) => (s, nsec),
        None => (sec_in, if carry > 0 { 999_999_999 } else { 0 }),
    };
    libc::timespec { tv_sec: sec as libc::time_t, tv_nsec: nsec as libc::c_long }
}

unsafe fn do_setattrlist(held: c_int, alist: u64, buf: u64, size: u64, options: u64) -> Sys {
    let mut host_path_buf = [0u8; 32];
    libc::snprintf(host_path_buf.as_mut_ptr().cast(), host_path_buf.len(), c"/proc/self/fd/%d".as_ptr(), held);
    let host_path = cbuf(&host_path_buf);
    const FD: c_int = -1;
    const FOLLOW: bool = true;
    let mut st = zeroed::<libc::stat>();
    if libc::fstat(held, &mut st) != 0 {
        return Sys::fail(d::err(errno()));
    }

    let mut al = [0u32; 6]; // bitmapcount|reserved, common, vol, dir, file, fork
    if !copy_in(al.as_mut_ptr().cast(), alist, size_of_val(&al)) {
        return Sys::fail(d::EFAULT_);
    }
    if (al[0] & 0xffff) != 5 {
        return Sys::fail(d::EINVAL_);
    }
    let (common, vol, dir, file, fork) = (al[1], al[2], al[3], al[4], al[5]);
    let bad_mask = if vol != 0 {
        (vol & !K_VOL_SET) != 0 || (common & !K_CMN_VOL_SET) != 0 || file != 0 || fork != 0
    } else {
        (common & !K_CMN_SET) != 0 || dir != 0 || (file & !K_FILE_SET) != 0 || fork != 0
    };
    if bad_mask {
        return Sys::fail(d::EINVAL_);
    }
    if common == 0 && (vol & !0x80000000) == 0 && dir == 0 && file == 0 && fork == 0 {
        return Sys::ok(0);
    }
    if size > K_ATTR_MAX_BUFFER {
        return Sys::fail(d::ENOMEM_);
    }
    let mut data = [0u8; K_ATTR_MAX_BUFFER as usize];
    if size != 0 && !copy_in(data.as_mut_ptr().cast(), buf, size as usize) {
        return Sys::fail(d::EFAULT_);
    }

    let mut off = 0u64;
    let mut has_times = false;
    let mut has_uid = false;
    let mut has_gid = false;
    let mut has_mode = false;
    let mut has_flags = false;
    let mut mode_given = false;
    let mut owner_given = false;
    let mut ts = [
        libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT },
        libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT },
    ];
    let mut new_uid = 0u32;
    let mut new_gid = 0u32;
    let mut new_mode = 0u32;
    let mut new_flags = 0u32;
    let mut dropped = 0u32;

    for b in 0..31u32 {
        if common & (1u32 << b) == 0 {
            continue;
        }
        let sz = u64::from(align4(cmn_size(b)));
        if off + sz > size {
            return Sys::fail(d::EINVAL_);
        }
        let p_off = off as usize;
        let p = &data[p_off..p_off + sz as usize];
        off += sz;
        match 1u32 << b {
            0x400 => {
                // ATTR_CMN_MODTIME
                let sec = i64::from_ne_bytes(p[0..8].try_into().unwrap());
                let nsec = i64::from_ne_bytes(p[8..16].try_into().unwrap());
                ts[1] = normalize_timespec(sec, nsec);
                has_times = true;
            }
            0x1000 => {
                // ATTR_CMN_ACCTIME
                let sec = i64::from_ne_bytes(p[0..8].try_into().unwrap());
                let nsec = i64::from_ne_bytes(p[8..16].try_into().unwrap());
                ts[0] = normalize_timespec(sec, nsec);
                has_times = true;
            }
            0x200 | 0x800 | 0x2000 | 0x10000000 => {
                // CRTIME, CHGTIME, BKUPTIME, ADDEDTIME
                has_times = true;
                dropped |= 1u32 << b;
            }
            0x8000 => {
                new_uid = u32::from_ne_bytes(p[0..4].try_into().unwrap());
                has_uid = true;
                owner_given = true;
            }
            0x10000 => {
                new_gid = u32::from_ne_bytes(p[0..4].try_into().unwrap());
                has_gid = true;
                owner_given = true;
            }
            0x20000 => {
                new_mode = u32::from_ne_bytes(p[0..4].try_into().unwrap());
                has_mode = true;
                mode_given = true;
            }
            0x40000 => {
                new_flags = u32::from_ne_bytes(p[0..4].try_into().unwrap());
                has_flags = true;
            }
            0x400000 => {
                // ATTR_CMN_EXTENDED_SECURITY (kauth_filesec)
                let ref_off = i32::from_ne_bytes(p[0..4].try_into().unwrap());
                let ref_len = u32::from_ne_bytes(p[4..8].try_into().unwrap());
                let start = p_off as i64 + i64::from(ref_off);
                if ref_off < 0 || start + 44 > size as i64 {
                    return Sys::fail(d::EINVAL_);
                }
                let start_u = start as usize;
                let magic = u32::from_ne_bytes(data[start_u..start_u + 4].try_into().unwrap());
                let count = u32::from_ne_bytes(data[start_u + 36..start_u + 40].try_into().unwrap());
                let no_acl = count == u32::MAX;
                let whole = 44u64 + if no_acl { 0 } else { u64::from(count) * 24 };
                if magic != 0x012cc16d
                    || (!no_acl && count > 128)
                    || whole != u64::from(ref_len)
                    || (start as u64) + whole > size
                {
                    return Sys::fail(d::EINVAL_);
                }
                dropped |= 1u32 << b;
            }
            _ => dropped |= 1u32 << b,
        }
    }
    if vol & 0x2000 != 0 {
        if off + 8 > size {
            return Sys::fail(d::EINVAL_);
        }
        ilog!(kMissing, "setattrlist: a volume's name is not kept");
        return Sys::fail(d::ENOTSUP_);
    }
    if file & K_FILE_SET != 0 {
        return Sys::fail(d::EINVAL_);
    }
    if dropped != 0 {
        ilog!(kMissing, "setattrlist: common attributes %#x are not kept", dropped);
    }

    // Authorize, against the file as it is.
    let cr = *proc::cred();
    d::apply_guest_mode(&mut st, Some(host_path), FD, FOLLOW, true, true);
    let is_link = (st.st_mode & libc::S_IFMT) == libc::S_IFLNK;
    let root = cr.euid == 0;
    let owner = root || is_link || st.st_uid == cr.euid;
    if has_times && !owner && ((options & K_FSOPT_UTIMES_NULL) == 0 || !guest_may_write(&st, &cr)) {
        return Sys::fail(d::EACCES_);
    }
    new_mode &= 0o7777;
    if has_mode && new_mode == (st.st_mode as u32 & 0o7777) {
        has_mode = false;
    }
    if has_mode && !owner {
        return Sys::fail(d::EACCES_);
    }
    if is_link {
        has_flags = false;
    }
    let old_flags = if is_link { 0 } else { d::get_guest_flags(Some(host_path), FD, FOLLOW) };
    if has_flags {
        if new_flags == old_flags {
            has_flags = false;
        } else if !owner || (!root && ((new_flags ^ old_flags) & 0xffff0000) != 0) {
            return Sys::fail(d::EPERM_);
        }
    }
    if has_uid && new_uid == st.st_uid {
        has_uid = false;
    }
    if has_gid && new_gid == st.st_gid {
        has_gid = false;
    }
    if has_uid && !root {
        return Sys::fail(d::EPERM_);
    }
    if has_gid && !root && (!owner || new_gid != cr.egid) {
        return Sys::fail(d::EPERM_);
    }
    let s_isuid = libc::S_ISUID as u32;
    let s_isgid = libc::S_ISGID as u32;
    if has_mode
        && !root
        && (((new_mode & s_isuid) != 0 && (if has_uid { new_uid } else { st.st_uid }) != cr.euid)
            || ((new_mode & s_isgid) != 0 && (if has_gid { new_gid } else { st.st_gid }) != cr.egid))
    {
        return Sys::fail(d::EPERM_);
    }
    if owner_given && !mode_given && (st.st_mode as u32 & (s_isuid | s_isgid)) != 0 && !is_link {
        new_mode = (st.st_mode as u32 & 0o7777) & !(s_isuid | s_isgid);
        has_mode = true;
    }
    const K_NO_CHANGE: u32 = 0x2 | 0x4 | 0x20000 | 0x40000;
    if (old_flags & K_NO_CHANGE) != 0
        && !(has_flags && ((new_flags ^ old_flags) & K_NO_CHANGE) != 0)
        && (has_times || has_mode || has_uid || has_gid || has_flags)
    {
        return Sys::fail(d::EPERM_);
    }

    if (has_uid || has_gid) && !is_link {
        let e = d::set_owner(
            Some(host_path),
            FD,
            if has_uid { new_uid } else { st.st_uid },
            if has_gid { new_gid } else { st.st_gid },
            FOLLOW,
            false,
        );
        if e != 0 {
            return Sys::fail(e);
        }
    }
    if has_mode {
        let e = d::set_guest_mode(Some(host_path), FD, new_mode, FOLLOW);
        if e != 0 {
            return Sys::fail(e);
        }
    }
    if has_flags {
        let e = d::set_guest_flags(Some(host_path), FD, new_flags, FOLLOW);
        if e != 0 {
            return Sys::fail(e);
        }
    }
    if ts[0].tv_nsec != libc::UTIME_OMIT || ts[1].tv_nsec != libc::UTIME_OMIT {
        if libc::utimensat(libc::AT_FDCWD, host_path.as_ptr(), ts.as_ptr(), 0) != 0 {
            return Sys::fail(d::err(errno()));
        }
    }
    Sys::ok(0)
}

unsafe fn do_setattrlist_call(n: c_int, a: &[u64], hp: &mut PathBuf) -> Sys {
    if n == B_fsetattrlist {
        let fd = a[0] as c_int;
        let held = if fd < 0 { -1 } else { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if held < 0 {
            return Sys::fail(d::EBADF_);
        }
        let mut link = [0u8; 32];
        let mut target = [0u8; 8];
        libc::snprintf(link.as_mut_ptr().cast(), link.len(), c"/proc/self/fd/%d".as_ptr(), held);
        let res = if libc::readlink(link.as_ptr().cast(), target.as_mut_ptr().cast(), target.len()) > 0
            && target[0] != b'/'
        {
            Sys::fail(d::EINVAL_)
        } else if d::is_macos_sealed_fd(held) {
            Sys::fail(d::EROFS_)
        } else {
            do_setattrlist(held, a[1], a[2], a[3], a[4])
        };
        libc::close(held);
        return res;
    }
    let isat = n == B_setattrlistat;
    let dirfd = if isat { a[0] as i64 } else { i64::from(d::AT_FDCWD_) };
    let opts = if isat { a[5] } else { a[4] };
    if opts & K_FSOPT_RESTRICTED_LOOKUP != 0 {
        ilog!(
            kMissing,
            "%s: lookup options %#llx are not kept",
            bsd_name(n).as_ptr(),
            opts & K_FSOPT_RESTRICTED_LOOKUP
        );
        return Sys::fail(d::ENOTSUP_);
    }
    let mut name = [0u8; K_DARWIN_PATH_MAX];
    let e = copy_in_path(a[usize::from(isat)], &mut name);
    if e != 0 {
        return Sys::fail(e);
    }
    let name_c = cbuf(&name);
    let len = name_c.to_bytes().len();
    let dir_only = len > 0 && name_c.to_bytes()[len - 1] == b'/';
    let follow = dir_only || (opts & K_FSOPT_NO_FOLLOW) == 0;
    if name_c.to_bytes().first() != Some(&b'/') && (dirfd as i32) != d::AT_FDCWD_ {
        let mut ds = zeroed::<libc::stat>();
        if libc::fstat(dirfd as c_int, &mut ds) != 0 {
            return Sys::fail(d::EBADF_);
        }
        if (ds.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Sys::fail(d::ENOTDIR_);
        }
    }
    let e = at_path(dirfd as c_int, name_c, follow, hp, None);
    if e != 0 {
        return Sys::fail(e);
    }
    if d::is_macos_sealed_host_path(cbuf(hp)) {
        return Sys::fail(d::EROFS_);
    }
    let open_flags = libc::O_PATH
        | libc::O_CLOEXEC
        | if follow { 0 } else { libc::O_NOFOLLOW }
        | if dir_only { libc::O_DIRECTORY } else { 0 };
    let held = libc::open(hp.as_ptr().cast(), open_flags);
    if held < 0 {
        return Sys::fail(d::err(errno()));
    }
    let res = do_setattrlist(
        held,
        a[if isat { 2 } else { 1 }],
        a[if isat { 3 } else { 2 }],
        a[if isat { 4 } else { 3 }],
        opts,
    );
    libc::close(held);
    res
}
