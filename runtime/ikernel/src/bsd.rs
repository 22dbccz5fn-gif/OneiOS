// SPDX-License-Identifier: GPL-3.0-or-later

//! Darwin BSD syscall dispatch and host translation (iDroid kernel/bsd.cpp).

use core::ffi::{c_char, c_int, CStr};
use core::mem::{size_of, zeroed};
use core::ptr;

use libc::*;

use crate::darwin as d;
use crate::gen::*;
use crate::global::cbuf;
use crate::sys::errno;
use crate::trap::{Ctx, Sys};
use crate::{bsd_fs, bsd_lock, hostlink, loader, log, memobj, path, proc, vm};

fn gp<T>(addr: u64) -> *mut T {
    addr as *mut T
}

unsafe fn gstr<'a>(addr: u64) -> &'a CStr {
    unsafe { CStr::from_ptr(gp(addr)) }
}

fn host(r: impl Into<i64>) -> Sys {
    let r = r.into();
    if r < 0 {
        Sys::fail(d::err(errno()))
    } else {
        Sys::ok(r as u64)
    }
}

fn fd_guest_path(fd: c_int, out: &mut [u8; path::kMax]) -> bool {
    let mut name = [0; 64];
    let mut host = [0u8; path::kMax];
    unsafe {
        snprintf(name.as_mut_ptr(), name.len(), c"/proc/self/fd/%d".as_ptr(), fd);
        if readlink(name.as_ptr(), host.as_mut_ptr().cast(), host.len() - 1) <= 0 {
            return false;
        }
    }
    let Some(guest) = cbuf(&host).to_bytes().strip_prefix(path::root().to_bytes()) else {
        return false;
    };
    crate::global::copy_cstr(out, if guest.is_empty() { b"/" } else { guest });
    true
}

fn iokit_disk_node(name: &CStr, raw: &mut bool, rdev: &mut u32) -> bool {
    // TODO(iokit): wire to disk_node once exported.
    let _ = (name, raw, rdev);
    todo!("iokit::disk_node")
}

fn disk_node(host_path: &CStr, raw: &mut bool, rdev: &mut u32, image: Option<&mut [u8; path::kMax]>) -> bool {
    if !host_path.to_bytes().starts_with(b"/dev/") {
        return false;
    }
    let name = unsafe { CStr::from_ptr(host_path.as_ptr().add(5)) };
    if !iokit_disk_node(name, raw, rdev) {
        return false;
    }
    if let Some(image) = image {
        unsafe {
            snprintf(
                image.as_mut_ptr().cast(),
                image.len(),
                c"%s/../disks/%s".as_ptr(),
                path::root().as_ptr(),
                name.as_ptr().add(usize::from(*raw)),
            );
        }
    }
    true
}

fn host_path_is_disk(host: &CStr, rdev: Option<&mut u32>) -> bool {
    let mut dir = [0u8; path::kMax];
    crate::global::copy_cstr(&mut dir, path::root().to_bytes());
    let Some(slash) = cbuf(&dir).to_bytes().iter().rposition(|&b| b == b'/') else {
        return false;
    };
    crate::global::copy_cstr(&mut dir[slash..], b"/disks/");
    let prefix = cbuf(&dir).to_bytes();
    if !host.to_bytes().starts_with(prefix) {
        return false;
    }
    let name = unsafe { CStr::from_ptr(host.as_ptr().add(prefix.len())) };
    let mut dev = 0;
    iokit_disk_node(name, &mut false, &mut dev);
    if let Some(rdev) = rdev {
        *rdev = dev;
    }
    true
}

fn fd_is_disk(fd: c_int, st: &mut libc::stat, rdev: Option<&mut u32>) -> bool {
    let mut name = [0; 64];
    let mut host = [0u8; path::kMax];
    unsafe {
        snprintf(name.as_mut_ptr(), name.len(), c"/proc/self/fd/%d".as_ptr(), fd);
        readlink(name.as_ptr(), host.as_mut_ptr().cast(), host.len() - 1) > 0
            && host_path_is_disk(cbuf(&host), rdev)
            && fstat(fd, st) == 0
    }
}

fn disk_stat(st: &mut libc::stat, raw: bool, rdev: u32) {
    *st = unsafe { zeroed() };
    st.st_mode = (if raw { S_IFCHR } else { S_IFBLK }) | 0o640;
    st.st_nlink = 1;
    st.st_gid = 5;
    st.st_ino = (0x300 + (rdev & 0xff) * 2 + u32::from(raw)).into();
    st.st_blksize = 4096;
}

unsafe fn at_path(dirfd: i64, p: u64, follow: bool, host_out: &mut [u8; path::kMax]) -> c_int {
    if p == 0 {
        return d::EFAULT_;
    }
    let guest = unsafe { gstr(p) };
    if guest.to_bytes().starts_with(b"/") || dirfd as c_int == d::AT_FDCWD_ {
        return path::resolve(guest, follow, host_out, None, None);
    }
    let mut base = [0; path::kMax];
    if !fd_guest_path(dirfd as c_int, &mut base) {
        return d::EBADF_;
    }
    path::resolve(guest, follow, host_out, None, Some(cbuf(&base)))
}

fn open_camera(flags: c_int, stream: u8) -> Sys {
    unsafe {
        if cbuf(&*crate::g_exe_path.get()) != c"/usr/libexec/cameracaptured" || flags & O_ACCMODE != O_RDWR {
            return Sys::fail(d::EACCES_);
        }
        let mut address: sockaddr_un = zeroed();
        address.sun_family = AF_UNIX as sa_family_t;
        if snprintf(
            address.sun_path.as_mut_ptr(),
            address.sun_path.len(),
            c"%s/../camera.sock".as_ptr(),
            path::root().as_ptr(),
        ) >= address.sun_path.len() as c_int
        {
            return Sys::fail(d::ENAMETOOLONG_);
        }
        let fd = socket(AF_UNIX, SOCK_STREAM | (flags & O_CLOEXEC), 0);
        if fd < 0 {
            return host(fd);
        }
        if connect(fd, ptr::from_ref(&address).cast(), size_of::<sockaddr_un>() as socklen_t) != 0 {
            let err = errno();
            close(fd);
            return Sys::fail(d::err(err));
        }
        let mut peer: ucred = zeroed();
        let mut peer_len = size_of::<ucred>() as socklen_t;
        if getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ptr::from_mut(&mut peer).cast(), &mut peer_len) != 0
            || peer.uid != getuid()
        {
            close(fd);
            return Sys::fail(d::EACCES_);
        }
        let sent = send(fd, ptr::from_ref(&stream).cast(), size_of::<u8>(), MSG_NOSIGNAL);
        if sent != size_of::<u8>() as isize {
            let err = if sent < 0 { errno() } else { EIO };
            close(fd);
            return Sys::fail(d::err(err));
        }
        if flags & O_NONBLOCK != 0 && fcntl(fd, F_SETFL, O_NONBLOCK) != 0 {
            let err = errno();
            close(fd);
            return Sys::fail(d::err(err));
        }
        host(fd)
    }
}

fn open_haptic(flags: c_int) -> Sys {
    unsafe {
        if cbuf(&*crate::g_exe_path.get()) != c"/usr/libexec/audiomxd" || flags & O_ACCMODE != O_WRONLY {
            return Sys::fail(d::EACCES_);
        }
        let mut address: sockaddr_un = zeroed();
        address.sun_family = AF_UNIX as sa_family_t;
        if snprintf(
            address.sun_path.as_mut_ptr(),
            address.sun_path.len(),
            c"%s/../haptic.sock".as_ptr(),
            path::root().as_ptr(),
        ) >= address.sun_path.len() as c_int
        {
            return Sys::fail(d::ENAMETOOLONG_);
        }
        let fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | (flags & O_CLOEXEC), 0);
        if fd < 0 {
            return host(fd);
        }
        let mut peer: ucred = zeroed();
        let mut peer_len = size_of::<ucred>() as socklen_t;
        let err = if connect(fd, ptr::from_ref(&address).cast(), size_of::<sockaddr_un>() as socklen_t) != 0 {
            errno()
        } else if getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ptr::from_mut(&mut peer).cast(), &mut peer_len) != 0
            || peer.uid != getuid()
        {
            EACCES
        } else {
            0
        };
        if err != 0 {
            close(fd);
            return Sys::fail(d::err(err));
        }
        signal(SIGPIPE, SIG_IGN);
        host(fd)
    }
}

// TODO(torch): use torch::kDevice and torch::open_device when exported.
const TORCH_DEVICE: &CStr = c"/dev/idroid-torch";

fn torch_open_device(access: c_int, cloexec: bool, nonblock: bool) -> c_int {
    let _ = (access, cloexec, nonblock);
    todo!("torch::open_device")
}

unsafe fn do_open(dirfd: i64, p: u64, dflags: c_int, mode: c_int) -> Sys {
    let mut host_path = [0; path::kMax];
    let follow = dflags & (d::O_NOFOLLOW_ | d::O_SYMLINK_) == 0;
    let e = unsafe { at_path(dirfd, p, follow, &mut host_path) };
    if e != 0 {
        return Sys::fail(e);
    }
    let host_path = cbuf(&host_path);
    let mut lflags = d::open_flags_to_linux(dflags);
    if (lflags & O_ACCMODE != O_RDONLY || lflags & (O_CREAT | O_TRUNC | O_APPEND) != 0)
        && d::is_macos_sealed_host_path(host_path)
    {
        return Sys::fail(d::EROFS_);
    }
    unsafe {
        let exe = cbuf(&*crate::g_exe_path.get());
        if lflags & O_TRUNC != 0 && log::is_log_file(-1, Some(host_path)) {
            logf!(
                "ikernel: pid %d (%s) opens the kernel log with O_TRUNC (%s): not truncated",
                proc::self_pid(),
                exe.as_ptr(),
                host_path.as_ptr()
            );
            lflags &= !O_TRUNC;
        }
        let want = mode as u32 & 0o7777;
        let narrow = lflags & O_CREAT != 0 && want & 0o600 != 0o600;
        let creating = lflags & O_CREAT != 0 && access(host_path.as_ptr(), F_OK) != 0;
        let mut image = [0; path::kMax];
        if disk_node(host_path, &mut false, &mut 0, Some(&mut image)) {
            let image = cbuf(&image);
            let fd = open(image.as_ptr(), (lflags & O_ACCMODE) | O_CLOEXEC);
            ilog!(kPath, "open %s (disk image %s) -> %d", host_path.as_ptr(), image.as_ptr(), fd);
            return if fd < 0 && errno() == ENOENT { Sys::fail(d::ENXIO_) } else { host(fd) };
        }
        match host_path.to_bytes() {
            b"/dev/idroid-quick-actions" => {
                if exe != c"/usr/libexec/idroid-installd" || lflags & O_ACCMODE != O_RDONLY {
                    return Sys::fail(d::EACCES_);
                }
                let mut fifo = [0 as c_char; path::kMax];
                if snprintf(fifo.as_mut_ptr(), fifo.len(), c"%s/../quick-actions.fifo".as_ptr(), path::root().as_ptr())
                    >= fifo.len() as c_int
                {
                    return Sys::fail(d::ENAMETOOLONG_);
                }
                if mkfifo(fifo.as_ptr(), 0o600) != 0 && errno() != EEXIST {
                    return Sys::fail(d::err(errno()));
                }
                let mut st = zeroed::<libc::stat>();
                if lstat(fifo.as_ptr(), &mut st) != 0
                    || st.st_mode & S_IFMT != S_IFIFO
                    || st.st_uid != getuid()
                    || st.st_mode & 0o077 != 0
                {
                    return Sys::fail(d::EACCES_);
                }
                return host(open(fifo.as_ptr(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | (lflags & O_NONBLOCK)));
            }
            b"/dev/idroid-camera-stream" => return open_camera(lflags, 5),
            b"/dev/idroid-camera-front-stream" => return open_camera(lflags, 7),
            b"/dev/idroid-haptic" => return open_haptic(lflags),
            b"/dev/fsevents" => return host(open(c"/dev/null".as_ptr(), O_RDONLY | (lflags & O_CLOEXEC))),
            _ => {}
        }
        if host_path == hostlink::kAudioDevice {
            if exe != c"/usr/libexec/audiomxd" {
                return Sys::fail(d::EPERM_);
            }
            return host(hostlink::audio_open(lflags & O_CLOEXEC != 0));
        }
        if host_path == hostlink::kVolumeDevice {
            return host(hostlink::volume_open(lflags & O_CLOEXEC != 0));
        }
        if host_path == TORCH_DEVICE {
            return host(torch_open_device(lflags & O_ACCMODE, lflags & O_CLOEXEC != 0, lflags & O_NONBLOCK != 0));
        }
        let fd = open(host_path.as_ptr(), lflags, if narrow { want | 0o600 } else { want });
        if fd >= 0 && narrow {
            d::set_guest_mode(None, fd, want, true);
        }
        if fd >= 0 && creating {
            let cred = &*proc::cred();
            d::set_owner(Some(host_path), fd, cred.euid, cred.egid, true, true);
        }
        ilog!(kPath, "open %s -> %d", host_path.as_ptr(), fd);
        host(fd)
    }
}

unsafe fn do_stat(host_path: &CStr, follow: bool, out: u64) -> Sys {
    unsafe {
        let mut st = zeroed::<libc::stat>();
        let r = if follow { stat(host_path.as_ptr(), &mut st) } else { lstat(host_path.as_ptr(), &mut st) };
        let mut raw = false;
        let mut rdev = 0;
        if r != 0 && errno() == ENOENT && disk_node(host_path, &mut raw, &mut rdev, None) {
            disk_stat(&mut st, raw, rdev);
            let out = &mut *gp::<d::stat64_>(out);
            d::stat_from_linux(&st, out);
            out.rdev = rdev as i32;
            return Sys::ok(0);
        }
        if r != 0 && errno() == ENOENT && host_path == TORCH_DEVICE {
            st.st_mode = S_IFCHR | 0o666;
            st.st_nlink = 1;
            st.st_ino = 0x3fe;
            st.st_rdev = 0x0f01;
            st.st_blksize = 4096;
            d::stat_from_linux(&st, &mut *gp(out));
            return Sys::ok(0);
        }
        if r != 0 {
            return Sys::fail(d::err(errno()));
        }
        let out = &mut *gp::<d::stat64_>(out);
        d::apply_guest_mode(&mut st, Some(host_path), -1, follow, true, true);
        d::stat_from_linux(&st, out);
        out.flags = d::get_guest_flags(Some(host_path), -1, follow);
        let dev = bsd_fs::volume_dev(host_path);
        if dev >= 0 {
            out.dev = dev;
        }
        Sys::ok(0)
    }
}

pub fn bsd(c: &mut Ctx, num: c_int, a: &[u64]) -> Sys {
    match num {
        B_guarded_open_np => unsafe { do_open(d::AT_FDCWD_.into(), a[0], a[3] as c_int, a[4] as c_int) },
        B_guarded_open_dprotected_np => unsafe { do_open(d::AT_FDCWD_.into(), a[0], a[3] as c_int, a[6] as c_int) },
        B_open | B_open_nocancel => unsafe { do_open(d::AT_FDCWD_.into(), a[0], a[1] as c_int, a[2] as c_int) },
        B_open_dprotected_np => unsafe { do_open(d::AT_FDCWD_.into(), a[0], a[1] as c_int, a[4] as c_int) },
        B_openat_dprotected_np => unsafe { do_open(a[0] as i64, a[1], a[2] as c_int, a[5] as c_int) },
        B_openat | B_openat_nocancel => unsafe { do_open(a[0] as i64, a[1], a[2] as c_int, a[3] as c_int) },
        _ => todo_port!("bsd.cpp: bsd", c, num, a),
    }
}

pub fn reset_sync_after_fork() {
    todo_port!("bsd.cpp: reset_sync_after_fork")
}
