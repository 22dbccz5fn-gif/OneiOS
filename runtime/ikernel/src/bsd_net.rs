// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_net.cpp (iDroid 2340844): Darwin sockets and network path queries.

use core::ffi::{c_int, c_void, CStr};
use core::mem::{offset_of, size_of, zeroed};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use libc::*;
use std::ffi::CString;

use crate::darwin as d;
use crate::sys::{dup3, errno, set_errno};
use crate::trap::Sys;
use crate::{kevent, path, vm};

const INTERFACE_INDEX: u32 = 4;
const IP_OUT_IF: c_int = 0x25e0;
const INERT_BITS: c_int = 1024;
const DARWIN_UNIX_PATH: usize = 104;
const DARWIN_UNIX_SIZE: usize = 2 + DARWIN_UNIX_PATH;
const ADDRESS_MAX: u32 = DARWIN_UNIX_SIZE as u32;
const UNIX_PATH_OFFSET: usize = offset_of!(sockaddr_un, sun_path);
const LO_PREFIX: &[u8] = b"/udp";
const LO_PRIVILEGED: u32 = 1024;
const LOOPBACK: u32 = 0x7f000001;

static HAS_ROUTES: AtomicBool = AtomicBool::new(false);
static INERT_CTL: [AtomicU64; INERT_BITS as usize / 64] = [const { AtomicU64::new(0) }; INERT_BITS as usize / 64];
static LO_PEERS: [AtomicU16; 65536] = [const { AtomicU16::new(0) }; 65536];
static HAS_LOOPBACK: AtomicBool = AtomicBool::new(false);

fn gp<T>(addr: u64) -> *mut T {
    addr as *mut T
}

fn host(r: impl Into<i64>) -> Sys {
    let r = r.into();
    if r < 0 {
        Sys::fail(d::err(errno()))
    } else {
        Sys::ok(r as u64)
    }
}

// Linux autobind gives PF_ROUTE acknowledgements a datagram queue shared through dup and fork.
fn open_route_socket(ty: c_int) -> Sys {
    if ty != SOCK_RAW {
        return Sys::fail(d::err(EPROTOTYPE));
    }
    unsafe {
        let fd = socket(AF_UNIX, SOCK_DGRAM, 0);
        if fd < 0 {
            return host(fd);
        }
        let mut name: sockaddr_un = zeroed();
        name.sun_family = AF_UNIX as sa_family_t;
        let addr = ptr::from_mut(&mut name).cast::<sockaddr>();
        let mut len = size_of::<sockaddr_un>() as socklen_t;
        if bind(fd, addr, UNIX_PATH_OFFSET as socklen_t) != 0
            || getsockname(fd, addr, &mut len) != 0
            || connect(fd, addr, len) != 0
        {
            let e = errno();
            close(fd);
            return Sys::fail(d::err(e));
        }
        HAS_ROUTES.store(true, Ordering::SeqCst);
        Sys::ok(fd as u64)
    }
}

fn set_inert_ctl(fd: c_int, value: bool) {
    if !(0..INERT_BITS).contains(&fd) {
        return;
    }
    let bit = 1u64 << (fd & 63);
    let word = &INERT_CTL[(fd >> 6) as usize];
    if value {
        word.fetch_or(bit, Ordering::Relaxed);
    } else {
        word.fetch_and(!bit, Ordering::Relaxed);
    }
}

fn is_inert_ctl(fd: c_int) -> bool {
    (0..INERT_BITS).contains(&fd) && INERT_CTL[(fd >> 6) as usize].load(Ordering::Relaxed) & (1u64 << (fd & 63)) != 0
}

fn get_socket_int(fd: c_int, opt: c_int) -> Option<c_int> {
    let mut value = 0;
    let mut len = size_of::<c_int>() as socklen_t;
    // SAFETY: the option value and length point to writable C objects.
    (unsafe { getsockopt(fd, SOL_SOCKET, opt, ptr::from_mut(&mut value).cast(), &mut len) } == 0).then_some(value)
}

// Darwin drops a local datagram with ENOBUFS when the receiver fills, even on a blocking socket.
fn local_dgram(fd: c_int) -> bool {
    get_socket_int(fd, SO_DOMAIN) == Some(AF_UNIX) && get_socket_int(fd, SO_TYPE) == Some(SOCK_DGRAM)
}

fn sent(dgram: bool, r: ssize_t) -> Sys {
    if r < 0 && errno() == EAGAIN && dgram {
        Sys::fail(d::err(ENOBUFS))
    } else {
        host(r as i64)
    }
}

fn fill_random(dst: &mut [u8]) -> bool {
    let mut tmp = [0u8; 16];
    if dst.len() > tmp.len() {
        return false;
    }
    let mut got = 0;
    while got < dst.len() {
        // SAFETY: got is within the stack buffer.
        let r = unsafe { getrandom(tmp[got..].as_mut_ptr().cast(), dst.len() - got, 0) };
        if r < 0 {
            if errno() == EINTR {
                continue;
            }
            return false;
        }
        got += r as usize;
    }
    dst.copy_from_slice(&tmp[..dst.len()]);
    true
}

// A descriptor keeps the directory reachable when its absolute path exceeds sun_path.
struct LoDir(c_int);

impl Default for LoDir {
    fn default() -> Self {
        Self(-1)
    }
}

impl Drop for LoDir {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe { close(self.0) };
        }
    }
}

fn unix_path(un: &sockaddr_un, room: usize) -> &[u8] {
    // SAFETY: sun_path is initialized, and the view is bounded to its byte array.
    let bytes = unsafe { core::slice::from_raw_parts(un.sun_path.as_ptr().cast(), room.min(un.sun_path.len())) };
    before_nul(bytes)
}

fn before_nul(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len())]
}

fn set_unix_path(un: &mut sockaddr_un, name: &[u8]) -> Option<socklen_t> {
    if name.len() >= un.sun_path.len() {
        return None;
    }
    for (dst, &src) in un.sun_path.iter_mut().zip(name) {
        *dst = src as _;
    }
    un.sun_path[name.len()] = 0;
    Some((UNIX_PATH_OFFSET + name.len() + 1) as socklen_t)
}

fn lo_name(port: u32, un: &mut sockaddr_un, len: &mut socklen_t, dir: &mut LoDir) -> bool {
    un.sun_family = AF_UNIX as sa_family_t;
    let shm = path::shm_dir();
    let mut name = if shm.to_bytes().len() + LO_PREFIX.len() + 1 + 5 <= un.sun_path.len() {
        shm.to_bytes().to_vec()
    } else {
        if dir.0 < 0 {
            dir.0 = unsafe { open(shm.as_ptr(), O_PATH | O_DIRECTORY | O_CLOEXEC) };
        }
        if dir.0 < 0 {
            return false;
        }
        format!("/proc/self/fd/{}/.", dir.0).into_bytes()
    };
    name.extend_from_slice(LO_PREFIX);
    name.extend_from_slice(port.to_string().as_bytes());
    if let Some(n) = set_unix_path(un, &name) {
        *len = n;
        true
    } else {
        set_errno(ENAMETOOLONG);
        false
    }
}

fn lo_port(name: &[u8]) -> c_int {
    let p = if let Some(rest) = name.strip_prefix(path::shm_dir().to_bytes()) {
        rest
    } else {
        let Some(rest) = name.strip_prefix(b"/proc/self/fd/") else { return -1 };
        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return -1;
        }
        let Some(rest) = rest[digits..].strip_prefix(b"/.") else { return -1 };
        rest
    };
    let Some(port) = p.strip_prefix(LO_PREFIX) else { return -1 };
    if port.is_empty() {
        return -1;
    }
    let mut value = 0;
    for &b in port {
        if !b.is_ascii_digit() {
            return -1;
        }
        value = value * 10 + c_int::from(b - b'0');
        if value > 65535 {
            return -1;
        }
    }
    value
}

fn lo_bound_port(fd: c_int) -> c_int {
    unsafe {
        let mut un: sockaddr_un = zeroed();
        let mut len = size_of::<sockaddr_un>() as socklen_t;
        if getsockname(fd, ptr::from_mut(&mut un).cast(), &mut len) != 0 || c_int::from(un.sun_family) != AF_UNIX {
            return -1;
        }
        lo_port(unix_path(&un, (len as usize).saturating_sub(UNIX_PATH_OFFSET)))
    }
}

fn inet_udp(fd: c_int) -> bool {
    get_socket_int(fd, SO_DOMAIN) == Some(AF_INET) && get_socket_int(fd, SO_TYPE) == Some(SOCK_DGRAM)
}

fn lo_stale(un: &sockaddr_un, len: socklen_t) -> bool {
    unsafe {
        let probe = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        let stale = probe >= 0 && connect(probe, ptr::from_ref(un).cast(), len) != 0 && errno() == ECONNREFUSED;
        if probe >= 0 {
            close(probe);
        }
        stale
    }
}

// A private UDP port is backed by a pathname datagram socket under the session's shm dir.
// Replace all local aliases of fd, preserving their individual close-on-exec flags.
fn lo_convert(fd: c_int, port: u32) -> c_int {
    unsafe {
        if mkdir(path::shm_dir().as_ptr(), 0o777) != 0 && errno() != EEXIST {
            return d::err(errno());
        }
        let s = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if s < 0 {
            return d::err(errno());
        }
        for opt in [SO_RCVTIMEO, SO_SNDTIMEO] {
            let mut limit: timeval = zeroed();
            let mut n = size_of::<timeval>() as socklen_t;
            if getsockopt(fd, SOL_SOCKET, opt, ptr::from_mut(&mut limit).cast(), &mut n) == 0 {
                setsockopt(s, SOL_SOCKET, opt, ptr::from_ref(&limit).cast(), n);
            }
        }
        let mut dir = LoDir::default();
        let mut un: sockaddr_un = zeroed();
        let mut len = 0;
        let mut bound = 0;
        let mut error = EADDRINUSE;
        for attempt in 0..64 {
            let mut p = port;
            if p == 0 {
                let mut r = 0u16;
                if getrandom(ptr::from_mut(&mut r).cast(), size_of::<u16>(), 0) != size_of::<u16>() as ssize_t {
                    r = (attempt * 977) as u16;
                }
                p = 49152 + u32::from(r % 16384);
            }
            if !lo_name(p, &mut un, &mut len, &mut dir) {
                error = errno();
                break;
            }
            let addr = ptr::from_ref(&un).cast();
            if bind(s, addr, len) == 0 {
                bound = p;
                break;
            }
            error = errno();
            if error != EADDRINUSE {
                break;
            }
            if lo_stale(&un, len) && unlink(un.sun_path.as_ptr()) == 0 && bind(s, addr, len) == 0 {
                bound = p;
                break;
            }
            if port != 0 {
                break;
            }
        }
        if bound == 0 {
            close(s);
            return d::err(error);
        }
        let discard = |error| {
            unlink(un.sun_path.as_ptr());
            close(s);
            d::err(error)
        };
        let mut old: stat = zeroed();
        if fstat(fd, &mut old) != 0 {
            return discard(errno());
        }
        let mut aliases = vec![fd];
        let fds = opendir(c"/proc/self/fd".as_ptr());
        if !fds.is_null() {
            let directory_fd = dirfd(fds);
            loop {
                let entry = readdir(fds);
                if entry.is_null() {
                    break;
                }
                let name = (*entry).d_name.as_ptr();
                let other = atoi(name);
                if *name == b'.' as _ || other == fd || other == directory_fd || other == s {
                    continue;
                }
                let mut st: stat = zeroed();
                if fstat(other, &mut st) == 0 && st.st_ino == old.st_ino && st.st_dev == old.st_dev {
                    aliases.push(other);
                }
            }
            closedir(fds);
        }
        let status = fcntl(fd, F_GETFL);
        if status < 0 || (status & O_NONBLOCK != 0 && fcntl(s, F_SETFL, O_NONBLOCK) < 0) {
            return discard(errno());
        }
        LO_PEERS[bound as usize].store(0, Ordering::SeqCst);
        HAS_LOOPBACK.store(true, Ordering::SeqCst);
        for (i, alias) in aliases.into_iter().enumerate() {
            let flags = fcntl(alias, F_GETFD);
            let mut current: stat = zeroed();
            let same = flags >= 0
                && fstat(alias, &mut current) == 0
                && current.st_dev == old.st_dev
                && current.st_ino == old.st_ino;
            if !same || dup3(s, alias, if flags & FD_CLOEXEC != 0 { O_CLOEXEC } else { 0 }) < 0 {
                if i == 0 {
                    return discard(if same { errno() } else { EBADF });
                }
                continue;
            }
            kevent::fd_replaced(alias);
        }
        close(s);
        0
    }
}

fn loopback(ss: &sockaddr_storage) -> bool {
    // SAFETY: the family identifies the layout stored at the start of sockaddr_storage.
    unsafe {
        match c_int::from(ss.ss_family) {
            AF_INET => u32::from_be((*ptr::from_ref(ss).cast::<sockaddr_in>()).sin_addr.s_addr) >> 24 == 127,
            AF_INET6 => {
                let bytes = (*ptr::from_ref(ss).cast::<sockaddr_in6>()).sin6_addr.s6_addr;
                let ip = std::net::Ipv6Addr::from(bytes);
                ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|ip| ip.octets()[0] == 127)
            }
            _ => true,
        }
    }
}

pub fn net_loopback(addr: &sockaddr_storage) -> bool {
    loopback(addr)
}

pub fn net_route_fd(fd: c_int) -> bool {
    if !HAS_ROUTES.load(Ordering::SeqCst) {
        return false;
    }
    unsafe {
        let mut local: sockaddr_un = zeroed();
        let mut peer: sockaddr_un = zeroed();
        let mut len = size_of::<sockaddr_un>() as socklen_t;
        let mut n = len;
        getsockname(fd, ptr::from_mut(&mut local).cast(), &mut len) == 0
            && c_int::from(local.sun_family) == AF_UNIX
            && len as usize > UNIX_PATH_OFFSET + 1
            && len as usize <= size_of::<sockaddr_un>()
            && local.sun_path[0] == 0
            && getpeername(fd, ptr::from_mut(&mut peer).cast(), &mut n) == 0
            && n == len
            && memcmp(ptr::from_ref(&local).cast(), ptr::from_ref(&peer).cast(), len as usize) == 0
    }
}

pub fn net_fd_closed(fd: c_int) {
    set_inert_ctl(fd, false);
}

pub fn net_lo_closing(fd: c_int) -> c_int {
    if HAS_LOOPBACK.load(Ordering::SeqCst) {
        lo_bound_port(fd)
    } else {
        -1
    }
}

pub fn net_lo_reconnect(fd: c_int) -> bool {
    let error = errno();
    if error != ECONNREFUSED && error != ENOTCONN {
        return false;
    }
    let own = net_lo_closing(fd);
    let port = if own < 0 { 0 } else { LO_PEERS[own as usize].load(Ordering::SeqCst) };
    if port == 0 {
        set_errno(error);
        return false;
    }
    let mut dir = LoDir::default();
    let mut un: sockaddr_un = unsafe { zeroed() };
    let mut len = 0;
    if lo_name(u32::from(port), &mut un, &mut len, &mut dir)
        && unsafe { connect(fd, ptr::from_ref(&un).cast(), len) } == 0
    {
        return true;
    }
    set_errno(ECONNREFUSED);
    false
}

pub fn net_lo_closed(port: c_int) {
    let mut dir = LoDir::default();
    let mut un: sockaddr_un = unsafe { zeroed() };
    let mut len = 0;
    if port >= 0 && lo_name(port as u32, &mut un, &mut len, &mut dir) && lo_stale(&un, len) {
        unsafe { unlink(un.sun_path.as_ptr()) };
    }
}

pub fn resolve4(a: &[u64]) -> Sys {
    todo_port!("bsd_net.cpp: resolve4", a)
}

pub fn net_call(n: c_int, a: &[u64], out: &mut Sys) -> bool {
    todo_port!("bsd_net.cpp: net_call", n, a, out)
}
