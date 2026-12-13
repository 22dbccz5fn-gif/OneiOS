// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_net.cpp (iDroid 2340844): Darwin sockets and network path queries.

use core::ffi::{c_int, CStr};
use core::mem::{offset_of, size_of, size_of_val, zeroed};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use libc::*;
use std::ffi::CString;

use crate::darwin as d;
use crate::global::cbuf;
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

// IPv4 and IPv6 share Darwin's layout after the length and family bytes.
struct Address {
    storage: sockaddr_storage,
    len: socklen_t,
    dir: LoDir,
    lo_dir: LoDir,
}

impl Default for Address {
    fn default() -> Self {
        Self {
            storage: unsafe { zeroed() },
            len: size_of::<sockaddr_storage>() as socklen_t,
            dir: LoDir::default(),
            lo_dir: LoDir::default(),
        }
    }
}

impl Address {
    fn ptr(&mut self) -> *mut sockaddr {
        ptr::from_mut(&mut self.storage).cast()
    }

    unsafe fn read(&mut self, addr: u64, size: u32, for_bind: bool) -> c_int {
        if size < 2 {
            return d::EINVAL_;
        }
        if !vm::range_in_guest(addr, u64::from(size)) {
            return d::EFAULT_;
        }
        let src = gp::<u8>(addr);
        if *src.add(1) == 1 {
            let room = (size as usize - 2).min(DARWIN_UNIX_PATH);
            return self.read_local(before_nul(core::slice::from_raw_parts(src.add(2), room)), for_bind);
        }
        self.read_inet(src, size)
    }

    unsafe fn read_inet(&mut self, src: *const u8, size: u32) -> c_int {
        let (family, len) = match *src.add(1) {
            2 => (AF_INET, size_of::<sockaddr_in>()),
            30 => (AF_INET6, size_of::<sockaddr_in6>()),
            _ => return d::EAFNOSUPPORT_,
        };
        self.len = len as socklen_t;
        if size < self.len {
            return d::EINVAL_;
        }
        ptr::copy_nonoverlapping(src, self.ptr().cast(), len);
        self.storage.ss_family = family as sa_family_t;
        0
    }

    fn read_local(&mut self, guest: &[u8], for_bind: bool) -> c_int {
        unsafe {
            let un = &mut *ptr::from_mut(&mut self.storage).cast::<sockaddr_un>();
            un.sun_family = AF_UNIX as sa_family_t;
            if guest.is_empty() {
                self.len = UNIX_PATH_OFFSET as socklen_t;
                return 0;
            }
            let mut name = [0u8; DARWIN_UNIX_PATH + 1];
            name[..guest.len()].copy_from_slice(guest);
            let name = CStr::from_bytes_with_nul_unchecked(&name[..=guest.len()]);
            let mut ignored = [0u8; path::kMax];
            let mut resolved = [0u8; path::kMax];
            let e = path::resolve(name, !for_bind, &mut ignored, Some(&mut resolved), None);
            if e != 0 {
                return e;
            }
            let mut host = path::root().to_bytes().to_vec();
            host.extend_from_slice(before_nul(&resolved));
            if let Some(len) = set_unix_path(un, &host) {
                self.len = len;
                return 0;
            }
            // Hold the parent directory open through bind, connect, or send.
            let slash = host.iter().rposition(|&b| b == b'/').unwrap();
            let parent = CString::new(&host[..slash.max(1)]).unwrap();
            self.dir.0 = open(parent.as_ptr(), O_PATH | O_DIRECTORY | O_CLOEXEC);
            if self.dir.0 < 0 {
                return d::err(errno());
            }
            let mut name = format!("/proc/self/fd/{}/", self.dir.0).into_bytes();
            name.extend_from_slice(&host[slash + 1..]);
            let Some(len) = set_unix_path(un, &name) else { return d::ENAMETOOLONG_ };
            self.len = len;
            0
        }
    }

    unsafe fn write(&mut self, dst: *mut u8, size: *mut u32) {
        let room = size.read_unaligned() as usize;
        let len = match c_int::from(self.storage.ss_family) {
            AF_UNIX => {
                let un = &*ptr::from_ref(&self.storage).cast::<sockaddr_un>();
                let name = unix_path(un, (self.len as usize).saturating_sub(UNIX_PATH_OFFSET));
                let port = lo_port(name);
                if port < 0 {
                    let (bytes, len) = Self::write_local(name, path::root().to_bytes());
                    ptr::copy(bytes.as_ptr(), dst, room.min(len));
                    len
                } else {
                    let [hi, lo] = (port as u16).to_be_bytes();
                    let bytes = [16, 2, hi, lo, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
                    ptr::copy(bytes.as_ptr(), dst, room.min(bytes.len()));
                    bytes.len()
                }
            }
            AF_INET | AF_INET6 => {
                let family = if c_int::from(self.storage.ss_family) == AF_INET { 2 } else { 30 };
                let bytes = self.ptr().cast::<u8>();
                *bytes = self.len as u8;
                *bytes.add(1) = family;
                ptr::copy(bytes, dst, room.min(self.len as usize));
                self.len as usize
            }
            _ => 0,
        };
        size.write_unaligned(len as u32);
    }

    fn write_local(host: &[u8], root: &[u8]) -> ([u8; DARWIN_UNIX_SIZE], usize) {
        let mut out = [0; DARWIN_UNIX_SIZE];
        let mut n = 2;
        if let Some(guest) = host.strip_prefix(root) {
            if !host.is_empty() && (guest.is_empty() || guest[0] == b'/') {
                let guest = if guest.is_empty() { b"/" } else { guest };
                if guest.len() < DARWIN_UNIX_PATH {
                    out[2..2 + guest.len()].copy_from_slice(guest);
                    n += guest.len() + 1;
                }
            }
        }
        out[0] = n as u8;
        out[1] = 1;
        (out, n)
    }
}

fn lo_route(fd: c_int, dst: &mut Address, binding: bool, done: &mut bool) -> c_int {
    *done = false;
    if c_int::from(dst.storage.ss_family) != AF_INET {
        return 0;
    }
    unsafe {
        let ip = &*ptr::from_ref(&dst.storage).cast::<sockaddr_in>();
        let port = u32::from(u16::from_be(ip.sin_port));
        let is_loop = u32::from_be(ip.sin_addr.s_addr) == LOOPBACK;
        if !binding && !is_loop {
            if get_socket_int(fd, SO_DOMAIN) == Some(AF_UNIX) && lo_bound_port(fd) >= 0 {
                return d::err(ENETUNREACH);
            }
            return 0;
        }
        let own = lo_bound_port(fd);
        if binding {
            if own >= 0 {
                return d::EINVAL_;
            }
            if port == 0 || port >= LO_PRIVILEGED || !is_loop || !inet_udp(fd) {
                return 0;
            }
            *done = true;
            return lo_convert(fd, port);
        }
        if own < 0 {
            if port == 0 || port >= LO_PRIVILEGED || !inet_udp(fd) {
                return 0;
            }
            let mut local: sockaddr_in = zeroed();
            let mut len = size_of::<sockaddr_in>() as socklen_t;
            let keep = if getsockname(fd, ptr::from_mut(&mut local).cast(), &mut len) == 0
                && c_int::from(local.sin_family) == AF_INET
            {
                u32::from(u16::from_be(local.sin_port))
            } else {
                0
            };
            let mut e = lo_convert(fd, keep);
            if e != 0 && keep != 0 {
                e = lo_convert(fd, 0);
            }
            if e != 0 {
                return e;
            }
        }
        let un = &mut *ptr::from_mut(&mut dst.storage).cast::<sockaddr_un>();
        if lo_name(port, un, &mut dst.len, &mut dst.lo_dir) {
            0
        } else {
            d::err(errno())
        }
    }
}

fn lo_routed(dst: &Address) -> bool {
    c_int::from(dst.storage.ss_family) == AF_UNIX
        && dst.dir.0 < 0
        && unsafe {
            let un = &*ptr::from_ref(&dst.storage).cast::<sockaddr_un>();
            lo_port(unix_path(un, un.sun_path.len())) >= 0
        }
}

fn lo_sent(dst: &Address, dgram: bool, r: ssize_t, size: usize) -> Sys {
    if r < 0 && matches!(errno(), ENOENT | ECONNREFUSED) && lo_routed(dst) {
        return Sys::ok(size as u64);
    }
    sent(dgram, r)
}

fn lo_connected(fd: c_int, dst: &Address, r: Sys) -> Sys {
    if !lo_routed(dst) {
        return r;
    }
    let own = lo_bound_port(fd);
    let un = unsafe { &*ptr::from_ref(&dst.storage).cast::<sockaddr_un>() };
    let port = lo_port(unix_path(un, un.sun_path.len()));
    if own >= 0 && port > 0 {
        LO_PEERS[own as usize].store(port as u16, Ordering::SeqCst);
    }
    if r.err == d::err(ENOENT) {
        Sys::fail(d::err(ECONNREFUSED))
    } else {
        r
    }
}

fn message_flags(flags: u32) -> c_int {
    let mut result = 0;
    for (darwin, linux) in [(0x1, MSG_OOB), (2, MSG_PEEK), (0x40, MSG_WAITALL), (0x80, MSG_DONTWAIT)] {
        if flags & darwin != 0 {
            result |= linux;
        }
    }
    result
}

const DARWIN_SOL_SOCKET: c_int = 0xffff;
const MAX_PASSED_FDS: usize = 253;

#[repr(C)]
#[derive(Clone, Copy)]
struct DarwinCmsg {
    len: u32,
    level: i32,
    ty: i32,
}

const DARWIN_CMSG_HEADER: usize = size_of::<DarwinCmsg>();
const _: () = assert!(DARWIN_CMSG_HEADER == 12);

fn darwin_cmsg_align(n: usize) -> usize {
    (n + 3) & !3
}

unsafe fn control_to_host(addr: u64, len: u32, out: &mut Vec<usize>) -> c_int {
    if !vm::range_in_guest(addr, u64::from(len)) {
        return d::EFAULT_;
    }
    let p = gp::<u8>(addr);
    let len = len as usize;
    let mut fds = Vec::with_capacity(MAX_PASSED_FDS);
    let mut at = 0;
    while at + DARWIN_CMSG_HEADER <= len {
        let c = p.add(at).cast::<DarwinCmsg>().read_unaligned();
        let clen = c.len as usize;
        if clen < DARWIN_CMSG_HEADER || clen > len - at {
            return d::EINVAL_;
        }
        if c.level != DARWIN_SOL_SOCKET || c.ty != SCM_RIGHTS {
            return d::ENOTSUP_;
        }
        let count = (clen - DARWIN_CMSG_HEADER) / size_of::<c_int>();
        if count > MAX_PASSED_FDS - fds.len() {
            return d::EINVAL_;
        }
        let data = p.add(at + DARWIN_CMSG_HEADER).cast::<c_int>();
        for i in 0..count {
            let fd = data.add(i).read_unaligned();
            if crate::torch::is_writable_fd(fd) {
                return d::EPERM_;
            }
            fds.push(fd);
        }
        at += darwin_cmsg_align(clen);
    }
    if !fds.is_empty() {
        let bytes = (fds.len() * size_of::<c_int>()) as u32;
        out.resize(CMSG_SPACE(bytes) as usize / size_of::<usize>(), 0);
        let c = out.as_mut_ptr().cast::<cmsghdr>();
        (*c).cmsg_len = CMSG_LEN(bytes) as _;
        (*c).cmsg_level = SOL_SOCKET;
        (*c).cmsg_type = SCM_RIGHTS;
        ptr::copy_nonoverlapping(fds.as_ptr(), CMSG_DATA(c).cast(), fds.len());
    }
    0
}

unsafe fn control_to_guest(msg: &msghdr, dst: *mut u8, room: u32, truncated: &mut bool) -> u32 {
    let room = room as usize;
    let mut at = 0;
    let mut c = CMSG_FIRSTHDR(msg);
    while !c.is_null() {
        if (*c).cmsg_level == SOL_SOCKET && (*c).cmsg_type == SCM_RIGHTS {
            let n = ((*c).cmsg_len as usize - CMSG_LEN(0) as usize) / size_of::<c_int>();
            let fds = CMSG_DATA(c).cast::<c_int>();
            let fit = (room.saturating_sub(at + DARWIN_CMSG_HEADER) / size_of::<c_int>()).min(n);
            for i in fit..n {
                close(*fds.add(i));
            }
            *truncated |= fit < n;
            if fit > 0 {
                let clen = DARWIN_CMSG_HEADER + fit * size_of::<c_int>();
                let header = DarwinCmsg { len: clen as u32, level: DARWIN_SOL_SOCKET, ty: SCM_RIGHTS };
                dst.add(at).cast::<DarwinCmsg>().write_unaligned(header);
                ptr::copy_nonoverlapping(fds.cast::<u8>(), dst.add(at + DARWIN_CMSG_HEADER), fit * size_of::<c_int>());
                for i in 0..fit {
                    set_inert_ctl(*fds.add(i), false);
                }
                at = room.min(at + darwin_cmsg_align(clen));
            }
        }
        c = CMSG_NXTHDR(msg, c);
    }
    *truncated |= msg.msg_flags & MSG_CTRUNC != 0;
    at as u32
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DarwinMsghdr {
    name: u64,
    name_len: u32,
    iov: *mut iovec,
    count: i32,
    control: u64,
    control_len: u32,
    flags: u32,
}

const _: () = assert!(size_of::<DarwinMsghdr>() == 48);

fn socket_message(fd: c_int, addr: u64, flags: c_int, receive: bool) -> Sys {
    if !vm::range_in_guest(addr, size_of::<DarwinMsghdr>() as u64) {
        return Sys::fail(d::EFAULT_);
    }
    unsafe {
        let header = gp::<DarwinMsghdr>(addr);
        let h = header.read_unaligned();
        if !(0..=1024).contains(&h.count) {
            return Sys::fail(d::EINVAL_);
        }
        let count = h.count as usize;
        if count > 0 && !vm::range_in_guest(h.iov as u64, (count * size_of::<iovec>()) as u64) {
            return Sys::fail(d::EFAULT_);
        }
        for i in 0..count {
            let v = h.iov.add(i).read_unaligned();
            if v.iov_len != 0 && !vm::range_in_guest(v.iov_base as u64, v.iov_len as u64) {
                return Sys::fail(d::EFAULT_);
            }
        }
        let mut msg: msghdr = zeroed();
        msg.msg_iov = h.iov;
        msg.msg_iovlen = count as _;
        let mut peer = Address::default();
        if h.name != 0 {
            if receive {
                if !vm::range_in_guest(h.name, u64::from(h.name_len.min(ADDRESS_MAX))) {
                    return Sys::fail(d::EFAULT_);
                }
            } else {
                let mut e = peer.read(h.name, h.name_len, false);
                if e == 0 {
                    e = lo_route(fd, &mut peer, false, &mut false);
                }
                if e != 0 {
                    return Sys::fail(e);
                }
            }
            msg.msg_name = peer.ptr().cast();
            msg.msg_namelen = peer.len;
        }
        let mut control = Vec::<usize>::new();
        if !receive {
            if h.control != 0 && h.control_len != 0 {
                let e = control_to_host(h.control, h.control_len, &mut control);
                if e != 0 {
                    return Sys::fail(e);
                }
                if !control.is_empty() {
                    msg.msg_control = control.as_mut_ptr().cast();
                    msg.msg_controllen = (control.len() * size_of::<usize>()) as _;
                }
            }
            let dgram = local_dgram(fd);
            let sflags = flags | MSG_NOSIGNAL | if is_inert_ctl(fd) || dgram { MSG_DONTWAIT } else { 0 };
            let mut size = 0usize;
            for i in 0..count {
                size = size.wrapping_add(h.iov.add(i).read_unaligned().iov_len);
            }
            let mut r = sendmsg(fd, &msg, sflags);
            if r < 0 && h.name == 0 && net_lo_reconnect(fd) {
                r = sendmsg(fd, &msg, sflags);
            }
            return lo_sent(&peer, dgram, r, size);
        }
        let control_room = if h.control != 0 { h.control_len } else { 0 };
        if control_room != 0 {
            if !vm::range_in_guest(h.control, u64::from(control_room)) {
                return Sys::fail(d::EFAULT_);
            }
            let fds = MAX_PASSED_FDS.min(control_room as usize / size_of::<c_int>());
            control.resize(CMSG_SPACE((fds * size_of::<c_int>()) as u32) as usize / size_of::<usize>(), 0);
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = (control.len() * size_of::<usize>()) as _;
        }
        let mut r = recvmsg(fd, &mut msg, flags);
        if r < 0 && errno() == EFAULT {
            let mut prepared = false;
            for i in 0..count {
                let v = h.iov.add(i).read_unaligned();
                if v.iov_len != 0 && crate::memobj::prepare_write(v.iov_base as u64, v.iov_len as u64) {
                    prepared = true;
                }
            }
            if prepared {
                r = recvmsg(fd, &mut msg, flags);
            }
        }
        if r < 0 {
            return Sys::fail(d::err(errno()));
        }
        if h.name != 0 {
            peer.len = msg.msg_namelen;
            peer.write(gp(h.name), &raw mut (*header).name_len);
        }
        let mut truncated = false;
        let control_len =
            if control_room != 0 { control_to_guest(&msg, gp(h.control), control_room, &mut truncated) } else { 0 };
        (&raw mut (*header).control_len).write_unaligned(control_len);
        let flags = (if msg.msg_flags & MSG_OOB != 0 { 0x1 } else { 0 })
            | (if msg.msg_flags & MSG_EOR != 0 { 0x8 } else { 0 })
            | (if msg.msg_flags & MSG_TRUNC != 0 { 0x10 } else { 0 })
            | (if truncated { 0x20 } else { 0 });
        (&raw mut (*header).flags).write_unaligned(flags);
        Sys::ok(r as u64)
    }
}

fn open_socket(domain: c_int, ty: c_int, protocol: c_int) -> Sys {
    if domain == 2 || domain == 30 {
        if (ty != SOCK_STREAM && ty != SOCK_DGRAM)
            || (protocol != 0 && protocol != IPPROTO_TCP && protocol != IPPROTO_UDP)
        {
            return Sys::fail(d::EPROTONOSUPPORT_);
        }
        let fd = unsafe { socket(if domain == 2 { AF_INET } else { AF_INET6 }, ty, protocol) };
        if fd >= 0 {
            set_inert_ctl(fd, false);
        }
        return host(fd);
    }
    // Local sockets: their addresses are paths under the root (Address).
    if domain == 1 {
        if ty != SOCK_STREAM && ty != SOCK_DGRAM && ty != SOCK_SEQPACKET {
            return Sys::fail(d::err(EPROTOTYPE));
        }
        if protocol != 0 {
            return Sys::fail(d::EPROTONOSUPPORT_);
        }
        let fd = unsafe { socket(AF_UNIX, ty, 0) };
        if fd >= 0 {
            set_inert_ctl(fd, false);
        }
        return host(fd);
    }
    if domain == 17 {
        return open_route_socket(ty); // Darwin PF_ROUTE
    }
    // PF_SYSTEM: configd needs an event socket even when no events arrive.
    if domain == 32 && protocol == 1 {
        let fd = unsafe { eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
        if fd >= 0 {
            set_inert_ctl(fd, false);
        }
        return host(fd);
    }
    if domain == 32 && protocol == 2 {
        // Keep the other end of the inert kernel control socket outside the guest's fd range.
        let mut pair = [0 as c_int; 2];
        unsafe {
            if socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair.as_mut_ptr()) != 0 {
                return Sys::fail(d::err(errno()));
            }
            let keep = fcntl(pair[1], F_DUPFD_CLOEXEC, 900);
            close(pair[1]);
            if keep < 0 {
                close(pair[0]);
                return Sys::fail(d::EMFILE_);
            }
        }
        set_inert_ctl(pair[0], true);
        return Sys::ok(pair[0] as u64);
    }
    let exe = cbuf(unsafe { &*crate::g_exe_path.get() });
    ilog!(kMissing, "socket domain %d type %d protocol %d (%s)", domain, ty, protocol, exe.as_ptr());
    Sys::fail(d::EAFNOSUPPORT_)
}

// Listening sockets take connections from inside the device only. Bound to the loopback
// interface where the host allows it; accept_socket turns away what arrives where it does not.
fn listen_socket(fd: c_int, backlog: c_int) -> Sys {
    if matches!(get_socket_int(fd, SO_DOMAIN), Some(AF_INET | AF_INET6))
        && unsafe { setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, c"lo".as_ptr().cast(), 3) } != 0
    {
        let err = unsafe { strerror(errno()) };
        ilog!(kMissing, "listen fd %d: not bound to the loopback interface (%s)", fd, err);
    }
    host(unsafe { listen(fd, backlog) })
}

// (fd, sockaddr* peer, socklen_t* len)
fn accept_socket(fd: c_int, dst: u64, len: u64) -> Sys {
    if dst != 0
        && (!vm::range_in_guest(len, 4)
            || !vm::range_in_guest(dst, u64::from(unsafe { gp::<u32>(len).read_unaligned() }.min(ADDRESS_MAX))))
    {
        return Sys::fail(d::EFAULT_);
    }
    unsafe {
        let mut peer = Address::default();
        let conn = accept(fd, peer.ptr(), &mut peer.len);
        if conn < 0 {
            return Sys::fail(d::err(errno()));
        }
        // Through the loopback interface everything is the device's own, whatever address it used.
        let mut dev = [0u8; 16];
        let mut dev_len = dev.len() as socklen_t;
        let local = getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, dev.as_mut_ptr().cast(), &mut dev_len) == 0
            && before_nul(&dev) == b"lo";
        if !local && !loopback(&peer.storage) {
            close(conn);
            return Sys::fail(d::err(ECONNABORTED));
        }
        set_inert_ctl(conn, false);
        // Darwin's new socket has the listener's O_NONBLOCK; Linux's starts without.
        let flags = fcntl(fd, F_GETFL);
        if flags >= 0 && flags & O_NONBLOCK != 0 {
            fcntl(conn, F_SETFL, fcntl(conn, F_GETFL) | O_NONBLOCK);
        }
        if dst != 0 {
            peer.write(gp(dst), gp(len));
        }
        Sys::ok(conn as u64)
    }
}

fn connect_socket(fd: c_int, dst: &mut Address) -> Sys {
    let result = host(unsafe { connect(fd, dst.ptr(), dst.len) });
    if result.err == 0 || result.err == d::EINPROGRESS_ {
        kevent::socket_connecting(fd);
    }
    result
}

unsafe fn advisory_option(a: &[u64], get: bool) -> Sys {
    if get && a[3] != 0 && a[4] != 0 {
        if !vm::range_in_guest(a[4], size_of::<u32>() as u64) {
            return Sys::fail(d::EFAULT_);
        }
        let n = gp::<u32>(a[4]).read_unaligned().min(4096);
        if n != 0 && !vm::range_in_guest(a[3], u64::from(n)) {
            return Sys::fail(d::EFAULT_);
        }
        if n != 0 {
            ptr::write_bytes(gp::<u8>(a[3]), 0, n as usize);
        }
    }
    Sys::ok(0)
}

// Darwin arm64 struct timeval has 32-bit tv_usec + 4-byte padding; Linux uses 64-bit tv_usec.
#[repr(C)]
#[derive(Clone, Copy)]
struct DarwinTimeval {
    sec: i64,
    usec: i32,
    pad: i32,
}

const _: () = assert!(size_of::<DarwinTimeval>() == 16);

fn socket_option(fd: c_int, a: &[u64], get: bool) -> Sys {
    let mut level = a[1] as c_int;
    let mut opt = a[2] as c_int;
    unsafe {
        let mut domain: c_int = 0;
        let mut domain_len = size_of::<c_int>() as socklen_t;
        if getsockopt(fd, SOL_SOCKET, SO_DOMAIN, ptr::from_mut(&mut domain).cast(), &mut domain_len) < 0 {
            if errno() == EBADF {
                return Sys::fail(d::EBADF_);
            }
            // Non-socket descriptors (e.g. eventfd for PF_SYSTEM): advisory options.
            return advisory_option(a, get);
        }
        // A private loopback socket (lo_convert) has its socket-level options, time limits included.
        if domain != AF_INET && domain != AF_INET6 && !(domain == AF_UNIX && level == 0xffff && lo_bound_port(fd) >= 0)
        {
            // Local socket pairs and inert control sockets have advisory options.
            return advisory_option(a, get);
        }
        let out_if = get && level == IPPROTO_IP && opt == IP_OUT_IF;
        let mut nosigpipe = false;
        let mut policy = false; // advisory Darwin options: set is accepted, get answers 0
        let mut is_timeval = false;
        if level == 0xffff {
            level = SOL_SOCKET;
            match opt {
                4 => opt = SO_REUSEADDR,
                8 => opt = SO_KEEPALIVE,
                0x20 => opt = SO_BROADCAST,
                0x200 => opt = SO_REUSEPORT,
                0x1001 => opt = SO_SNDBUF,
                0x1002 => opt = SO_RCVBUF,
                0x1005 => {
                    opt = SO_SNDTIMEO;
                    is_timeval = true;
                }
                0x1006 => {
                    opt = SO_RCVTIMEO;
                    is_timeval = true;
                }
                0x1007 => opt = SO_ERROR,
                0x1008 => opt = SO_TYPE,
                0x1022 => {
                    if !get {
                        return Sys::ok(0); // send uses MSG_NOSIGNAL
                    }
                    nosigpipe = true;
                }
                // SO_RESTRICTIONS and SO_OPPORTUNISTIC: Darwin's network policy, which the one
                // interface here has nothing to apply to. lockdownd closes its listener if it fails.
                0x1081 | 0x1102 => {
                    if !get {
                        return Sys::ok(0);
                    }
                    policy = true;
                }
                _ => return Sys::fail(d::ENOPROTOOPT_),
            }
        } else if level == IPPROTO_IP && opt == 3 {
            opt = IP_TOS;
        } else if level == IPPROTO_TCP && opt == 1 {
            opt = TCP_NODELAY;
        } else if level == IPPROTO_IPV6 && opt == 27 {
            opt = IPV6_V6ONLY;
        } else if !out_if {
            return Sys::fail(d::ENOPROTOOPT_);
        }
        if is_timeval {
            if !get {
                if a[4] != size_of::<DarwinTimeval>() as u64 {
                    return Sys::fail(d::EINVAL_);
                }
                if !vm::range_in_guest(a[3], size_of::<DarwinTimeval>() as u64) {
                    return Sys::fail(d::EFAULT_);
                }
                let dtv = gp::<DarwinTimeval>(a[3]).read_unaligned();
                let ltv = timeval { tv_sec: dtv.sec as _, tv_usec: dtv.usec as _ };
                return host(setsockopt(fd, level, opt, ptr::from_ref(&ltv).cast(), size_of::<timeval>() as socklen_t));
            }
            if !vm::range_in_guest(a[4], size_of::<socklen_t>() as u64) {
                return Sys::fail(d::EFAULT_);
            }
            let len_ptr = gp::<socklen_t>(a[4]);
            if (len_ptr.read_unaligned() as usize) < size_of::<DarwinTimeval>() {
                return Sys::fail(d::EINVAL_);
            }
            if !vm::range_in_guest(a[3], size_of::<DarwinTimeval>() as u64) {
                return Sys::fail(d::EFAULT_);
            }
            let mut ltv: timeval = zeroed();
            let mut llen = size_of::<timeval>() as socklen_t;
            if getsockopt(fd, level, opt, ptr::from_mut(&mut ltv).cast(), &mut llen) < 0 {
                return Sys::fail(d::err(errno()));
            }
            let dtv = DarwinTimeval { sec: ltv.tv_sec as i64, usec: ltv.tv_usec as i32, pad: 0 };
            gp::<DarwinTimeval>(a[3]).write_unaligned(dtv);
            len_ptr.write_unaligned(size_of::<DarwinTimeval>() as socklen_t);
            return Sys::ok(0);
        }
        if !get {
            if a[4] != 0 && !vm::range_in_guest(a[3], a[4]) {
                return Sys::fail(d::EFAULT_);
            }
            return host(setsockopt(fd, level, opt, gp(a[3]), a[4] as socklen_t));
        }
        if !vm::range_in_guest(a[4], size_of::<socklen_t>() as u64) {
            return Sys::fail(d::EFAULT_);
        }
        let len_ptr = gp::<socklen_t>(a[4]);
        if out_if || nosigpipe || policy || (level == SOL_SOCKET && opt == SO_ERROR) {
            if !vm::range_in_guest(a[3], size_of::<c_int>() as u64) {
                return Sys::fail(d::EFAULT_);
            }
            if (len_ptr.read_unaligned() as usize) < size_of::<c_int>() {
                return Sys::fail(d::EINVAL_);
            }
            let mut value: c_int = 0;
            let mut out_len = size_of::<c_int>() as socklen_t;
            len_ptr.write_unaligned(out_len);
            if nosigpipe {
                value = 1;
            } else if policy {
                value = 0;
            } else if out_if {
                // Network.framework associates a connected socket with its NECP path.
                let mut peer: sockaddr_storage = zeroed();
                let mut size = size_of::<sockaddr_storage>() as socklen_t;
                if getpeername(fd, ptr::from_mut(&mut peer).cast(), &mut size) == 0 {
                    value = INTERFACE_INDEX as c_int;
                } else if errno() != ENOTCONN {
                    return Sys::fail(d::err(errno()));
                }
            } else {
                let r = getsockopt(fd, level, opt, ptr::from_mut(&mut value).cast(), &mut out_len);
                len_ptr.write_unaligned(out_len);
                if r < 0 {
                    return Sys::fail(d::err(errno()));
                }
                if value != 0 {
                    value = d::err(value);
                }
            }
            gp::<c_int>(a[3]).write_unaligned(value);
            return Sys::ok(0);
        }
        let mut out_len = len_ptr.read_unaligned();
        if out_len != 0 && !vm::range_in_guest(a[3], u64::from(out_len)) {
            return Sys::fail(d::EFAULT_);
        }
        let r = getsockopt(fd, level, opt, gp(a[3]), &mut out_len);
        len_ptr.write_unaligned(out_len);
        host(r)
    }
}

// A UDP connect selects a route without sending any packets.
fn ipv4_route() -> bool {
    unsafe {
        let fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if fd < 0 {
            return false;
        }
        let mut dst: sockaddr_in = zeroed();
        dst.sin_family = AF_INET as sa_family_t;
        dst.sin_port = 80u16.to_be();
        dst.sin_addr.s_addr = 0xc0000201u32.to_be();
        let ok = connect(fd, ptr::from_ref(&dst).cast(), size_of::<sockaddr_in>() as socklen_t) == 0;
        close(fd);
        ok
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NecpInterface {
    name: [u8; 16],
    index: u32,
    generation: u32,
    ty: u32,
    delegate: u32,
    flags: u32,
    mtu: u32,
}

const _: () = assert!(size_of::<NecpInterface>() == 40);

// NECP results use packed TLVs with a one-byte type and a native 32-bit length.
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct NecpField {
    ty: u8,
    length: u32,
    value: u32,
}

const _: () = assert!(size_of::<[NecpField; 4]>() == 36);

fn necp_interface(
    name: &[u8],
    index: u32,
    generation: u32,
    ty: u32,
    delegate: u32,
    flags: u32,
    mtu: u32,
) -> NecpInterface {
    let mut raw_name = [0u8; 16];
    raw_name[..name.len()].copy_from_slice(name);
    NecpInterface { name: raw_name, index, generation, ty, delegate, flags, mtu }
}

fn necp_action(a: &[u64]) -> Sys {
    unsafe {
        if fcntl(a[0] as c_int, F_GETFD) < 0 {
            return Sys::fail(d::EBADF_);
        }
        let id = gp::<u8>(a[2]);
        let buf = gp::<u8>(a[4]);
        let size = a[5] as usize;
        if a[3] != 0 && !vm::range_in_guest(a[2], a[3]) {
            return Sys::fail(d::EFAULT_);
        }
        if size != 0 && !vm::range_in_guest(a[4], a[5]) {
            return Sys::fail(d::EFAULT_);
        }
        if a[1] == 9 {
            // COPY_INTERFACE
            if a[3] != 4 || size < size_of::<NecpInterface>() {
                return Sys::fail(d::EINVAL_);
            }
            let req_index = id.cast::<u32>().read_unaligned();
            let iface = if req_index == INTERFACE_INDEX {
                necp_interface(b"en0", INTERFACE_INDEX, 1, 3, 0, 0x1400, 1500)
            } else if req_index == 1 {
                necp_interface(b"lo0", 1, 1, 1, 0, 0, 16384)
            } else {
                return Sys::fail(d::ENOENT_);
            };
            ptr::write_bytes(buf, 0, size);
            ptr::copy_nonoverlapping(ptr::from_ref(&iface).cast::<u8>(), buf, size_of::<NecpInterface>());
            return Sys::ok(0);
        }
        if a[3] != 16 {
            return Sys::fail(d::EINVAL_);
        }
        match a[1] {
            1 => {
                // ADD
                let mut raw = [0u8; 16];
                if !fill_random(&mut raw) {
                    return Sys::fail(d::EIO_);
                }
                raw[9] &= !1;
                ptr::copy_nonoverlapping(raw.as_ptr(), id, raw.len());
                Sys::ok(0)
            }
            2 | 18 => Sys::ok(0),
            4 | 16 | 26 => {
                let mut cur = [0u8; 16];
                ptr::copy_nonoverlapping(id, cur.as_mut_ptr(), cur.len());
                if cur == [0u8; 16] {
                    return Sys::fail(d::ENOENT_);
                }
                let up = ipv4_route();
                let result = [
                    NecpField { ty: 7, length: 4, value: if up { 0x24 } else { 0 } },
                    NecpField { ty: 2, length: 4, value: 1 },
                    NecpField { ty: 5, length: 4, value: INTERFACE_INDEX },
                    NecpField { ty: 10, length: 4, value: 1500 },
                ];
                let need = size_of_val(&result);
                if size < need {
                    return Sys::fail(d::ERANGE_);
                }
                ptr::copy_nonoverlapping(result.as_ptr().cast::<u8>(), buf, need);
                Sys::ok(need as u64)
            }
            17 => {
                // ADD_FLOW
                if size < 36 {
                    return Sys::fail(d::EINVAL_);
                }
                let mut flow = [0u8; 16];
                if !fill_random(&mut flow) {
                    return Sys::fail(d::EIO_);
                }
                flow[9] |= 1;
                ptr::copy_nonoverlapping(flow.as_ptr(), buf.add(16), flow.len());
                Sys::ok(0)
            }
            _ => Sys::fail(d::ENOTSUP_),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internet_addresses_round_trip_and_report_untruncated_length() {
        for (family, len) in [(2, 16usize), (30, 28)] {
            let mut input = [0x5a; 28];
            input[0] = len as u8;
            input[1] = family;
            let mut address = Address::default();
            let mut out = [0; 28];
            unsafe {
                assert_eq!(address.read_inet(input.as_ptr(), len as u32 - 1), d::EINVAL_);
                assert_eq!(address.read_inet(input.as_ptr(), len as u32), 0);
                assert_eq!(c_int::from(address.storage.ss_family), if family == 2 { AF_INET } else { AF_INET6 });
                let mut cap = len as u32;
                address.write(out.as_mut_ptr(), &mut cap);
                assert_eq!(cap as usize, len);
                assert_eq!(out[..len], input[..len]);
                assert_eq!(address.read_inet(input.as_ptr(), len as u32), 0);
                out.fill(0);
                cap = 2;
                address.write(out.as_mut_ptr(), &mut cap);
                assert_eq!(cap as usize, len);
                assert_eq!(out[..2], input[..2]);
                assert_eq!(out[2], 0);
            }
        }
    }

    #[test]
    fn unix_addresses_strip_only_a_matching_root_component() {
        let (bytes, len) = Address::write_local(b"/root/var/run/service", b"/root");
        assert_eq!(&bytes[..len], b"\x13\x01/var/run/service\0");
        let (bytes, len) = Address::write_local(b"/root", b"/root");
        assert_eq!(&bytes[..len], b"\x04\x01/\0");
        for path in [b"/roots/var/run/service".as_slice(), b"/proc/self/fd/10/service", b""] {
            let (bytes, len) = Address::write_local(path, b"/root");
            assert_eq!(&bytes[..len], &[2, 1]);
        }
    }
}
