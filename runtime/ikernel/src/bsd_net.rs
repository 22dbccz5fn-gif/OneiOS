// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_net.cpp (iDroid 3bf37771): Darwin sockets and network path queries.

use core::ffi::{c_int, CStr};
use core::mem::{offset_of, size_of, zeroed};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use libc::*;
use std::ffi::{CString, OsStr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::bsd_if::NecpRoutes;
use crate::darwin as d;
use crate::gen::*;
use crate::global::{cbuf, Global};
use crate::sys::{dup3, errno, set_errno};
use crate::trap::Sys;
use crate::{bsd_if, kevent, lock, path, shm, vm};

const INTERFACE_INDEX: u32 = bsd_if::IFINDEX_WIFI;
const CELL_INTERFACE_INDEX: u32 = bsd_if::IFINDEX_CELL;
const IP_OUT_IF: c_int = 0x25e0;
const DARWIN_SO_LINGER: c_int = 0x0080;
const DARWIN_SO_OOBINLINE: c_int = 0x0100;
const DARWIN_SO_LINGER_SEC: c_int = 0x1080;
const DARWIN_LINGER_TICKS_PER_SECOND: c_int = 100;
// Darwin arm64 <netinet/in.h> & <netinet6/in6.h> multicast / pktinfo option and cmsg types.
const DARWIN_IP_RECVDSTADDR: c_int = 7;
const DARWIN_IP_MULTICAST_IF: c_int = 9;
const DARWIN_IP_MULTICAST_TTL: c_int = 10;
const DARWIN_IP_MULTICAST_LOOP: c_int = 11;
const DARWIN_IP_ADD_MEMBERSHIP: c_int = 12;
const DARWIN_IP_DROP_MEMBERSHIP: c_int = 13;
const DARWIN_IP_RECVIF: c_int = 20;
const DARWIN_IP_RECVTTL: c_int = 24;
const DARWIN_IP_BOUND_IF: c_int = 25;
const DARWIN_IP_PKTINFO: c_int = 26;
const DARWIN_IP_MULTICAST_IFINDEX: c_int = 66;
const DARWIN_MCAST_JOIN_GROUP: c_int = 80;
const DARWIN_MCAST_LEAVE_GROUP: c_int = 81;
const DARWIN_IPV6_UNICAST_HOPS: c_int = 4;
const DARWIN_IPV6_MULTICAST_IF: c_int = 9;
const DARWIN_IPV6_MULTICAST_HOPS: c_int = 10;
const DARWIN_IPV6_MULTICAST_LOOP: c_int = 11;
const DARWIN_IPV6_JOIN_GROUP: c_int = 12;
const DARWIN_IPV6_LEAVE_GROUP: c_int = 13;
const DARWIN_IPV6_RECVHOPLIMIT: c_int = 37;
const DARWIN_IPV6_PKTINFO: c_int = 46;
const DARWIN_IPV6_HOPLIMIT: c_int = 47;
const DARWIN_IPV6_RECVPKTINFO: c_int = 61;
const DARWIN_IPV6_BOUND_IF: c_int = 125;
// Linux <linux/in6.h> option / cmsg numbers (identical on x86_64 and aarch64).
const LINUX_IPV6_RECVPKTINFO: c_int = 49;
const LINUX_IPV6_PKTINFO: c_int = 50;
const LINUX_IPV6_RECVHOPLIMIT: c_int = 51;
const LINUX_IPV6_HOPLIMIT: c_int = 52;
// Per-fd IPv4 receive ancillary flags requested by Darwin guests (backed by Linux IP_PKTINFO).
const FD_RECV_PKTINFO: u8 = 1 << 0;
const FD_RECV_IF: u8 = 1 << 1;
const FD_RECV_DSTADDR: u8 = 1 << 2;
const INERT_BITS: c_int = 1024;
const FD_CACHE_BITS: c_int = 4096;
const UDP_DEFAULT_BUF_BYTES: c_int = 1024 * 1024;
const DNS_TIMEOUT_MS: i32 = 1200;
const DARWIN_UNIX_PATH: usize = 104;
const DARWIN_UNIX_SIZE: usize = 2 + DARWIN_UNIX_PATH;
const ADDRESS_MAX: u32 = DARWIN_UNIX_SIZE as u32;
const UNIX_PATH_OFFSET: usize = offset_of!(sockaddr_un, sun_path);
const LO_PREFIX: &[u8] = b"/udp";
const LO_PRIVILEGED: u32 = 1024;
const LOOPBACK: u32 = 0x7f000001;

static HAS_ROUTES: AtomicBool = AtomicBool::new(false);
static INERT_CTL: [AtomicU64; INERT_BITS as usize / 64] = [const { AtomicU64::new(0) }; INERT_BITS as usize / 64];
// Lock-free per-fd cache avoiding 2 getsockopt() syscalls on every sendto/sendmsg on inet sockets.
static FD_TYPE_KNOWN: [AtomicU64; FD_CACHE_BITS as usize / 64] =
    [const { AtomicU64::new(0) }; FD_CACHE_BITS as usize / 64];
static FD_LOCAL_DGRAM: [AtomicU64; FD_CACHE_BITS as usize / 64] =
    [const { AtomicU64::new(0) }; FD_CACHE_BITS as usize / 64];
static FD_IP_RECV_FLAGS: [AtomicU8; FD_CACHE_BITS as usize] = [const { AtomicU8::new(0) }; FD_CACHE_BITS as usize];
static FD_IP_MC_IFINDEX: [AtomicU32; FD_CACHE_BITS as usize] = [const { AtomicU32::new(0) }; FD_CACHE_BITS as usize];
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

pub(crate) fn get_socket_int(fd: c_int, opt: c_int) -> Option<c_int> {
    let mut value = 0;
    let mut len = size_of::<c_int>() as socklen_t;
    // SAFETY: the option value and length point to writable C objects.
    (unsafe { getsockopt(fd, SOL_SOCKET, opt, ptr::from_mut(&mut value).cast(), &mut len) } == 0).then_some(value)
}

fn set_fd_local_dgram(fd: c_int, is_local_dgram: bool) {
    if !(0..FD_CACHE_BITS).contains(&fd) {
        return;
    }
    let idx = (fd >> 6) as usize;
    let bit = 1u64 << (fd & 63);
    if is_local_dgram {
        FD_LOCAL_DGRAM[idx].fetch_or(bit, Ordering::Relaxed);
    } else {
        FD_LOCAL_DGRAM[idx].fetch_and(!bit, Ordering::Relaxed);
    }
    FD_TYPE_KNOWN[idx].fetch_or(bit, Ordering::Release);
}

fn clear_fd_type_cache(fd: c_int) {
    if !(0..FD_CACHE_BITS).contains(&fd) {
        return;
    }
    let idx = (fd >> 6) as usize;
    let bit = 1u64 << (fd & 63);
    FD_TYPE_KNOWN[idx].fetch_and(!bit, Ordering::Release);
    FD_LOCAL_DGRAM[idx].fetch_and(!bit, Ordering::Relaxed);
}

fn clear_fd_net_opts(fd: c_int) {
    if (0..FD_CACHE_BITS).contains(&fd) {
        let i = fd as usize;
        FD_IP_RECV_FLAGS[i].store(0, Ordering::Relaxed);
        FD_IP_MC_IFINDEX[i].store(0, Ordering::Relaxed);
    }
}

fn fd_ip_recv_flags(fd: c_int) -> u8 {
    if (0..FD_CACHE_BITS).contains(&fd) {
        FD_IP_RECV_FLAGS[fd as usize].load(Ordering::Relaxed)
    } else {
        0
    }
}

fn fd_ip_mc_ifindex(fd: c_int) -> u32 {
    if (0..FD_CACHE_BITS).contains(&fd) {
        FD_IP_MC_IFINDEX[fd as usize].load(Ordering::Relaxed)
    } else {
        0
    }
}

fn translate_darwin_ifindex_to_linux(darwin_idx: u32) -> Result<u32, c_int> {
    if darwin_idx == 0 {
        Ok(0)
    } else {
        bsd_if::net_if_linux_index(darwin_idx).ok_or(d::EADDRNOTAVAIL_)
    }
}

fn darwin_sockaddr_dl(darwin_ifindex: u32) -> [u8; 20] {
    let mut sdl = [0u8; 20];
    let (iftype, name): (u8, &[u8]) = match darwin_ifindex {
        bsd_if::IFINDEX_LO => (0x18, b"lo0"),
        INTERFACE_INDEX => (0x06, b"en0"),
        CELL_INTERFACE_INDEX => (0xff, b"pdp_ip0"),
        bsd_if::IFINDEX_AWDL => (0x06, bsd_if::IFNAME_AWDL.to_bytes()),
        _ => (0, b""),
    };
    sdl[0] = 20; // sdl_len
    sdl[1] = 18; // AF_LINK
    sdl[2..4].copy_from_slice(&(darwin_ifindex as u16).to_ne_bytes());
    sdl[4] = iftype;
    sdl[5] = name.len() as u8;
    sdl[8..8 + name.len()].copy_from_slice(name);
    sdl
}

// Darwin drops a local datagram with ENOBUFS when the receiver fills, even on a blocking socket.
// Cached lock-free per fd so TCP/UDP sendto/sendmsg pays 0 extra syscalls on the hot path.
fn local_dgram(fd: c_int) -> bool {
    if (0..FD_CACHE_BITS).contains(&fd) {
        let idx = (fd >> 6) as usize;
        let bit = 1u64 << (fd & 63);
        if FD_TYPE_KNOWN[idx].load(Ordering::Acquire) & bit != 0 {
            return FD_LOCAL_DGRAM[idx].load(Ordering::Relaxed) & bit != 0;
        }
    }
    let v = get_socket_int(fd, SO_DOMAIN) == Some(AF_UNIX) && get_socket_int(fd, SO_TYPE) == Some(SOCK_DGRAM);
    set_fd_local_dgram(fd, v);
    v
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
            set_fd_local_dgram(alias, true);
            clear_fd_net_opts(alias);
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NecpReset {
    Fork,
    Spawn,
    Exec,
}

// A network-v4 file can outlive its publisher, e.g. a standalone guest
// running against the app root. Check even when inotify is available.
pub fn necp_route_tick() {
    if !G_HAS_NECP.load(Ordering::SeqCst) {
        return;
    }
    let _lock = lock::Hold::new(&G_NECP_LOCK);
    unsafe {
        if have_clients() {
            refresh_route();
        } else {
            stop_unused_route_watch();
        }
    }
}

// Called by the epoll thread, independently of any guest call on the descriptor.
pub fn necp_route_event() {
    let _lock = lock::Hold::new(&G_NECP_LOCK);
    unsafe {
        let src = *G_ROUTE_SOURCE.get();
        if src < 0 {
            return; // last client already closed
        }
        #[repr(C, align(8))]
        struct InotifyBuf([u8; 4096]);
        let mut buf = InotifyBuf([0u8; 4096]);
        let n = read(src, buf.0.as_mut_ptr().cast(), buf.0.len());
        let mut pos = 0usize;
        let hdr = size_of::<inotify_event>();
        while n > 0 && pos + hdr <= n as usize {
            let e = buf.0.as_ptr().add(pos).cast::<inotify_event>().read_unaligned();
            let elen = e.len as usize;
            let name_matches = elen != 0
                && pos + hdr + elen <= n as usize
                && before_nul(&buf.0[pos + hdr..pos + hdr + elen]) == b"network-v4";
            if (e.mask & IN_Q_OVERFLOW) != 0 || name_matches {
                refresh_route();
                break;
            }
            pos += hdr + elen;
        }
    }
}

pub fn net_fd_closed(fd: c_int) {
    set_inert_ctl(fd, false);
    crate::wifi::fd_closed(fd);
    clear_fd_type_cache(fd);
    clear_fd_net_opts(fd);
    if !G_HAS_NECP.load(Ordering::SeqCst) {
        return;
    }
    let _lock = lock::Hold::new(&G_NECP_LOCK);
    unsafe {
        if fd == *G_ROUTE_SOURCE.get() {
            *G_ROUTE_SOURCE.get() = -1;
            start_route_watch();
            return;
        }
        let Some(desc) = necp_descriptor(fd) else {
            return;
        };
        desc.fds.retain(|f| f.number != fd);
        if desc.fds.is_empty() {
            necp_list().retain(|d| !d.fds.is_empty());
            stop_unused_route_watch();
            G_HAS_NECP.store(!necp_list().is_empty(), Ordering::SeqCst);
        }
    }
}

pub fn necp_duplicated(from: c_int, to: c_int, clofork: bool) {
    if !G_HAS_NECP.load(Ordering::SeqCst) || from == to {
        return;
    }
    let _lock = lock::Hold::new(&G_NECP_LOCK);
    unsafe {
        if let Some(desc) = necp_descriptor(from) {
            desc.fds.push(NecpFd { number: to, clofork });
        }
    }
}

// Darwin's FD_CLOFORK (sys/fcntl.h) has no Linux fcntl counterpart.
pub fn necp_clofork(fd: c_int, flags: c_int) -> c_int {
    if !G_HAS_NECP.load(Ordering::SeqCst) {
        return 0;
    }
    let _lock = lock::Hold::new(&G_NECP_LOCK);
    unsafe {
        for desc in necp_list().iter_mut() {
            for f in &mut desc.fds {
                if f.number != fd {
                    continue;
                }
                if flags >= 0 {
                    f.clofork = (flags & 2) != 0;
                }
                return if f.clofork { 2 } else { 0 };
            }
        }
    }
    0
}

pub fn necp_before_fork() {
    G_NECP_LOCK.lock();
}

pub fn necp_after_fork() {
    G_NECP_LOCK.unlock();
}

// XNU necp_open sets FP_CLOFORK and FP_CLOEXEC. A plain duplicate clears
// both. Apply CLOFORK before spawn file actions, CLOEXEC after them.
pub fn necp_reset(how: NecpReset) {
    if !G_HAS_NECP.load(Ordering::SeqCst) {
        return;
    }
    let _lock = lock::Hold::new(&G_NECP_LOCK);
    unsafe {
        if *G_ROUTE_SOURCE.get() >= 0 {
            close(*G_ROUTE_SOURCE.get());
        }
        *G_ROUTE_SOURCE.get() = -1;
        // Keep these numbers occupied until any surviving clients have their new
        // watch and epoll. Otherwise a just-closed fd still looks open to the child.
        let mut closing = Vec::new();
        for desc in necp_list().iter_mut() {
            desc.fds.retain(|f| {
                let drop =
                    if how == NecpReset::Exec { (fcntl(f.number, F_GETFD) & FD_CLOEXEC) != 0 } else { f.clofork };
                if drop {
                    closing.push(f.number);
                }
                !drop
            });
        }
        necp_list().retain(|d| !d.fds.is_empty());
        G_HAS_NECP.store(!necp_list().is_empty(), Ordering::SeqCst);
        if how != NecpReset::Spawn && have_clients() {
            start_route_watch();
            refresh_route();
        }
        for fd in closing {
            close(fd);
        }
    }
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

#[repr(C)]
#[derive(Clone, Copy)]
struct DnsProxyResult {
    header: [u32; 5],
    addr: sockaddr_in,
    canon_len: u32,
}

const _: () = assert!(size_of::<DnsProxyResult>() == 40);

fn parse_resolv_conf_nameserver(line: &[u8]) -> Option<&[u8]> {
    let rest = line.iter().position(|b| !b.is_ascii_whitespace()).map(|i| &line[i..])?;
    let rest = rest.strip_prefix(b"nameserver")?;
    if !rest.first()?.is_ascii_whitespace() {
        return None;
    }
    let rest = rest.iter().position(|b| !b.is_ascii_whitespace()).map(|i| &rest[i..])?;
    let end = rest.iter().position(|b| b.is_ascii_whitespace()).unwrap_or(rest.len()).min(95);
    (end > 0).then_some(&rest[..end])
}

fn dns_build_query(host: &[u8], txid: u16, pkt: &mut [u8; 512]) -> Option<usize> {
    pkt[..12].fill(0);
    pkt[0] = (txid >> 8) as u8;
    pkt[1] = (txid & 0xff) as u8;
    pkt[2] = 0x01; // RD = 1
    pkt[5] = 0x01; // QDCOUNT = 1
    let mut qlen = 12;
    for label in host.split(|&b| b == b'.') {
        if label.is_empty() {
            continue;
        }
        if label.len() > 63 || qlen + 1 + label.len() + 5 > pkt.len() {
            return None;
        }
        pkt[qlen] = label.len() as u8;
        qlen += 1;
        pkt[qlen..qlen + label.len()].copy_from_slice(label);
        qlen += label.len();
    }
    pkt[qlen] = 0;
    pkt[qlen + 1] = 0;
    pkt[qlen + 2] = 1; // QTYPE = A
    pkt[qlen + 3] = 0;
    pkt[qlen + 4] = 1; // QCLASS = IN
    Some(qlen + 5)
}

fn dns_skip_name(buf: &[u8], mut off: usize) -> usize {
    for _ in 0..64 {
        if off >= buf.len() {
            break;
        }
        let b = buf[off];
        if b == 0 {
            return off + 1;
        }
        if b & 0xc0 == 0xc0 {
            if let Some(&low) = buf.get(off + 1) {
                let target = usize::from(u16::from_be_bytes([b & 0x3f, low]));
                if (12..off).contains(&target) {
                    return off + 2;
                }
            }
            break;
        }
        if b > 63 {
            break;
        }
        off += 1 + usize::from(b);
    }
    buf.len() + 1
}

fn dns_question_matches(pkt: &[u8], resp: &[u8]) -> bool {
    if resp.len() < pkt.len() || pkt.len() < 16 {
        return false;
    }
    // Compare QNAME labels case-insensitively and QTYPE/QCLASS exactly.
    let qname_end = pkt.len() - 4;
    let mut off = 12;
    while off < qname_end {
        let lbl = pkt[off];
        if resp[off] != lbl {
            return false;
        }
        off += 1;
        if lbl == 0 {
            break;
        }
        let lbl = usize::from(lbl);
        if off + lbl > qname_end {
            return false;
        }
        for k in 0..lbl {
            if !resp[off + k].eq_ignore_ascii_case(&pkt[off + k]) {
                return false;
            }
        }
        off += lbl;
    }
    off == qname_end && resp[off..off + 4] == pkt[off..off + 4]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DnsOutcome {
    Answers,
    AuthoritativeEmpty, // NOERROR with 0 A records or NXDOMAIN
    RetryNext,          // malformed, TC, SERVFAIL, REFUSED, etc.
}

fn dns_parse_response(pkt: &[u8], resp: &[u8], out: &mut [u8], len: &mut usize) -> DnsOutcome {
    if resp.len() < 12 {
        return DnsOutcome::RetryNext;
    }
    if resp[0] != pkt[0] || resp[1] != pkt[1] {
        return DnsOutcome::RetryNext;
    }
    if resp[2] & 0x80 == 0 {
        return DnsOutcome::RetryNext; // QR must be response (1)
    }
    if resp[2] & 0x78 != 0 {
        return DnsOutcome::RetryNext; // OPCODE must be QUERY (0)
    }
    if resp[2] & 0x02 != 0 {
        return DnsOutcome::RetryNext; // TC truncated
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]);
    if qd != 1 || !dns_question_matches(pkt, resp) {
        return DnsOutcome::RetryNext;
    }
    let rcode = resp[3] & 0x0f;
    if rcode == 3 {
        return DnsOutcome::AuthoritativeEmpty; // NXDOMAIN
    }
    if rcode != 0 {
        return DnsOutcome::RetryNext; // SERVFAIL / REFUSED / FORMERR -> try next server
    }
    let an = u16::from_be_bytes([resp[6], resp[7]]);
    let mut written = 0;
    let mut off = pkt.len();
    for _ in 0..an {
        off = dns_skip_name(resp, off);
        if off + 10 > resp.len() {
            return DnsOutcome::RetryNext;
        }
        let rtype = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let rclass = u16::from_be_bytes([resp[off + 2], resp[off + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([resp[off + 8], resp[off + 9]]));
        off += 10;
        if off + rdlen > resp.len() {
            return DnsOutcome::RetryNext;
        }
        if rtype == 1 && rclass == 1 {
            if rdlen != 4 {
                return DnsOutcome::RetryNext;
            }
            if written + 4 <= out.len() {
                out[written..written + 4].copy_from_slice(&resp[off..off + 4]);
                written += 4;
            }
        }
        off += rdlen;
    }
    // Only publish addresses after validating the whole answer, even when the caller's buffer filled early.
    *len = written;
    if written > 0 {
        DnsOutcome::Answers
    } else {
        DnsOutcome::AuthoritativeEmpty
    }
}

fn dns_server(token: &[u8]) -> Option<SocketAddr> {
    let token = core::str::from_utf8(token).ok()?;
    let (ip, zone) = token.split_once('%').map_or((token, None), |(ip, zone)| (ip, Some(zone)));
    // The guest's loopback DNS service calls back into resolve4.
    let ip = ip.parse::<IpAddr>().ok()?.to_canonical();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return None;
    }
    match (ip, zone) {
        (IpAddr::V4(v4), _) if v4.is_broadcast() => None,
        (IpAddr::V4(_), Some(_)) => None,
        (IpAddr::V6(v6), Some(zone)) => {
            let scope = zone.parse::<u32>().ok().or_else(|| {
                let iface = CString::new(zone).ok()?;
                // SAFETY: iface is NUL-terminated.
                Some(unsafe { if_nametoindex(iface.as_ptr()) })
            })?;
            (scope != 0).then(|| SocketAddrV6::new(v6, 53, 0, scope).into())
        }
        (_, None) => Some(SocketAddr::new(ip, 53)),
    }
}

fn parse_resolv_conf_servers(contents: &[u8]) -> Vec<SocketAddr> {
    let mut servers = Vec::with_capacity(4);
    for line in contents.split(|&b| b == b'\n') {
        if let Some(server) = parse_resolv_conf_nameserver(line).and_then(dns_server) {
            if !servers.contains(&server) {
                servers.push(server);
                if servers.len() == 4 {
                    break;
                }
            }
        }
    }
    servers
}

// The explicit path remains authoritative even between publications. The scratch file is
// beside .ikernel-shm, which need not exist yet. Never merge either file with standalone DNS.
fn selected_resolv_conf(explicit: Option<&OsStr>, shm: &Path) -> Option<PathBuf> {
    if let Some(path) = explicit.map(|p| p.as_bytes().trim_ascii()).filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(OsStr::from_bytes(path)));
    }
    // Without --scratch, path::set_root places shm at <root>/../.ikernel-shm. Its sibling
    // is the legacy standalone file and must not preempt Android DNS policy.
    if shm.as_os_str().is_empty() || shm.ends_with("../.ikernel-shm") {
        return None;
    }
    let scratch = shm.with_file_name("resolv.conf");
    scratch.is_file().then_some(scratch)
}

fn dns_servers(selected: Option<&Path>, root: &Path) -> Vec<SocketAddr> {
    let read =
        |path: &Path| std::fs::read(path).map(|contents| parse_resolv_conf_servers(&contents)).unwrap_or_default();
    if let Some(path) = selected {
        return read(path);
    }
    if !root.as_os_str().is_empty() {
        let legacy = read(&root.join("../resolv.conf"));
        if !legacy.is_empty() {
            return legacy;
        }
    }
    read(Path::new("/etc/resolv.conf"))
}

// Connect each socket to the selected peer. Keep the same deadline across signal interruptions.
fn dns_exchange(server: SocketAddr, query: &[u8], resp: &mut [u8]) -> Option<usize> {
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};
    let any = if server.is_ipv4() { IpAddr::V4(Ipv4Addr::UNSPECIFIED) } else { IpAddr::V6(Ipv6Addr::UNSPECIFIED) };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    socket.set_nonblocking(true).ok()?;
    socket.connect(server).ok()?;
    if socket.send(query).ok()? != query.len() {
        return None;
    }
    let deadline = Instant::now() + Duration::from_millis(DNS_TIMEOUT_MS as u64);
    let mut pfd = pollfd { fd: socket.as_raw_fd(), events: POLLIN, revents: 0 };
    loop {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        // SAFETY: pfd refers to the live socket. MSG_TRUNC reports the full datagram length on Linux.
        unsafe {
            let ready = poll(&mut pfd, 1, remaining.as_millis() as c_int);
            if ready < 0 && errno() == EINTR {
                continue;
            }
            if ready <= 0 {
                return None;
            }
            let n = usize::try_from(recv(pfd.fd, resp.as_mut_ptr().cast(), resp.len(), MSG_TRUNC)).ok()?;
            return (n <= resp.len()).then_some(n);
        }
    }
}

fn resolve4_linux_dns(
    mut name: &[u8],
    out: &mut [u8],
    servers: &[SocketAddr],
    mut exchange: impl FnMut(SocketAddr, &[u8], &mut [u8]) -> Option<usize>,
) -> Option<usize> {
    // A fully qualified name can have a final dot after its 253 characters.
    if let Some(stripped) = name.strip_suffix(b".") {
        name = stripped;
    }
    if out.len() < 4 || name.is_empty() || name.len() > 253 {
        return None;
    }
    if name.eq_ignore_ascii_case(b"localhost") {
        out[..4].copy_from_slice(&[127, 0, 0, 1]);
        return Some(4);
    }
    let host_str = core::str::from_utf8(name).ok();
    if let Some(v4) = host_str.and_then(|s| s.parse::<Ipv4Addr>().ok()) {
        out[..4].copy_from_slice(&v4.octets());
        return Some(4);
    }

    if servers.is_empty() {
        return None;
    }
    let mut txid_bytes = [0u8; 2];
    if !fill_random(&mut txid_bytes) {
        return None;
    }
    let mut pkt = [0u8; 512];
    let qlen = dns_build_query(name, u16::from_ne_bytes(txid_bytes), &mut pkt)?;
    let query = &pkt[..qlen];
    for &server in servers {
        let mut resp = [0u8; 512];
        let Some(n) = exchange(server, query, &mut resp) else { continue };
        let mut written = 0;
        match dns_parse_response(query, &resp[..n], out, &mut written) {
            DnsOutcome::Answers | DnsOutcome::AuthoritativeEmpty => return Some(written),
            DnsOutcome::RetryNext => {}
        }
    }
    None
}

unsafe fn resolve4_android_dnsproxyd(name: &[u8], out: &mut [u8]) -> Option<usize> {
    let fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if fd < 0 {
        return None;
    }
    let tv = timeval { tv_sec: 2, tv_usec: 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, ptr::from_ref(&tv).cast(), size_of::<timeval>() as socklen_t);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, ptr::from_ref(&tv).cast(), size_of::<timeval>() as socklen_t);
    let mut server: sockaddr_un = zeroed();
    server.sun_family = AF_UNIX as sa_family_t;
    set_unix_path(&mut server, b"/dev/socket/dnsproxyd");
    if connect(fd, ptr::from_ref(&server).cast(), size_of::<sockaddr_un>() as socklen_t) != 0 {
        close(fd);
        return None;
    }
    let mut query = Vec::with_capacity(name.len() + 32);
    query.extend_from_slice(b"getaddrinfo ");
    query.extend_from_slice(name);
    query.extend_from_slice(b" ^ 0 2 1 6 0\0");
    let mut status = [0u8; 4];
    let mut written = 0usize;
    if send(fd, query.as_ptr().cast(), query.len(), MSG_NOSIGNAL) == query.len() as ssize_t
        && recv(fd, status.as_mut_ptr().cast(), status.len(), MSG_WAITALL) == status.len() as ssize_t
        && &status == b"222\0"
    {
        // Presence, flags, family, type, protocol and address length are big-endian.
        // The sockaddr itself is native. No canonical name was requested.
        let mut present = 0u32;
        let mut result: DnsProxyResult = zeroed();
        while written + 4 <= out.len()
            && recv(fd, ptr::from_mut(&mut present).cast(), size_of::<u32>(), MSG_WAITALL)
                == size_of::<u32>() as ssize_t
            && present != 0
            && recv(fd, ptr::from_mut(&mut result).cast(), size_of::<DnsProxyResult>(), MSG_WAITALL)
                == size_of::<DnsProxyResult>() as ssize_t
            && u32::from_be(result.header[4]) as usize == size_of::<sockaddr_in>()
            && c_int::from(result.addr.sin_family) == AF_INET
            && result.canon_len == 0
        {
            out[written..written + 4].copy_from_slice(&result.addr.sin_addr.s_addr.to_ne_bytes());
            written += 4;
        }
    }
    close(fd);
    Some(written)
}

// A selected configuration owns the entire lookup, even if its file is empty or its servers time out.
// In a regular session only an unavailable Android socket allows direct DNS. A negative reply is final.
fn resolve4_with(
    out: &mut [u8],
    selected: Option<&Path>,
    android: impl FnOnce(&mut [u8]) -> Option<usize>,
    direct: impl FnOnce(&mut [u8], Option<&Path>) -> Option<usize>,
) -> usize {
    if selected.is_none() {
        if let Some(written) = android(out) {
            return written;
        }
    }
    direct(out, selected).unwrap_or(0)
}

pub fn resolve4(a: &[u64]) -> Sys {
    if a[5] == 0 || a[5] > 254 {
        return Sys::fail(d::EINVAL_);
    }
    if !vm::range_in_guest(a[4], a[5]) || !vm::range_in_guest(a[3], size_of::<usize>() as u64) {
        return Sys::fail(d::EFAULT_);
    }
    unsafe {
        let name = core::slice::from_raw_parts(gp::<u8>(a[4]), a[5] as usize);
        for &b in name {
            if b <= b' ' || b == b'"' || b == b'\\' {
                return Sys::fail(d::EINVAL_);
            }
        }
        let len_ptr = gp::<usize>(a[3]);
        let cap = len_ptr.read_unaligned();
        len_ptr.write_unaligned(0);
        if cap == 0 {
            return Sys::ok(0);
        }
        if !vm::range_in_guest(a[2], cap as u64) {
            return Sys::fail(d::EFAULT_);
        }
        let out = core::slice::from_raw_parts_mut(gp::<u8>(a[2]), cap);
        let explicit = std::env::var_os("IDROID_RESOLV_CONF");
        let selected =
            selected_resolv_conf(explicit.as_deref(), Path::new(OsStr::from_bytes(path::shm_dir().to_bytes())));
        let written = resolve4_with(
            out,
            selected.as_deref(),
            |out| resolve4_android_dnsproxyd(name, out),
            |out, selected| {
                let servers = dns_servers(selected, Path::new(OsStr::from_bytes(path::root().to_bytes())));
                resolve4_linux_dns(name, out, &servers, dns_exchange)
            },
        );
        len_ptr.write_unaligned(written);
        Sys::ok(0)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ConnectxEndpoints {
    srcif: u32,
    src: u64,
    src_len: u32,
    dst: u64,
    dst_len: u32,
}

const _: () = assert!(size_of::<ConnectxEndpoints>() == 40);

pub fn net_call(n: c_int, a: &[u64], out: &mut Sys) -> bool {
    let fd = a[0] as c_int;
    match n {
        B_socket => {
            *out = open_socket(a[0] as c_int, a[1] as c_int, a[2] as c_int);
            true
        }
        B_socketpair => {
            if !vm::range_in_guest(a[3], size_of::<[c_int; 2]>() as u64) {
                *out = Sys::fail(d::EFAULT_);
                return true;
            }
            unsafe {
                let mut pair = [0 as c_int; 2];
                let domain = if a[0] == 1 { AF_UNIX } else { a[0] as c_int };
                let ty = a[1] as c_int;
                *out = host(socketpair(domain, ty, a[2] as c_int, pair.as_mut_ptr()));
                if out.err == 0 {
                    let is_ld = domain == AF_UNIX && ty == SOCK_DGRAM;
                    set_inert_ctl(pair[0], false);
                    set_inert_ctl(pair[1], false);
                    set_fd_local_dgram(pair[0], is_ld);
                    set_fd_local_dgram(pair[1], is_ld);
                    clear_fd_net_opts(pair[0]);
                    clear_fd_net_opts(pair[1]);
                    ptr::copy_nonoverlapping(pair.as_ptr().cast::<u8>(), gp(a[3]), size_of::<[c_int; 2]>());
                }
            }
            true
        }
        B_connectx => {
            // Argument failures before dst.read leave the socket as it was: still waiting (kevent.h).
            if !vm::range_in_guest(a[1], size_of::<ConnectxEndpoints>() as u64) {
                *out = Sys::fail(d::EFAULT_);
                return true;
            }
            if a[6] != 0 && !vm::range_in_guest(a[6], size_of::<usize>() as u64) {
                *out = Sys::fail(d::EFAULT_);
                return true;
            }
            if a[7] != 0 && !vm::range_in_guest(a[7], size_of::<u32>() as u64) {
                *out = Sys::fail(d::EFAULT_);
                return true;
            }
            unsafe {
                let ep = gp::<ConnectxEndpoints>(a[1]).read_unaligned();
                let valid_srcif = matches!(
                    ep.srcif,
                    0 | bsd_if::IFINDEX_LO | INTERFACE_INDEX | CELL_INTERFACE_INDEX | bsd_if::IFINDEX_AWDL
                );
                if !valid_srcif || a[5] != 0 {
                    *out = Sys::fail(d::ENOTSUP_);
                    return true;
                }
                if ep.srcif != 0 {
                    if ep.srcif == bsd_if::IFINDEX_AWDL {
                        // An AWDL-scoped session must not fall back to an infrastructure route.
                        let result = bind_socket_to_darwin_if(fd, ep.srcif);
                        if result.err != 0 {
                            *out = result;
                            return true;
                        }
                    } else {
                        // connectx continues to treat its source-interface hint as best-effort.
                        let _ = bind_socket_to_darwin_if(fd, ep.srcif);
                    }
                }
                let mut dst = Address::default();
                let mut src = Address::default();
                let mut e = dst.read(ep.dst, ep.dst_len, false);
                // WebKit retries QUIC path migration indefinitely without NECP flow
                // registrations. Let its TCP candidate win before it starts migrating.
                if e == 0
                    && c_int::from(dst.storage.ss_family) == AF_INET
                    && (*dst.ptr().cast::<sockaddr_in>()).sin_port == 443u16.to_be()
                    && cbuf(&*crate::g_exe_path.get()).to_bytes().ends_with(b"/com.apple.WebKit.Networking")
                    && get_socket_int(fd, SO_TYPE) == Some(SOCK_DGRAM)
                {
                    e = d::err(ENETUNREACH);
                }
                if e == 0 && ep.src != 0 {
                    e = src.read(ep.src, ep.src_len, true);
                    let mut done = false;
                    if e == 0 {
                        e = lo_route(fd, &mut src, true, &mut done);
                    }
                    if e == 0 && !done && bind(fd, src.ptr(), src.len) < 0 {
                        e = d::err(errno());
                    }
                }
                let mut done = false;
                if e == 0 {
                    e = lo_route(fd, &mut dst, false, &mut done);
                }
                *out = if e != 0 {
                    Sys::fail(e)
                } else {
                    let r = connect_socket(fd, &mut dst);
                    lo_connected(fd, &dst, r)
                };
                if out.err == 0 || out.err == d::EINPROGRESS_ {
                    if a[6] != 0 {
                        gp::<usize>(a[6]).write_unaligned(0);
                    }
                    if a[7] != 0 {
                        gp::<u32>(a[7]).write_unaligned(1);
                    }
                }
            }
            true
        }
        B_bind | B_connect | B_connect_nocancel => {
            unsafe {
                let mut addr = Address::default();
                let is_bind = n == B_bind;
                let mut e = addr.read(a[1], a[2] as u32, is_bind);
                if e == d::EAFNOSUPPORT_ && !is_bind && *gp::<u8>(a[1]).add(1) == 32 {
                    *out = Sys::ok(0); // PF_SYSTEM control socket
                } else if e != 0 {
                    *out = Sys::fail(e);
                } else {
                    let mut done = false;
                    e = lo_route(fd, &mut addr, is_bind, &mut done);
                    if e != 0 {
                        *out = Sys::fail(e);
                    } else if done {
                        *out = Sys::ok(0);
                    } else if is_bind {
                        *out = host(bind(fd, addr.ptr(), addr.len));
                    } else {
                        let r = connect_socket(fd, &mut addr);
                        *out = lo_connected(fd, &addr, r);
                    }
                }
            }
            true
        }
        B_getsockname | B_getpeername | B_recvfrom | B_recvfrom_nocancel => {
            let is_recv = n == B_recvfrom || n == B_recvfrom_nocancel;
            let (dst, len) = if is_recv { (a[4], a[5]) } else { (a[1], a[2]) };
            unsafe {
                if (!is_recv || dst != 0)
                    && (!vm::range_in_guest(len, 4)
                        || !vm::range_in_guest(dst, u64::from(gp::<u32>(len).read_unaligned().min(ADDRESS_MAX))))
                {
                    *out = Sys::fail(d::EFAULT_);
                    return true;
                }
                let mut addr = Address::default();
                let r = if is_recv {
                    let mut receive = || {
                        recvfrom(
                            fd,
                            gp(a[1]),
                            a[2] as usize,
                            message_flags(a[3] as u32),
                            if dst != 0 { addr.ptr() } else { ptr::null_mut() },
                            if dst != 0 { &mut addr.len } else { ptr::null_mut() },
                        )
                    };
                    let mut r = receive();
                    if r < 0 && errno() == EFAULT && crate::memobj::prepare_write(a[1], a[2]) {
                        r = receive();
                    }
                    r
                } else if n == B_getpeername {
                    getpeername(fd, addr.ptr(), &mut addr.len) as ssize_t
                } else {
                    getsockname(fd, addr.ptr(), &mut addr.len) as ssize_t
                };
                if r >= 0 && dst != 0 {
                    addr.write(gp(dst), gp(len));
                }
                *out = host(r as i64);
            }
            true
        }
        B_sendto | B_sendto_nocancel => {
            if crate::torch::is_inherited_writable(fd) {
                *out = Sys::fail(d::EPERM_);
                return true;
            }
            unsafe {
                let mut addr = Address::default();
                let mut e = if a[4] != 0 { addr.read(a[4], a[5] as u32, false) } else { 0 };
                let mut done = false;
                if e == 0 && a[4] != 0 {
                    e = lo_route(fd, &mut addr, false, &mut done);
                }
                let dgram = e == 0 && local_dgram(fd);
                let sflags = MSG_NOSIGNAL
                    | message_flags(a[3] as u32)
                    | if is_inert_ctl(fd) || dgram { MSG_DONTWAIT } else { 0 };
                let mut send_once = || {
                    sendto(
                        fd,
                        gp(a[1]),
                        a[2] as usize,
                        sflags,
                        if a[4] != 0 { addr.ptr() } else { ptr::null() },
                        if a[4] != 0 { addr.len } else { 0 },
                    )
                };
                let mut r = if e != 0 { -1 } else { send_once() };
                if e == 0 && r < 0 && a[4] == 0 && net_lo_reconnect(fd) {
                    r = send_once();
                }
                *out = if e != 0 { Sys::fail(e) } else { lo_sent(&addr, dgram, r, a[2] as usize) };
            }
            true
        }
        B_sendmsg | B_sendmsg_nocancel | B_recvmsg | B_recvmsg_nocancel => {
            let recv = n == B_recvmsg || n == B_recvmsg_nocancel;
            if !recv && crate::torch::is_inherited_writable(fd) {
                *out = Sys::fail(d::EPERM_);
                return true;
            }
            *out = socket_message(fd, a[1], message_flags(a[2] as u32), recv);
            true
        }
        B_listen => {
            *out = listen_socket(fd, a[1] as c_int);
            if out.err == 0 {
                kevent::socket_ready(fd);
            }
            true
        }
        B_accept | B_accept_nocancel => {
            *out = accept_socket(fd, a[1], a[2]);
            true
        }
        B_shutdown => {
            *out = host(unsafe { shutdown(fd, a[1] as c_int) });
            true
        }
        B_getsockopt | B_setsockopt => {
            *out = socket_option(fd, a, n == B_getsockopt);
            true
        }
        B_necp_open => {
            *out = necp_open();
            true
        }
        B_necp_client_action => {
            *out = necp_action(a);
            true
        }
        _ => false,
    }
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

// Bonjour sends ff02::fb and replies to link-local peers with a zone in sockaddr_in6.
// Keep that zone in the same interface namespace as IPV6_PKTINFO and group membership.
fn has_interface_scope(sa: &sockaddr_in6) -> bool {
    let ip = std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr);
    sa.sin6_scope_id != 0 && (ip.is_unicast_link_local() || ip.is_multicast())
}

fn link_local_scope(addr: &sockaddr_storage) -> Option<u32> {
    if c_int::from(addr.ss_family) != AF_INET6 {
        return None;
    }
    let v6 = unsafe { &*ptr::from_ref(addr).cast::<sockaddr_in6>() };
    let ip = std::net::Ipv6Addr::from(v6.sin6_addr.s6_addr);
    (ip.is_unicast_link_local() && v6.sin6_scope_id != 0).then_some(v6.sin6_scope_id)
}

pub fn darwin_interface_scope(addr: &sockaddr_storage) -> Option<u32> {
    link_local_scope(addr).and_then(bsd_if::net_if_darwin_index_for_linux)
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
        if family == AF_INET6 {
            let sa = &mut *self.ptr().cast::<sockaddr_in6>();
            if has_interface_scope(sa) {
                sa.sin6_scope_id = match translate_darwin_ifindex_to_linux(sa.sin6_scope_id) {
                    Ok(index) => index,
                    Err(e) => return e,
                };
            }
        }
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
                if family == 30 && self.len as usize >= size_of::<sockaddr_in6>() {
                    let sa = &mut *self.ptr().cast::<sockaddr_in6>();
                    if has_interface_scope(sa) {
                        sa.sin6_scope_id = bsd_if::net_if_darwin_index_for_linux(sa.sin6_scope_id).unwrap_or(0);
                    }
                }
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

const CONTROL_STACK_WORDS: usize = 32; // 256 bytes on stack: zero heap alloc for typical cmsgs
const MAX_INET_CMSGS: usize = 4;

const _: () = {
    assert!(size_of::<ip_mreq>() == 8);
    assert!(size_of::<ip_mreqn>() == 12);
    assert!(size_of::<ipv6_mreq>() == 20);
    assert!(size_of::<in_pktinfo>() == 12);
    assert!(size_of::<in6_pktinfo>() == 20);
};

#[derive(Clone, Copy)]
enum HostInetCmsg {
    IpPktinfo(in_pktinfo),
    Ipv6Pktinfo(in6_pktinfo),
    Ipv6Hoplimit(c_int),
}

unsafe fn control_bytes_to_host(
    guest: &[u8],
    stack: &mut [usize; CONTROL_STACK_WORDS],
    heap: &mut Vec<usize>,
) -> (c_int, *mut c_void, usize) {
    let p = guest.as_ptr();
    let len = guest.len();
    let mut fds = [0 as c_int; MAX_PASSED_FDS];
    let mut nfds = 0usize;
    let mut inet_cmsgs: [Option<HostInetCmsg>; MAX_INET_CMSGS] = [None; MAX_INET_CMSGS];
    let mut n_inet = 0usize;
    let mut at = 0;
    while at + DARWIN_CMSG_HEADER <= len {
        let c = p.add(at).cast::<DarwinCmsg>().read_unaligned();
        let clen = c.len as usize;
        if clen < DARWIN_CMSG_HEADER || clen > len - at {
            return (d::EINVAL_, ptr::null_mut(), 0);
        }
        let payload_len = clen - DARWIN_CMSG_HEADER;
        let payload_ptr = p.add(at + DARWIN_CMSG_HEADER);
        match (c.level, c.ty) {
            (DARWIN_SOL_SOCKET, SCM_RIGHTS) => {
                let count = payload_len / size_of::<c_int>();
                if count > MAX_PASSED_FDS - nfds {
                    return (d::EINVAL_, ptr::null_mut(), 0);
                }
                let data = payload_ptr.cast::<c_int>();
                for i in 0..count {
                    let fd = data.add(i).read_unaligned();
                    if crate::torch::is_writable_fd(fd) {
                        return (d::EPERM_, ptr::null_mut(), 0);
                    }
                    fds[nfds] = fd;
                    nfds += 1;
                }
            }
            (IPPROTO_IP, DARWIN_IP_PKTINFO) => {
                if payload_len < size_of::<in_pktinfo>() || n_inet >= MAX_INET_CMSGS {
                    return (d::EINVAL_, ptr::null_mut(), 0);
                }
                let mut pkt = payload_ptr.cast::<in_pktinfo>().read_unaligned();
                pkt.ipi_ifindex = match translate_darwin_ifindex_to_linux(pkt.ipi_ifindex as u32) {
                    Ok(i) => i as c_int,
                    Err(e) => return (e, ptr::null_mut(), 0),
                };
                inet_cmsgs[n_inet] = Some(HostInetCmsg::IpPktinfo(pkt));
                n_inet += 1;
            }
            (IPPROTO_IPV6, DARWIN_IPV6_PKTINFO) => {
                if payload_len < size_of::<in6_pktinfo>() || n_inet >= MAX_INET_CMSGS {
                    return (d::EINVAL_, ptr::null_mut(), 0);
                }
                let mut pkt = payload_ptr.cast::<in6_pktinfo>().read_unaligned();
                // libc declares IPv6 interface indexes as signed on Android and unsigned on Linux.
                pkt.ipi6_ifindex = match translate_darwin_ifindex_to_linux(pkt.ipi6_ifindex as u32) {
                    Ok(i) => i as _,
                    Err(e) => return (e, ptr::null_mut(), 0),
                };
                inet_cmsgs[n_inet] = Some(HostInetCmsg::Ipv6Pktinfo(pkt));
                n_inet += 1;
            }
            (IPPROTO_IPV6, DARWIN_IPV6_HOPLIMIT) => {
                if payload_len < size_of::<c_int>() || n_inet >= MAX_INET_CMSGS {
                    return (d::EINVAL_, ptr::null_mut(), 0);
                }
                let hl = payload_ptr.cast::<c_int>().read_unaligned();
                inet_cmsgs[n_inet] = Some(HostInetCmsg::Ipv6Hoplimit(hl));
                n_inet += 1;
            }
            _ => return (d::ENOTSUP_, ptr::null_mut(), 0),
        }
        at += darwin_cmsg_align(clen);
    }
    let mut total_bytes = 0usize;
    if nfds > 0 {
        total_bytes += CMSG_SPACE((nfds * size_of::<c_int>()) as u32) as usize;
    }
    for item in inet_cmsgs[..n_inet].iter().flatten() {
        let sz = match item {
            HostInetCmsg::IpPktinfo(_) => size_of::<in_pktinfo>(),
            HostInetCmsg::Ipv6Pktinfo(_) => size_of::<in6_pktinfo>(),
            HostInetCmsg::Ipv6Hoplimit(_) => size_of::<c_int>(),
        };
        total_bytes += CMSG_SPACE(sz as u32) as usize;
    }
    if total_bytes == 0 {
        return (0, ptr::null_mut(), 0);
    }
    let words = total_bytes.div_ceil(size_of::<usize>());
    let buf_ptr: *mut usize = if words <= CONTROL_STACK_WORDS {
        stack[..words].fill(0);
        stack.as_mut_ptr()
    } else {
        heap.resize(words, 0);
        heap.fill(0);
        heap.as_mut_ptr()
    };
    let mut off = 0usize;
    if nfds > 0 {
        let bytes = (nfds * size_of::<c_int>()) as u32;
        let c = buf_ptr.cast::<u8>().add(off).cast::<cmsghdr>();
        (*c).cmsg_len = CMSG_LEN(bytes) as _;
        (*c).cmsg_level = SOL_SOCKET;
        (*c).cmsg_type = SCM_RIGHTS;
        ptr::copy_nonoverlapping(fds.as_ptr(), CMSG_DATA(c).cast(), nfds);
        off += CMSG_SPACE(bytes) as usize;
    }
    for item in inet_cmsgs[..n_inet].iter().flatten() {
        let c = buf_ptr.cast::<u8>().add(off).cast::<cmsghdr>();
        let bytes = match item {
            HostInetCmsg::IpPktinfo(pkt) => {
                let bytes = size_of::<in_pktinfo>() as u32;
                (*c).cmsg_len = CMSG_LEN(bytes) as _;
                (*c).cmsg_level = IPPROTO_IP;
                (*c).cmsg_type = IP_PKTINFO;
                ptr::copy_nonoverlapping(ptr::from_ref(pkt).cast::<u8>(), CMSG_DATA(c), bytes as usize);
                bytes
            }
            HostInetCmsg::Ipv6Pktinfo(pkt) => {
                let bytes = size_of::<in6_pktinfo>() as u32;
                (*c).cmsg_len = CMSG_LEN(bytes) as _;
                (*c).cmsg_level = IPPROTO_IPV6;
                (*c).cmsg_type = LINUX_IPV6_PKTINFO;
                ptr::copy_nonoverlapping(ptr::from_ref(pkt).cast::<u8>(), CMSG_DATA(c), bytes as usize);
                bytes
            }
            HostInetCmsg::Ipv6Hoplimit(hl) => {
                let bytes = size_of::<c_int>() as u32;
                (*c).cmsg_len = CMSG_LEN(bytes) as _;
                (*c).cmsg_level = IPPROTO_IPV6;
                (*c).cmsg_type = LINUX_IPV6_HOPLIMIT;
                ptr::copy_nonoverlapping(ptr::from_ref(hl).cast::<u8>(), CMSG_DATA(c), bytes as usize);
                bytes
            }
        };
        off += CMSG_SPACE(bytes) as usize;
    }
    (0, buf_ptr.cast(), off)
}

unsafe fn control_to_host(
    addr: u64,
    len: u32,
    stack: &mut [usize; CONTROL_STACK_WORDS],
    heap: &mut Vec<usize>,
) -> (c_int, *mut c_void, usize) {
    if !vm::range_in_guest(addr, u64::from(len)) {
        return (d::EFAULT_, ptr::null_mut(), 0);
    }
    let guest = core::slice::from_raw_parts(gp::<u8>(addr), len as usize);
    control_bytes_to_host(guest, stack, heap)
}

unsafe fn push_darwin_cmsg(
    dst: *mut u8,
    room: usize,
    at: &mut usize,
    level: i32,
    ty: i32,
    payload: &[u8],
    truncated: &mut bool,
) {
    let clen = DARWIN_CMSG_HEADER + payload.len();
    if *at + clen > room {
        *truncated = true;
        return;
    }
    let header = DarwinCmsg { len: clen as u32, level, ty };
    dst.add(*at).cast::<DarwinCmsg>().write_unaligned(header);
    ptr::copy_nonoverlapping(payload.as_ptr(), dst.add(*at + DARWIN_CMSG_HEADER), payload.len());
    let next = room.min(*at + darwin_cmsg_align(clen));
    let pad = next.saturating_sub(*at + clen);
    if pad > 0 {
        ptr::write_bytes(dst.add(*at + clen), 0, pad);
    }
    *at = next;
}

unsafe fn control_to_guest(msg: &msghdr, dst: *mut u8, room: u32, ip_recv_flags: u8, truncated: &mut bool) -> u32 {
    let room = room as usize;
    let mut at = 0;
    let mut c = CMSG_FIRSTHDR(msg);
    while !c.is_null() {
        let data_len = ((*c).cmsg_len as usize).saturating_sub(CMSG_LEN(0) as usize);
        match ((*c).cmsg_level, (*c).cmsg_type) {
            (SOL_SOCKET, SCM_RIGHTS) => {
                let n = data_len / size_of::<c_int>();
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
                    ptr::copy_nonoverlapping(
                        fds.cast::<u8>(),
                        dst.add(at + DARWIN_CMSG_HEADER),
                        fit * size_of::<c_int>(),
                    );
                    for i in 0..fit {
                        let received_fd = *fds.add(i);
                        set_inert_ctl(received_fd, false);
                        clear_fd_type_cache(received_fd);
                        clear_fd_net_opts(received_fd);
                    }
                    at = room.min(at + darwin_cmsg_align(clen));
                }
            }
            (IPPROTO_IP, IP_PKTINFO) if data_len >= size_of::<in_pktinfo>() => {
                let mut pkt = CMSG_DATA(c).cast::<in_pktinfo>().read_unaligned();
                let darwin_idx = bsd_if::net_if_darwin_index_for_linux(pkt.ipi_ifindex as u32).unwrap_or(0);
                pkt.ipi_ifindex = darwin_idx as c_int;
                if ip_recv_flags == 0 || (ip_recv_flags & FD_RECV_PKTINFO) != 0 {
                    let bytes = core::slice::from_raw_parts(ptr::from_ref(&pkt).cast::<u8>(), size_of::<in_pktinfo>());
                    push_darwin_cmsg(dst, room, &mut at, IPPROTO_IP, DARWIN_IP_PKTINFO, bytes, truncated);
                }
                if (ip_recv_flags & FD_RECV_DSTADDR) != 0 {
                    let addr_bytes = pkt.ipi_addr.s_addr.to_ne_bytes();
                    push_darwin_cmsg(dst, room, &mut at, IPPROTO_IP, DARWIN_IP_RECVDSTADDR, &addr_bytes, truncated);
                }
                if (ip_recv_flags & FD_RECV_IF) != 0 {
                    let sdl = darwin_sockaddr_dl(darwin_idx);
                    push_darwin_cmsg(dst, room, &mut at, IPPROTO_IP, DARWIN_IP_RECVIF, &sdl, truncated);
                }
            }
            (IPPROTO_IP, IP_TTL) if data_len >= 1 => {
                let ttl = if data_len >= size_of::<c_int>() {
                    CMSG_DATA(c).cast::<c_int>().read_unaligned() as u8
                } else {
                    *CMSG_DATA(c)
                };
                push_darwin_cmsg(dst, room, &mut at, IPPROTO_IP, DARWIN_IP_RECVTTL, &[ttl], truncated);
            }
            (IPPROTO_IPV6, LINUX_IPV6_PKTINFO) if data_len >= size_of::<in6_pktinfo>() => {
                let mut pkt = CMSG_DATA(c).cast::<in6_pktinfo>().read_unaligned();
                pkt.ipi6_ifindex = bsd_if::net_if_darwin_index_for_linux(pkt.ipi6_ifindex as u32).unwrap_or(0) as _;
                let bytes = core::slice::from_raw_parts(ptr::from_ref(&pkt).cast::<u8>(), size_of::<in6_pktinfo>());
                push_darwin_cmsg(dst, room, &mut at, IPPROTO_IPV6, DARWIN_IPV6_PKTINFO, bytes, truncated);
            }
            (IPPROTO_IPV6, LINUX_IPV6_HOPLIMIT) if data_len >= size_of::<c_int>() => {
                let hl = CMSG_DATA(c).cast::<c_int>().read_unaligned();
                push_darwin_cmsg(dst, room, &mut at, IPPROTO_IPV6, DARWIN_IPV6_HOPLIMIT, &hl.to_ne_bytes(), truncated);
            }
            _ => {}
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
        let mut control_stack = [0usize; CONTROL_STACK_WORDS];
        let mut control_heap = Vec::<usize>::new();
        if !receive {
            if h.control != 0 && h.control_len != 0 {
                let (e, cptr, clen) = control_to_host(h.control, h.control_len, &mut control_stack, &mut control_heap);
                if e != 0 {
                    return Sys::fail(e);
                }
                if !cptr.is_null() {
                    msg.msg_control = cptr;
                    msg.msg_controllen = clen as _;
                }
            }
            let dgram = local_dgram(fd);
            let sflags = flags | MSG_NOSIGNAL | if is_inert_ctl(fd) || dgram { MSG_DONTWAIT } else { 0 };
            let mut r = sendmsg(fd, &msg, sflags);
            if r < 0 && h.name == 0 && net_lo_reconnect(fd) {
                r = sendmsg(fd, &msg, sflags);
            }
            let size = if r < 0 && h.name != 0 {
                let mut total = 0usize;
                for i in 0..count {
                    total = total.wrapping_add(h.iov.add(i).read_unaligned().iov_len);
                }
                total
            } else {
                0
            };
            return lo_sent(&peer, dgram, r, size);
        }
        let control_room = if h.control != 0 { h.control_len } else { 0 };
        if control_room != 0 {
            if !vm::range_in_guest(h.control, u64::from(control_room)) {
                return Sys::fail(d::EFAULT_);
            }
            let fds = MAX_PASSED_FDS.min(control_room as usize / size_of::<c_int>());
            // Ensure enough host cmsg room for IP_PKTINFO + IP_TTL or IPV6_PKTINFO + IPV6_HOPLIMIT
            // (Linux cmsghdr is 16 B with 8-byte alignment vs Darwin's 12 B with 4-byte alignment).
            let host_bytes = (CMSG_SPACE((fds * size_of::<c_int>()) as u32) as usize).max(128);
            let words = host_bytes.div_ceil(size_of::<usize>());
            if words <= CONTROL_STACK_WORDS {
                msg.msg_control = control_stack.as_mut_ptr().cast();
                msg.msg_controllen = (words * size_of::<usize>()) as _;
            } else {
                control_heap.resize(words, 0);
                msg.msg_control = control_heap.as_mut_ptr().cast();
                msg.msg_controllen = (words * size_of::<usize>()) as _;
            }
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
        let control_len = if control_room != 0 {
            control_to_guest(&msg, gp(h.control), control_room, fd_ip_recv_flags(fd), &mut truncated)
        } else {
            0
        };
        (&raw mut (*header).control_len).write_unaligned(control_len);
        let flags = (if msg.msg_flags & MSG_OOB != 0 { 0x1 } else { 0 })
            | (if msg.msg_flags & MSG_EOR != 0 { 0x8 } else { 0 })
            | (if msg.msg_flags & MSG_TRUNC != 0 { 0x10 } else { 0 })
            | (if truncated { 0x20 } else { 0 });
        (&raw mut (*header).flags).write_unaligned(flags);
        Sys::ok(r as u64)
    }
}

/// A TCP buffer below this is not applied: Linux's autotuning grows the window to `tcp_rmem`/`tcp_wmem`'s maximum
/// (16 MiB, xnuhost's net_uplink raises it), and an explicit SO_RCVBUF/SO_SNDBUF would turn autotuning off.
const TCP_KEEP_AUTOTUNE_BYTES: c_int = 16 * 1024 * 1024;

/// What a guest's SO_RCVBUF/SO_SNDBUF on an Internet socket becomes on Linux: None to keep TCP autotuning (Darwin's
/// own TCP autotunes past such a size, Linux's stops at it: a 256 KiB buffer caps a 20 ms path near 100 Mb/s); for
/// UDP and QUIC (no autotuning) the asked size raised to at least the 1 MiB the socket opened with, so a smaller
/// request never shrinks it. Linux caps the result at `rmem_max`/`wmem_max` (16 MiB).
fn socket_buffer_size(stream: bool, asked: c_int) -> Option<c_int> {
    if stream {
        (asked > TCP_KEEP_AUTOTUNE_BYTES).then_some(asked)
    } else {
        Some(asked.max(UDP_DEFAULT_BUF_BYTES))
    }
}

fn bind_socket_to_darwin_if(fd: c_int, darwin_ifindex: u32) -> Sys {
    let linux_name = if darwin_ifindex == 0 {
        // An empty device name removes an existing Linux binding.
        [0; IFNAMSIZ]
    } else {
        let Some(name) = bsd_if::net_if_linux_name(darwin_ifindex) else { return Sys::fail(d::ENXIO_) };
        name
    };
    // SAFETY: the fixed-length interface name is NUL-terminated.
    let result = unsafe { setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, linux_name.as_ptr().cast(), IFNAMSIZ as _) };
    if result < 0 && errno() == ENODEV {
        return Sys::fail(d::ENXIO_);
    }
    host(result)
}

fn bound_ifindex(fd: c_int) -> Result<u32, c_int> {
    let mut device = [0u8; IFNAMSIZ];
    let mut device_len = device.len() as socklen_t;
    // SAFETY: the output is bounded by device_len and terminated before if_nametoindex.
    unsafe {
        if getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, device.as_mut_ptr().cast(), &mut device_len) < 0 {
            return Err(d::err(errno()));
        }
        if device_len == 0 {
            return Ok(0);
        }
        device[IFNAMSIZ - 1] = 0;
        let linux_index = if_nametoindex(device.as_ptr().cast());
        Ok(bsd_if::net_if_darwin_index_for_linux(linux_index).unwrap_or(0))
    }
}

fn socket_bound_if(fd: c_int, a: &[u64], get: bool) -> Sys {
    let size = size_of::<u32>() as u64;
    // SAFETY: buffer lengths and all guest addresses are checked before access.
    unsafe {
        if !get {
            if a[4] < size {
                return Sys::fail(d::EINVAL_);
            }
            if !vm::range_in_guest(a[3], size) {
                return Sys::fail(d::EFAULT_);
            }
            return bind_socket_to_darwin_if(fd, gp::<u32>(a[3]).read_unaligned());
        }
        if !vm::range_in_guest(a[4], size_of::<socklen_t>() as u64) {
            return Sys::fail(d::EFAULT_);
        }
        let len = gp::<socklen_t>(a[4]);
        if u64::from(len.read_unaligned()) < size {
            return Sys::fail(d::EINVAL_);
        }
        if !vm::range_in_guest(a[3], size) {
            return Sys::fail(d::EFAULT_);
        }
        let index = match bound_ifindex(fd) {
            Ok(index) => index,
            Err(err) => return Sys::fail(err),
        };
        gp::<u32>(a[3]).write_unaligned(index);
        len.write_unaligned(size as socklen_t);
        Sys::ok(0)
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
            set_fd_local_dgram(fd, false);
            clear_fd_net_opts(fd);
            // UDP/QUIC sockets lack Linux TCP buffer autotuning; raise small defaults for high-rate Wi-Fi 6/6E.
            // Do NOT set SO_RCVBUF/SO_SNDBUF on SOCK_STREAM here: that would lock out Linux TCP autotuning.
            if ty == SOCK_DGRAM {
                unsafe {
                    for opt in [SO_RCVBUF, SO_SNDBUF] {
                        let mut cur: c_int = 0;
                        let mut clen = size_of::<c_int>() as socklen_t;
                        if getsockopt(fd, SOL_SOCKET, opt, ptr::from_mut(&mut cur).cast(), &mut clen) == 0
                            && cur < UDP_DEFAULT_BUF_BYTES
                        {
                            let want = UDP_DEFAULT_BUF_BYTES;
                            let _ = setsockopt(
                                fd,
                                SOL_SOCKET,
                                opt,
                                ptr::from_ref(&want).cast(),
                                size_of::<c_int>() as socklen_t,
                            );
                        }
                    }
                }
            }
        }
        if fd >= 0 && ty == SOCK_STREAM {
            kevent::socket_waiting(fd);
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
            set_fd_local_dgram(fd, ty == SOCK_DGRAM);
            clear_fd_net_opts(fd);
        }
        if fd >= 0 && ty != SOCK_DGRAM {
            kevent::socket_waiting(fd);
        }
        return host(fd);
    }
    if domain == 17 {
        return open_route_socket(ty); // Darwin PF_ROUTE
    }
    // PF_SYSTEM/SYSPROTO_EVENT: a kernel-event socket. With xnuhost's Wi-Fi control it is a subscribed connection
    // that carries real kern_event_msg records (802.11, link and address events; crate::wifi); without it a quiet
    // descriptor, as configd needs one even when no events arrive.
    if domain == 32 && protocol == 1 {
        if let Some(fd) = crate::wifi::open_event_socket() {
            set_inert_ctl(fd, false);
            set_fd_local_dgram(fd, false);
            clear_fd_net_opts(fd);
            return host(fd);
        }
        let fd = unsafe { eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
        if fd >= 0 {
            set_inert_ctl(fd, false);
            set_fd_local_dgram(fd, false);
            clear_fd_net_opts(fd);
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
        set_fd_local_dgram(pair[0], true);
        clear_fd_net_opts(pair[0]);
        return Sys::ok(pair[0] as u64);
    }
    let exe = cbuf(unsafe { &*crate::g_exe_path.get() });
    ilog!(kMissing, "socket domain %d type %d protocol %d (%s)", domain, ty, protocol, exe.as_ptr());
    Sys::fail(d::EAFNOSUPPORT_)
}

fn is_lan_v4(v4: std::net::Ipv4Addr) -> bool {
    v4.is_private() || v4.is_link_local()
}

fn is_lan_peer(ss: &sockaddr_storage) -> bool {
    // SAFETY: ss_family identifies the sockaddr layout stored in ss.
    unsafe {
        match c_int::from(ss.ss_family) {
            AF_INET => {
                let s_addr = (*ptr::from_ref(ss).cast::<sockaddr_in>()).sin_addr.s_addr;
                is_lan_v4(std::net::Ipv4Addr::from(s_addr.to_ne_bytes()))
            }
            AF_INET6 => {
                let bytes = (*ptr::from_ref(ss).cast::<sockaddr_in6>()).sin6_addr.s6_addr;
                let ip = std::net::Ipv6Addr::from(bytes);
                if let Some(v4) = ip.to_ipv4_mapped() {
                    is_lan_v4(v4)
                } else {
                    (ip.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                }
            }
            _ => false,
        }
    }
}

/// Admits incoming TCP peers for `accept_socket`:
/// - `SO_BINDTODEVICE = "lo"` or loopback peers (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`, `AF_UNIX`) always pass.
/// - Explicitly loopback-bound listeners reject any non-loopback peer even without `SO_BINDTODEVICE`.
/// - Wildcard / `en0`-bound listeners admit RFC 1918 / link-local IPv4 and IPv6 `fe80::/10` peers only when Wi-Fi
///   (`en0`) is active and the accepted connection arrived on `en0` (rejecting WAN and cellular `pdp_ip0` peers).
fn listener_allows_peer(
    bound_to_lo: bool,
    listener_addr: Option<&sockaddr_storage>,
    conn_local_addr: Option<&sockaddr_storage>,
    peer: &sockaddr_storage,
    wifi_ipv4: Option<u32>,
    wifi_linux_ifindex: Option<u32>,
) -> bool {
    if bound_to_lo || loopback(peer) {
        return true;
    }
    if listener_addr.is_some_and(loopback) {
        return false;
    }
    let Some(en0_ip) = wifi_ipv4 else {
        return false;
    };
    if !is_lan_peer(peer) {
        return false;
    }
    if let Some(local) = conn_local_addr {
        // SAFETY: ss_family identifies the sockaddr layout stored in local.
        unsafe {
            match c_int::from(local.ss_family) {
                AF_INET => {
                    let local_ip = (*ptr::from_ref(local).cast::<sockaddr_in>()).sin_addr.s_addr;
                    return local_ip == en0_ip;
                }
                AF_INET6 => {
                    let sin6 = &*ptr::from_ref(local).cast::<sockaddr_in6>();
                    let ip6 = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    if let Some(v4) = ip6.to_ipv4_mapped() {
                        return u32::from_ne_bytes(v4.octets()) == en0_ip;
                    }
                    if (ip6.segments()[0] & 0xffc0) == 0xfe80 {
                        if sin6.sin6_scope_id != 0 {
                            if let Some(wifi_li) = wifi_linux_ifindex {
                                return sin6.sin6_scope_id == wifi_li;
                            }
                        }
                        return true;
                    }
                    return false;
                }
                _ => {}
            }
        }
    }
    true
}

fn awdl_listener_allows_peer(
    listener_addr: Option<&sockaddr_storage>,
    local: Option<&sockaddr_storage>,
    peer: &sockaddr_storage,
    awdl_index: Option<u32>,
) -> bool {
    // Require an IPv6 link-local tuple reported by Linux on both ends of the TAP connection.
    // A global address or missing scope cannot authorize an incoming AWDL connection.
    awdl_index.is_some()
        && !listener_addr.is_some_and(loopback)
        && link_local_scope(peer) == awdl_index
        && local.and_then(link_local_scope) == awdl_index
}

// Loopback-bound listening sockets stay pinned to `lo`; wildcard and `en0`-bound sockets stay unpinned so
// AirPlay / Bonjour LAN services can accept Wi-Fi LAN peers while `accept_socket` rejects WAN/cellular peers.
fn listen_socket(fd: c_int, backlog: c_int) -> Sys {
    if matches!(get_socket_int(fd, SO_DOMAIN), Some(AF_INET | AF_INET6)) {
        let mut bound: sockaddr_storage = unsafe { zeroed() };
        let mut blen = size_of::<sockaddr_storage>() as socklen_t;
        let pin_lo = unsafe { getsockname(fd, ptr::from_mut(&mut bound).cast(), &mut blen) != 0 } || loopback(&bound);
        if pin_lo && unsafe { setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, c"lo".as_ptr().cast(), 3) } != 0 {
            let err = unsafe { strerror(errno()) };
            ilog!(kMissing, "listen fd %d: not bound to the loopback interface (%s)", fd, err);
        }
    }
    let result = host(unsafe { listen(fd, backlog) });
    if result.err == 0 {
        crate::usb_mux::publish(fd, true);
    }
    result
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
        let bound_to_lo = getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, dev.as_mut_ptr().cast(), &mut dev_len) == 0
            && before_nul(&dev) == b"lo";
        let allowed = if bound_to_lo || loopback(&peer.storage) {
            true
        } else {
            let mut listener_ss: sockaddr_storage = zeroed();
            let mut listener_len = size_of::<sockaddr_storage>() as socklen_t;
            let listener_addr = (getsockname(fd, ptr::from_mut(&mut listener_ss).cast(), &mut listener_len) == 0)
                .then_some(&listener_ss);
            let mut local_ss: sockaddr_storage = zeroed();
            let mut local_len = size_of::<sockaddr_storage>() as socklen_t;
            let conn_local =
                (getsockname(conn, ptr::from_mut(&mut local_ss).cast(), &mut local_len) == 0).then_some(&local_ss);
            let awdl_index =
                link_local_scope(&peer.storage).and_then(|_| bsd_if::net_if_linux_index(bsd_if::IFINDEX_AWDL));
            if awdl_index.is_some() && link_local_scope(&peer.storage) == awdl_index {
                awdl_listener_allows_peer(listener_addr, conn_local, &peer.storage, awdl_index)
            } else {
                let wifi_ipv4 = bsd_if::net_if_ipv4(INTERFACE_INDEX);
                let wifi_linux_idx = wifi_ipv4.and_then(|_| bsd_if::net_if_linux_index(INTERFACE_INDEX));
                listener_allows_peer(false, listener_addr, conn_local, &peer.storage, wifi_ipv4, wifi_linux_idx)
            }
        };
        if !allowed {
            close(conn);
            return Sys::fail(d::err(ECONNABORTED));
        }
        if loopback(&peer.storage) {
            crate::usb_mux::publish(conn, false);
        }
        set_inert_ctl(conn, false);
        set_fd_local_dgram(conn, false);
        clear_fd_net_opts(conn);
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
    } else {
        kevent::socket_ready(fd);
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

/// Maps simple pass-through Darwin `IPPROTO_IP` options to `(linux_opt, is_u8_or_int)`.
fn translate_simple_ip_opt(darwin_opt: c_int) -> Option<(c_int, bool)> {
    match darwin_opt {
        3 => Some((IP_TOS, false)),
        4 => Some((IP_TTL, false)),
        DARWIN_IP_MULTICAST_IF => Some((IP_MULTICAST_IF, false)),
        DARWIN_IP_MULTICAST_TTL => Some((IP_MULTICAST_TTL, true)),
        DARWIN_IP_MULTICAST_LOOP => Some((IP_MULTICAST_LOOP, true)),
        DARWIN_IP_ADD_MEMBERSHIP => Some((IP_ADD_MEMBERSHIP, false)),
        DARWIN_IP_DROP_MEMBERSHIP => Some((IP_DROP_MEMBERSHIP, false)),
        DARWIN_IP_RECVTTL => Some((IP_RECVTTL, false)),
        _ => None,
    }
}

/// Maps simple pass-through Darwin `IPPROTO_IPV6` options to Linux option numbers.
fn translate_simple_ipv6_opt(darwin_opt: c_int) -> Option<c_int> {
    match darwin_opt {
        DARWIN_IPV6_UNICAST_HOPS => Some(IPV6_UNICAST_HOPS),
        DARWIN_IPV6_MULTICAST_HOPS => Some(IPV6_MULTICAST_HOPS),
        DARWIN_IPV6_MULTICAST_LOOP => Some(IPV6_MULTICAST_LOOP),
        27 => Some(IPV6_V6ONLY),
        36 => Some(IPV6_TCLASS),
        DARWIN_IPV6_RECVHOPLIMIT => Some(LINUX_IPV6_RECVHOPLIMIT),
        DARWIN_IPV6_RECVPKTINFO => Some(LINUX_IPV6_RECVPKTINFO),
        _ => None,
    }
}

unsafe fn set_ip_recv_opt(fd: c_int, recv_bit: u8, enabled: bool) -> Sys {
    let next_flags = if (0..FD_CACHE_BITS).contains(&fd) {
        let cur = FD_IP_RECV_FLAGS[fd as usize].load(Ordering::Relaxed);
        if enabled {
            cur | recv_bit
        } else {
            cur & !recv_bit
        }
    } else if enabled {
        recv_bit
    } else {
        0
    };
    let linux_on: c_int = c_int::from(next_flags != 0);
    let r = setsockopt(fd, IPPROTO_IP, IP_PKTINFO, ptr::from_ref(&linux_on).cast(), size_of::<c_int>() as socklen_t);
    if r == 0 && (0..FD_CACHE_BITS).contains(&fd) {
        if enabled {
            FD_IP_RECV_FLAGS[fd as usize].fetch_or(recv_bit, Ordering::Relaxed);
        } else {
            FD_IP_RECV_FLAGS[fd as usize].fetch_and(!recv_bit, Ordering::Relaxed);
        }
    }
    host(r)
}

unsafe fn get_ip_recv_opt(fd: c_int, recv_bit: u8) -> Result<c_int, c_int> {
    if (0..FD_CACHE_BITS).contains(&fd) {
        Ok(c_int::from((FD_IP_RECV_FLAGS[fd as usize].load(Ordering::Relaxed) & recv_bit) != 0))
    } else {
        let mut cur: c_int = 0;
        let mut llen = size_of::<c_int>() as socklen_t;
        if getsockopt(fd, IPPROTO_IP, IP_PKTINFO, ptr::from_mut(&mut cur).cast(), &mut llen) < 0 {
            Err(d::err(errno()))
        } else {
            Ok(c_int::from(cur != 0))
        }
    }
}

unsafe fn set_ip_multicast_ifindex(fd: c_int, darwin_idx: u32) -> Sys {
    set_ip_multicast_request(
        fd,
        ip_mreqn {
            imr_multiaddr: in_addr { s_addr: 0 },
            imr_address: in_addr { s_addr: 0 },
            imr_ifindex: darwin_idx as c_int,
        },
    )
}

unsafe fn set_ip_multicast_request(fd: c_int, mut mreqn: ip_mreqn) -> Sys {
    let darwin_idx = mreqn.imr_ifindex as u32;
    mreqn.imr_ifindex = match translate_darwin_ifindex_to_linux(darwin_idx) {
        Ok(i) => i as c_int,
        Err(e) => return Sys::fail(e),
    };
    let r =
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, ptr::from_ref(&mreqn).cast(), size_of::<ip_mreqn>() as socklen_t);
    if r == 0 && (0..FD_CACHE_BITS).contains(&fd) {
        FD_IP_MC_IFINDEX[fd as usize].store(darwin_idx, Ordering::Relaxed);
    }
    host(r)
}

unsafe fn get_ip_multicast_ifindex(fd: c_int) -> Result<u32, c_int> {
    let tracked = fd_ip_mc_ifindex(fd);
    if tracked != 0 {
        return Ok(tracked);
    }
    let mut addr: in_addr = zeroed();
    let mut llen = size_of::<in_addr>() as socklen_t;
    if getsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, ptr::from_mut(&mut addr).cast(), &mut llen) < 0 {
        return Err(d::err(errno()));
    }
    Ok(if addr.s_addr == 0 { 0 } else { bsd_if::net_ifindex_for_ipv4(addr.s_addr) })
}

unsafe fn set_ipv6_multicast_if(fd: c_int, darwin_idx: u32) -> Sys {
    let linux_idx = match translate_darwin_ifindex_to_linux(darwin_idx) {
        Ok(i) => i,
        Err(e) => return Sys::fail(e),
    };
    host(setsockopt(
        fd,
        IPPROTO_IPV6,
        IPV6_MULTICAST_IF,
        ptr::from_ref(&linux_idx).cast(),
        size_of::<u32>() as socklen_t,
    ))
}

unsafe fn get_ipv6_multicast_if(fd: c_int) -> Result<u32, c_int> {
    let mut linux_idx: u32 = 0;
    let mut llen = size_of::<u32>() as socklen_t;
    if getsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, ptr::from_mut(&mut linux_idx).cast(), &mut llen) < 0 {
        return Err(d::err(errno()));
    }
    Ok(if linux_idx == 0 { 0 } else { bsd_if::net_if_darwin_index_for_linux(linux_idx).unwrap_or(0) })
}

fn translate_ipv6_mreq_to_linux(mut mreq: ipv6_mreq) -> Result<ipv6_mreq, c_int> {
    mreq.ipv6mr_interface = translate_darwin_ifindex_to_linux(mreq.ipv6mr_interface as u32)? as _;
    Ok(mreq)
}

// 24B156 mDNSResponder uses the RFC 3678 API for both families. Darwin packs group_req
// to four bytes (netinet/in.h), while Linux aligns sockaddr_storage to eight on arm64.
const DARWIN_GROUP_REQ_SIZE: usize = 4 + 128;

fn translate_group_request(
    level: c_int,
    raw: &[u8; DARWIN_GROUP_REQ_SIZE],
    linux_index: impl FnOnce(u32) -> Result<u32, c_int>,
) -> Result<group_req, c_int> {
    let mut index = u32::from_ne_bytes(raw[..4].try_into().unwrap());
    let group = &raw[4..];
    // SAFETY: zero is valid for group_req. Fill only the selected sockaddr, ignoring guest padding.
    let mut request: group_req = unsafe { zeroed() };
    match (level, group[0], group[1]) {
        (IPPROTO_IP, 16, 2) => {
            let ip = Ipv4Addr::from(<[u8; 4]>::try_from(&group[4..8]).unwrap());
            if !ip.is_multicast() {
                return Err(d::EINVAL_);
            }
            request.gr_interface = linux_index(index)?;
            // SAFETY: gr_group has the size and alignment of sockaddr_storage.
            let addr = unsafe { &mut *ptr::from_mut(&mut request.gr_group).cast::<sockaddr_in>() };
            addr.sin_family = AF_INET as _;
            addr.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
        }
        (IPPROTO_IPV6, 28, 30) => {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&group[8..24]).unwrap());
            let zone = u32::from_ne_bytes(group[24..28].try_into().unwrap());
            if !ip.is_multicast() || (zone != 0 && index != 0 && zone != index) {
                return Err(d::EINVAL_);
            }
            if zone != 0 {
                index = zone;
            }
            request.gr_interface = linux_index(index)?;
            // SAFETY: gr_group has the size and alignment of sockaddr_storage.
            let addr = unsafe { &mut *ptr::from_mut(&mut request.gr_group).cast::<sockaddr_in6>() };
            addr.sin6_family = AF_INET6 as _;
            addr.sin6_addr.s6_addr = ip.octets();
            if zone != 0 {
                addr.sin6_scope_id = request.gr_interface;
            }
        }
        _ => return Err(d::EINVAL_),
    }
    Ok(request)
}

fn set_group_membership(fd: c_int, level: c_int, opt: c_int, addr: u64, len: u64) -> Sys {
    let mut raw = [0; DARWIN_GROUP_REQ_SIZE];
    if len != raw.len() as u64 {
        return Sys::fail(d::EINVAL_);
    }
    if !crate::bsd_sysctl::copy_in(raw.as_mut_ptr().cast(), addr, raw.len()) {
        return Sys::fail(d::EFAULT_);
    }
    let request = match translate_group_request(level, &raw, translate_darwin_ifindex_to_linux) {
        Ok(request) => request,
        Err(e) => return Sys::fail(e),
    };
    let linux_opt = if opt == DARWIN_MCAST_JOIN_GROUP { MCAST_JOIN_GROUP } else { MCAST_LEAVE_GROUP };
    // SAFETY: pass a native group_req and its native size, never the packed guest structure.
    host(unsafe { setsockopt(fd, level, linux_opt, ptr::from_ref(&request).cast(), size_of::<group_req>() as _) })
}

unsafe fn set_ipv6_group_membership(fd: c_int, linux_opt: c_int, mreq: ipv6_mreq) -> Sys {
    let translated = match translate_ipv6_mreq_to_linux(mreq) {
        Ok(m) => m,
        Err(e) => return Sys::fail(e),
    };
    host(setsockopt(
        fd,
        IPPROTO_IPV6,
        linux_opt,
        ptr::from_ref(&translated).cast(),
        size_of::<ipv6_mreq>() as socklen_t,
    ))
}

unsafe fn set_u8_or_int_opt(fd: c_int, level: c_int, opt: c_int, bytes: &[u8]) -> Sys {
    if bytes.len() == 1 {
        let val = c_int::from(bytes[0]);
        host(setsockopt(fd, level, opt, ptr::from_ref(&val).cast(), size_of::<c_int>() as socklen_t))
    } else {
        host(setsockopt(fd, level, opt, bytes.as_ptr().cast(), bytes.len() as socklen_t))
    }
}

unsafe fn get_u8_or_int_opt(fd: c_int, level: c_int, opt: c_int, out: &mut [u8]) -> Result<socklen_t, c_int> {
    if out.len() == 1 {
        let mut val: c_int = 0;
        let mut llen = size_of::<c_int>() as socklen_t;
        if getsockopt(fd, level, opt, ptr::from_mut(&mut val).cast(), &mut llen) < 0 {
            return Err(d::err(errno()));
        }
        out[0] = val as u8;
        Ok(1)
    } else {
        let mut llen = out.len() as socklen_t;
        if getsockopt(fd, level, opt, out.as_mut_ptr().cast(), &mut llen) < 0 {
            return Err(d::err(errno()));
        }
        Ok(llen)
    }
}

const DARWIN_TCP_INFO: c_int = 0x200;

/// Linux UAPI `struct tcp_info` prefix through `tcpi_rcv_wnd` (236 bytes) matching `<linux/tcp.h>`.
#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxTcpInfoRaw {
    tcpi_state: u8,
    tcpi_ca_state: u8,
    tcpi_retransmits: u8,
    tcpi_probes: u8,
    tcpi_backoff: u8,
    tcpi_options: u8,
    tcpi_wscale: u8, // snd_wscale:4, rcv_wscale:4 (little-endian)
    tcpi_flags: u8,
    tcpi_rto: u32,
    tcpi_ato: u32,
    tcpi_snd_mss: u32,
    tcpi_rcv_mss: u32,
    tcpi_unacked: u32,
    tcpi_sacked: u32,
    tcpi_lost: u32,
    tcpi_retrans: u32,
    tcpi_fackets: u32,
    tcpi_last_data_sent: u32,
    tcpi_last_ack_sent: u32,
    tcpi_last_data_recv: u32,
    tcpi_last_ack_recv: u32,
    tcpi_pmtu: u32,
    tcpi_rcv_ssthresh: u32,
    tcpi_rtt: u32,
    tcpi_rttvar: u32,
    tcpi_snd_ssthresh: u32,
    tcpi_snd_cwnd: u32,
    tcpi_advmss: u32,
    tcpi_reordering: u32,
    tcpi_rcv_rtt: u32,
    tcpi_rcv_space: u32,
    tcpi_total_retrans: u32,
    tcpi_pacing_rate: u64,
    tcpi_max_pacing_rate: u64,
    tcpi_bytes_acked: u64,
    tcpi_bytes_received: u64,
    tcpi_segs_out: u32,
    tcpi_segs_in: u32,
    tcpi_notsent_bytes: u32,
    tcpi_min_rtt: u32,
    tcpi_data_segs_in: u32,
    tcpi_data_segs_out: u32,
    tcpi_delivery_rate: u64,
    tcpi_busy_time: u64,
    tcpi_rwnd_limited: u64,
    tcpi_sndbuf_limited: u64,
    tcpi_delivered: u32,
    tcpi_delivered_ce: u32,
    tcpi_bytes_sent: u64,
    tcpi_bytes_retrans: u64,
    tcpi_dsack_dups: u32,
    tcpi_reord_seen: u32,
    tcpi_rcv_ooopack: u32,
    tcpi_snd_wnd: u32,
    tcpi_rcv_wnd: u32,
}

// Preserve network byte order when a dual-stack socket has a mapped IPv4 source.
fn source_ipv4(local: &sockaddr_storage) -> Option<u32> {
    // SAFETY: the reported family identifies the layout in sockaddr_storage.
    unsafe {
        match c_int::from(local.ss_family) {
            AF_INET => Some((*ptr::from_ref(local).cast::<sockaddr_in>()).sin_addr.s_addr),
            AF_INET6 => {
                let ip = Ipv6Addr::from((*ptr::from_ref(local).cast::<sockaddr_in6>()).sin6_addr.s6_addr);
                ip.to_ipv4_mapped().map(|ip| u32::from_ne_bytes(ip.octets()))
            }
            _ => None,
        }
    }
}

// IP_OUT_IF and TCP_INFO must agree even when a Wi-Fi receiver is reached while
// cellular owns the default route.
fn connected_out_if(fd: c_int) -> Result<u32, c_int> {
    let mut peer = Address::default();
    let mut local = Address::default();
    // SAFETY: both socket addresses have full sockaddr_storage capacity.
    unsafe {
        if getpeername(fd, peer.ptr(), &mut peer.len) < 0 {
            return match errno() {
                ENOTCONN => Ok(0),
                e => Err(d::err(e)),
            };
        }
        if loopback(&peer.storage) {
            return Ok(bsd_if::IFINDEX_LO);
        }
        if getsockname(fd, local.ptr(), &mut local.len) < 0 {
            return Err(d::err(errno()));
        }
    }
    if let Some(ip) = source_ipv4(&local.storage) {
        return Ok(bsd_if::net_ifindex_for_ipv4(ip));
    }
    if let Some(index) = darwin_interface_scope(&peer.storage).or_else(|| darwin_interface_scope(&local.storage)) {
        return Ok(index);
    }
    let bound = bound_ifindex(fd)?;
    Ok(if bound != 0 { bound } else { bsd_if::net_primary_ifindex() })
}

unsafe fn get_darwin_tcp_info(fd: c_int, a: &[u64]) -> Sys {
    if a[3] == 0 || a[4] == 0 || !vm::range_in_guest(a[4], size_of::<socklen_t>() as u64) {
        return Sys::fail(d::EFAULT_);
    }
    let len_ptr = gp::<socklen_t>(a[4]);
    let cap = len_ptr.read_unaligned() as usize;
    let copy_len = cap.min(size_of::<crate::carplay::DarwinTcpInfo>());
    if copy_len > 0 && !vm::range_in_guest(a[3], copy_len as u64) {
        return Sys::fail(d::EFAULT_);
    }
    let mut raw: LinuxTcpInfoRaw = zeroed();
    let mut raw_len = size_of::<LinuxTcpInfoRaw>() as socklen_t;
    if getsockopt(fd, IPPROTO_TCP, libc::TCP_INFO, ptr::from_mut(&mut raw).cast(), &mut raw_len) < 0 {
        return Sys::fail(d::err(errno()));
    }
    let mut queued: c_int = 0;
    let _ = ioctl(fd, TIOCOUTQ, ptr::from_mut(&mut queued));
    let queued_bytes = queued.max(0) as u32;
    let has_rcv_wnd = (raw_len as usize) >= size_of::<LinuxTcpInfoRaw>();
    let snap = crate::carplay::LinuxTcpSnapshot {
        state: raw.tcpi_state,
        ca_state: raw.tcpi_ca_state,
        options: raw.tcpi_options,
        snd_wscale: raw.tcpi_wscale & 0x0f,
        rcv_wscale: (raw.tcpi_wscale >> 4) & 0x0f,
        rto_us: raw.tcpi_rto,
        snd_mss: raw.tcpi_snd_mss,
        rcv_mss: raw.tcpi_rcv_mss,
        rtt_us: raw.tcpi_rtt,
        rttvar_us: raw.tcpi_rttvar,
        min_rtt_us: raw.tcpi_min_rtt,
        snd_ssthresh: raw.tcpi_snd_ssthresh,
        snd_cwnd: raw.tcpi_snd_cwnd,
        rcv_space: raw.tcpi_rcv_space,
        rcv_wnd: has_rcv_wnd.then_some(raw.tcpi_rcv_wnd),
        snd_wnd: raw.tcpi_snd_wnd,
        segs_out: u64::from(raw.tcpi_segs_out),
        segs_in: u64::from(raw.tcpi_segs_in),
        bytes_sent: raw.tcpi_bytes_sent,
        bytes_retrans: raw.tcpi_bytes_retrans,
        bytes_received: raw.tcpi_bytes_received,
        notsent_bytes: raw.tcpi_notsent_bytes,
        delivery_rate_bytes_per_sec: raw.tcpi_delivery_rate,
    };
    // A closed connection can still supply TCP statistics without an active path.
    let darwin_iface = if copy_len > offset_of!(crate::carplay::DarwinTcpInfo, last_outif) {
        connected_out_if(fd).unwrap_or(0)
    } else {
        0
    };
    let info = crate::carplay::translate_tcp_info(&snap, queued_bytes, darwin_iface);
    if copy_len > 0 {
        ptr::copy_nonoverlapping(ptr::from_ref(&info).cast::<u8>(), gp::<u8>(a[3]), copy_len);
    }
    len_ptr.write_unaligned(copy_len as socklen_t);
    Sys::ok(0)
}

fn socket_linger(fd: c_int, a: &[u64], get: bool, ticks: bool) -> Sys {
    let size = size_of::<linger>() as u64;
    // SAFETY: the option and length follow the same validated guest-pointer ABI as socket_option.
    unsafe {
        if !get {
            if a[4] != size {
                return Sys::fail(d::EINVAL_);
            }
            if !vm::range_in_guest(a[3], size) {
                return Sys::fail(d::EFAULT_);
            }
            let mut value = gp::<linger>(a[3]).read_unaligned();
            if value.l_onoff == 0 {
                value.l_linger = 0;
            } else if value.l_linger < 0 {
                return Sys::fail(d::EINVAL_);
            } else if ticks {
                let scale = DARWIN_LINGER_TICKS_PER_SECOND;
                value.l_linger = value.l_linger / scale + c_int::from(value.l_linger % scale != 0);
            }
            return host(setsockopt(fd, SOL_SOCKET, SO_LINGER, ptr::from_ref(&value).cast(), size as socklen_t));
        }
        if !vm::range_in_guest(a[4], size_of::<socklen_t>() as u64) {
            return Sys::fail(d::EFAULT_);
        }
        let len = gp::<socklen_t>(a[4]);
        if u64::from(len.read_unaligned()) < size {
            return Sys::fail(d::EINVAL_);
        }
        if !vm::range_in_guest(a[3], size) {
            return Sys::fail(d::EFAULT_);
        }
        let mut value: linger = zeroed();
        let mut written = size as socklen_t;
        if getsockopt(fd, SOL_SOCKET, SO_LINGER, ptr::from_mut(&mut value).cast(), &mut written) < 0 {
            return Sys::fail(d::err(errno()));
        }
        if ticks {
            value.l_linger = value.l_linger.saturating_mul(DARWIN_LINGER_TICKS_PER_SECOND);
        }
        gp::<linger>(a[3]).write_unaligned(value);
        len.write_unaligned(written);
        Sys::ok(0)
    }
}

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
        if matches!(level, IPPROTO_IP | IPPROTO_IPV6)
            && matches!(opt, DARWIN_MCAST_JOIN_GROUP | DARWIN_MCAST_LEAVE_GROUP)
        {
            if get {
                return Sys::fail(d::ENOPROTOOPT_);
            }
            return set_group_membership(fd, level, opt, a[3], a[4]);
        }
        let out_if = get && level == IPPROTO_IP && opt == IP_OUT_IF;
        let mut nosigpipe = false;
        let mut policy = false; // advisory Darwin options: set is accepted, get answers 0
        let mut is_timeval = false;
        let mut u8_or_int = false;
        let mut ioctl_query: Option<u32> = None;
        if level == 0xffff {
            level = SOL_SOCKET;
            match opt {
                4 => opt = SO_REUSEADDR,
                8 => opt = SO_KEEPALIVE,
                0x20 => opt = SO_BROADCAST,
                DARWIN_SO_LINGER | DARWIN_SO_LINGER_SEC => {
                    return socket_linger(fd, a, get, opt == DARWIN_SO_LINGER);
                }
                DARWIN_SO_OOBINLINE => opt = SO_OOBINLINE,
                0x200 => opt = SO_REUSEPORT,
                0x1001 => opt = SO_SNDBUF,
                0x1002 => opt = SO_RCVBUF,
                0x1003 => opt = SO_SNDLOWAT,
                0x1004 => opt = SO_RCVLOWAT,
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
                0x1020 if get => ioctl_query = Some(FIONREAD as u32), // SO_NREAD
                0x1024 if get => ioctl_query = Some(TIOCOUTQ as u32), // SO_NWRITE
                0x1022 => {
                    if !get {
                        return Sys::ok(0); // send uses MSG_NOSIGNAL
                    }
                    nosigpipe = true;
                }
                // Advisory Darwin network-policy options used by Network.framework / CFNetwork / lockdownd.
                0x1081 | 0x1086 | 0x1102 | 0x1104 | 0x1106 | 0x1108 | 0x1109 | 0x1110 | 0x1115 | 0x1116 => {
                    if !get {
                        return Sys::ok(0);
                    }
                    policy = true;
                }
                _ => return Sys::fail(d::ENOPROTOOPT_),
            }
        } else if level == IPPROTO_IP {
            if let Some((linux_opt, narrow)) = translate_simple_ip_opt(opt) {
                opt = linux_opt;
                u8_or_int = narrow;
            } else {
                match opt {
                    DARWIN_IP_PKTINFO | DARWIN_IP_RECVIF | DARWIN_IP_RECVDSTADDR => {
                        let recv_bit = match opt {
                            DARWIN_IP_PKTINFO => FD_RECV_PKTINFO,
                            DARWIN_IP_RECVIF => FD_RECV_IF,
                            _ => FD_RECV_DSTADDR,
                        };
                        if !get {
                            if a[4] < size_of::<c_int>() as u64 {
                                return Sys::fail(d::EINVAL_);
                            }
                            if !vm::range_in_guest(a[3], size_of::<c_int>() as u64) {
                                return Sys::fail(d::EFAULT_);
                            }
                            let enabled = gp::<c_int>(a[3]).read_unaligned() != 0;
                            return set_ip_recv_opt(fd, recv_bit, enabled);
                        }
                        if !vm::range_in_guest(a[4], size_of::<socklen_t>() as u64) {
                            return Sys::fail(d::EFAULT_);
                        }
                        let len_ptr = gp::<socklen_t>(a[4]);
                        if (len_ptr.read_unaligned() as usize) < size_of::<c_int>() {
                            return Sys::fail(d::EINVAL_);
                        }
                        if !vm::range_in_guest(a[3], size_of::<c_int>() as u64) {
                            return Sys::fail(d::EFAULT_);
                        }
                        return match get_ip_recv_opt(fd, recv_bit) {
                            Ok(val) => {
                                gp::<c_int>(a[3]).write_unaligned(val);
                                len_ptr.write_unaligned(size_of::<c_int>() as socklen_t);
                                Sys::ok(0)
                            }
                            Err(e) => Sys::fail(e),
                        };
                    }
                    DARWIN_IP_MULTICAST_IFINDEX => {
                        if !get {
                            if a[4] < size_of::<u32>() as u64 {
                                return Sys::fail(d::EINVAL_);
                            }
                            if !vm::range_in_guest(a[3], size_of::<u32>() as u64) {
                                return Sys::fail(d::EFAULT_);
                            }
                            let idx = gp::<u32>(a[3]).read_unaligned();
                            return set_ip_multicast_ifindex(fd, idx);
                        }
                        if !vm::range_in_guest(a[4], size_of::<socklen_t>() as u64) {
                            return Sys::fail(d::EFAULT_);
                        }
                        let len_ptr = gp::<socklen_t>(a[4]);
                        if (len_ptr.read_unaligned() as usize) < size_of::<u32>() {
                            return Sys::fail(d::EINVAL_);
                        }
                        if !vm::range_in_guest(a[3], size_of::<u32>() as u64) {
                            return Sys::fail(d::EFAULT_);
                        }
                        return match get_ip_multicast_ifindex(fd) {
                            Ok(idx) => {
                                gp::<u32>(a[3]).write_unaligned(idx);
                                len_ptr.write_unaligned(size_of::<u32>() as socklen_t);
                                Sys::ok(0)
                            }
                            Err(e) => Sys::fail(e),
                        };
                    }
                    DARWIN_IP_BOUND_IF => return socket_bound_if(fd, a, get),
                    6969 => {
                        // IP_NO_IFT_CELLULAR
                        if !get {
                            return Sys::ok(0);
                        }
                        policy = true;
                    }
                    _ if out_if => {}
                    _ => return Sys::fail(d::ENOPROTOOPT_),
                }
            }
        } else if level == IPPROTO_TCP {
            match opt {
                1 => opt = TCP_NODELAY,
                2 => opt = TCP_MAXSEG,
                0x10 => opt = TCP_KEEPIDLE,   // Darwin TCP_KEEPALIVE
                0x101 => opt = TCP_KEEPINTVL, // Darwin TCP_KEEPINTVL
                0x102 => opt = TCP_KEEPCNT,   // Darwin TCP_KEEPCNT
                DARWIN_TCP_INFO if get => return get_darwin_tcp_info(fd, a),
                0x201 => opt = 25, // Darwin TCP_NOTSENT_LOWAT -> Linux TCP_NOTSENT_LOWAT (25)
                0x20 | 0x105 => {
                    // TCP_CONNECTIONTIMEOUT, TCP_FASTOPEN
                    if !get {
                        return Sys::ok(0);
                    }
                    policy = true;
                }
                _ => return Sys::fail(d::ENOPROTOOPT_),
            }
        } else if level == IPPROTO_IPV6 {
            if let Some(linux_opt) = translate_simple_ipv6_opt(opt) {
                opt = linux_opt;
            } else {
                match opt {
                    DARWIN_IPV6_MULTICAST_IF => {
                        if !get {
                            if a[4] < size_of::<u32>() as u64 {
                                return Sys::fail(d::EINVAL_);
                            }
                            if !vm::range_in_guest(a[3], size_of::<u32>() as u64) {
                                return Sys::fail(d::EFAULT_);
                            }
                            let idx = gp::<u32>(a[3]).read_unaligned();
                            return set_ipv6_multicast_if(fd, idx);
                        }
                        if !vm::range_in_guest(a[4], size_of::<socklen_t>() as u64) {
                            return Sys::fail(d::EFAULT_);
                        }
                        let len_ptr = gp::<socklen_t>(a[4]);
                        if (len_ptr.read_unaligned() as usize) < size_of::<u32>() {
                            return Sys::fail(d::EINVAL_);
                        }
                        if !vm::range_in_guest(a[3], size_of::<u32>() as u64) {
                            return Sys::fail(d::EFAULT_);
                        }
                        return match get_ipv6_multicast_if(fd) {
                            Ok(idx) => {
                                gp::<u32>(a[3]).write_unaligned(idx);
                                len_ptr.write_unaligned(size_of::<u32>() as socklen_t);
                                Sys::ok(0)
                            }
                            Err(e) => Sys::fail(e),
                        };
                    }
                    DARWIN_IPV6_JOIN_GROUP | DARWIN_IPV6_LEAVE_GROUP => {
                        if get {
                            return Sys::fail(d::ENOPROTOOPT_);
                        }
                        if a[4] < size_of::<ipv6_mreq>() as u64 {
                            return Sys::fail(d::EINVAL_);
                        }
                        if !vm::range_in_guest(a[3], size_of::<ipv6_mreq>() as u64) {
                            return Sys::fail(d::EFAULT_);
                        }
                        let mreq = gp::<ipv6_mreq>(a[3]).read_unaligned();
                        let linux_opt =
                            if opt == DARWIN_IPV6_JOIN_GROUP { IPV6_ADD_MEMBERSHIP } else { IPV6_DROP_MEMBERSHIP };
                        return set_ipv6_group_membership(fd, linux_opt, mreq);
                    }
                    DARWIN_IPV6_BOUND_IF => return socket_bound_if(fd, a, get),
                    6969 => {
                        // IPV6_NO_IFT_CELLULAR
                        if !get {
                            return Sys::ok(0);
                        }
                        policy = true;
                    }
                    _ => return Sys::fail(d::ENOPROTOOPT_),
                }
            }
        } else {
            return Sys::fail(d::ENOPROTOOPT_);
        }
        if let Some(req) = ioctl_query {
            if !vm::range_in_guest(a[4], size_of::<socklen_t>() as u64)
                || !vm::range_in_guest(a[3], size_of::<c_int>() as u64)
            {
                return Sys::fail(d::EFAULT_);
            }
            let len_ptr = gp::<socklen_t>(a[4]);
            if (len_ptr.read_unaligned() as usize) < size_of::<c_int>() {
                return Sys::fail(d::EINVAL_);
            }
            let mut val: c_int = 0;
            if ioctl(fd, req as _, ptr::from_mut(&mut val)) < 0 {
                return Sys::fail(d::err(errno()));
            }
            gp::<c_int>(a[3]).write_unaligned(val);
            len_ptr.write_unaligned(size_of::<c_int>() as socklen_t);
            return Sys::ok(0);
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
        if !get && level == SOL_SOCKET && (opt == SO_RCVBUF || opt == SO_SNDBUF) && domain != AF_UNIX {
            if a[4] < size_of::<c_int>() as u64 || !vm::range_in_guest(a[3], size_of::<c_int>() as u64) {
                return Sys::fail(d::EINVAL_);
            }
            let asked = gp::<c_int>(a[3]).read_unaligned();
            let stream = get_socket_int(fd, SO_TYPE) == Some(SOCK_STREAM);
            return match socket_buffer_size(stream, asked) {
                None => Sys::ok(0),
                Some(want) => {
                    host(setsockopt(fd, level, opt, ptr::from_ref(&want).cast(), size_of::<c_int>() as socklen_t))
                }
            };
        }
        if u8_or_int {
            if !get {
                if a[4] == 1 {
                    if !vm::range_in_guest(a[3], 1) {
                        return Sys::fail(d::EFAULT_);
                    }
                    let byte = [gp::<u8>(a[3]).read_unaligned()];
                    return set_u8_or_int_opt(fd, level, opt, &byte);
                }
            } else {
                if !vm::range_in_guest(a[4], size_of::<socklen_t>() as u64) {
                    return Sys::fail(d::EFAULT_);
                }
                let len_ptr = gp::<socklen_t>(a[4]);
                if len_ptr.read_unaligned() == 1 {
                    if !vm::range_in_guest(a[3], 1) {
                        return Sys::fail(d::EFAULT_);
                    }
                    let mut byte = [0u8; 1];
                    return match get_u8_or_int_opt(fd, level, opt, &mut byte) {
                        Ok(n) => {
                            gp::<u8>(a[3]).write_unaligned(byte[0]);
                            len_ptr.write_unaligned(n);
                            Sys::ok(0)
                        }
                        Err(e) => Sys::fail(e),
                    };
                }
            }
        }
        if !get {
            if a[4] != 0 && !vm::range_in_guest(a[3], a[4]) {
                return Sys::fail(d::EFAULT_);
            }
            // Darwin IP_MULTICAST_IF takes either an IPv4 address or an indexed ip_mreqn.
            // A raw guest en0 index can name a completely different device on Android.
            if level == IPPROTO_IP && opt == IP_MULTICAST_IF && a[4] >= size_of::<ip_mreqn>() as u64 {
                let mut request: ip_mreqn = zeroed();
                if !crate::bsd_sysctl::copy_in(ptr::from_mut(&mut request).cast(), a[3], size_of::<ip_mreqn>()) {
                    return Sys::fail(d::EFAULT_);
                }
                return set_ip_multicast_request(fd, request);
            }
            let r = setsockopt(fd, level, opt, gp(a[3]), a[4] as socklen_t);
            if r == 0 && level == IPPROTO_IP && opt == IP_MULTICAST_IF && (0..FD_CACHE_BITS).contains(&fd) {
                FD_IP_MC_IFINDEX[fd as usize].store(0, Ordering::Relaxed);
            }
            return host(r);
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
                value = match connected_out_if(fd) {
                    Ok(index) => index as c_int,
                    Err(err) => return Sys::fail(err),
                };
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

// The process's NECP descriptors. Like XNU's necp_fd_data (bsd/net/necp_client.c),
// each open description owns its clients and flows. Its eventfd stays readable
// as long as any client has an unread result.
#[repr(C)]
#[derive(Clone, Copy)]
struct NecpClient {
    id: [u8; 16],
    read: bool,
    scope: NecpScope,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NecpScope {
    Primary = 0,
    Wifi,
    WifiLinkLocal,
    Awdl,
}

impl NecpScope {
    fn interface(self, routes: NecpRoutes) -> u32 {
        match self {
            Self::Primary => routes.primary,
            Self::Wifi if routes.wifi_addr != 0 => INTERFACE_INDEX,
            Self::WifiLinkLocal if routes.wifi_ipv6_ll != [0; 16] => INTERFACE_INDEX,
            Self::Awdl if routes.awdl_ready => bsd_if::IFINDEX_AWDL,
            _ => 0,
        }
    }

    fn changed(self, old: NecpRoutes, new: NecpRoutes) -> bool {
        let index = self.interface(new);
        index != self.interface(old)
            || (index == INTERFACE_INDEX
                && (old.wifi_ipv6_ll != new.wifi_ipv6_ll
                    || (self != Self::WifiLinkLocal && old.wifi_addr != new.wifi_addr)))
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NecpFlow {
    id: [u8; 16],
    client: [u8; 16],
}

// A duplicate can survive fork. Share the results and the eventfd counter's
// state across that fork, but keep descriptor numbers and flags process-local.
// An anonymous shared mapping is reclaimed with the last process mapping it.
// Only the pages actually used by these bounded tables are touched.
#[repr(C)]
struct NecpInner {
    nclients: AtomicUsize, // also sampled to decide whether to watch
    nflows: usize,
    signalled: bool,
    routes: NecpRoutes,
    client: [NecpClient; 4096],
    flow: [NecpFlow; 16384],
}

#[repr(C)]
struct NecpState {
    lock: shm::Lock,
    inner: NecpInner,
}

impl NecpInner {
    fn clients(&self) -> &[NecpClient] {
        &self.client[..self.nclients.load(Ordering::SeqCst)]
    }

    fn clients_mut(&mut self) -> &mut [NecpClient] {
        let n = self.nclients.load(Ordering::SeqCst);
        &mut self.client[..n]
    }

    fn find_mut(&mut self, mut id: [u8; 16]) -> Option<&mut NecpClient> {
        for f in &self.flow[..self.nflows] {
            if f.id == id {
                id = f.client;
                break;
            }
        }
        let n = self.nclients.load(Ordering::SeqCst);
        self.client[..n].iter_mut().find(|c| c.id == id)
    }

    fn sync(&mut self, fd: c_int) {
        let unread = self.clients().iter().any(|c| !c.read);
        if unread == self.signalled {
            return;
        }
        let mut count: u64 = 1;
        let mut n: ssize_t;
        loop {
            // SAFETY: count is an 8-byte stack local; fd is the NECP eventfd.
            n = unsafe {
                if unread {
                    write(fd, ptr::from_ref(&count).cast(), size_of::<u64>())
                } else {
                    read(fd, ptr::from_mut(&mut count).cast(), size_of::<u64>())
                }
            };
            if !(n < 0 && errno() == EINTR) {
                break;
            }
        }
        if n == size_of::<u64>() as ssize_t || (n < 0 && errno() == EAGAIN) {
            self.signalled = unread;
        }
    }
}

#[derive(Clone, Copy)]
struct NecpFd {
    number: c_int,
    clofork: bool,
}

struct NecpMapped(*mut NecpState);

impl Drop for NecpMapped {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 was returned by mmap(size_of::<NecpState>()).
            unsafe { munmap(self.0.cast(), size_of::<NecpState>()) };
        }
    }
}

struct NecpDescriptor {
    fds: Vec<NecpFd>,
    state: NecpMapped,
}

static G_NECP_LOCK: lock::Lock = lock::Lock::new();
static G_NECP: Global<Vec<NecpDescriptor>> = Global::new(Vec::new());
static G_HAS_NECP: AtomicBool = AtomicBool::new(false);
static G_ROUTE_SOURCE: Global<c_int> = Global::new(-1);

unsafe fn necp_list() -> &'static mut Vec<NecpDescriptor> {
    unsafe { &mut *G_NECP.get() }
}

unsafe fn necp_descriptor(fd: c_int) -> Option<&'static mut NecpDescriptor> {
    unsafe { necp_list() }.iter_mut().find(|desc| desc.fds.iter().any(|f| f.number == fd))
}

// NetworkLink atomically renames network-v4 into place, including when
// Android loses its default network. Watch the containing directory, not
// the replaced inode. The kevent timer thread also samples the route in
// case the panel is absent or has stopped publishing.
unsafe fn start_route_watch() {
    unsafe {
        if *G_ROUTE_SOURCE.get() >= 0 {
            return;
        }
        let mut home = path::root().to_bytes().to_vec();
        home.extend_from_slice(b"/..");
        let mut file = home.clone();
        file.extend_from_slice(b"/network-v4");
        let mut fd = -1;
        if let (Ok(home_c), Ok(file_c)) = (CString::new(home), CString::new(file)) {
            if access(file_c.as_ptr(), F_OK) == 0 {
                fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
                if fd >= 0 && inotify_add_watch(fd, home_c.as_ptr(), IN_MOVED_TO | IN_DELETE) < 0 {
                    close(fd);
                    fd = -1;
                }
            }
        }
        if kevent::watch_network(fd) {
            *G_ROUTE_SOURCE.get() = fd;
        } else {
            if fd >= 0 {
                close(fd);
            }
            ilog!(kMissing, "necp: cannot watch network changes");
        }
    }
}

unsafe fn have_clients() -> bool {
    unsafe { necp_list() }.iter().any(|d| unsafe { (*d.state.0).inner.nclients.load(Ordering::SeqCst) != 0 })
}

unsafe fn stop_unused_route_watch() {
    unsafe {
        if *G_ROUTE_SOURCE.get() < 0 || have_clients() {
            return;
        }
        close(*G_ROUTE_SOURCE.get());
        *G_ROUTE_SOURCE.get() = -1;
    }
}

unsafe fn refresh_route() {
    let routes = bsd_if::net_necp_interfaces();
    unsafe {
        for desc in necp_list().iter_mut() {
            let state_ptr = desc.state.0;
            let _hold = shm::Hold::new(&(*state_ptr).lock);
            let state = &mut (*state_ptr).inner;
            let old = state.routes;
            if old == routes {
                continue;
            }
            state.routes = routes;
            for c in state.clients_mut() {
                if c.scope.changed(old, routes) {
                    c.read = false;
                }
            }
            state.sync(desc.fds[0].number);
        }
    }
}

fn necp_open() -> Sys {
    let _lock = lock::Hold::new(&G_NECP_LOCK);
    unsafe {
        let fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if fd < 0 {
            return host(fd);
        }
        let p =
            mmap(ptr::null_mut(), size_of::<NecpState>(), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if p == MAP_FAILED {
            let error = errno();
            close(fd);
            return Sys::fail(d::err(error));
        }
        necp_list()
            .push(NecpDescriptor { fds: vec![NecpFd { number: fd, clofork: true }], state: NecpMapped(p.cast()) });
        G_HAS_NECP.store(true, Ordering::SeqCst);
        Sys::ok(fd as u64)
    }
}

// A client's result in XNU's order (necp_update_client_result): its flags, its id, the
// policy result, then, with a route, the interface it routes through, the effective MTU and
// that interface again, as its generation and index. TLVs have a one-byte type and a 32-bit length.
const NECP_RESULT_MAX: usize = 3 * 5 + 16 + 4 + 4 + 3 * 5 + 4 + 4 + 8;

fn necp_scope(mut parameters: &[u8]) -> NecpScope {
    const BOUND_INTERFACE: u8 = 9;
    const REQUIRE_IF_TYPE: u8 = 111;
    const LOCAL_ENDPOINT: u8 = 200;
    const REMOTE_ENDPOINT: u8 = 201;
    let mut scope = NecpScope::Primary;
    while let Some(header) = parameters.get(..5) {
        let len = u32::from_ne_bytes(header[1..5].try_into().unwrap()) as usize;
        let Some((value, next)) = parameters[5..].split_at_checked(len) else { break };
        match header[0] {
            BOUND_INTERFACE if before_nul(value) == bsd_if::IFNAME_AWDL.to_bytes() => return NecpScope::Awdl,
            REQUIRE_IF_TYPE if value == [4] => return NecpScope::Awdl, // IFRTYPE_FUNCTIONAL_WIFI_AWDL
            BOUND_INTERFACE if before_nul(value) == b"en0" && scope == NecpScope::Primary => scope = NecpScope::Wifi,
            REQUIRE_IF_TYPE if value == [3] && scope == NecpScope::Primary => scope = NecpScope::Wifi,
            LOCAL_ENDPOINT | REMOTE_ENDPOINT if value.len() == 28 && value[..2] == [28, 30] => {
                let addr = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&value[8..24]).unwrap());
                let index = u32::from_ne_bytes(value[24..28].try_into().unwrap());
                if addr.is_unicast_link_local() || (value[8] == 0xff && value[9] & 0xf == 2) {
                    match index {
                        bsd_if::IFINDEX_AWDL => return NecpScope::Awdl,
                        INTERFACE_INDEX => scope = NecpScope::WifiLinkLocal,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        parameters = next;
    }
    scope
}

fn necp_result(id: &[u8; 16], active_if: u32, scope: NecpScope, mtu: u32, out: &mut [u8; NECP_RESULT_MAX]) -> usize {
    let up = active_if != 0;
    let mut n = 0usize;
    let mut put = |ty: u8, value: &[u8]| {
        out[n] = ty;
        out[n + 1..n + 5].copy_from_slice(&(value.len() as u32).to_ne_bytes());
        out[n + 5..n + 5 + value.len()].copy_from_slice(value);
        n += 5 + value.len();
    };
    let flags = match (active_if, scope) {
        (0, _) => 0u32,
        (_, NecpScope::Awdl | NecpScope::WifiLinkLocal) => 0x2a, // IS_DIRECT | HAS_IPV6 | SATISFIED
        _ => 0x24,                                               // HAS_IPV4 | SATISFIED
    };
    put(7, &flags.to_ne_bytes());
    put(1, id); // CLIENT_ID
    put(2, &1u32.to_ne_bytes()); // POLICY_RESULT: pass
    if up {
        put(5, &active_if.to_ne_bytes()); // INTERFACE_INDEX
        put(10, &mtu.to_ne_bytes()); // EFFECTIVE_MTU
        let mut iface = [0u8; 8];
        iface[..4].copy_from_slice(&1u32.to_ne_bytes());
        iface[4..8].copy_from_slice(&active_if.to_ne_bytes());
        put(8, &iface); // INTERFACE: generation, index
    }
    n
}

const NECP_INTERFACE_FLAG_SUPPORTS_MULTICAST: u32 = 0x0200;

// struct necp_interface_details (XNU bsd/net/necp.h): the name is IFXNAMSIZ (24) bytes.
// type is the functional type (IFRTYPE_FUNCTIONAL_*: 1 loopback, 3 Wi-Fi).
#[repr(C)]
#[derive(Clone, Copy)]
struct NecpInterface {
    name: [u8; 24],
    index: u32,
    generation: u32,
    ty: u32,
    delegate: u32,
    flags: u32,
    mtu: u32,
}

const _: () = assert!(size_of::<NecpInterface>() == 48);

fn necp_interface(
    name: &[u8],
    index: u32,
    generation: u32,
    ty: u32,
    delegate: u32,
    flags: u32,
    mtu: u32,
) -> NecpInterface {
    let mut raw_name = [0u8; 24];
    raw_name[..name.len()].copy_from_slice(name);
    NecpInterface { name: raw_name, index, generation, ty, delegate, flags, mtu }
}

fn necp_action(a: &[u64]) -> Sys {
    let fd = a[0] as c_int;
    let _lock = lock::Hold::new(&G_NECP_LOCK);
    unsafe {
        let Some(owner) = necp_descriptor(fd) else {
            return Sys::fail(if fcntl(fd, F_GETFD) < 0 { d::EBADF_ } else { d::err(ENODEV) });
        };
        let state_ptr = owner.state.0;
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
                // Keep COPY_INTERFACE consistent with en0's IFF_MULTICAST for Bonjour browsers.
                necp_interface(
                    b"en0",
                    INTERFACE_INDEX,
                    1,
                    3,
                    0,
                    0x1400 | NECP_INTERFACE_FLAG_SUPPORTS_MULTICAST,
                    bsd_if::net_if_mtu(INTERFACE_INDEX),
                )
            } else if req_index == CELL_INTERFACE_INDEX {
                // IFRTYPE_FUNCTIONAL_CELLULAR (5), EXPENSIVE | HAS_DNS | IPV4_ROUTABLE (0x1401)
                necp_interface(
                    b"pdp_ip0",
                    CELL_INTERFACE_INDEX,
                    1,
                    5,
                    0,
                    0x1401,
                    bsd_if::net_if_mtu(CELL_INTERFACE_INDEX),
                )
            } else if req_index == bsd_if::IFINDEX_LO {
                necp_interface(b"lo0", bsd_if::IFINDEX_LO, 1, 1, 0, 0, 16384)
            } else if req_index == bsd_if::IFINDEX_AWDL && bsd_if::net_if_linux_index(req_index).is_some() {
                // AWDL is link-local and multicast capable, without DNS or a routable default path.
                necp_interface(
                    bsd_if::IFNAME_AWDL.to_bytes(),
                    req_index,
                    1,
                    4,
                    0,
                    NECP_INTERFACE_FLAG_SUPPORTS_MULTICAST,
                    bsd_if::net_if_mtu(req_index),
                )
            } else {
                return Sys::fail(d::ENOENT_);
            };
            ptr::write_bytes(buf, 0, size);
            ptr::copy_nonoverlapping(ptr::from_ref(&iface).cast::<u8>(), buf, size_of::<NecpInterface>());
            return Sys::ok(0);
        }
        let action = a[1];
        let copy = matches!(action, 4 | 16 | 26);
        const WILDCARD: [u8; 16] = [0u8; 16];
        // A copy without an id is the wildcard; one with an id of another length is ERANGE.
        if copy && a[2] != 0 && a[3] != 16 {
            return Sys::fail(d::ERANGE_);
        }
        if !copy && a[3] != 16 {
            return Sys::fail(d::EINVAL_);
        }
        let mut want = WILDCARD;
        if a[2] != 0 {
            ptr::copy_nonoverlapping(id, want.as_mut_ptr(), 16);
        }

        if action == 1 {
            if size == 0 {
                return Sys::fail(d::EINVAL_);
            }
            start_route_watch(); // subscribe before sampling
            refresh_route();
        } else if copy && (action == 4 || *G_ROUTE_SOURCE.get() < 0) {
            refresh_route();
        }
        let _hold = shm::Hold::new(&(*state_ptr).lock);
        let state = &mut (*state_ptr).inner;
        let mut result = Sys::ok(0);
        match action {
            1 => {
                // ADD
                let nclients = state.nclients.load(Ordering::SeqCst);
                if nclients == state.client.len() {
                    return Sys::fail(d::ENOMEM_);
                }
                let parameters = core::slice::from_raw_parts(buf, size);
                let mut c = NecpClient { id: [0u8; 16], read: false, scope: necp_scope(parameters) };
                if !fill_random(&mut c.id) {
                    return Sys::fail(d::EIO_);
                }
                c.id[9] &= !1;
                ptr::copy_nonoverlapping(c.id.as_ptr(), id, 16);
                state.client[nclients] = c;
                state.nclients.store(nclients + 1, Ordering::SeqCst);
            }
            2 => {
                // REMOVE
                let mut nf = 0;
                for i in 0..state.nflows {
                    if state.flow[i].client != want {
                        state.flow[nf] = state.flow[i];
                        nf += 1;
                    }
                }
                state.nflows = nf;
                let nclients = state.nclients.load(Ordering::SeqCst);
                let mut nc = 0;
                for i in 0..nclients {
                    if state.client[i].id != want {
                        state.client[nc] = state.client[i];
                        nc += 1;
                    }
                }
                state.nclients.store(nc, Ordering::SeqCst);
                stop_unused_route_watch();
            }
            18 => {
                // REMOVE_FLOW
                let mut nf = 0;
                for i in 0..state.nflows {
                    if state.flow[i].id != want {
                        state.flow[nf] = state.flow[i];
                        nf += 1;
                    }
                }
                state.nflows = nf;
            }
            4 | 16 | 26 => {
                // COPY_RESULT, COPY_UPDATED_RESULT(_FINAL)
                if size == 0 || a[4] == 0 {
                    return Sys::fail(d::EINVAL_);
                }
                let routes = state.routes;
                let c = if want == WILDCARD {
                    state.clients_mut().iter_mut().find(|x| !x.read)
                } else {
                    state.find_mut(want)
                };
                let Some(c) = c else {
                    return Sys::fail(d::ENOENT_);
                };
                if action != 4 && c.read {
                    return Sys::ok(0); // nothing new
                }
                let active_if = c.scope.interface(routes);
                let mtu = if active_if != 0 { bsd_if::net_if_mtu(active_if) } else { 1500 };
                let mut out = [0u8; NECP_RESULT_MAX];
                let n = necp_result(&c.id, active_if, c.scope, mtu, &mut out);
                if size < n {
                    if action == 26 {
                        c.read = true;
                    }
                    state.sync(fd);
                    return Sys::fail(d::EINVAL_);
                }
                ptr::copy_nonoverlapping(out.as_ptr(), buf, n);
                c.read = true;
                result = Sys::ok(n as u64);
            }
            17 => {
                // ADD_FLOW
                if size < 36 {
                    return Sys::fail(d::EINVAL_);
                }
                let Some(client) = state.find_mut(want) else {
                    return Sys::fail(d::ENOENT_);
                };
                let client_id = client.id;
                if state.nflows == state.flow.len() {
                    return Sys::fail(d::ENOMEM_);
                }
                let mut flow_id = [0u8; 16];
                if !fill_random(&mut flow_id) {
                    return Sys::fail(d::EIO_);
                }
                flow_id[9] |= 1; // a flow's id
                ptr::copy_nonoverlapping(flow_id.as_ptr(), buf.add(16), 16);
                state.flow[state.nflows] = NecpFlow { id: flow_id, client: client_id };
                state.nflows += 1;
            }
            _ => return Sys::fail(d::ENOTSUP_),
        }
        state.sync(fd);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wifi_necp_follows_its_address_even_when_cellular_stays_primary() {
        let cell = NecpRoutes { primary: CELL_INTERFACE_INDEX, ..Default::default() };
        let joined = NecpRoutes { wifi_addr: 1, ..cell };
        let renewed = NecpRoutes { wifi_addr: 2, ..joined };
        for parameter in [&b"\x09\x04\0\0\0en0\0"[..], &b"\x6f\x01\0\0\0\x03"[..]] {
            let wifi = necp_scope(parameter);
            assert_eq!(wifi, NecpScope::Wifi);
            assert_eq!(wifi.interface(cell), 0);
            assert_eq!(wifi.interface(joined), INTERFACE_INDEX);
            assert!(wifi.changed(cell, joined));
            assert!(wifi.changed(joined, renewed));
            assert!(!wifi.changed(renewed, renewed));
            assert!(wifi.changed(renewed, cell));
            assert!(!NecpScope::Primary.changed(cell, joined));
            assert!(!NecpScope::Awdl.changed(joined, renewed));
        }
    }

    #[test]
    fn awdl_necp_parameters_keep_the_link_local_path_scoped() {
        let mut parameter = vec![9];
        parameter.extend_from_slice(&6u32.to_ne_bytes());
        parameter.extend_from_slice(b"awdl0\0");
        assert_eq!(necp_scope(&parameter), NecpScope::Awdl);
        assert_eq!(necp_scope(&parameter[..10]), NecpScope::Primary);
        parameter[5] = b'x';
        assert_eq!(necp_scope(&parameter), NecpScope::Primary);

        let mut endpoint = [0; 33];
        endpoint[0] = 201; // REMOTE_ENDPOINT
        endpoint[1..5].copy_from_slice(&28u32.to_ne_bytes());
        endpoint[5..7].copy_from_slice(&[28, 30]);
        endpoint[13..15].copy_from_slice(&[0xfe, 0x80]);
        endpoint[29..33].copy_from_slice(&bsd_if::IFINDEX_AWDL.to_ne_bytes());
        assert_eq!(necp_scope(&endpoint), NecpScope::Awdl);
        endpoint[13..15].copy_from_slice(&[0x20, 0x01]);
        assert_eq!(necp_scope(&endpoint), NecpScope::Primary);
        endpoint[13..29].copy_from_slice(&"ff02::fb".parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert_eq!(necp_scope(&endpoint), NecpScope::Awdl);
        endpoint[29..33].copy_from_slice(&INTERFACE_INDEX.to_ne_bytes());
        let wifi = necp_scope(&endpoint);
        assert_eq!(wifi, NecpScope::WifiLinkLocal);
        assert_eq!(necp_scope(&[&endpoint[..], b"\x09\x04\0\0\0en0\0"].concat()), wifi);
        let joined = NecpRoutes { primary: CELL_INTERFACE_INDEX, wifi_addr: 1, ..Default::default() };
        let ready = NecpRoutes { wifi_ipv6_ll: "fe80::1".parse::<std::net::Ipv6Addr>().unwrap().octets(), ..joined };
        assert_eq!(wifi.interface(joined), 0);
        assert_eq!(wifi.interface(ready), INTERFACE_INDEX);
        assert!(wifi.changed(joined, ready));
        assert!(wifi.changed(ready, joined));
        assert!(!NecpScope::Primary.changed(joined, ready));

        let mut result = [0; NECP_RESULT_MAX];
        necp_result(&[0; 16], wifi.interface(ready), wifi, 1500, &mut result);
        assert_eq!(u32::from_ne_bytes(result[5..9].try_into().unwrap()), 0x2a);
        necp_result(&[0; 16], bsd_if::IFINDEX_AWDL, NecpScope::Awdl, 1420, &mut result);
        assert_eq!(u32::from_ne_bytes(result[5..9].try_into().unwrap()), 0x2a);
        assert_eq!(&darwin_sockaddr_dl(bsd_if::IFINDEX_AWDL)[8..13], b"awdl0");
    }

    #[test]
    fn awdl_accept_requires_link_local_peer_and_local_address_on_the_tap() {
        let make_v6 = |ip: &str, scope| {
            let mut storage: sockaddr_storage = unsafe { zeroed() };
            let v6 = unsafe { &mut *ptr::from_mut(&mut storage).cast::<sockaddr_in6>() };
            v6.sin6_family = AF_INET6 as sa_family_t;
            v6.sin6_addr.s6_addr = ip.parse::<std::net::Ipv6Addr>().unwrap().octets();
            v6.sin6_scope_id = scope;
            storage
        };
        let local = make_v6("fe80::1", 42);
        let peer = make_v6("fe80::2", 42);
        let other_link = make_v6("fe80::2", 13);
        let unscoped = make_v6("fe80::2", 0);
        let global = make_v6("2001:db8::2", 42);
        let loopback = make_v6("::1", 0);
        assert!(awdl_listener_allows_peer(None, Some(&local), &peer, Some(42)));
        assert!(!awdl_listener_allows_peer(None, Some(&local), &peer, None));
        assert!(!awdl_listener_allows_peer(None, Some(&other_link), &peer, Some(42)));
        assert!(!awdl_listener_allows_peer(None, Some(&local), &other_link, Some(42)));
        assert!(!awdl_listener_allows_peer(None, Some(&local), &unscoped, Some(42)));
        assert!(!awdl_listener_allows_peer(None, Some(&local), &global, Some(42)));
        assert!(!awdl_listener_allows_peer(Some(&loopback), Some(&local), &peer, Some(42)));
    }

    #[test]
    fn socket_linger_translates_ticks_and_preserves_seconds() {
        // Give concurrent socket tests distinct hints. On collision mmap may return
        // a high host address outside the guest range, even though it succeeded.
        // SAFETY: a private test mapping inside the guest address range and an owned TCP socket.
        unsafe {
            let mapping = mmap(
                (vm::kGuestLo + 0x920000) as *mut c_void,
                vm::kPage as usize,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(mapping, MAP_FAILED);
            let addr = mapping as u64;
            assert!(vm::range_in_guest(addr, vm::kPage));
            let value = mapping.cast::<linger>();
            let len = value.add(1).cast::<socklen_t>();
            let size = size_of::<linger>() as socklen_t;
            let fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
            assert!(fd >= 0);

            value.write(linger { l_onoff: 1, l_linger: 101 });
            let mut args = [fd as u64, 0xffff, DARWIN_SO_LINGER as u64, addr, u64::from(size)];
            assert_eq!(socket_option(fd, &args, false), Sys::ok(0));
            args[2] = DARWIN_SO_LINGER_SEC as u64;
            args[4] = len as u64;
            len.write(size);
            assert_eq!(socket_option(fd, &args, true), Sys::ok(0));
            assert_eq!(value.read().l_linger, 2);
            assert_eq!(len.read(), size);

            args[2] = DARWIN_SO_LINGER as u64;
            len.write(size - 1);
            assert_eq!(socket_option(fd, &args, true), Sys::fail(d::EINVAL_));
            len.write(size);
            assert_eq!(socket_option(fd, &args, true), Sys::ok(0));
            assert_eq!(value.read().l_linger, 200);

            args[4] = u64::from(size);
            value.write(linger { l_onoff: 1, l_linger: -1 });
            assert_eq!(socket_option(fd, &args, false), Sys::fail(d::EINVAL_));

            args[2] = DARWIN_SO_OOBINLINE as u64;
            args[4] = size_of::<c_int>() as u64;
            mapping.cast::<c_int>().write(1);
            assert_eq!(socket_option(fd, &args, false), Sys::ok(0));
            assert_eq!(get_socket_int(fd, SO_OOBINLINE), Some(1));
            close(fd);
            munmap(mapping, vm::kPage as usize);
        }
    }

    #[test]
    fn tcp_info_and_ip_out_if_agree_on_connected_and_listening_sockets() {
        use crate::carplay::DarwinTcpInfo;
        use std::net::{TcpListener, TcpStream};
        use std::os::fd::AsRawFd;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        // SAFETY: one guest page holds the TCP_INFO prefix and a separate option length.
        unsafe {
            let page = mmap(
                (vm::kGuestLo + 0x930000) as *mut c_void,
                vm::kPage as usize,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(page, MAP_FAILED);
            let info = page.cast::<DarwinTcpInfo>();
            let len = info.add(1).cast::<socklen_t>();
            for (fd, index) in [
                (listener.as_raw_fd(), 0),
                (client.as_raw_fd(), bsd_if::IFINDEX_LO),
                (server.as_raw_fd(), bsd_if::IFINDEX_LO),
            ] {
                let get = |level: c_int, opt: c_int, size: usize| {
                    len.write(size as socklen_t);
                    let args = [fd as u64, level as u64, opt as u64, page as u64, len as u64];
                    assert_eq!(socket_option(fd, &args, true), Sys::ok(0));
                    assert_eq!(len.read() as usize, size);
                };
                get(IPPROTO_IP, IP_OUT_IF, size_of::<u32>());
                assert_eq!(page.cast::<u32>().read(), index);
                get(IPPROTO_TCP, DARWIN_TCP_INFO, size_of::<DarwinTcpInfo>());
                let snapshot = info.read();
                assert_eq!(snapshot.last_outif, index);
                assert_eq!((snapshot.wifi_txpackets, snapshot.wifi_rxpackets), (0, 0));
            }
            munmap(page, vm::kPage as usize);
        }
    }

    #[test]
    fn bound_interface_options_report_and_clear_ipv4_and_ipv6_scope() {
        // SAFETY: the temporary guest mapping holds the option and length for two private UDP sockets.
        unsafe {
            let mapping = mmap(
                (vm::kGuestLo + 0x940000) as *mut c_void,
                vm::kPage as usize,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(mapping, MAP_FAILED);
            let value = mapping.cast::<u32>();
            let len = value.add(1).cast::<socklen_t>();
            let size = size_of::<u32>() as socklen_t;
            for (domain, level, opt) in
                [(AF_INET, IPPROTO_IP, DARWIN_IP_BOUND_IF), (AF_INET6, IPPROTO_IPV6, DARWIN_IPV6_BOUND_IF)]
            {
                let fd = socket(domain, SOCK_DGRAM | SOCK_CLOEXEC, 0);
                if fd < 0 && domain == AF_INET6 && errno() == EAFNOSUPPORT {
                    continue;
                }
                assert!(fd >= 0);
                let set = [fd as u64, level as u64, opt as u64, value as u64, size.into()];
                let get = [fd as u64, level as u64, opt as u64, value as u64, len as u64];
                len.write(size);
                value.write(u32::MAX);
                assert_eq!(socket_option(fd, &get, true), Sys::ok(0));
                assert_eq!(value.read(), 0);
                assert_eq!(len.read(), size);
                value.write(u32::MAX);
                assert_eq!(socket_option(fd, &set, false), Sys::fail(d::ENXIO_));
                value.write(bsd_if::IFINDEX_LO);
                let bound = socket_option(fd, &set, false);
                if geteuid() != 0 && bound == Sys::fail(d::EPERM_) {
                    // Older Linux requires CAP_NET_RAW even for an initially unbound socket.
                    close(fd);
                    continue;
                }
                assert_eq!(bound, Sys::ok(0));
                assert_eq!(socket_option(fd, &get, true), Sys::ok(0));
                assert_eq!(value.read(), bsd_if::IFINDEX_LO);
                value.write(0);
                let cleared = socket_option(fd, &set, false);
                assert_eq!(socket_option(fd, &get, true), Sys::ok(0));
                if geteuid() != 0 && cleared == Sys::fail(d::EPERM_) {
                    // An unprivileged Linux socket may not be allowed to change an established binding.
                    assert_eq!(value.read(), bsd_if::IFINDEX_LO);
                } else {
                    assert_eq!(cleared, Sys::ok(0));
                    assert_eq!(value.read(), 0);
                }
                close(fd);
            }
            munmap(mapping, vm::kPage as usize);
        }
    }

    #[test]
    fn bonjour_and_link_local_addresses_translate_interface_scope() {
        let lo = bsd_if::net_if_linux_index(bsd_if::IFINDEX_LO).unwrap();
        for ip in ["ff02::fb", "fe80::abcd"] {
            let mut input = [0u8; 28];
            input[..2].copy_from_slice(&[28, 30]);
            input[2..4].copy_from_slice(&5353u16.to_be_bytes());
            input[8..24].copy_from_slice(&ip.parse::<std::net::Ipv6Addr>().unwrap().octets());
            let mut addr = Address::default();
            unsafe {
                assert_eq!(addr.read_inet(input.as_ptr(), 28), 0);
                input[24..].copy_from_slice(&999u32.to_ne_bytes());
                assert_eq!(addr.read_inet(input.as_ptr(), 28), d::EADDRNOTAVAIL_);
                input[24..].copy_from_slice(&bsd_if::IFINDEX_LO.to_ne_bytes());
                assert_eq!(addr.read_inet(input.as_ptr(), 28), 0);
                assert_eq!((*addr.ptr().cast::<sockaddr_in6>()).sin6_scope_id, lo);
                let mut out = [0u8; 28];
                let mut cap = 28;
                addr.write(out.as_mut_ptr(), &mut cap);
                assert_eq!(out, input);
                assert_eq!(addr.read_inet(input.as_ptr(), 28), 0);
                (*addr.ptr().cast::<sockaddr_in6>()).sin6_scope_id = u32::MAX;
                addr.write(out.as_mut_ptr(), &mut cap);
                assert_eq!(&out[24..], &[0; 4]);
            }
        }
    }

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

    #[test]
    fn resolv_conf_parser_extracts_nameserver_tokens() {
        assert_eq!(parse_resolv_conf_nameserver(b"nameserver 1.1.1.1\n"), Some(b"1.1.1.1".as_slice()));
        assert_eq!(
            parse_resolv_conf_nameserver(b"  \tnameserver   fe80::1%eth0 # comment"),
            Some(b"fe80::1%eth0".as_slice())
        );
        assert_eq!(parse_resolv_conf_nameserver(b"# nameserver 8.8.8.8"), None);
        assert_eq!(parse_resolv_conf_nameserver(b"search example.com"), None);
        assert_eq!(parse_resolv_conf_nameserver(b"nameserver   "), None);
    }

    #[test]
    fn dns_query_and_response_parser_handle_compression_and_case() {
        let mut pkt = [0u8; 512];
        let qlen = dns_build_query(b"Example.COM", 0x1234, &mut pkt).unwrap();
        assert_eq!(
            &pkt[..qlen],
            &[
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'E', b'x', b'a', b'm',
                b'p', b'l', b'e', 3, b'C', b'O', b'M', 0, 0, 1, 0, 1,
            ]
        );
        // Response with lowercase QNAME, one CNAME answer, and two compressed A answers.
        let mut resp = Vec::new();
        resp.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x03, 0, 0, 0, 0]);
        resp.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        // CNAME record (type 5)
        resp.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x0c]);
        // A record 93.184.216.34
        resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        // A record 1.2.3.4
        resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);

        let mut out = [0u8; 8];
        let mut len = 0;
        assert_eq!(dns_parse_response(&pkt[..qlen], &resp, &mut out, &mut len), DnsOutcome::Answers);
        assert_eq!(len, 8);
        assert_eq!(out, [93, 184, 216, 34, 1, 2, 3, 4]);

        // Truncated (TC=1) or SERVFAIL must signal RetryNext; NXDOMAIN signals AuthoritativeEmpty.
        let mut bad = resp.clone();
        bad[2] |= 0x02;
        let mut bad_len = 0;
        assert_eq!(dns_parse_response(&pkt[..qlen], &bad, &mut out, &mut bad_len), DnsOutcome::RetryNext);
        assert_eq!(bad_len, 0);

        let mut servfail = resp.clone();
        servfail[3] |= 0x02;
        assert_eq!(dns_parse_response(&pkt[..qlen], &servfail, &mut out, &mut bad_len), DnsOutcome::RetryNext);
        assert_eq!(bad_len, 0);

        let mut nxdomain = resp;
        nxdomain[3] |= 0x03;
        assert_eq!(dns_parse_response(&pkt[..qlen], &nxdomain, &mut out, &mut bad_len), DnsOutcome::AuthoritativeEmpty);
        assert_eq!(bad_len, 0);
        nxdomain[13] = b'z';
        assert_eq!(dns_parse_response(&pkt[..qlen], &nxdomain, &mut out, &mut bad_len), DnsOutcome::RetryNext);
    }

    #[test]
    fn dns_fallback_respects_empty_answers() {
        let mut out = [0; 4];
        assert_eq!(resolve4_with(&mut out, None, |_| Some(0), |_, _| panic!("Android negative is final")), 0);
        let written = resolve4_with(
            &mut out,
            None,
            |_| None,
            |out, selected| {
                assert!(selected.is_none());
                out.copy_from_slice(&[192, 0, 2, 1]);
                Some(out.len())
            },
        );
        assert_eq!(written, 4);
        assert_eq!(out, [192, 0, 2, 1]);
    }

    #[test]
    fn dns_takeover_rereads_one_file_and_never_uses_stale_or_public_defaults() {
        let dir = std::env::temp_dir().join(format!("ikernel-dns-{}", std::process::id()));
        let root = dir.join("root");
        let shm = dir.join("scratch/.ikernel-shm");
        let scratch = dir.join("scratch/resolv.conf");
        let custom = dir.join("custom.conf");
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir_all(shm.parent().unwrap()).unwrap();
        std::fs::write(dir.join("resolv.conf"), "nameserver 192.0.2.99\n").unwrap();
        assert_eq!(selected_resolv_conf(None, &shm), None);
        assert_eq!(selected_resolv_conf(None, &root.join("../.ikernel-shm")), None);
        assert_eq!(dns_servers(None, &root), ["192.0.2.99:53".parse::<SocketAddr>().unwrap()]);
        std::fs::write(&scratch, "nameserver 192.0.2.1\n").unwrap();
        let active = selected_resolv_conf(Some(OsStr::new("  ")), &shm).unwrap();
        assert_eq!(active, scratch);
        assert_eq!(dns_servers(Some(&active), &root), ["192.0.2.1:53".parse::<SocketAddr>().unwrap()]);
        let selected = selected_resolv_conf(Some(custom.as_os_str()), &shm).unwrap();
        assert_eq!(selected, custom);
        assert!(dns_servers(Some(&selected), &root).is_empty());
        std::fs::write(&custom, "# offline\n").unwrap();
        assert!(dns_servers(Some(&selected), &root).is_empty());
        std::fs::write(&custom, "nameserver 1.1.1.1\n").unwrap();
        assert_eq!(dns_servers(Some(&selected), &root), ["1.1.1.1:53".parse::<SocketAddr>().unwrap()]);
        std::fs::remove_dir_all(dir).unwrap();

        assert_eq!(
            resolve4_with(
                &mut [0; 4],
                Some(&active),
                |_| panic!("no Android fallback"),
                |_, path| {
                    assert_eq!(path, Some(active.as_path()));
                    None
                }
            ),
            0
        );
    }

    #[test]
    fn resolv_conf_loader_keeps_unique_unicast_servers_in_order() {
        let servers = parse_resolv_conf_servers(
            b"nameserver 127.0.0.1\nnameserver ::1\nnameserver 0.0.0.0\nnameserver ::\n\
              nameserver 224.0.0.1\nnameserver 255.255.255.255\nnameserver1.1.1.1\nnameserver 192.0.2.1\n\
              nameserver 192.0.2.1\nnameserver fe80::1%3\nnameserver fe80::1%3\nnameserver 8.8.8.8\n",
        );
        assert_eq!(servers, ["192.0.2.1:53", "[fe80::1%3]:53", "8.8.8.8:53"].map(|s| s.parse::<SocketAddr>().unwrap()));
    }

    #[test]
    fn dns_retries_only_selected_peers_and_stops_on_nodata_or_nxdomain() {
        let servers = parse_resolv_conf_servers(b"nameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\n");
        for rcode in [0, 3] {
            let mut attempts = Vec::new();
            let result = resolve4_linux_dns(b"example.test", &mut [0; 4], &servers, |server, query, resp| {
                attempts.push(server);
                if attempts.len() == 1 {
                    return None;
                }
                resp[..query.len()].copy_from_slice(query);
                resp[2] = 0x81;
                resp[3] = 0x80 | rcode;
                Some(query.len())
            });
            assert_eq!(result, Some(0));
            assert_eq!(attempts, servers[..2]);
        }
    }

    #[test]
    fn dns_exchange_rejects_an_oversized_datagram_then_uses_the_next_peer() {
        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
        let server = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let mut packet = [0u8; 513];
            let (_, sender) = listener.recv_from(&mut packet).unwrap();
            packet[2] = 0x81; // Would be accepted as NODATA if the datagram were silently clipped.
            listener.send_to(&packet, sender).unwrap();
            let (n, sender) = listener.recv_from(&mut packet).unwrap();
            packet[2] = 0x81;
            packet[7] = 1;
            let rr = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 42];
            packet[n..n + rr.len()].copy_from_slice(&rr);
            listener.send_to(&packet[..n + rr.len()], sender).unwrap();
        });
        let mut out = [0; 4];
        let result = resolve4_linux_dns(b"example.test", &mut out, &[server, server], dns_exchange);
        worker.join().unwrap();
        assert_eq!(result, Some(4));
        assert_eq!(out, [192, 0, 2, 42]);
    }

    #[test]
    fn dns_short_answer_does_not_publish_partial_data_or_stop_retry() {
        let servers = parse_resolv_conf_servers(b"nameserver 192.0.2.1\nnameserver 192.0.2.2\n");
        let mut out = [0; 4];
        let result = resolve4_linux_dns(b"example.test", &mut out, &servers, |server, query, resp| {
            let short = server == servers[0];
            resp[..query.len()].copy_from_slice(query);
            resp[2] = 0x81;
            resp[3] = 0x80;
            resp[7] = if short { 2 } else { 1 };
            let rr = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, if short { 8 } else { 9 }];
            let n = query.len() + rr.len();
            resp[query.len()..n].copy_from_slice(&rr);
            Some(n)
        });
        assert_eq!(result, Some(4));
        assert_eq!(out, [192, 0, 2, 9]);
    }

    #[test]
    fn guest_socket_buffers_keep_tcp_autotuning_and_never_shrink_udp() {
        // TCP: a Darwin-sized buffer is accepted without effect (autotuning stays on); only a larger one applies.
        assert_eq!(socket_buffer_size(true, 256 * 1024), None);
        assert_eq!(socket_buffer_size(true, TCP_KEEP_AUTOTUNE_BYTES), None);
        assert_eq!(socket_buffer_size(true, 32 * 1024 * 1024), Some(32 * 1024 * 1024));
        // UDP/QUIC: raised to the open-time 1 MiB at least, a large request honoured as asked.
        assert_eq!(socket_buffer_size(false, 64 * 1024), Some(UDP_DEFAULT_BUF_BYTES));
        assert_eq!(socket_buffer_size(false, -1), Some(UDP_DEFAULT_BUF_BYTES));
        assert_eq!(socket_buffer_size(false, 8 * 1024 * 1024), Some(8 * 1024 * 1024));

        // Applied to a real UDP socket, an asked 4 MiB is not cut to the old default (Linux doubles it, capped at
        // rmem_max: at least the 1 MiB floor whatever the host's limit).
        // SAFETY: a test-only socket, closed below.
        unsafe {
            let fd = socket(AF_INET, SOCK_DGRAM, 0);
            assert!(fd >= 0);
            let want = socket_buffer_size(false, 4 * 1024 * 1024).unwrap();
            assert_eq!(setsockopt(fd, SOL_SOCKET, SO_RCVBUF, ptr::from_ref(&want).cast(), 4), 0);
            assert!(get_socket_int(fd, SO_RCVBUF).unwrap() >= UDP_DEFAULT_BUF_BYTES.min(want));
            close(fd);
        }
    }

    #[test]
    fn message_flags_and_loopback_checks_match_darwin() {
        assert_eq!(message_flags(0x1 | 0x2 | 0x40 | 0x80), MSG_OOB | MSG_PEEK | MSG_WAITALL | MSG_DONTWAIT);
        assert_eq!(message_flags(0), 0);
        unsafe {
            let mut ss: sockaddr_storage = zeroed();
            let sin = &mut *ptr::from_mut(&mut ss).cast::<sockaddr_in>();
            sin.sin_family = AF_INET as sa_family_t;
            sin.sin_addr.s_addr = 0x7f000001u32.to_be();
            assert!(net_loopback(&ss));
            sin.sin_addr.s_addr = 0x08080808u32.to_be();
            assert!(!net_loopback(&ss));
        }
    }

    #[test]
    fn bonjour_group_requests_translate_en0_and_preserve_the_mdns_addresses() {
        // lo0 often has the same index on both systems. Use a distinct synthetic wlan0 here.
        let wlan = |index| {
            assert_eq!(index, INTERFACE_INDEX);
            Ok(37)
        };
        let mut group = [0u8; 132];
        group[..4].copy_from_slice(&INTERFACE_INDEX.to_ne_bytes());
        group[4..6].copy_from_slice(&[16, 2]);
        group[8..12].copy_from_slice(&[224, 0, 0, 251]);
        let v4 = translate_group_request(IPPROTO_IP, &group, wlan).unwrap();
        assert_eq!(v4.gr_interface, 37);
        assert_eq!(v4.gr_group.ss_family as c_int, AF_INET);
        // SAFETY: the selected family determines the sockaddr layout inside storage.
        let addr = unsafe { &*ptr::from_ref(&v4.gr_group).cast::<sockaddr_in>() };
        assert_eq!(addr.sin_addr.s_addr.to_ne_bytes(), [224, 0, 0, 251]);
        group[8..12].copy_from_slice(&[192, 0, 2, 1]);
        assert!(matches!(translate_group_request(IPPROTO_IP, &group, wlan), Err(d::EINVAL_)));

        let mdns = "ff02::fb".parse::<Ipv6Addr>().unwrap().octets();
        group[4..].fill(0);
        group[4..6].copy_from_slice(&[28, 30]);
        group[12..28].copy_from_slice(&mdns);
        group[28..32].copy_from_slice(&INTERFACE_INDEX.to_ne_bytes());
        for index in [INTERFACE_INDEX, 0] {
            group[..4].copy_from_slice(&index.to_ne_bytes());
            let v6 = translate_group_request(IPPROTO_IPV6, &group, wlan).unwrap();
            assert_eq!(v6.gr_interface, 37);
            assert_eq!(v6.gr_group.ss_family as c_int, AF_INET6);
            // SAFETY: the selected family determines the sockaddr layout inside storage.
            let addr = unsafe { &*ptr::from_ref(&v6.gr_group).cast::<sockaddr_in6>() };
            assert_eq!(addr.sin6_addr.s6_addr, mdns);
            assert_eq!(addr.sin6_scope_id, 37);
        }
    }

    #[test]
    fn bonjour_packed_group_requests_join_and_leave_both_families_on_loopback() {
        // 24B156 mDNSResponder uses RFC 3678, with the sockaddr immediately after gr_interface.
        // Use the guest ABI numbers directly. Never join a physical interface or transmit a packet.
        unsafe {
            let page = mmap(
                (vm::kGuestLo + 0x910000) as *mut c_void,
                vm::kPage as usize,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            );
            assert!(vm::range_in_guest(page as u64, vm::kPage));
            let request = page.cast::<[u8; 132]>();
            for (family, level) in [(2, IPPROTO_IP), (30, IPPROTO_IPV6)] {
                let socket = open_socket(family, SOCK_DGRAM, 0);
                assert_eq!(socket.err, 0);
                let call = |opt, len| {
                    let mut result = Sys::default();
                    let args = [socket.v0, level as u64, opt, request as u64, len];
                    assert!(net_call(B_setsockopt, &args, &mut result));
                    result
                };
                let mut group = [0u8; 132];
                group[..4].copy_from_slice(&bsd_if::IFINDEX_LO.to_ne_bytes());
                if family == 2 {
                    group[4..6].copy_from_slice(&[16, 2]);
                    group[8..12].copy_from_slice(&[224, 0, 0, 251]);
                } else {
                    group[4..6].copy_from_slice(&[28, 30]);
                    group[12..28].copy_from_slice(&"ff02::fb".parse::<Ipv6Addr>().unwrap().octets());
                }
                request.write(group);
                assert_eq!(call(80, 132), Sys::ok(0));
                assert_ne!(call(80, 132).err, 0, "the kernel must see a duplicate join");
                assert_eq!(call(81, 132), Sys::ok(0));
                assert_ne!(call(81, 132).err, 0, "the membership must actually be gone");
                assert_eq!(call(80, 131), Sys::fail(d::EINVAL_));
                let mut invalid = group;
                invalid[..4].copy_from_slice(&999u32.to_ne_bytes());
                request.write(invalid);
                assert_eq!(call(80, 132), Sys::fail(d::EADDRNOTAVAIL_));
                invalid = group;
                invalid[5] = if family == 2 { 30 } else { 2 };
                request.write(invalid);
                assert_eq!(call(80, 132), Sys::fail(d::EINVAL_));
                if family == 30 {
                    group[28..32].copy_from_slice(&INTERFACE_INDEX.to_ne_bytes());
                    request.write(group);
                    assert_eq!(call(80, 132), Sys::fail(d::EINVAL_));
                    group[28..32].copy_from_slice(&bsd_if::IFINDEX_LO.to_ne_bytes());
                    request.write(group);
                    assert_eq!(call(80, 132), Sys::ok(0));
                    assert_eq!(call(81, 132), Sys::ok(0));
                }
                net_fd_closed(socket.v0 as c_int);
                close(socket.v0 as c_int);
            }
            munmap(page, vm::kPage as usize);
        }
    }

    #[test]
    fn bonjour_interface_queries_and_indexed_multicast_use_darwin_indexes() {
        // SAFETY: guest arguments use disjoint slots in one private mapping. No packets leave the host.
        unsafe {
            let page = mmap(
                (vm::kGuestLo + 0x900000) as *mut c_void,
                vm::kPage as usize,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            );
            assert!(vm::range_in_guest(page as u64, vm::kPage));
            let index = page.cast::<u32>();
            let details = index.add(4).cast::<NecpInterface>();
            let necp = necp_open();
            assert_eq!(necp.err, 0);
            let mut result = Sys::default();
            let args = [necp.v0, 9, index as u64, 4, details as u64, 256];
            index.write(INTERFACE_INDEX);
            assert!(net_call(B_necp_client_action, &args, &mut result));
            assert_eq!(result, Sys::ok(0));
            let wifi = details.read();
            index.write(CELL_INTERFACE_INDEX);
            assert!(net_call(B_necp_client_action, &args, &mut result));
            assert_eq!(result, Sys::ok(0));
            let cell = details.read();
            net_fd_closed(necp.v0 as c_int);
            close(necp.v0 as c_int);
            assert_eq!((wifi.index, wifi.ty, wifi.flags), (4, 3, 0x1600));
            assert_eq!((cell.index, cell.ty, cell.flags), (5, 5, 0x1401));

            let udp = open_socket(2, SOCK_DGRAM, 0);
            assert_eq!(udp.err, 0);
            let request = index.add(8).cast::<ip_mreqn>();
            request.write(ip_mreqn {
                imr_multiaddr: in_addr { s_addr: 0 },
                imr_address: in_addr { s_addr: 0 },
                imr_ifindex: bsd_if::IFINDEX_LO as c_int,
            });
            let set = [udp.v0, 0, 9, request as u64, 12];
            assert!(net_call(B_setsockopt, &set, &mut result));
            assert_eq!(result, Sys::ok(0));
            let size = index.add(4);
            size.write(4);
            let get = [udp.v0, 0, 66, index as u64, size as u64];
            assert!(net_call(B_getsockopt, &get, &mut result));
            assert_eq!(result, Sys::ok(0));
            assert_eq!(index.read(), bsd_if::IFINDEX_LO);
            (*request).imr_ifindex = 999;
            assert!(net_call(B_setsockopt, &set, &mut result));
            assert_eq!(result, Sys::fail(d::EADDRNOTAVAIL_));
            assert_eq!(get_ip_multicast_ifindex(udp.v0 as c_int), Ok(bsd_if::IFINDEX_LO));

            // Exercise actual multicast delivery on lo0, using an ephemeral port and TTL zero.
            // Linux returns INADDR_ANY for an index-only selection, so a cache check alone
            // cannot tell whether the request made it to the right socket.
            let fd = udp.v0 as c_int;
            let addr = index.add(16).cast::<[u8; 16]>();
            addr.write([16, 2, 0, 0, 224, 0, 0, 251, 0, 0, 0, 0, 0, 0, 0, 0]);
            assert!(net_call(B_bind, &[udp.v0, addr as u64, 16], &mut result));
            assert_eq!(result, Sys::ok(0));
            size.write(16);
            assert!(net_call(B_getsockname, &[udp.v0, addr as u64, size as u64], &mut result));
            assert_eq!(result, Sys::ok(0));
            let join = request.cast::<ip_mreq>();
            join.write(ip_mreq {
                imr_multiaddr: in_addr { s_addr: u32::from_ne_bytes([224, 0, 0, 251]) },
                imr_interface: in_addr { s_addr: LOOPBACK.to_be() },
            });
            let option = |opt: c_int, data, len| socket_option(fd, &[udp.v0, 0, opt as u64, data, len], false);
            assert_eq!(option(DARWIN_IP_ADD_MEMBERSHIP, join as u64, 8), Sys::ok(0));
            index.write(0);
            assert_eq!(option(DARWIN_IP_MULTICAST_TTL, index as u64, 1), Sys::ok(0));
            index.write(1);
            assert_eq!(option(DARWIN_IP_MULTICAST_LOOP, index as u64, 1), Sys::ok(0));
            assert_eq!(option(DARWIN_IP_RECVIF, index as u64, 4), Sys::ok(0));
            let payload = b"\x08_airplay\x04_tcp\x05local\0";
            let data = index.add(24).cast::<u8>();
            ptr::copy_nonoverlapping(payload.as_ptr(), data, payload.len());
            let send = [udp.v0, data as u64, payload.len() as u64, 0, addr as u64, 16];
            assert!(net_call(B_sendto, &send, &mut result));
            assert_eq!(result, Sys::ok(payload.len() as u64));
            let iov = index.add(32).cast::<iovec>();
            let header = index.add(40).cast::<DarwinMsghdr>();
            let control = index.add(56).cast::<u8>();
            ptr::write_bytes(data, 0, payload.len());
            iov.write(iovec { iov_base: data.cast(), iov_len: payload.len() });
            header.write(DarwinMsghdr {
                name: 0,
                name_len: 0,
                iov,
                count: 1,
                control: control as u64,
                control_len: 64,
                flags: 0,
            });
            let timeout = timeval { tv_sec: 1, tv_usec: 0 };
            assert_eq!(
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, ptr::from_ref(&timeout).cast(), size_of::<timeval>() as _),
                0
            );
            assert_eq!(socket_message(fd, header as u64, 0, true), Sys::ok(payload.len() as u64));
            assert_eq!(core::slice::from_raw_parts(data, payload.len()), payload);
            assert_eq!((*header).control_len as usize, DARWIN_CMSG_HEADER + 20);
            assert_eq!((*control.cast::<DarwinCmsg>()).ty, DARWIN_IP_RECVIF);
            assert_eq!(
                core::slice::from_raw_parts(control.add(DARWIN_CMSG_HEADER), 20),
                darwin_sockaddr_dl(bsd_if::IFINDEX_LO)
            );
            assert_eq!(option(DARWIN_IP_DROP_MEMBERSHIP, join as u64, 8), Sys::ok(0));
            index.write(0);
            assert_eq!(option(DARWIN_IP_MULTICAST_IF, index as u64, 4), Sys::ok(0));
            assert_eq!(get_ip_multicast_ifindex(fd), Ok(0));
            net_fd_closed(udp.v0 as c_int);
            close(udp.v0 as c_int);
            munmap(page, vm::kPage as usize);
        }
    }

    #[test]
    fn necp_interface_layout_and_result_tlvs() {
        assert_eq!(size_of::<NecpInterface>(), 48);
        assert_eq!(offset_of!(NecpInterface, index), 24);
        let iface = necp_interface(b"en0", INTERFACE_INDEX, 1, 3, 0, 0x1600, 1500);
        assert_eq!(&iface.name[..4], b"en0\0");
        assert_eq!((iface.index, iface.ty, iface.mtu), (4, 3, 1500));

        let cell_iface = necp_interface(b"pdp_ip0", CELL_INTERFACE_INDEX, 1, 5, 0, 0x1401, 1420);
        assert_eq!(&cell_iface.name[..8], b"pdp_ip0\0");
        assert_eq!((cell_iface.index, cell_iface.ty, cell_iface.flags, cell_iface.mtu), (5, 5, 0x1401, 1420));

        let client_id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let mut out = [0u8; NECP_RESULT_MAX];

        let n_down = necp_result(&client_id, 0, NecpScope::Primary, 1500, &mut out);
        assert_eq!(n_down, 3 * 5 + 16 + 4 + 4);
        assert_eq!(out[0], 7); // FLAGS first
        assert_eq!(u32::from_ne_bytes(out[1..5].try_into().unwrap()), 4);
        assert_eq!(u32::from_ne_bytes(out[5..9].try_into().unwrap()), 0);
        assert_eq!(out[9], 1); // CLIENT_ID
        assert_eq!(&out[14..30], &client_id);
        assert_eq!(out[30], 2); // POLICY_RESULT
        assert_eq!(u32::from_ne_bytes(out[35..39].try_into().unwrap()), 1);

        let n_up = necp_result(&client_id, INTERFACE_INDEX, NecpScope::Wifi, 1500, &mut out);
        assert_eq!(n_up, NECP_RESULT_MAX);
        assert_eq!(u32::from_ne_bytes(out[5..9].try_into().unwrap()), 0x24);
        assert_eq!(out[39], 5); // INTERFACE_INDEX
        assert_eq!(u32::from_ne_bytes(out[44..48].try_into().unwrap()), INTERFACE_INDEX);
        assert_eq!(out[48], 10); // EFFECTIVE_MTU
        assert_eq!(u32::from_ne_bytes(out[53..57].try_into().unwrap()), 1500);
        assert_eq!(out[57], 8); // INTERFACE (generation, index)
        assert_eq!(u32::from_ne_bytes(out[62..66].try_into().unwrap()), 1);
        assert_eq!(u32::from_ne_bytes(out[66..70].try_into().unwrap()), INTERFACE_INDEX);

        let n_cell = necp_result(&client_id, CELL_INTERFACE_INDEX, NecpScope::Primary, 1420, &mut out);
        assert_eq!(n_cell, NECP_RESULT_MAX);
        assert_eq!(u32::from_ne_bytes(out[44..48].try_into().unwrap()), CELL_INTERFACE_INDEX);
        assert_eq!(u32::from_ne_bytes(out[53..57].try_into().unwrap()), 1420);
        assert_eq!(u32::from_ne_bytes(out[66..70].try_into().unwrap()), CELL_INTERFACE_INDEX);
    }

    #[test]
    fn fd_type_cache_tracks_open_and_close_lock_free() {
        let r = open_socket(2, SOCK_DGRAM, 0);
        assert_eq!(r.err, 0);
        let inet_fd = r.v0 as c_int;
        assert!(!local_dgram(inet_fd));
        let u = open_socket(1, SOCK_DGRAM, 0);
        assert_eq!(u.err, 0);
        let unix_fd = u.v0 as c_int;
        assert!(local_dgram(unix_fd));
        net_fd_closed(inet_fd);
        net_fd_closed(unix_fd);
        unsafe {
            close(inet_fd);
            close(unix_fd);
        }
    }

    #[test]
    fn necp_descriptor_clofork_dup_and_sync_readability() {
        let readable = |fd: c_int| -> bool {
            let mut p = pollfd { fd, events: POLLIN, revents: 0 };
            unsafe { poll(&mut p, 1, 0) == 1 && (p.revents & POLLIN) != 0 }
        };

        let r = necp_open();
        assert_eq!(r.err, 0);
        let fd = r.v0 as c_int;
        assert_eq!(necp_clofork(fd, -1), 2);
        assert!(!readable(fd));

        let alias = unsafe { dup(fd) };
        assert!(alias >= 0);
        necp_duplicated(fd, alias, false);
        assert_eq!(necp_clofork(alias, -1), 0);
        assert_eq!(necp_clofork(alias, 2), 2);
        assert_eq!(necp_clofork(alias, 0), 0);

        // Adding an unread client wakes the shared eventfd; marking it read clears it.
        {
            let _lock = lock::Hold::new(&G_NECP_LOCK);
            unsafe {
                let desc = necp_descriptor(fd).unwrap();
                let state = &mut (*desc.state.0).inner;
                state.client[0] = NecpClient { id: [7u8; 16], read: false, scope: NecpScope::Primary };
                state.nclients.store(1, Ordering::SeqCst);
                state.sync(fd);
            }
        }
        assert!(readable(fd));
        assert!(readable(alias));

        {
            let _lock = lock::Hold::new(&G_NECP_LOCK);
            unsafe {
                let desc = necp_descriptor(alias).unwrap();
                let state = &mut (*desc.state.0).inner;
                state.client[0].read = true;
                state.sync(alias);
            }
        }
        assert!(!readable(fd));
        assert!(!readable(alias));

        net_fd_closed(fd);
        net_fd_closed(alias);
        unsafe {
            close(fd);
            close(alias);
        }
    }

    #[test]
    fn multicast_and_pktinfo_socket_option_translations() {
        // IPPROTO_IP simple mappings (including u8 <-> c_int flags).
        assert_eq!(translate_simple_ip_opt(3), Some((IP_TOS, false)));
        assert_eq!(translate_simple_ip_opt(4), Some((IP_TTL, false)));
        assert_eq!(translate_simple_ip_opt(DARWIN_IP_MULTICAST_IF), Some((IP_MULTICAST_IF, false)));
        assert_eq!(translate_simple_ip_opt(DARWIN_IP_MULTICAST_TTL), Some((IP_MULTICAST_TTL, true)));
        assert_eq!(translate_simple_ip_opt(DARWIN_IP_MULTICAST_LOOP), Some((IP_MULTICAST_LOOP, true)));
        assert_eq!(translate_simple_ip_opt(DARWIN_IP_ADD_MEMBERSHIP), Some((IP_ADD_MEMBERSHIP, false)));
        assert_eq!(translate_simple_ip_opt(DARWIN_IP_DROP_MEMBERSHIP), Some((IP_DROP_MEMBERSHIP, false)));
        assert_eq!(translate_simple_ip_opt(DARWIN_IP_RECVTTL), Some((IP_RECVTTL, false)));
        assert_eq!(translate_simple_ip_opt(999), None);

        // IPPROTO_IPV6 simple mappings.
        assert_eq!(translate_simple_ipv6_opt(DARWIN_IPV6_UNICAST_HOPS), Some(IPV6_UNICAST_HOPS));
        assert_eq!(translate_simple_ipv6_opt(DARWIN_IPV6_MULTICAST_HOPS), Some(IPV6_MULTICAST_HOPS));
        assert_eq!(translate_simple_ipv6_opt(DARWIN_IPV6_MULTICAST_LOOP), Some(IPV6_MULTICAST_LOOP));
        assert_eq!(translate_simple_ipv6_opt(27), Some(IPV6_V6ONLY));
        assert_eq!(translate_simple_ipv6_opt(36), Some(IPV6_TCLASS));
        assert_eq!(translate_simple_ipv6_opt(DARWIN_IPV6_RECVHOPLIMIT), Some(LINUX_IPV6_RECVHOPLIMIT));
        assert_eq!(translate_simple_ipv6_opt(DARWIN_IPV6_RECVPKTINFO), Some(LINUX_IPV6_RECVPKTINFO));
        assert_eq!(translate_simple_ipv6_opt(999), None);

        // Interface index translation and ipv6_mreq translation.
        let lo_linux = bsd_if::net_if_linux_index(bsd_if::IFINDEX_LO).expect("lo must exist on Linux");
        assert_eq!(translate_darwin_ifindex_to_linux(0), Ok(0));
        assert_eq!(translate_darwin_ifindex_to_linux(bsd_if::IFINDEX_LO), Ok(lo_linux));
        assert_eq!(translate_darwin_ifindex_to_linux(999), Err(d::EADDRNOTAVAIL_));

        let mdns6 = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb];
        let mreq6 =
            ipv6_mreq { ipv6mr_multiaddr: in6_addr { s6_addr: mdns6 }, ipv6mr_interface: bsd_if::IFINDEX_LO as _ };
        let translated = translate_ipv6_mreq_to_linux(mreq6).unwrap();
        assert_eq!(translated.ipv6mr_multiaddr.s6_addr, mdns6);
        assert_eq!(translated.ipv6mr_interface.to_ne_bytes(), lo_linux.to_ne_bytes());
        let bad_mreq6 = ipv6_mreq { ipv6mr_multiaddr: in6_addr { s6_addr: mdns6 }, ipv6mr_interface: 999 };
        assert_eq!(translate_ipv6_mreq_to_linux(bad_mreq6).err(), Some(d::EADDRNOTAVAIL_));

        // Live IPv4 UDP socket checks: u8 <-> c_int TTL/LOOP, IP_MULTICAST_IFINDEX, IP_PKTINFO/IP_RECVIF/IP_RECVDSTADDR.
        unsafe {
            let fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            assert!(fd >= 0);
            clear_fd_net_opts(fd);

            // IP_MULTICAST_TTL: 1-byte u8 = 255 (mDNS) must zero-extend to 255, not sign-extend, and narrow back.
            assert_eq!(set_u8_or_int_opt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &[255u8]), Sys::ok(0));
            let mut ttl_u8 = [0u8; 1];
            assert_eq!(get_u8_or_int_opt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &mut ttl_u8), Ok(1));
            assert_eq!(ttl_u8[0], 255);
            let mut ttl_int = [0u8; 4];
            assert_eq!(get_u8_or_int_opt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &mut ttl_int), Ok(4));
            assert_eq!(c_int::from_ne_bytes(ttl_int), 255);

            // IP_MULTICAST_LOOP: 1-byte u8 = 0 and 1 round-trip.
            assert_eq!(set_u8_or_int_opt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &[0u8]), Sys::ok(0));
            let mut loop_u8 = [1u8; 1];
            assert_eq!(get_u8_or_int_opt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &mut loop_u8), Ok(1));
            assert_eq!(loop_u8[0], 0);
            assert_eq!(set_u8_or_int_opt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &[1u8]), Sys::ok(0));
            assert_eq!(get_u8_or_int_opt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &mut loop_u8), Ok(1));
            assert_eq!(loop_u8[0], 1);

            // IP_MULTICAST_IFINDEX: lo0 (1) -> ip_mreqn, reset to 0, reject unknown index.
            assert_eq!(set_ip_multicast_ifindex(fd, bsd_if::IFINDEX_LO), Sys::ok(0));
            assert_eq!(get_ip_multicast_ifindex(fd), Ok(bsd_if::IFINDEX_LO));
            assert_eq!(set_ip_multicast_ifindex(fd, 0), Sys::ok(0));
            assert_eq!(get_ip_multicast_ifindex(fd), Ok(0));
            assert_eq!(set_ip_multicast_ifindex(fd, 999), Sys::fail(d::EADDRNOTAVAIL_));

            // IP_PKTINFO / IP_RECVIF / IP_RECVDSTADDR refcount Linux IP_PKTINFO cleanly.
            let linux_pktinfo = |s: c_int| -> c_int {
                let mut v: c_int = -1;
                let mut l = size_of::<c_int>() as socklen_t;
                assert_eq!(getsockopt(s, IPPROTO_IP, IP_PKTINFO, ptr::from_mut(&mut v).cast(), &mut l), 0);
                v
            };
            assert_eq!(set_ip_recv_opt(fd, FD_RECV_IF, true), Sys::ok(0));
            assert_eq!(set_ip_recv_opt(fd, FD_RECV_DSTADDR, true), Sys::ok(0));
            assert_eq!(get_ip_recv_opt(fd, FD_RECV_IF), Ok(1));
            assert_eq!(get_ip_recv_opt(fd, FD_RECV_DSTADDR), Ok(1));
            assert_eq!(get_ip_recv_opt(fd, FD_RECV_PKTINFO), Ok(0));
            assert_eq!(linux_pktinfo(fd), 1);
            assert_eq!(set_ip_recv_opt(fd, FD_RECV_IF, false), Sys::ok(0));
            assert_eq!(linux_pktinfo(fd), 1, "IP_PKTINFO must stay on while IP_RECVDSTADDR is still enabled");
            assert_eq!(set_ip_recv_opt(fd, FD_RECV_DSTADDR, false), Sys::ok(0));
            assert_eq!(linux_pktinfo(fd), 0);

            // Live IPv6 UDP socket checks: IPV6_MULTICAST_IF, IPV6_RECVPKTINFO, IPV6_RECVHOPLIMIT, IPV6_JOIN/LEAVE.
            let fd6 = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if fd6 >= 0 {
                clear_fd_net_opts(fd6);
                assert_eq!(set_ipv6_multicast_if(fd6, bsd_if::IFINDEX_LO), Sys::ok(0));
                assert_eq!(get_ipv6_multicast_if(fd6), Ok(bsd_if::IFINDEX_LO));
                assert_eq!(set_ipv6_multicast_if(fd6, 0), Sys::ok(0));
                assert_eq!(get_ipv6_multicast_if(fd6), Ok(0));
                assert_eq!(set_ipv6_multicast_if(fd6, 999), Sys::fail(d::EADDRNOTAVAIL_));
                let one: c_int = 1;
                assert_eq!(setsockopt(fd6, IPPROTO_IPV6, LINUX_IPV6_RECVPKTINFO, ptr::from_ref(&one).cast(), 4), 0);
                assert_eq!(setsockopt(fd6, IPPROTO_IPV6, LINUX_IPV6_RECVHOPLIMIT, ptr::from_ref(&one).cast(), 4), 0);
                // Join + leave ff02::fb on lo0 when IPv6 multicast is enabled on lo.
                let joined = set_ipv6_group_membership(fd6, IPV6_ADD_MEMBERSHIP, mreq6);
                if joined.err == 0 {
                    assert_eq!(set_ipv6_group_membership(fd6, IPV6_DROP_MEMBERSHIP, mreq6), Sys::ok(0));
                }
                clear_fd_net_opts(fd6);
                close(fd6);
            }

            clear_fd_net_opts(fd);
            close(fd);
        }
    }

    #[test]
    fn cmsg_pktinfo_ttl_hoplimit_and_scm_rights_round_trip() {
        let lo_linux = bsd_if::net_if_linux_index(bsd_if::IFINDEX_LO).expect("lo must exist on Linux");

        unsafe {
            // 1. IPv4 IP_PKTINFO round-trip: Darwin (0, 26) -> Linux (0, 8) -> Darwin (0, 26) + IP_RECVDSTADDR/IP_RECVIF.
            let pkt4 = in_pktinfo {
                ipi_ifindex: bsd_if::IFINDEX_LO as c_int,
                ipi_spec_dst: in_addr { s_addr: u32::from_ne_bytes([127, 0, 0, 1]) },
                ipi_addr: in_addr { s_addr: u32::from_ne_bytes([224, 0, 0, 251]) },
            };
            let mut guest_in = [0u8; 64];
            let mut in_at = 0usize;
            let mut trunc = false;
            push_darwin_cmsg(
                guest_in.as_mut_ptr(),
                guest_in.len(),
                &mut in_at,
                IPPROTO_IP,
                DARWIN_IP_PKTINFO,
                core::slice::from_raw_parts(ptr::from_ref(&pkt4).cast(), size_of::<in_pktinfo>()),
                &mut trunc,
            );
            assert!(!trunc);
            assert_eq!(in_at, 24);

            let mut stack = [0usize; CONTROL_STACK_WORDS];
            let mut heap = Vec::new();
            let (err, ptr_host, len_host) = control_bytes_to_host(&guest_in[..in_at], &mut stack, &mut heap);
            assert_eq!(err, 0);
            assert!(!ptr_host.is_null());

            let mut msg: msghdr = zeroed();
            msg.msg_control = ptr_host;
            msg.msg_controllen = len_host as _;
            let ch = CMSG_FIRSTHDR(&msg);
            assert!(!ch.is_null());
            assert_eq!(((*ch).cmsg_level, (*ch).cmsg_type), (IPPROTO_IP, IP_PKTINFO));
            let host_pkt4 = CMSG_DATA(ch).cast::<in_pktinfo>().read_unaligned();
            assert_eq!(host_pkt4.ipi_ifindex as u32, lo_linux);
            assert_eq!(host_pkt4.ipi_spec_dst.s_addr, pkt4.ipi_spec_dst.s_addr);
            assert_eq!(host_pkt4.ipi_addr.s_addr, pkt4.ipi_addr.s_addr);

            // Round-trip back to Darwin IP_PKTINFO (26).
            let mut guest_out = [0u8; 128];
            let out_len =
                control_to_guest(&msg, guest_out.as_mut_ptr(), guest_out.len() as u32, FD_RECV_PKTINFO, &mut trunc);
            assert!(!trunc);
            assert_eq!(out_len, 24);
            let hdr_out = guest_out.as_ptr().cast::<DarwinCmsg>().read_unaligned();
            assert_eq!((hdr_out.len, hdr_out.level, hdr_out.ty), (24, IPPROTO_IP, DARWIN_IP_PKTINFO));
            let rt_pkt4 = guest_out.as_ptr().add(DARWIN_CMSG_HEADER).cast::<in_pktinfo>().read_unaligned();
            assert_eq!(rt_pkt4.ipi_ifindex as u32, bsd_if::IFINDEX_LO);
            assert_eq!(rt_pkt4.ipi_addr.s_addr, u32::from_ne_bytes([224, 0, 0, 251]));

            // Synthesizing Darwin IP_RECVDSTADDR (7) + IP_RECVIF (20) when those flags were requested.
            guest_out.fill(0);
            let out_len = control_to_guest(
                &msg,
                guest_out.as_mut_ptr(),
                guest_out.len() as u32,
                FD_RECV_DSTADDR | FD_RECV_IF,
                &mut trunc,
            );
            assert!(!trunc);
            assert_eq!(out_len, 16 + 32);
            let h_dst = guest_out.as_ptr().cast::<DarwinCmsg>().read_unaligned();
            assert_eq!((h_dst.len, h_dst.level, h_dst.ty), (16, IPPROTO_IP, DARWIN_IP_RECVDSTADDR));
            assert_eq!(&guest_out[12..16], &[224, 0, 0, 251]);
            let h_if = guest_out.as_ptr().add(16).cast::<DarwinCmsg>().read_unaligned();
            assert_eq!((h_if.len, h_if.level, h_if.ty), (32, IPPROTO_IP, DARWIN_IP_RECVIF));
            let sdl = &guest_out[28..48];
            assert_eq!((sdl[0], sdl[1]), (20, 18)); // sdl_len=20, AF_LINK=18
            assert_eq!(u16::from_ne_bytes([sdl[2], sdl[3]]), bsd_if::IFINDEX_LO as u16);
            assert_eq!(&sdl[8..11], b"lo0");

            // 2. IPv4 Linux IP_TTL (2, c_int=255) -> Darwin IP_RECVTTL (24, u8=255, len=13, aligned=16).
            let mut ttl_buf = [0usize; 8];
            let mut ttl_msg: msghdr = zeroed();
            ttl_msg.msg_control = ttl_buf.as_mut_ptr().cast();
            ttl_msg.msg_controllen = CMSG_SPACE(size_of::<c_int>() as u32) as _;
            let tc = CMSG_FIRSTHDR(&ttl_msg);
            (*tc).cmsg_len = CMSG_LEN(size_of::<c_int>() as u32) as _;
            (*tc).cmsg_level = IPPROTO_IP;
            (*tc).cmsg_type = IP_TTL;
            let ttl_val: c_int = 255;
            ptr::copy_nonoverlapping(ptr::from_ref(&ttl_val).cast::<u8>(), CMSG_DATA(tc), size_of::<c_int>());
            guest_out.fill(0xaa);
            let ttl_out = control_to_guest(&ttl_msg, guest_out.as_mut_ptr(), guest_out.len() as u32, 0, &mut trunc);
            assert!(!trunc);
            assert_eq!(ttl_out, 16);
            let h_ttl = guest_out.as_ptr().cast::<DarwinCmsg>().read_unaligned();
            assert_eq!((h_ttl.len, h_ttl.level, h_ttl.ty), (13, IPPROTO_IP, DARWIN_IP_RECVTTL));
            assert_eq!(guest_out[12], 255);
            assert_eq!(&guest_out[13..16], &[0, 0, 0]);

            // 3. IPv6 IPV6_PKTINFO (46 <-> 50) + IPV6_HOPLIMIT (47 <-> 52) combined round-trip.
            let mdns6 = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb];
            let pkt6 = in6_pktinfo { ipi6_addr: in6_addr { s6_addr: mdns6 }, ipi6_ifindex: bsd_if::IFINDEX_LO as _ };
            let hl_in: c_int = 255;
            let mut guest6_in = [0u8; 64];
            let mut at6 = 0usize;
            push_darwin_cmsg(
                guest6_in.as_mut_ptr(),
                guest6_in.len(),
                &mut at6,
                IPPROTO_IPV6,
                DARWIN_IPV6_PKTINFO,
                core::slice::from_raw_parts(ptr::from_ref(&pkt6).cast(), size_of::<in6_pktinfo>()),
                &mut trunc,
            );
            push_darwin_cmsg(
                guest6_in.as_mut_ptr(),
                guest6_in.len(),
                &mut at6,
                IPPROTO_IPV6,
                DARWIN_IPV6_HOPLIMIT,
                &hl_in.to_ne_bytes(),
                &mut trunc,
            );
            assert!(!trunc);
            assert_eq!(at6, 32 + 16);

            let (err6, ptr6, len6) = control_bytes_to_host(&guest6_in[..at6], &mut stack, &mut heap);
            assert_eq!(err6, 0);
            let mut msg6: msghdr = zeroed();
            msg6.msg_control = ptr6;
            msg6.msg_controllen = len6 as _;
            let c6_0 = CMSG_FIRSTHDR(&msg6);
            assert_eq!(((*c6_0).cmsg_level, (*c6_0).cmsg_type), (IPPROTO_IPV6, LINUX_IPV6_PKTINFO));
            let host_pkt6 = CMSG_DATA(c6_0).cast::<in6_pktinfo>().read_unaligned();
            assert_eq!(host_pkt6.ipi6_addr.s6_addr, mdns6);
            assert_eq!(host_pkt6.ipi6_ifindex.to_ne_bytes(), lo_linux.to_ne_bytes());
            let c6_1 = CMSG_NXTHDR(&msg6, c6_0);
            assert!(!c6_1.is_null());
            assert_eq!(((*c6_1).cmsg_level, (*c6_1).cmsg_type), (IPPROTO_IPV6, LINUX_IPV6_HOPLIMIT));
            assert_eq!(CMSG_DATA(c6_1).cast::<c_int>().read_unaligned(), 255);

            guest_out.fill(0);
            let out6 = control_to_guest(&msg6, guest_out.as_mut_ptr(), guest_out.len() as u32, 0, &mut trunc);
            assert!(!trunc);
            assert_eq!(out6, 32 + 16);
            let h6_0 = guest_out.as_ptr().cast::<DarwinCmsg>().read_unaligned();
            assert_eq!((h6_0.len, h6_0.level, h6_0.ty), (32, IPPROTO_IPV6, DARWIN_IPV6_PKTINFO));
            let rt_pkt6 = guest_out.as_ptr().add(12).cast::<in6_pktinfo>().read_unaligned();
            assert_eq!(rt_pkt6.ipi6_addr.s6_addr, mdns6);
            assert_eq!(rt_pkt6.ipi6_ifindex.to_ne_bytes(), bsd_if::IFINDEX_LO.to_ne_bytes());
            let h6_1 = guest_out.as_ptr().add(32).cast::<DarwinCmsg>().read_unaligned();
            assert_eq!((h6_1.len, h6_1.level, h6_1.ty), (16, IPPROTO_IPV6, DARWIN_IPV6_HOPLIMIT));
            assert_eq!(guest_out.as_ptr().add(44).cast::<c_int>().read_unaligned(), 255);

            // 4. SCM_RIGHTS regression check over a real AF_UNIX socketpair.
            let mut sp = [-1 as c_int; 2];
            assert_eq!(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sp.as_mut_ptr()), 0);
            let mut pfds = [-1 as c_int; 2];
            assert_eq!(pipe2(pfds.as_mut_ptr(), O_CLOEXEC), 0);
            let mut scm_in = [0u8; 32];
            let mut scm_at = 0usize;
            push_darwin_cmsg(
                scm_in.as_mut_ptr(),
                scm_in.len(),
                &mut scm_at,
                DARWIN_SOL_SOCKET,
                SCM_RIGHTS,
                &pfds[0].to_ne_bytes(),
                &mut trunc,
            );
            let (e_scm, p_scm, l_scm) = control_bytes_to_host(&scm_in[..scm_at], &mut stack, &mut heap);
            assert_eq!(e_scm, 0);
            let mut b = [0x42u8; 1];
            let mut iov = iovec { iov_base: b.as_mut_ptr().cast(), iov_len: 1 };
            let mut smsg: msghdr = zeroed();
            smsg.msg_iov = &mut iov;
            smsg.msg_iovlen = 1;
            smsg.msg_control = p_scm;
            smsg.msg_controllen = l_scm as _;
            assert_eq!(sendmsg(sp[0], &smsg, MSG_NOSIGNAL), 1);

            let mut rb = [0u8; 1];
            let mut riov = iovec { iov_base: rb.as_mut_ptr().cast(), iov_len: 1 };
            let mut rbuf = [0usize; CONTROL_STACK_WORDS];
            let mut rmsg: msghdr = zeroed();
            rmsg.msg_iov = &mut riov;
            rmsg.msg_iovlen = 1;
            rmsg.msg_control = rbuf.as_mut_ptr().cast();
            rmsg.msg_controllen = (rbuf.len() * size_of::<usize>()) as _;
            assert_eq!(recvmsg(sp[1], &mut rmsg, 0), 1);
            assert_eq!(rb[0], 0x42);

            let mut scm_out = [0u8; 32];
            let scm_len = control_to_guest(&rmsg, scm_out.as_mut_ptr(), scm_out.len() as u32, 0, &mut trunc);
            assert!(!trunc);
            assert_eq!(scm_len, 16);
            let h_scm = scm_out.as_ptr().cast::<DarwinCmsg>().read_unaligned();
            assert_eq!((h_scm.len, h_scm.level, h_scm.ty), (16, DARWIN_SOL_SOCKET, SCM_RIGHTS));
            let received_fd = scm_out.as_ptr().add(12).cast::<c_int>().read_unaligned();
            assert!(received_fd >= 0);
            assert_ne!(received_fd, pfds[0]);
            close(received_fd);
            close(pfds[0]);
            close(pfds[1]);
            close(sp[0]);
            close(sp[1]);

            // 5. Error handling: unsupported cmsg type returns ENOTSUP, bad length returns EINVAL.
            let mut bad_type = [0u8; 16];
            let mut bad_at = 0usize;
            push_darwin_cmsg(bad_type.as_mut_ptr(), bad_type.len(), &mut bad_at, IPPROTO_IP, 99, &[0; 4], &mut trunc);
            assert_eq!(control_bytes_to_host(&bad_type[..bad_at], &mut stack, &mut heap).0, d::ENOTSUP_);
            let bad_len = DarwinCmsg { len: 4, level: IPPROTO_IP, ty: DARWIN_IP_PKTINFO };
            let bad_len_bytes = core::slice::from_raw_parts(ptr::from_ref(&bad_len).cast::<u8>(), DARWIN_CMSG_HEADER);
            assert_eq!(control_bytes_to_host(bad_len_bytes, &mut stack, &mut heap).0, d::EINVAL_);
        }
    }

    #[test]
    fn listener_peer_admission_for_loopback_lan_cellular_and_wan() {
        let mk_v4 = |octets: [u8; 4]| -> sockaddr_storage {
            let mut ss: sockaddr_storage = unsafe { zeroed() };
            unsafe {
                let sin = &mut *ptr::from_mut(&mut ss).cast::<sockaddr_in>();
                sin.sin_family = AF_INET as sa_family_t;
                sin.sin_addr.s_addr = u32::from_ne_bytes(octets);
            }
            ss
        };
        let mk_v6 = |octets: [u8; 16], scope: u32| -> sockaddr_storage {
            let mut ss: sockaddr_storage = unsafe { zeroed() };
            unsafe {
                let sin6 = &mut *ptr::from_mut(&mut ss).cast::<sockaddr_in6>();
                sin6.sin6_family = AF_INET6 as sa_family_t;
                sin6.sin6_addr.s6_addr = octets;
                sin6.sin6_scope_id = scope;
            }
            ss
        };

        let en0_ip = u32::from_ne_bytes([192, 168, 1, 103]);
        let wifi_idx = Some(42u32);
        let wild4 = mk_v4([0, 0, 0, 0]);
        let lo4 = mk_v4([127, 0, 0, 1]);
        let en0_local = mk_v4([192, 168, 1, 103]);
        let cell_local = mk_v4([10, 42, 0, 5]);
        let lan_192 = mk_v4([192, 168, 1, 50]);
        let lan_10 = mk_v4([10, 0, 0, 7]);
        let lan_172 = mk_v4([172, 16, 4, 9]);
        let lan_ll4 = mk_v4([169, 254, 10, 20]);
        let wan_v4 = mk_v4([8, 8, 8, 8]);
        let cgnat_v4 = mk_v4([100, 64, 0, 1]);

        let lo6 = mk_v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 0);
        let v4mapped_lo = mk_v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1], 0);
        let v4mapped_lan = mk_v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 50], 0);
        let v4mapped_en0 = mk_v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 103], 0);
        assert_eq!(source_ipv4(&en0_local), Some(en0_ip));
        assert_eq!(source_ipv4(&v4mapped_en0), Some(en0_ip));
        assert_eq!(source_ipv4(&lo6), None);
        let v4mapped_wan = mk_v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 8, 8, 8, 8], 0);
        let fe80_peer = mk_v6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12], 42);
        let fe80_en0_local = mk_v6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01], 42);
        let fe80_cell_local = mk_v6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02], 99);
        let wan_v6 = mk_v6([0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11], 0);

        // 1. Loopback-bound listener: allows loopback (or bound_to_lo), rejects LAN/WAN even when Wi-Fi is active.
        assert!(listener_allows_peer(true, Some(&lo4), Some(&lo4), &lan_192, Some(en0_ip), wifi_idx));
        assert!(listener_allows_peer(false, Some(&lo4), Some(&lo4), &lo4, Some(en0_ip), wifi_idx));
        assert!(!listener_allows_peer(false, Some(&lo4), Some(&en0_local), &lan_192, Some(en0_ip), wifi_idx));
        assert!(!listener_allows_peer(false, Some(&lo6), Some(&fe80_en0_local), &fe80_peer, Some(en0_ip), wifi_idx));

        // 2. Wildcard / en0-bound listener with active Wi-Fi: admits loopback + Wi-Fi LAN peers.
        for peer in [&lo4, &lo6, &v4mapped_lo] {
            assert!(listener_allows_peer(false, Some(&wild4), Some(&lo4), peer, Some(en0_ip), wifi_idx));
        }
        for peer in [&lan_192, &lan_10, &lan_172, &lan_ll4] {
            assert!(listener_allows_peer(false, Some(&wild4), Some(&en0_local), peer, Some(en0_ip), wifi_idx));
            assert!(listener_allows_peer(false, Some(&en0_local), Some(&en0_local), peer, Some(en0_ip), wifi_idx));
        }
        assert!(listener_allows_peer(false, Some(&wild4), Some(&v4mapped_en0), &v4mapped_lan, Some(en0_ip), wifi_idx));
        assert!(listener_allows_peer(false, Some(&wild4), Some(&fe80_en0_local), &fe80_peer, Some(en0_ip), wifi_idx));

        // 3. Rejects WAN, CGNAT, and cellular peers even when Wi-Fi is active.
        assert!(!listener_allows_peer(false, Some(&wild4), Some(&en0_local), &wan_v4, Some(en0_ip), wifi_idx));
        assert!(!listener_allows_peer(false, Some(&wild4), Some(&en0_local), &cgnat_v4, Some(en0_ip), wifi_idx));
        assert!(!listener_allows_peer(false, Some(&wild4), Some(&v4mapped_en0), &v4mapped_wan, Some(en0_ip), wifi_idx));
        assert!(!listener_allows_peer(false, Some(&wild4), Some(&fe80_en0_local), &wan_v6, Some(en0_ip), wifi_idx));
        assert!(
            !listener_allows_peer(false, Some(&wild4), Some(&cell_local), &lan_10, Some(en0_ip), wifi_idx),
            "RFC1918 peer arriving on cellular local IP must be rejected"
        );
        assert!(
            !listener_allows_peer(false, Some(&wild4), Some(&fe80_cell_local), &fe80_peer, Some(en0_ip), wifi_idx),
            "IPv6 link-local peer arriving on non-Wi-Fi interface must be rejected"
        );

        // 4. When Wi-Fi is down, wildcard listener admits ONLY loopback peers.
        assert!(listener_allows_peer(false, Some(&wild4), Some(&lo4), &lo4, None, None));
        assert!(!listener_allows_peer(false, Some(&wild4), Some(&en0_local), &lan_192, None, None));
        assert!(!listener_allows_peer(false, Some(&wild4), Some(&fe80_en0_local), &fe80_peer, None, None));

        // 5. Live loopback listen_socket + accept_socket regression check.
        unsafe {
            let lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
            assert!(lfd >= 0);
            let mut sin: sockaddr_in = zeroed();
            sin.sin_family = AF_INET as sa_family_t;
            sin.sin_addr.s_addr = LOOPBACK.to_be();
            sin.sin_port = 0;
            assert_eq!(bind(lfd, ptr::from_ref(&sin).cast(), size_of::<sockaddr_in>() as socklen_t), 0);
            let mut blen = size_of::<sockaddr_in>() as socklen_t;
            assert_eq!(getsockname(lfd, ptr::from_mut(&mut sin).cast(), &mut blen), 0);
            assert_eq!(listen_socket(lfd, 4), Sys::ok(0));

            let cfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
            assert!(cfd >= 0);
            assert_eq!(connect(cfd, ptr::from_ref(&sin).cast(), size_of::<sockaddr_in>() as socklen_t), 0);

            let acc = accept_socket(lfd, 0, 0);
            assert_eq!(acc.err, 0);
            let afd = acc.v0 as c_int;
            assert!(afd >= 0);

            clear_fd_net_opts(afd);
            clear_fd_net_opts(lfd);
            close(afd);
            close(cfd);
            close(lfd);
        }
    }
}
