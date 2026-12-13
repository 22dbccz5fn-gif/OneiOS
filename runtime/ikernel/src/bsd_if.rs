// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_if.cpp (G2): network interfaces, routes, the net sysctls (namespace idroid::trap).
//!
//! Interface and routing queries for configd and getifaddrs. Layouts and numbers are
//! Darwin arm64's, from XNU bsd/net/{if,if_var,if_mib,if_media,if_dl,route}.h and
//! bsd/sys/sockio.h. The single Ethernet interface has the index NECP reports.

use core::ffi::{c_int, c_void};
use core::mem::{size_of, zeroed};
use core::ptr::{addr_of, addr_of_mut};

use crate::bsd_net::net_loopback;
use crate::darwin as d;
use crate::path;
use crate::proc;
use crate::sys::errno;
use crate::trap::{copy_in, copy_out, Sys};

const fn htonl(v: u32) -> u32 {
    v.to_be()
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NetIfInfo {
    addr: u32, // network byte order
    mask: u32,
    gateway: u32,
    has_default: bool,
}

impl NetIfInfo {
    fn flags(&self) -> c_int {
        if self.addr != 0 {
            0x8863
        } else {
            0x8822
        }
    }
}

// <linux/netlink.h>, <linux/rtnetlink.h>.
const NETLINK_ROUTE: c_int = 0;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const NLM_F_REQUEST: u16 = 1;
const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_GATEWAY: u16 = 5;
const RTN_UNICAST: u8 = 1;
const NLMSG_HDRLEN: usize = 16;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct nlmsghdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct rtmsg {
    rtm_family: u8,
    rtm_dst_len: u8,
    rtm_src_len: u8,
    rtm_tos: u8,
    rtm_table: u8,
    rtm_protocol: u8,
    rtm_scope: u8,
    rtm_type: u8,
    rtm_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct rtattr {
    rta_len: u16,
    rta_type: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RtAddr {
    attr: rtattr,
    addr: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Request {
    hdr: nlmsghdr,
    rt: rtmsg,
    dst: RtAddr,
    from: RtAddr,
}

const _: () = {
    assert!(size_of::<nlmsghdr>() == NLMSG_HDRLEN);
    assert!(size_of::<rtmsg>() == 12);
    assert!(size_of::<rtattr>() == 4);
    assert!(size_of::<RtAddr>() == 8);
    assert!(size_of::<Request>() == 44);
};

const fn nlmsg_length(len: usize) -> usize {
    len + NLMSG_HDRLEN
}

const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

#[repr(C, align(4))]
struct NlBuf([u8; 4096]);

// Without a panel (shell and local targets), ask Linux for this route. A direct
// route, e.g. a cellular link, need not have a gateway. Never guess one from the IP.
fn gateway_to(dest: u32, src: u32, routed: &mut bool) -> u32 {
    // SAFETY: plain socket calls on local buffers of the stated sizes.
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_ROUTE);
        if fd < 0 {
            return 0;
        }
        let mut req = Request::default();
        req.hdr.nlmsg_len = size_of::<Request>() as u32;
        req.hdr.nlmsg_type = RTM_GETROUTE;
        req.hdr.nlmsg_flags = NLM_F_REQUEST;
        req.rt.rtm_family = libc::AF_INET as u8;
        req.rt.rtm_src_len = 32;
        req.rt.rtm_dst_len = 32;
        req.dst = RtAddr { attr: rtattr { rta_len: size_of::<RtAddr>() as u16, rta_type: RTA_DST }, addr: dest };
        req.from = RtAddr { attr: rtattr { rta_len: size_of::<RtAddr>() as u16, rta_type: RTA_SRC }, addr: src };
        let mut kernel: libc::sockaddr_nl = zeroed();
        kernel.nl_family = libc::AF_NETLINK as u16;
        let timeout = libc::timeval { tv_sec: 0, tv_usec: 50000 };
        let mut buf = NlBuf([0; 4096]);
        let mut n: isize = -1;
        if libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            addr_of!(timeout).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        ) == 0
            && libc::sendto(
                fd,
                addr_of!(req).cast(),
                size_of::<Request>(),
                0,
                addr_of!(kernel).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) == size_of::<Request>() as isize
        {
            n = libc::recv(fd, buf.0.as_mut_ptr().cast(), buf.0.len(), 0);
        }
        libc::close(fd);
        let h = &*(buf.0.as_ptr() as *const nlmsghdr);
        let min = nlmsg_length(size_of::<rtmsg>());
        if n < min as isize || h.nlmsg_type != RTM_NEWROUTE || h.nlmsg_len as isize > n || (h.nlmsg_len as usize) < min
        {
            return 0;
        }
        let rt = &*(buf.0.as_ptr().add(NLMSG_HDRLEN) as *const rtmsg);
        if rt.rtm_type != RTN_UNICAST {
            return 0;
        }
        *routed = true;
        // RTM_PAYLOAD(h), RTM_RTA(NLMSG_DATA(h)), RTA_OK / RTA_NEXT.
        let mut len = h.nlmsg_len as isize - align4(NLMSG_HDRLEN + size_of::<rtmsg>()) as isize;
        let mut off = NLMSG_HDRLEN + align4(size_of::<rtmsg>());
        while len >= size_of::<rtattr>() as isize && off + size_of::<rtattr>() <= buf.0.len() {
            let a = &*(buf.0.as_ptr().add(off) as *const rtattr);
            if (a.rta_len as usize) < size_of::<rtattr>() || a.rta_len as isize > len {
                break;
            }
            if a.rta_type == RTA_GATEWAY && a.rta_len as usize - size_of::<rtattr>() == 4 {
                let mut gw = [0u8; 4];
                gw.copy_from_slice(&buf.0[off + 4..off + 8]);
                return u32::from_ne_bytes(gw);
            }
            let step = align4(a.rta_len as usize);
            len -= step as isize;
            off += step;
        }
        0
    }
}

// The same effective route as Network.framework's NECP path, including CLAT
// and VPNs. The UDP connect sends no packet.
fn ipv4_source(destination: u32) -> u32 {
    // SAFETY: plain socket calls on local buffers of the stated sizes.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return 0;
        }
        let mut dest: libc::sockaddr_in = zeroed();
        let mut src: libc::sockaddr_in = zeroed();
        dest.sin_family = libc::AF_INET as libc::sa_family_t;
        dest.sin_port = 80u16.to_be();
        dest.sin_addr.s_addr = destination;
        let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let ok = libc::connect(fd, addr_of!(dest).cast(), size_of::<libc::sockaddr_in>() as libc::socklen_t) == 0
            && libc::getsockname(fd, addr_of_mut!(src).cast(), &mut len) == 0;
        libc::close(fd);
        if ok {
            src.sin_addr.s_addr
        } else {
            0
        }
    }
}

fn net_if_info() -> NetIfInfo {
    let mut info = NetIfInfo::default();
    let dest = htonl(0xc0000201);
    info.addr = ipv4_source(dest);
    if info.addr == 0 {
        return info;
    }
    // SAFETY: plain socket and stdio calls on local buffers of the stated sizes.
    unsafe {
        // The Android app receives LinkProperties for its default network. Match the
        // source, even during handover, before taking its prefix or next hop.
        let mut file = [0u8; path::kMax + 32];
        libc::snprintf(file.as_mut_ptr().cast(), file.len(), c"%s/../network-v4".as_ptr(), path::root().as_ptr());
        let f = libc::fopen(file.as_ptr().cast(), c"rb".as_ptr());
        if !f.is_null() {
            let mut entry = [0u32; 4]; // address, mask, gateway and default route presence in network order
            while libc::fread(entry.as_mut_ptr().cast(), size_of::<[u32; 4]>(), 1, f) == 1 {
                if entry[0] != info.addr {
                    continue;
                }
                info.mask = entry[1];
                info.gateway = entry[2];
                info.has_default = entry[3] != 0;
                libc::fclose(f);
                return info;
            }
            libc::fclose(f);
        }
        // A stacked CLAT link can supply IPv4 while LinkProperties lists only
        // the parent IPv6 link. Match the actual source on Linux in that case
        // and during handover. Never borrow a different interface's prefix.
        let mut found = false;
        let mut list: *mut libc::ifaddrs = core::ptr::null_mut();
        if libc::getifaddrs(&mut list) == 0 {
            let mut i = list;
            while !i.is_null() {
                let ia = &*i;
                i = ia.ifa_next;
                if ia.ifa_addr.is_null()
                    || (*ia.ifa_addr).sa_family as c_int != libc::AF_INET
                    || ia.ifa_netmask.is_null()
                    || (*(ia.ifa_addr as *const libc::sockaddr_in)).sin_addr.s_addr != info.addr
                {
                    continue;
                }
                found = true;
                info.mask = (*(ia.ifa_netmask as *const libc::sockaddr_in)).sin_addr.s_addr;
                break;
            }
            libc::freeifaddrs(list);
        }
        if !found {
            return NetIfInfo::default();
        }
        info.gateway = gateway_to(dest, info.addr, &mut info.has_default);
    }
    info
}

fn read_blob(data: *const c_void, len: u64, oldp: u64, oldlenp: u64) -> Sys {
    if oldlenp == 0 {
        return if oldp != 0 { Sys::fail(d::EFAULT_) } else { Sys::ok(0) };
    }
    let mut cap: u64 = 0;
    if oldp != 0 && !copy_in(addr_of_mut!(cap).cast(), oldlenp, size_of::<u64>()) {
        return Sys::fail(d::EFAULT_);
    }
    if !copy_out(oldlenp, addr_of!(len).cast(), size_of::<u64>()) {
        return Sys::fail(d::EFAULT_);
    }
    if oldp != 0 && cap < len {
        return Sys::fail(d::ENOMEM_);
    }
    if oldp != 0 && len != 0 && !copy_out(oldp, data, len as usize) {
        return Sys::fail(d::EFAULT_);
    }
    Sys::ok(0)
}

fn put_sin(dst: &mut [u8], ip: u32) {
    dst[..16].fill(0);
    dst[0] = 16;
    dst[1] = 2; // Darwin AF_INET
    dst[4..8].copy_from_slice(&ip.to_ne_bytes());
}

// NET_RT_IFLIST (op == 3) and NET_RT_IFLIST2 (op == 6): Darwin arm64 interface
// enumeration for getifaddrs(), if_nameindex(), mDNSResponder, and configd.
fn net_rt_iflist(af: c_int, op: c_int, idx_filter: c_int, oldp: u64, oldlenp: u64) -> Sys {
    if oldlenp == 0 {
        return if oldp != 0 { Sys::fail(d::EFAULT_) } else { Sys::ok(0) };
    }
    let info = net_if_info();
    const kEn0Mac: [u8; 6] = [0x02, 0xd2, 0x7a, 0x00, 0x00, 0x01];

    let mut out: Vec<u8> = Vec::with_capacity(512);
    #[allow(clippy::too_many_arguments)]
    let mut append_if = |index: u16,
                         ifname: &[u8],
                         iftype: u8,
                         flags: i32,
                         mtu: u32,
                         mac: &[u8],
                         has_ipv4: bool,
                         ip_be: u32,
                         mask_be: u32,
                         has_brd: bool| {
        if idx_filter != 0 && idx_filter != index as c_int {
            return;
        }
        // Darwin arm64 ABI: if_msghdr (112B) or if_msghdr2 (160B) followed by 24B sockaddr_dl.
        let v2 = op == 6;
        let hdr_len = if v2 { 160 } else { 112 };
        let sdl_len = 24;
        let msg_len = hdr_len + sdl_len;
        let base = out.len();
        out.resize(base + msg_len, 0);
        let m = &mut out[base..];
        m[0..2].copy_from_slice(&(msg_len as u16).to_ne_bytes());
        m[2] = 5; // RTM_VERSION
        m[3] = if v2 { 0x12 } else { 0x0e }; // RTM_IFINFO2 / RTM_IFINFO
        let addrs: i32 = 0x10; // RTA_IFP
        m[4..8].copy_from_slice(&addrs.to_ne_bytes());
        m[8..12].copy_from_slice(&flags.to_ne_bytes());
        m[12..14].copy_from_slice(&index.to_ne_bytes());
        // if_data sits at offset 16 (RTM_IFINFO) or offset 32 (RTM_IFINFO2).
        let mac_len = mac.len() as u8;
        {
            let id = &mut m[if v2 { 32 } else { 16 }..];
            id[0] = iftype; // ifi_type
            id[3] = mac_len; // ifi_addrlen
            id[4] = if mac_len != 0 { 14 } else { 0 }; // ifi_hdrlen
            id[8..12].copy_from_slice(&mtu.to_ne_bytes()); // ifi_mtu
        }
        // sockaddr_dl (AF_LINK = 18), padded to 24 bytes (divisible by both 4 and 8).
        let sdl = &mut m[hdr_len..];
        let nlen = ifname.len();
        sdl[0] = sdl_len as u8;
        sdl[1] = 18; // AF_LINK
        sdl[2..4].copy_from_slice(&index.to_ne_bytes());
        sdl[4] = iftype;
        sdl[5] = nlen as u8;
        sdl[6] = mac_len;
        sdl[7] = 0;
        sdl[8..8 + nlen].copy_from_slice(ifname);
        if !mac.is_empty() {
            sdl[8 + nlen..8 + nlen + mac.len()].copy_from_slice(mac);
        }

        if has_ipv4 && (af == 0 || af == 2) {
            // AF_UNSPEC or AF_INET
            // RTM_NEWADDR: ifa_msghdr then its sockaddrs in RTA bit order.
            // configd reads the destination on loopback as well as the broadcast
            // address on Ethernet. Both occupy the RTA_BRD slot in RTM_NEWADDR.
            const amsg_len: usize = 20 + 3 * 16;
            let abase = out.len();
            out.resize(abase + amsg_len, 0);
            let a = &mut out[abase..];
            a[0..2].copy_from_slice(&(amsg_len as u16).to_ne_bytes());
            a[2] = 5; // RTM_VERSION
            a[3] = 0x0c; // RTM_NEWADDR
            let aaddrs: i32 = 0x04 | 0x20 | 0x80; // RTA_NETMASK | RTA_IFA | RTA_BRD
            a[4..8].copy_from_slice(&aaddrs.to_ne_bytes());
            let aflags: i32 = 0;
            a[8..12].copy_from_slice(&aflags.to_ne_bytes());
            a[12..14].copy_from_slice(&index.to_ne_bytes());
            put_sin(&mut a[20..], mask_be);
            put_sin(&mut a[36..], ip_be);
            put_sin(&mut a[52..], if has_brd { ip_be | !mask_be } else { ip_be });
        }
    };

    append_if(
        1,
        b"lo0",
        0x18, /* IFT_LOOP */
        0x8049,
        16384,
        &[],
        true,
        htonl(0x7f000001),
        htonl(0xff000000),
        false,
    );
    append_if(
        4,
        b"en0",
        0x06, /* IFT_ETHER */
        info.flags(),
        1500,
        &kEn0Mac,
        info.addr != 0,
        info.addr,
        info.mask,
        info.mask != u32::MAX,
    );

    read_blob(out.as_ptr().cast(), out.len() as u64, oldp, oldlenp)
}

// NET_RT_DUMP (op == 1), NET_RT_DUMP2 (op == 7), and NET_RT_FLAGS[_PRIV] (op == 2, 10):
// Darwin arm64 routing table dump (XNU bsd/net/route.h rt_msghdr / rt_msghdr2, 92 bytes).
// Emits a default IPv4 route via en0 (index 4) when online so SCNetworkReachability and
// configd see a default path.
fn net_rt_dump(af: c_int, op: c_int, flags_arg: c_int, oldp: u64, oldlenp: u64) -> Sys {
    if oldlenp == 0 {
        return if oldp != 0 { Sys::fail(d::EFAULT_) } else { Sys::ok(0) };
    }
    let info = net_if_info();
    let mut out: Vec<u8> = Vec::new();
    let flags: i32 = 0x1 | 0x40 | 0x800 | if info.gateway != 0 { 0x2 } else { 0 }; // UP, DONE, STATIC, [GATEWAY]
    let want_flags = (op != 2 && op != 10) || (flags & flags_arg) != 0;
    if want_flags && info.addr != 0 && info.has_default && (af == 0 || af == 2) {
        let v2 = op == 7;
        const kHdrLen: usize = 92;
        let gwlen: usize = if info.gateway != 0 { 16 } else { 20 }; // sockaddr_in or sockaddr_dl
        out.resize(kHdrLen + 16 + gwlen + 16, 0);
        let msglen16 = out.len() as u16;
        let m = &mut out[..];
        m[0..2].copy_from_slice(&msglen16.to_ne_bytes());
        m[2] = 5; // RTM_VERSION
        m[3] = if v2 { 0x14 } else { 0x04 }; // RTM_GET2 / RTM_GET
        let idx: u16 = 4; // en0
        m[4..6].copy_from_slice(&idx.to_ne_bytes());
        m[8..12].copy_from_slice(&flags.to_ne_bytes());
        let addrs: i32 = 0x1 | 0x2 | 0x4; // RTA_DST | RTA_GATEWAY | RTA_NETMASK
        m[12..16].copy_from_slice(&addrs.to_ne_bytes());
        if v2 {
            let refcnt: i32 = 1;
            m[16..20].copy_from_slice(&refcnt.to_ne_bytes());
        }
        put_sin(&mut m[kHdrLen..], 0); // DST: 0.0.0.0
        let gw = &mut m[kHdrLen + 16..];
        if info.gateway != 0 {
            put_sin(gw, info.gateway);
        } else {
            // A direct route names the link in RTA_GATEWAY without RTF_GATEWAY.
            gw[0] = gwlen as u8;
            gw[1] = 18; // AF_LINK
            gw[2..4].copy_from_slice(&idx.to_ne_bytes());
            gw[4] = 6; // IFT_ETHER
        }
        put_sin(&mut gw[gwlen..], 0); // NETMASK: 0.0.0.0
    }
    read_blob(out.as_ptr().cast(), out.len() as u64, oldp, oldlenp)
}

// CTL_NET (4) / PF_LINK (18) / NETLINK_GENERIC (0): Darwin arm64 IFMIB
// (XNU bsd/net/if_mib.h struct ifmibdata with #pragma pack(4) struct if_data64, 180 bytes).
fn net_if_mib(name: &[c_int], oldp: u64, oldlenp: u64) -> Sys {
    let n = name.len();
    if oldlenp == 0 {
        return if oldp != 0 { Sys::fail(d::EFAULT_) } else { Sys::ok(0) };
    }
    if n < 5 || name[2] != 0 {
        return Sys::fail(d::ENOENT_);
    }
    // net.link.generic.system.ifcount (IFMIB_SYSTEM=1, IFMIB_IFCOUNT=1): highest if_index.
    if n == 5 && name[3] == 1 && name[4] == 1 {
        let ifcount: i32 = 4;
        return read_blob(addr_of!(ifcount).cast(), size_of::<i32>() as u64, oldp, oldlenp);
    }
    let info = net_if_info();
    let append_mib = |dst: &mut Vec<u8>, idx: c_int| {
        // ifmibdata: 52B header + 128B pack(4) if_data64 = 180B.
        const kSize: usize = 180;
        let base = dst.len();
        dst.resize(base + kSize, 0);
        let p = &mut dst[base..];
        let ifn: &[u8] = if idx == 1 { b"lo0" } else { b"en0" };
        p[..ifn.len()].copy_from_slice(ifn);
        let flags: u32 = if idx == 1 { 0x8049 } else { info.flags() as u32 };
        p[20..24].copy_from_slice(&flags.to_ne_bytes());
        let d = &mut p[52..];
        d[0] = if idx == 1 { 0x18 } else { 0x06 }; // ifi_type (IFT_LOOP / IFT_ETHER)
        d[3] = if idx == 1 { 0 } else { 6 }; // ifi_addrlen
        d[4] = if idx == 1 { 0 } else { 14 }; // ifi_hdrlen
        let mtu: u32 = if idx == 1 { 16384 } else { 1500 };
        d[8..12].copy_from_slice(&mtu.to_ne_bytes());
    };
    if n == 6 && name[3] == 2 && name[5] == 1 {
        // IFMIB_IFDATA, idx, IFDATA_GENERAL
        if name[4] != 1 && name[4] != 4 {
            return Sys::fail(d::ENOENT_);
        }
        let mut out = Vec::new();
        append_mib(&mut out, name[4]);
        return read_blob(out.as_ptr().cast(), out.len() as u64, oldp, oldlenp);
    }
    if n == 6 && name[3] == 3 && name[4] == 0 && name[5] == 1 {
        // IFMIB_IFALLDATA, 0, IFDATA_GENERAL
        let mut out = Vec::new();
        append_mib(&mut out, 1);
        append_mib(&mut out, 4);
        return read_blob(out.as_ptr().cast(), out.len() as u64, oldp, oldlenp);
    }
    Sys::fail(d::ENOENT_)
}

pub fn net_ipv4_route() -> bool {
    ipv4_source(htonl(0xc0000201)) != 0
}

/// Declared in bsd_sysctl.cpp. name.len() is the C++ n.
pub fn net_mib(name: &[c_int], oldp: u64, oldlenp: u64) -> Sys {
    let n = name.len();
    if n == 6 && name[1] == 17 && name[2] == 0 {
        // PF_ROUTE
        let (af, op, arg) = (name[3], name[4], name[5]);
        if op == 3 || op == 6 {
            return net_rt_iflist(af, op, arg, oldp, oldlenp);
        }
        if op == 1 || op == 2 || op == 7 || op == 10 {
            return net_rt_dump(af, op, arg, oldp, oldlenp);
        }
    }
    if n >= 5 && name[1] == 18 {
        return net_if_mib(name, oldp, oldlenp);
    }
    Sys::fail(d::ENOENT_)
}

/// Declared in bsd.cpp.
// configd listens for its own route acknowledgements. As the actual route belongs
// to Android, requests don't change it. Return an error if no reply could be queued.
pub fn net_route_write(fd: c_int, buf: u64, len: usize) -> Sys {
    if len < 92 || len > u16::MAX as usize {
        return Sys::fail(d::EINVAL_);
    }
    let mut packet = vec![0u8; len];
    if !copy_in(packet.as_mut_ptr().cast(), buf, len) {
        return Sys::fail(d::EFAULT_);
    }
    let size = u16::from_ne_bytes([packet[0], packet[1]]);
    if size as usize != len || packet[2] != 5 {
        return Sys::fail(d::EINVAL_);
    }
    packet[8] |= 0x40; // RTF_DONE
    let pid: i32 = proc::self_pid();
    packet[16..20].copy_from_slice(&pid.to_ne_bytes());
    packet[24..28].fill(0);
    // SAFETY: send from a buffer of len bytes.
    let n = unsafe { libc::send(fd, packet.as_ptr().cast(), len, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
    if n < 0 {
        Sys::fail(d::err(errno()))
    } else {
        Sys::ok(n as u64)
    }
}

/// SIOCGIFCONF on Darwin arm64 uses 4-byte packing, including the user pointer.
pub fn interface_list(arg: u64) -> Sys {
    #[repr(C, packed)]
    #[derive(Clone, Copy, Default)]
    struct IfConf {
        size: i32,
        buf: u64,
    }
    const _: () = {
        assert!(size_of::<IfConf>() == 12);
        assert!(core::mem::offset_of!(IfConf, buf) == 4);
    };
    let mut conf = IfConf::default();
    if !copy_in(addr_of_mut!(conf).cast(), arg, size_of::<IfConf>()) {
        return Sys::fail(d::EFAULT_);
    }
    let (size, cbuf) = (conf.size, conf.buf);
    if size < 0 {
        return Sys::fail(d::EINVAL_);
    }
    let en = net_if_info();
    let mut entries = [[0u8; 32]; 2];
    entries[0][..3].copy_from_slice(b"lo0");
    put_sin(&mut entries[0][16..], htonl(0x7f000001));
    entries[1][..3].copy_from_slice(b"en0");
    put_sin(&mut entries[1][16..], en.addr);
    let mut len: i32 = if en.addr != 0 { 64 } else { 32 };
    if cbuf != 0 {
        len = len.min(size / 32 * 32);
        if len != 0 && !copy_out(cbuf, entries.as_ptr().cast(), len as usize) {
            return Sys::fail(d::EFAULT_);
        }
    }
    if copy_out(arg, addr_of!(len).cast(), size_of::<i32>()) {
        Sys::ok(0)
    } else {
        Sys::fail(d::EFAULT_)
    }
}

/// SIOCGCONNINFO64 (XNU bsd/sys/socket_private.h, so_cinforeq64). Only
/// describe established Internet peers. Linux exposes a pending error through
/// SO_ERROR just once. Leave it to the guest, even on a failed async connect.
pub fn connection_info(fd: c_int, arg: u64) -> Sys {
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Request {
        cid: u32,
        flags: u32,
        index: u32,
        error: i32,
        src: u64,
        src_len: u32,
        pad: u32,
        dst: u64,
        dst_len: u32,
        aux_type: u32,
        aux: u64,
        aux_len: u32,
        pad2: u32,
    }
    const _: () = {
        assert!(size_of::<Request>() == 64);
        assert!(core::mem::offset_of!(Request, src) == 16);
        assert!(core::mem::offset_of!(Request, dst) == 32);
        assert!(core::mem::offset_of!(Request, aux) == 48);
    };
    let mut req = Request::default();
    if !copy_in(addr_of_mut!(req).cast(), arg, size_of::<Request>()) {
        return Sys::fail(d::EFAULT_);
    }
    // SAFETY: plain socket calls into zeroed local buffers of the stated sizes.
    unsafe {
        let mut src: libc::sockaddr_storage = zeroed();
        let mut dst: libc::sockaddr_storage = zeroed();
        let mut slen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let mut dlen = slen;
        if libc::getsockname(fd, addr_of_mut!(src).cast(), &mut slen) != 0 {
            return Sys::fail(d::err(errno()));
        }
        if src.ss_family as c_int != libc::AF_INET && src.ss_family as c_int != libc::AF_INET6 {
            return Sys::fail(d::ENOTSUP_);
        }
        if libc::getpeername(fd, addr_of_mut!(dst).cast(), &mut dlen) != 0 {
            return Sys::fail(d::err(errno()));
        }
        let mut pending = libc::pollfd { fd, events: 0, revents: 0 };
        if libc::poll(&mut pending, 1, 0) < 0 {
            return Sys::fail(d::err(errno()));
        }
        if pending.revents & libc::POLLERR != 0 {
            return Sys::fail(d::ENOTSUP_);
        }
        req.flags = 0x2 | 0x80; // CIF_CONNECTED | CIF_PREFERRED
        req.index = if net_loopback(&dst) { 1 } else { 4 };
        req.error = 0;
        req.aux_type = 0;
        req.aux_len = 0;
        let address = |sa: &mut libc::sockaddr_storage, size: libc::socklen_t, ptr: u64, len: &mut u32| -> bool {
            let family: u8 = if sa.ss_family as c_int == libc::AF_INET { 2 } else { 30 };
            let bytes = (sa as *mut libc::sockaddr_storage).cast::<u8>();
            *bytes = size as u8;
            *bytes.add(1) = family;
            if ptr != 0 && *len != 0 && !copy_out(ptr, bytes.cast(), size.min(*len) as usize) {
                return false;
            }
            *len = size;
            true
        };
        let (mut src_len, mut dst_len) = (req.src_len, req.dst_len);
        let ok = address(&mut src, slen, req.src, &mut src_len) && address(&mut dst, dlen, req.dst, &mut dst_len);
        req.src_len = src_len;
        req.dst_len = dst_len;
        if !ok || !copy_out(arg, addr_of!(req).cast(), size_of::<Request>()) {
            return Sys::fail(d::EFAULT_);
        }
    }
    Sys::ok(0)
}

/// The C++ lambda `answer`: copies v out after the 16-byte interface name.
fn answer<T>(out: &mut Sys, arg: u64, v: &T) -> bool {
    *out = if copy_out(arg + 16, (v as *const T).cast(), size_of::<T>()) { Sys::ok(0) } else { Sys::fail(d::EFAULT_) };
    true
}

/// Declared in bsd.cpp.
pub fn net_ioctl(fd: c_int, cmd: u32, arg: u64, out: &mut Sys) -> bool {
    if cmd == 0xc0407398 {
        *out = connection_info(fd, arg);
        return true;
    }
    if (cmd & 0xff00) != ((b'i' as u32) << 8) {
        return false;
    }
    let mut ty: c_int = 0;
    let mut size = size_of::<c_int>() as libc::socklen_t;
    // SAFETY: getsockopt into a local int.
    if unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_TYPE, addr_of_mut!(ty).cast(), &mut size) } != 0 {
        *out = Sys::fail(d::err(errno()));
        return true;
    }
    if cmd == 0xc00c6924 {
        *out = interface_list(arg);
        return true;
    }
    // A single ifreq (or the same name prefix in the larger requests).
    let mut name = [0u8; 17];
    if !copy_in(name.as_mut_ptr().cast(), arg, 16) {
        *out = Sys::fail(d::EFAULT_);
        return true;
    }
    let name = crate::global::cbuf(&name).to_bytes();
    let lo = name == b"lo0";
    if !lo && name != b"en0" {
        *out = Sys::fail(d::ENXIO_);
        return true;
    }
    let mtu: i32 = if lo { 16384 } else { 1500 };
    match cmd {
        0xc0206911 => {
            // SIOCGIFFLAGS
            let v = (if lo { 0x8049 } else { net_if_info().flags() }) as i16;
            answer(out, arg, &v)
        }
        0xc0206922 => {
            // SIOCGIFDSTADDR: Ethernet is not point-to-point
            if !lo {
                *out = Sys::fail(d::EADDRNOTAVAIL_);
                return true;
            }
            let mut sa = [0u8; 16];
            put_sin(&mut sa, htonl(0x7f000001));
            answer(out, arg, &sa)
        }
        0xc030694c => {
            // SIOCGIFINFO_IN6, in6_ondireq (bsd/netinet6/nd6.h)
            #[repr(C)]
            struct NdInfo {
                link_mtu: u32,
                max_mtu: u32,
                base_reachable: u32,
                reachable: u32,
                retrans: u32,
                flags: u32,
                recalc: i32,
                hop_limit: u8,
                received_ra: u8,
                collisions: u8,
                pad: u8,
            }
            const _: () = assert!(size_of::<NdInfo>() == 32);
            let link = mtu as u32;
            let v = NdInfo {
                link_mtu: link,
                max_mtu: link,
                base_reachable: 30000,
                reachable: 30000,
                retrans: 1000,
                flags: 1,
                recalc: 0,
                hop_limit: 64,
                received_ra: 0,
                collisions: 0,
                pad: 0,
            };
            answer(out, arg, &v)
        }
        // The host already owns protocol attachment and autoconfiguration.
        // Acknowledge configd's setup requests only for these two interfaces.
        0xc0206950 /* SIOCPROTOATTACH */
        | 0xc0206926 /* SIOCAUTOADDR */
        | 0xc0206928 /* SIOCARPIPLL */
        | 0xc080696e /* SIOCPROTOATTACH_IN6_64 */
        | 0xc0806982 /* SIOCLL_START_64 */ => {
            let mut request = [0u8; 128];
            *out = if copy_in(request.as_mut_ptr().cast(), arg, ((cmd >> 16) & 0x1fff) as usize) {
                Sys::ok(0)
            } else {
                Sys::fail(d::EFAULT_)
            };
            true
        }
        0xc0206921 /* SIOCGIFADDR */ | 0xc0206923 /* SIOCGIFBRDADDR */ | 0xc0206925 /* SIOCGIFNETMASK */ => {
            let info = if lo {
                NetIfInfo { addr: htonl(0x7f000001), mask: htonl(0xff000000), gateway: 0, has_default: false }
            } else {
                net_if_info()
            };
            if info.addr == 0 || (lo && cmd == 0xc0206923) {
                *out = Sys::fail(d::EADDRNOTAVAIL_);
                return true;
            }
            let mut sa = [0u8; 16];
            put_sin(
                &mut sa,
                if cmd == 0xc0206925 {
                    info.mask
                } else if cmd == 0xc0206923 {
                    info.addr | !info.mask
                } else {
                    info.addr
                },
            );
            answer(out, arg, &sa)
        }
        0xc0206933 => answer(out, arg, &mtu), // SIOCGIFMTU
        0xc0206944 => {
            // SIOCGIFDEVMTU
            let devmtu: [i32; 3] = [mtu, 68, mtu];
            answer(out, arg, &devmtu)
        }
        0xc020695b /* SIOCGIFCAP */ | 0xc020698e /* SIOCGIFEFLAGS */ => answer(out, arg, &0u64),
        0xc020698a => {
            // SIOCGIFLINKQUALITYMETRIC
            let v: c_int = if lo || net_if_info().addr != 0 { 100 } else { -2 };
            answer(out, arg, &v)
        }
        0xc02069d9 => answer(out, arg, &1u64), // SIOCGIFGENERATIONID
        0xc02069a0 => answer(out, arg, &0u32), // SIOCGIFEXPENSIVE
        0xc020699f => {
            // SIOCGIFTYPE: IFT, family, subfamily (ANY)
            let kind: [u32; 3] = [if lo { 24 } else { 6 }, if lo { 1 } else { 2 }, 0];
            answer(out, arg, &kind)
        }
        // The functional classification is the one Network.framework already gets
        // from NECP COPY_INTERFACE. It is independent of the Ethernet medium.
        0xc02069ad => {
            // SIOCGIFFUNCTIONALTYPE
            let v: u32 = if lo { 1 } else { 3 };
            answer(out, arg, &v)
        }
        0xc02c6938 /* SIOCGIFMEDIA */ | 0xc02c6948 /* SIOCGIFXMEDIA */ => {
            if lo {
                *out = Sys::fail(d::ENXIO_);
                return true;
            }
            let mut count: i32 = 0;
            let mut list: u64 = 0;
            if !copy_in(addr_of_mut!(count).cast(), arg + 32, 4) || !copy_in(addr_of_mut!(list).cast(), arg + 36, 8) {
                *out = Sys::fail(d::EFAULT_);
                return true;
            }
            let media: i32 = 0x20; // IFM_ETHER | IFM_AUTO
            if count > 0 && list != 0 && !copy_out(list, addr_of!(media).cast(), size_of::<i32>()) {
                *out = Sys::fail(d::EFAULT_);
                return true;
            }
            let up = net_if_info().addr != 0;
            let result: [i32; 5] = [media, 0, if up { 3 } else { 1 }, if up { media } else { 0 }, 1];
            answer(out, arg, &result)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_match_linux_and_darwin() {
        assert_eq!(size_of::<nlmsghdr>(), 16);
        assert_eq!(size_of::<rtmsg>(), 12);
        assert_eq!(size_of::<Request>(), 44);
        assert_eq!(nlmsg_length(size_of::<rtmsg>()), 28);
        let mut sa = [0xffu8; 16];
        put_sin(&mut sa, htonl(0x7f000001));
        assert_eq!(sa, [16, 2, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        let info = NetIfInfo::default();
        assert_eq!(info.flags(), 0x8822);
        assert_eq!(NetIfInfo { addr: 1, ..info }.flags(), 0x8863);
    }

    #[test]
    fn sysctl_paths_that_touch_no_guest_memory() {
        // No length pointer: a size query with no buffer succeeds, a buffer without one is EFAULT.
        assert_eq!(read_blob(core::ptr::null(), 4, 0, 0), Sys::ok(0));
        assert_eq!(read_blob(core::ptr::null(), 4, 0x1000, 0), Sys::fail(d::EFAULT_));
        assert_eq!(net_mib(&[4, 17, 0, 0, 3, 0], 0, 0), Sys::ok(0)); // NET_RT_IFLIST
        assert_eq!(net_mib(&[4, 17, 0, 0, 99, 0], 0, 0), Sys::fail(d::ENOENT_));
        assert_eq!(net_mib(&[4, 18, 1, 1, 1], 0, 8), Sys::fail(d::ENOENT_)); // not NETLINK_GENERIC
        assert_eq!(net_mib(&[4, 2, 0], 0, 0), Sys::fail(d::ENOENT_));
        assert_eq!(net_route_write(-1, 0, 91), Sys::fail(d::EINVAL_));
        assert_eq!(net_route_write(-1, 0, 65536), Sys::fail(d::EINVAL_));
        let mut out = Sys::default();
        assert!(!net_ioctl(-1, 0x4004667f, 0, &mut out)); // FIONREAD: not an interface ioctl
        assert!(net_ioctl(-1, 0xc0206933, 0, &mut out)); // SIOCGIFMTU on a bad descriptor
        assert_eq!(out, Sys::fail(d::err(libc::EBADF)));
    }
}
