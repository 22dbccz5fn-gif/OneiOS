// SPDX-License-Identifier: MIT
//! Session-owned Ethernet interface for the native AWDL engine.

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;

use xh_core::{fd, ioctl};

const NAME: &[u8; 5] = b"awdl0";
const MTU: usize = 1560;
const ETH_HEADER_LEN: usize = 14;
pub(super) const FRAME_MAX: usize = MTU + ETH_HEADER_LEN;

/// The Linux interface exists only while this TAP descriptor is open.
pub(super) struct AwdlTap(OwnedFd);

impl AwdlTap {
    pub(super) fn open(mac: [u8; 6]) -> io::Result<Self> {
        if mac[0] & 1 != 0 || mac == [0; 6] {
            return Err(io::Error::new(ErrorKind::InvalidInput, "AWDL TAP needs a unicast MAC address"));
        }
        let open = |path| OpenOptions::new().read(true).write(true).custom_flags(libc::O_NONBLOCK).open(path);
        let tun = match open("/dev/net/tun") {
            Err(e) if e.kind() == ErrorKind::NotFound => open("/dev/tun")?,
            first => first?,
        };
        // SAFETY: ifreq contains only integer fields and a union of C representations. Zero initializes all bytes.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (out, &byte) in req.ifr_name.iter_mut().zip(NAME) {
            *out = byte as libc::c_char;
        }
        req.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
        // SAFETY: TUNSETIFF reads and writes an ifreq despite its encoded argument size of sizeof(int).
        // EXCL rejects a named device that already exists. Persistence is never enabled.
        unsafe { ioctl::ioctl(tun.as_raw_fd(), ioctl::iow(b'T', 202, 4), &mut req) }?;

        // SAFETY: socket returns a new descriptor, checked before taking ownership.
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if sock < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: sock is a fresh socket with no other owners.
        let sock = unsafe { OwnedFd::from_raw_fd(sock) };
        let mut addr = libc::sockaddr { sa_family: libc::ARPHRD_ETHER as libc::sa_family_t, sa_data: [0; 14] };
        for (out, byte) in addr.sa_data.iter_mut().zip(mac) {
            *out = byte as libc::c_char;
        }
        req.ifr_ifru.ifru_hwaddr = addr;
        // SAFETY: the ioctl requests operate on an ifreq for our still-down TAP device.
        unsafe { ioctl::ioctl(sock.as_raw_fd(), libc::SIOCSIFHWADDR as u32, &mut req) }?;
        req.ifr_ifru.ifru_mtu = MTU as libc::c_int;
        // SAFETY: same ifreq, with its MTU member populated.
        unsafe { ioctl::ioctl(sock.as_raw_fd(), libc::SIOCSIFMTU as u32, &mut req) }?;

        // Give awdl0 its own EUI-64 link-local address and scope, without accepting nearby peers as IPv6 routers.
        // These controls belong to the new interface and disappear automatically when the descriptor closes.
        for key in ["accept_ra", "autoconf", "accept_redirects", "forwarding", "addr_gen_mode", "disable_ipv6"] {
            fs::write(format!("/proc/sys/net/ipv6/conf/awdl0/{key}"), b"0\n")?;
        }
        // SAFETY: the two flag operations use the same ifreq, and the get fills its flags member on success.
        unsafe {
            ioctl::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS as u32, &mut req)?;
            req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_MULTICAST) as libc::c_short;
            ioctl::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS as u32, &mut req)?;
        }
        Ok(Self(tun.into()))
    }

    /// The caller supplies room for at least [`FRAME_MAX`] bytes. Each read yields one Linux Ethernet frame.
    pub(super) fn read_frame(&self, buf: &mut [u8]) -> io::Result<usize> {
        debug_assert!(buf.len() >= FRAME_MAX);
        // SAFETY: buf names a writable allocation for the requested length.
        fd::retry(|| unsafe { libc::read(self.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) }).map(|n| n as usize)
    }

    /// Write one complete Ethernet frame. A partial write may never be retried as a second frame.
    pub(super) fn write_frame(&self, frame: &[u8]) -> io::Result<()> {
        if !(ETH_HEADER_LEN..=FRAME_MAX).contains(&frame.len()) {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid AWDL Ethernet frame size"));
        }
        // SAFETY: frame names a readable allocation for the requested length.
        let written = fd::retry(|| unsafe { libc::write(self.as_raw_fd(), frame.as_ptr().cast(), frame.len()) })?;
        if written as usize != frame.len() {
            return Err(io::Error::new(ErrorKind::WriteZero, "incomplete AWDL TAP frame"));
        }
        Ok(())
    }
}

impl AsRawFd for AwdlTap {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::AsFd;

    #[test]
    fn transports_whole_ethernet_frames_and_respects_nonblocking_reads() {
        let (local, peer) = fd::socket_pair(libc::SOCK_DGRAM | libc::SOCK_CLOEXEC).unwrap();
        fd::set_nonblocking(local.as_fd(), true).unwrap();
        fd::set_nonblocking(peer.as_fd(), true).unwrap();
        let tap = AwdlTap(local);
        let mut peer = File::from(peer);
        let mut buf = [0; FRAME_MAX];
        assert_eq!(tap.read_frame(&mut buf).unwrap_err().kind(), ErrorKind::WouldBlock);

        let first = [0xaa; 64];
        let second = [0x55; FRAME_MAX];
        peer.write_all(&first).unwrap();
        peer.write_all(&second).unwrap();
        let n = tap.read_frame(&mut buf).unwrap();
        assert_eq!(&buf[..n], &first);
        let n = tap.read_frame(&mut buf).unwrap();
        assert_eq!(&buf[..n], &second);

        tap.write_frame(&second).unwrap();
        let n = peer.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], &second);
        assert_eq!(tap.write_frame(&[0; 13]).unwrap_err().kind(), ErrorKind::InvalidInput);
        assert_eq!(tap.write_frame(&[0; FRAME_MAX + 1]).unwrap_err().kind(), ErrorKind::InvalidInput);
    }
}
