// SPDX-License-Identifier: MIT
//! Zero-copy DMA-BUF scanout receiver (`runtime/ikernel-gpuhost/PROTOCOL.md`).
//!
//! `xnuhost --mode ikernel` listens on an `AF_UNIX` `SOCK_SEQPACKET` socket (`@oneios-scanout` by default) before
//! `ikernel-gpuhost` starts. Each packet is 64 bytes little-endian with at most one file descriptor via `SCM_RIGHTS`:
//!
//! - `HELLO` ("OSHL") -> reply `READY` ("OSRD") with `SHOWING` and panel `refresh_mhz`.
//! - `BUFFER` ("OSBF") + dma-buf fd -> imported once via `PRIME_FD_TO_HANDLE` + `ADDFB2` (with modifier when
//!   non-linear) and cached by 64-bit buffer id; modifier logged once per imported buffer.
//! - `FRAME` ("OSFR") + optional acquire sync_file fd -> atomic KMS flip with `IN_FENCE_FD` and out-fence; previous
//!   on-screen frame released immediately via `RELEASED` ("OSRL") carrying the replacing commit's out-fence. If KMS
//!   returns `EBUSY`, a newer `FRAME` supersedes the pending one (mailbox) and releases the skipped frame with its own
//!   acquire fence.
//! - `FORGET` ("OSFG") -> removes buffer from cache and destroys its DRM framebuffer once off the screen, closing its
//!   dma-buf fd.
//!
//! No pixel is ever read, written, or copied on the CPU.

use std::collections::{HashMap, HashSet};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;

use xh_core::{loge, logi};

use super::kgsl_boost::KgslBoost;
use crate::display::{self, ImportedFb};

/// Fixed packet size of the scanout protocol (bytes).
pub const PACKET_LEN: usize = 64;
/// Protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

pub const MAGIC_HELLO: u32 = 0x4c48_534f; // "OSHL"
pub const MAGIC_BUFFER: u32 = 0x4642_534f; // "OSBF"
pub const MAGIC_FRAME: u32 = 0x5246_534f; // "OSFR"
pub const MAGIC_FORGET: u32 = 0x4746_534f; // "OSFG"
pub const MAGIC_READY: u32 = 0x4452_534f; // "OSRD"
pub const MAGIC_RELEASED: u32 = 0x4c52_534f; // "OSRL"

/// `FRAME` flag bit 0: one acquire sync_file fd is attached.
pub const FLAG_ACQUIRE_FENCE: u32 = 1 << 0;
/// `READY` flag bit 0: xnuhost owns the panel and flips frames.
pub const FLAG_SHOWING: u32 = 1 << 0;
/// `RELEASED` flag bit 0: one release sync_file fd is attached.
pub const FLAG_RELEASE_FENCE: u32 = 1 << 0;

/// One 64-byte wire packet (all fields little-endian).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Packet {
    pub magic: u32,
    pub version: u32,
    pub buffer: u64,
    pub seq: u32,
    pub flags: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub offset: u32,
    pub fourcc: u32,
    pub refresh_mhz: u32,
    pub modifier: u64,
    pub time_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtoError {
    BadLen(usize),
    BadVersion(u32),
    UnknownMagic(u32),
    BadFdCount { expected: usize, got: usize },
    UnexpectedOrder,
    BadSeq,
    Truncated,
}

impl std::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtoError::BadLen(n) => write!(f, "packet length {n} (expected {PACKET_LEN})"),
            ProtoError::BadVersion(v) => write!(f, "unsupported protocol version {v}"),
            ProtoError::UnknownMagic(m) => write!(f, "unknown magic {m:#010x}"),
            ProtoError::BadFdCount { expected, got } => write!(f, "expected {expected} fd(s), got {got}"),
            ProtoError::UnexpectedOrder => f.write_str("packet arrived out of order (expected HELLO first)"),
            ProtoError::BadSeq => f.write_str("FRAME with seq 0"),
            ProtoError::Truncated => f.write_str("truncated packet or control data"),
        }
    }
}

impl Packet {
    pub fn encode(&self) -> [u8; PACKET_LEN] {
        let mut b = [0u8; PACKET_LEN];
        b[0..4].copy_from_slice(&self.magic.to_le_bytes());
        b[4..8].copy_from_slice(&self.version.to_le_bytes());
        b[8..16].copy_from_slice(&self.buffer.to_le_bytes());
        b[16..20].copy_from_slice(&self.seq.to_le_bytes());
        b[20..24].copy_from_slice(&self.flags.to_le_bytes());
        b[24..28].copy_from_slice(&self.width.to_le_bytes());
        b[28..32].copy_from_slice(&self.height.to_le_bytes());
        b[32..36].copy_from_slice(&self.stride.to_le_bytes());
        b[36..40].copy_from_slice(&self.offset.to_le_bytes());
        b[40..44].copy_from_slice(&self.fourcc.to_le_bytes());
        b[44..48].copy_from_slice(&self.refresh_mhz.to_le_bytes());
        b[48..56].copy_from_slice(&self.modifier.to_le_bytes());
        b[56..64].copy_from_slice(&self.time_ns.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Packet, ProtoError> {
        if b.len() != PACKET_LEN {
            return Err(ProtoError::BadLen(b.len()));
        }
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let u64_at =
            |o: usize| u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]]);
        let version = u32_at(4);
        if version != PROTOCOL_VERSION {
            return Err(ProtoError::BadVersion(version));
        }
        Ok(Packet {
            magic: u32_at(0),
            version,
            buffer: u64_at(8),
            seq: u32_at(16),
            flags: u32_at(20),
            width: u32_at(24),
            height: u32_at(28),
            stride: u32_at(32),
            offset: u32_at(36),
            fourcc: u32_at(40),
            refresh_mhz: u32_at(44),
            modifier: u64_at(48),
            time_ns: u64_at(56),
        })
    }

    pub fn ready(showing: bool, refresh_mhz: u32) -> Packet {
        Packet {
            magic: MAGIC_READY,
            version: PROTOCOL_VERSION,
            flags: if showing { FLAG_SHOWING } else { 0 },
            refresh_mhz,
            ..Default::default()
        }
    }

    pub fn released(buffer: u64, seq: u32, time_ns: u64, has_fence: bool) -> Packet {
        Packet {
            magic: MAGIC_RELEASED,
            version: PROTOCOL_VERSION,
            buffer,
            seq,
            flags: if has_fence { FLAG_RELEASE_FENCE } else { 0 },
            time_ns,
            ..Default::default()
        }
    }
}

fn fourcc_text(fourcc: u32) -> String {
    fourcc.to_le_bytes().iter().map(|&b| if b.is_ascii_graphic() { b as char } else { '?' }).collect()
}

// ---- AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS -----------------------------------------------------------------------------

/// Binds and listens on an `AF_UNIX` `SOCK_SEQPACKET` address (`@name` for abstract namespace, or a filesystem path).
pub fn listen_seqpacket(addr: &str) -> std::io::Result<OwnedFd> {
    if addr.is_empty() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "empty scanout socket address"));
    }
    // SAFETY: creates a nonblocking cloexec UNIX seqpacket socket.
    let raw =
        unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // SAFETY: zero-initialized sockaddr_un filled below.
    let mut sa: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    sa.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let max_path = sa.sun_path.len();
    let sun_path_offset = std::mem::offset_of!(libc::sockaddr_un, sun_path);

    let addr_len = if let Some(abstract_name) = addr.strip_prefix('@') {
        let bytes = abstract_name.as_bytes();
        if bytes.is_empty() || 1 + bytes.len() > max_path {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "abstract socket name out of range"));
        }
        sa.sun_path[0] = 0;
        for (i, &b) in bytes.iter().enumerate() {
            sa.sun_path[1 + i] = b as libc::c_char;
        }
        sun_path_offset + 1 + bytes.len()
    } else {
        let bytes = addr.as_bytes();
        if bytes.len() >= max_path || bytes.contains(&0) {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "socket path out of range"));
        }
        let _ = std::fs::remove_file(addr);
        for (i, &b) in bytes.iter().enumerate() {
            sa.sun_path[i] = b as libc::c_char;
        }
        sun_path_offset + bytes.len() + 1
    };

    // SAFETY: `sa` is initialized through `addr_len` bytes.
    if unsafe { libc::bind(fd.as_raw_fd(), (&sa as *const libc::sockaddr_un).cast(), addr_len as libc::socklen_t) } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: valid bound socket.
    if unsafe { libc::listen(fd.as_raw_fd(), 4) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fd)
}

/// Connects to an `AF_UNIX` `SOCK_SEQPACKET` address (`@name` or filesystem path); used by tests.
#[cfg(test)]
pub fn connect_seqpacket(addr: &str) -> std::io::Result<OwnedFd> {
    // SAFETY: creates a cloexec UNIX seqpacket socket.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: zero-initialized sockaddr_un filled below.
    let mut sa: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    sa.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let sun_path_offset = std::mem::offset_of!(libc::sockaddr_un, sun_path);
    let addr_len = if let Some(abstract_name) = addr.strip_prefix('@') {
        let bytes = abstract_name.as_bytes();
        sa.sun_path[0] = 0;
        for (i, &b) in bytes.iter().enumerate() {
            sa.sun_path[1 + i] = b as libc::c_char;
        }
        sun_path_offset + 1 + bytes.len()
    } else {
        let bytes = addr.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            sa.sun_path[i] = b as libc::c_char;
        }
        sun_path_offset + bytes.len() + 1
    };
    // SAFETY: `sa` is initialized through `addr_len`.
    if unsafe { libc::connect(fd.as_raw_fd(), (&sa as *const libc::sockaddr_un).cast(), addr_len as libc::socklen_t) }
        != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fd)
}

enum RecvPacket {
    Eof,
    WouldBlock,
    Msg(Packet, Option<OwnedFd>),
    Proto(ProtoError),
    Io(std::io::Error),
}

/// Sends one 64-byte packet with an optional single file descriptor over `SCM_RIGHTS`.
pub fn send_packet(fd: RawFd, pkt: &Packet, attach_fd: Option<RawFd>) -> std::io::Result<()> {
    let bytes = pkt.encode();
    let mut iov = libc::iovec { iov_base: bytes.as_ptr() as *mut libc::c_void, iov_len: bytes.len() };
    // SAFETY: CMSG_SPACE for one RawFd.
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize };
    let mut cbuf = vec![0u64; cmsg_space.div_ceil(8)];
    // SAFETY: zeroed msghdr filled below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if let Some(raw_fd) = attach_fd {
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space as _;
        // SAFETY: `msg` holds a properly aligned control buffer of `cmsg_space` bytes.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            std::ptr::copy_nonoverlapping(
                &raw_fd as *const RawFd as *const u8,
                libc::CMSG_DATA(cmsg),
                std::mem::size_of::<RawFd>(),
            );
            msg.msg_controllen = (*cmsg).cmsg_len;
        }
    }
    loop {
        // SAFETY: valid msghdr referencing live `iov` and `cbuf`.
        let n = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n as usize != PACKET_LEN {
            return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "short seqpacket send"));
        }
        return Ok(());
    }
}

/// Receives one 64-byte packet and at most one `SCM_RIGHTS` file descriptor, closing any excess fds on error.
fn recv_packet(fd: RawFd) -> RecvPacket {
    let mut bytes = [0u8; PACKET_LEN];
    let mut iov = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
    // Space for up to 4 fds so we can receive and close excess fds cleanly if a peer violates the protocol.
    // SAFETY: CMSG_SPACE for 4 RawFds.
    let cmsg_space = unsafe { libc::CMSG_SPACE((4 * std::mem::size_of::<RawFd>()) as u32) as usize };
    let mut cbuf = vec![0u64; cmsg_space.div_ceil(8)];
    // SAFETY: zeroed msghdr filled below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_space as _;

    let n = loop {
        // SAFETY: valid msghdr with live buffers; MSG_CMSG_CLOEXEC ensures received fds are cloexec.
        let r = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if r < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if e.kind() == std::io::ErrorKind::WouldBlock {
                return RecvPacket::WouldBlock;
            }
            return RecvPacket::Io(e);
        }
        break r as usize;
    };

    // Collect every received fd as OwnedFd immediately so none can ever leak on any error branch.
    let mut fds: Vec<OwnedFd> = Vec::new();
    // SAFETY: walks valid cmsg headers returned by the kernel in `msg`.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_len = ((*cmsg).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                let count = data_len / std::mem::size_of::<RawFd>();
                let data = libc::CMSG_DATA(cmsg);
                for i in 0..count {
                    let mut raw_fd: RawFd = -1;
                    std::ptr::copy_nonoverlapping(
                        data.add(i * std::mem::size_of::<RawFd>()),
                        &mut raw_fd as *mut RawFd as *mut u8,
                        std::mem::size_of::<RawFd>(),
                    );
                    if raw_fd >= 0 {
                        fds.push(OwnedFd::from_raw_fd(raw_fd));
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    if n == 0 {
        return RecvPacket::Eof;
    }
    if (msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC)) != 0 {
        return RecvPacket::Proto(ProtoError::Truncated);
    }
    if n != PACKET_LEN {
        return RecvPacket::Proto(ProtoError::BadLen(n));
    }
    if fds.len() > 1 {
        return RecvPacket::Proto(ProtoError::BadFdCount { expected: 1, got: fds.len() });
    }
    match Packet::decode(&bytes) {
        Ok(pkt) => RecvPacket::Msg(pkt, fds.pop()),
        Err(e) => RecvPacket::Proto(e),
    }
}

// ---- KMS scanout backend abstraction ---------------------------------------------------------------------------------

/// Backend operations for importing DMA-BUF framebuffers and flipping them atomically.
pub trait ScanoutBackend: Send + 'static {
    fn showing(&self) -> bool;
    fn refresh_mhz(&self) -> u32;
    #[allow(clippy::too_many_arguments)]
    fn import_buffer(
        &mut self,
        dmabuf_fd: RawFd,
        width: u32,
        height: u32,
        stride: u32,
        offset: u32,
        fourcc: u32,
        modifier: u64,
    ) -> std::io::Result<ImportedFb>;
    fn destroy_buffer(&mut self, fb: ImportedFb);
    fn flip(&mut self, fb_id: u32, in_fence_fd: Option<RawFd>) -> std::io::Result<Option<OwnedFd>>;
    fn restore(&mut self) -> Option<OwnedFd>;
    fn fence_completed(&self, fd: RawFd) -> bool;
}

/// Real DRM/KMS backend backed by `crate::display`.
pub struct DrmScanoutBackend {
    refresh_mhz: u32,
    kgsl: Option<Arc<KgslBoost>>,
}

impl DrmScanoutBackend {
    pub fn new(panel_hz: u32, kgsl: Option<Arc<KgslBoost>>) -> Self {
        Self { refresh_mhz: panel_hz.saturating_mul(1000), kgsl }
    }
}

impl ScanoutBackend for DrmScanoutBackend {
    fn showing(&self) -> bool {
        display::drm_atomic_ready()
    }

    fn refresh_mhz(&self) -> u32 {
        self.refresh_mhz
    }

    fn import_buffer(
        &mut self,
        dmabuf_fd: RawFd,
        width: u32,
        height: u32,
        stride: u32,
        offset: u32,
        fourcc: u32,
        modifier: u64,
    ) -> std::io::Result<ImportedFb> {
        display::import_dma_buf(dmabuf_fd, width, height, stride, offset, fourcc, modifier)
    }

    fn destroy_buffer(&mut self, fb: ImportedFb) {
        display::destroy_dma_buf(fb);
    }

    fn flip(&mut self, fb_id: u32, in_fence_fd: Option<RawFd>) -> std::io::Result<Option<OwnedFd>> {
        let out = display::flip_dma_buf(fb_id, in_fence_fd)?;
        if let Some(k) = &self.kgsl {
            k.on_frame();
        }
        Ok(out)
    }

    fn restore(&mut self) -> Option<OwnedFd> {
        display::restore_dumb_fb()
    }

    fn fence_completed(&self, fd: RawFd) -> bool {
        display::fence_completed(fd)
    }
}

// ---- Connection state machine ----------------------------------------------------------------------------------------

struct CachedBuffer {
    fb: ImportedFb,
    /// Kept open until the DRM framebuffer is destroyed (PROTOCOL.md).
    _dmabuf: OwnedFd,
}

struct ShownFrame {
    buffer: u64,
    seq: u32,
    shown_ns: u64,
}

struct PendingFrame {
    buffer: u64,
    seq: u32,
    acquire_fence: Option<OwnedFd>,
}

struct RetiringBuffer {
    buf: CachedBuffer,
    fence: Option<OwnedFd>,
}

#[derive(Default)]
struct ScanoutStats {
    since_ns: u64,
    flipped: u32,
    skipped: u32,
    dropped: u32,
    ebusy: u32,
}

impl ScanoutStats {
    fn maybe_log(&mut self) {
        let now = xh_core::time::monotonic_ns();
        if self.since_ns == 0 {
            self.since_ns = now;
            return;
        }
        if now.saturating_sub(self.since_ns) >= 10_000_000_000 {
            if self.flipped > 0 || self.skipped > 0 || self.dropped > 0 {
                logi!(
                    "ikernel: scanout: {} frames flipped ({} skipped, {} dropped, {} ebusy) in 10 s",
                    self.flipped,
                    self.skipped,
                    self.dropped,
                    self.ebusy
                );
            }
            *self = ScanoutStats { since_ns: now, ..Default::default() };
        }
    }
}

struct Connection {
    fd: OwnedFd,
    hello_done: bool,
    last_sent_showing: Option<bool>,
    buffers: HashMap<u64, CachedBuffer>,
    failed_buffers: HashSet<u64>,
    forgotten_active: HashMap<u64, CachedBuffer>,
    retiring: Vec<RetiringBuffer>,
    on_screen: Option<ShownFrame>,
    pending: Option<PendingFrame>,
    last_out_fence: Option<OwnedFd>,
    waiting_busy: bool,
    flip_err_logged: bool,
    stats: ScanoutStats,
    kms_owner: Arc<AtomicBool>,
}

impl Connection {
    fn new(fd: OwnedFd, kms_owner: Arc<AtomicBool>) -> Self {
        Self {
            fd,
            hello_done: false,
            last_sent_showing: None,
            buffers: HashMap::new(),
            failed_buffers: HashSet::new(),
            forgotten_active: HashMap::new(),
            retiring: Vec::new(),
            on_screen: None,
            pending: None,
            last_out_fence: None,
            waiting_busy: false,
            flip_err_logged: false,
            stats: ScanoutStats::default(),
            kms_owner,
        }
    }

    fn send_ready(&mut self, showing: bool, refresh_mhz: u32) -> std::io::Result<()> {
        let pkt = Packet::ready(showing, refresh_mhz);
        send_packet(self.fd.as_raw_fd(), &pkt, None)?;
        self.last_sent_showing = Some(showing);
        Ok(())
    }

    fn send_released(&self, buffer: u64, seq: u32, time_ns: u64, fence: Option<&OwnedFd>) -> std::io::Result<()> {
        let pkt = Packet::released(buffer, seq, time_ns, fence.is_some());
        send_packet(self.fd.as_raw_fd(), &pkt, fence.map(|f| f.as_raw_fd()))
    }

    fn reap_retiring(&mut self, backend: &mut dyn ScanoutBackend) {
        let mut i = 0;
        while i < self.retiring.len() {
            let done = match &self.retiring[i].fence {
                None => true,
                Some(f) => backend.fence_completed(f.as_raw_fd()),
            };
            if done {
                let r = self.retiring.swap_remove(i);
                backend.destroy_buffer(r.buf.fb);
            } else {
                i += 1;
            }
        }
    }

    fn release_all_held(&mut self, backend: &mut dyn ScanoutBackend) {
        if let Some(p) = self.pending.take() {
            let _ = self.send_released(p.buffer, p.seq, 0, p.acquire_fence.as_ref());
        }
        if let Some(shown) = self.on_screen.take() {
            let restore_fence = backend.restore();
            self.kms_owner.store(false, Ordering::Release);
            let _ = self.send_released(shown.buffer, shown.seq, shown.shown_ns, restore_fence.as_ref());
            if let Some(fbuf) = self.forgotten_active.remove(&shown.buffer) {
                self.retiring.push(RetiringBuffer { buf: fbuf, fence: restore_fence });
            }
        } else {
            self.kms_owner.store(false, Ordering::Release);
        }
        self.last_out_fence = None;
        self.waiting_busy = false;
    }

    fn try_commit_pending(&mut self, backend: &mut dyn ScanoutBackend, showing: bool) -> std::io::Result<()> {
        let Some(p) = self.pending.take() else { return Ok(()) };
        if !showing {
            self.stats.dropped += 1;
            self.send_released(p.buffer, p.seq, 0, p.acquire_fence.as_ref())?;
            return Ok(());
        }
        let fb_id = match self.buffers.get(&p.buffer).or_else(|| self.forgotten_active.get(&p.buffer)) {
            Some(c) => c.fb.fb_id,
            None => {
                self.stats.dropped += 1;
                self.send_released(p.buffer, p.seq, 0, p.acquire_fence.as_ref())?;
                return Ok(());
            }
        };
        let had_acquire = p.acquire_fence.is_some();
        match backend.flip(fb_id, p.acquire_fence.as_ref().map(|f| f.as_raw_fd())) {
            Ok(out_fence) => {
                // Close acquire fence after commit (dropped with `p`).
                drop(p.acquire_fence);
                self.waiting_busy = false;
                self.flip_err_logged = false;
                let now_ns = xh_core::time::monotonic_ns();
                self.stats.flipped += 1;
                self.kms_owner.store(true, Ordering::Release);
                let prev = self.on_screen.replace(ShownFrame { buffer: p.buffer, seq: p.seq, shown_ns: now_ns });
                if prev.is_none() && self.stats.flipped == 1 {
                    logi!(
                        "ikernel: scanout: first flip committed (fb={}, acquire_fence={}, out_fence={})",
                        fb_id,
                        if had_acquire { "yes" } else { "no" },
                        if out_fence.is_some() { "yes" } else { "no" }
                    );
                }
                if let Some(prev) = &prev {
                    if let Some(fbuf) = self.forgotten_active.remove(&prev.buffer) {
                        let retire_fence = out_fence.as_ref().and_then(|f| f.try_clone().ok());
                        self.retiring.push(RetiringBuffer { buf: fbuf, fence: retire_fence });
                    }
                }
                self.last_out_fence = out_fence;
                self.reap_retiring(backend);
                if let Some(prev) = prev {
                    self.send_released(prev.buffer, prev.seq, prev.shown_ns, self.last_out_fence.as_ref())?;
                }
                self.stats.maybe_log();
                Ok(())
            }
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {
                self.stats.ebusy += 1;
                self.pending = Some(p);
                self.waiting_busy = true;
                Ok(())
            }
            Err(e) => {
                if !self.flip_err_logged {
                    loge!("ikernel: scanout: atomic flip failed ({}): releasing frames", e);
                    self.flip_err_logged = true;
                }
                self.stats.dropped += 1;
                self.send_released(p.buffer, p.seq, 0, p.acquire_fence.as_ref())
            }
        }
    }

    fn handle_packet(
        &mut self,
        pkt: Packet,
        fd: Option<OwnedFd>,
        backend: &mut dyn ScanoutBackend,
        showing_allowed: bool,
    ) -> Result<(), String> {
        let showing = showing_allowed && backend.showing();
        if !self.hello_done {
            if pkt.magic != MAGIC_HELLO {
                return Err(ProtoError::UnexpectedOrder.to_string());
            }
            if fd.is_some() {
                return Err(ProtoError::BadFdCount { expected: 0, got: 1 }.to_string());
            }
            self.hello_done = true;
            logi!(
                "ikernel: scanout: HELLO {}x{} fourcc {} refresh {} mHz (showing={})",
                pkt.width,
                pkt.height,
                fourcc_text(pkt.fourcc),
                pkt.refresh_mhz,
                showing
            );
            self.send_ready(showing, backend.refresh_mhz()).map_err(|e| format!("send READY: {e}"))?;
            return Ok(());
        }

        match pkt.magic {
            MAGIC_HELLO => Err("duplicate HELLO".into()),
            MAGIC_BUFFER => {
                let Some(dmabuf) = fd else {
                    return Err(ProtoError::BadFdCount { expected: 1, got: 0 }.to_string());
                };
                if pkt.width == 0 || pkt.height == 0 || pkt.stride == 0 {
                    if self.failed_buffers.insert(pkt.buffer) {
                        loge!(
                            "ikernel: scanout: buffer {} invalid geometry {}x{} stride {}",
                            pkt.buffer,
                            pkt.width,
                            pkt.height,
                            pkt.stride
                        );
                    }
                    return Ok(());
                }
                // Replace any previous entry with the same buffer id safely.
                if let Some(old) = self.buffers.remove(&pkt.buffer) {
                    self.retire_or_destroy(pkt.buffer, old, backend);
                }
                match backend.import_buffer(
                    dmabuf.as_raw_fd(),
                    pkt.width,
                    pkt.height,
                    pkt.stride,
                    pkt.offset,
                    pkt.fourcc,
                    pkt.modifier,
                ) {
                    Ok(fb) => {
                        self.failed_buffers.remove(&pkt.buffer);
                        logi!(
                            "ikernel: scanout: imported buffer {} ({}x{} stride {} offset {} fourcc {} modifier {:#018x}) -> fb {}",
                            pkt.buffer,
                            pkt.width,
                            pkt.height,
                            pkt.stride,
                            pkt.offset,
                            fourcc_text(fb.fourcc),
                            fb.modifier,
                            fb.fb_id
                        );
                        self.buffers.insert(pkt.buffer, CachedBuffer { fb, _dmabuf: dmabuf });
                    }
                    Err(e) => {
                        if self.failed_buffers.insert(pkt.buffer) {
                            loge!(
                                "ikernel: scanout: cannot import buffer {} ({}x{} stride {} fourcc {} modifier {:#018x}): {}",
                                pkt.buffer,
                                pkt.width,
                                pkt.height,
                                pkt.stride,
                                fourcc_text(pkt.fourcc),
                                pkt.modifier,
                                e
                            );
                        }
                    }
                }
                Ok(())
            }
            MAGIC_FRAME => {
                if pkt.seq == 0 {
                    return Err(ProtoError::BadSeq.to_string());
                }
                let wants_fence = (pkt.flags & FLAG_ACQUIRE_FENCE) != 0;
                if wants_fence != fd.is_some() {
                    return Err(ProtoError::BadFdCount {
                        expected: usize::from(wants_fence),
                        got: usize::from(fd.is_some()),
                    }
                    .to_string());
                }
                // Mailbox: if an older frame is still waiting to commit, skip and release it immediately with its
                // own acquire fence so the GPU host never overwrites an in-progress draw.
                if let Some(old) =
                    self.pending.replace(PendingFrame { buffer: pkt.buffer, seq: pkt.seq, acquire_fence: fd })
                {
                    self.stats.skipped += 1;
                    self.send_released(old.buffer, old.seq, 0, old.acquire_fence.as_ref())
                        .map_err(|e| format!("send mailbox RELEASED: {e}"))?;
                }
                if !self.waiting_busy {
                    self.try_commit_pending(backend, showing).map_err(|e| format!("commit frame: {e}"))?;
                }
                Ok(())
            }
            MAGIC_FORGET => {
                if fd.is_some() {
                    return Err(ProtoError::BadFdCount { expected: 0, got: 1 }.to_string());
                }
                self.failed_buffers.remove(&pkt.buffer);
                if let Some(buf) = self.buffers.remove(&pkt.buffer) {
                    self.retire_or_destroy(pkt.buffer, buf, backend);
                }
                self.reap_retiring(backend);
                Ok(())
            }
            other => Err(ProtoError::UnknownMagic(other).to_string()),
        }
    }

    fn retire_or_destroy(&mut self, id: u64, buf: CachedBuffer, backend: &mut dyn ScanoutBackend) {
        let active = self.on_screen.as_ref().is_some_and(|s| s.buffer == id)
            || self.pending.as_ref().is_some_and(|p| p.buffer == id);
        if active {
            if let Some(prev) = self.forgotten_active.insert(id, buf) {
                backend.destroy_buffer(prev.fb);
            }
        } else if let Some(fence) = self.last_out_fence.as_ref().and_then(|f| f.try_clone().ok()) {
            self.retiring.push(RetiringBuffer { buf, fence: Some(fence) });
        } else {
            backend.destroy_buffer(buf.fb);
        }
    }

    fn teardown(mut self, backend: &mut dyn ScanoutBackend, notify_not_showing: bool) {
        if notify_not_showing && self.hello_done && self.last_sent_showing != Some(false) {
            let _ = self.send_ready(false, backend.refresh_mhz());
        }
        self.release_all_held(backend);
        for (_, c) in self.buffers.drain() {
            backend.destroy_buffer(c.fb);
        }
        for (_, c) in self.forgotten_active.drain() {
            backend.destroy_buffer(c.fb);
        }
        for r in self.retiring.drain(..) {
            backend.destroy_buffer(r.buf.fb);
        }
    }
}

// ---- Receiver thread & lifecycle -------------------------------------------------------------------------------------

/// Process-wide flag set to `true` while the DRM `ScanoutReceiver` holds a DMA-BUF frame on KMS (`on_screen.is_some()`).
/// Shared with `panel.rs` so `IDFB` software fallback frames never contend for KMS planes while scanout owns them.
pub fn drm_kms_owner() -> Arc<AtomicBool> {
    static OWNER: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    OWNER.get_or_init(|| Arc::new(AtomicBool::new(false))).clone()
}

fn drm_listening_flag() -> Arc<AtomicBool> {
    static LISTENING: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    LISTENING.get_or_init(|| Arc::new(AtomicBool::new(false))).clone()
}

/// True while a DRM `ScanoutReceiver` is listening on `@oneios-scanout`.
pub fn drm_listening() -> bool {
    drm_listening_flag().load(Ordering::Acquire)
}

/// The scanout link's listener and receiver thread.
pub struct ScanoutReceiver {
    showing: Arc<AtomicBool>,
    kms_owner: Arc<AtomicBool>,
    listening: Option<Arc<AtomicBool>>,
    stop: OwnedFd,
    wake: OwnedFd,
    thread: Option<JoinHandle<()>>,
    unlink_path: Option<String>,
}

fn make_eventfd() -> std::io::Result<OwnedFd> {
    // SAFETY: creates a nonblocking cloexec eventfd.
    let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn signal_eventfd(fd: RawFd) {
    let one: u64 = 1;
    // SAFETY: writes 8 bytes to our eventfd.
    unsafe { libc::write(fd, (&one as *const u64).cast(), 8) };
}

fn drain_eventfd(fd: RawFd) {
    let mut v: u64 = 0;
    // SAFETY: drains 8 bytes from our nonblocking eventfd.
    unsafe { libc::read(fd, (&mut v as *mut u64).cast(), 8) };
}

impl ScanoutReceiver {
    /// Binds and listens on `addr` (`@oneios-scanout` or a filesystem path) synchronously before returning, then
    /// starts the receiver thread on the DRM KMS backend.
    pub fn start_drm(addr: &str, panel_hz: u32, kgsl: Option<Arc<KgslBoost>>) -> std::io::Result<Self> {
        let listening = drm_listening_flag();
        let mut rx =
            Self::start_with_backend_owner(addr, Box::new(DrmScanoutBackend::new(panel_hz, kgsl)), drm_kms_owner())?;
        listening.store(true, Ordering::Release);
        rx.listening = Some(listening);
        Ok(rx)
    }

    /// Starts the receiver on `addr` using a custom `ScanoutBackend` (for unit tests).
    pub fn start_with_backend(addr: &str, backend: Box<dyn ScanoutBackend>) -> std::io::Result<Self> {
        Self::start_with_backend_owner(addr, backend, Arc::new(AtomicBool::new(false)))
    }

    /// Starts the receiver on `addr` using a custom `ScanoutBackend` and shared KMS-ownership flag.
    pub fn start_with_backend_owner(
        addr: &str,
        backend: Box<dyn ScanoutBackend>,
        kms_owner: Arc<AtomicBool>,
    ) -> std::io::Result<Self> {
        let listen = listen_seqpacket(addr)?;
        let stop = make_eventfd()?;
        let wake = make_eventfd()?;
        let stop_rx = stop.try_clone()?;
        let wake_rx = wake.try_clone()?;
        let showing = Arc::new(AtomicBool::new(true));
        let showing_rx = showing.clone();
        let owner_rx = kms_owner.clone();
        let addr_owned = addr.to_owned();
        let unlink_path = (!addr.starts_with('@')).then(|| addr.to_owned());

        let thread = std::thread::Builder::new().name("xh-ik-scanout".into()).spawn(move || {
            logi!("ikernel: scanout: listening on {}", addr_owned);
            receiver_main(listen, stop_rx, wake_rx, showing_rx, owner_rx, backend);
        })?;

        Ok(Self { showing, kms_owner, listening: None, stop, wake, thread: Some(thread), unlink_path })
    }

    /// Returns the shared atomic flag indicating whether this receiver currently holds a DMA-BUF on KMS.
    pub fn kms_owner(&self) -> Arc<AtomicBool> {
        self.kms_owner.clone()
    }

    /// Updates whether xnuhost currently owns the panel; wakes the receiver thread to send `READY` if connected.
    pub fn set_showing(&self, show: bool) {
        self.showing.store(show, Ordering::Release);
        signal_eventfd(self.wake.as_raw_fd());
    }

    /// Stops the receiver thread, sends `READY` without `SHOWING` if connected, releases held frames, restores the
    /// panel framebuffer, and joins the thread. Twice is harmless.
    pub fn stop(&mut self) {
        self.showing.store(false, Ordering::Release);
        if let Some(listening) = self.listening.take() {
            listening.store(false, Ordering::Release);
        }
        signal_eventfd(self.stop.as_raw_fd());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.kms_owner.store(false, Ordering::Release);
        if let Some(p) = self.unlink_path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl Drop for ScanoutReceiver {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_nonblock(listen_fd: RawFd) -> std::io::Result<Option<OwnedFd>> {
    // SAFETY: accept4 with NULL addr/addrlen on a valid listening socket.
    let raw = unsafe {
        libc::accept4(listen_fd, std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK)
    };
    if raw < 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::Interrupted {
            return Ok(None);
        }
        return Err(e);
    }
    // SAFETY: fresh accepted descriptor.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(raw) }))
}

fn receiver_main(
    listen: OwnedFd,
    stop: OwnedFd,
    wake: OwnedFd,
    showing_flag: Arc<AtomicBool>,
    kms_owner: Arc<AtomicBool>,
    mut backend: Box<dyn ScanoutBackend>,
) {
    let mut conn: Option<Connection> = None;

    loop {
        let mut fds = [
            libc::pollfd { fd: stop.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: wake.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: listen.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: -1, events: 0, revents: 0 },
            libc::pollfd { fd: -1, events: 0, revents: 0 },
        ];
        let mut nfds = 3usize;
        let mut conn_slot = None;
        let mut fence_slot = None;
        let mut timeout_ms = -1i32;

        if let Some(c) = conn.as_mut() {
            conn_slot = Some(nfds);
            fds[nfds] = libc::pollfd { fd: c.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            nfds += 1;
            if c.waiting_busy {
                if let Some(f) = c.last_out_fence.as_ref() {
                    if backend.fence_completed(f.as_raw_fd()) {
                        // Already signaled: do not poll it again or poll() would return immediately in a 0-ms spin.
                        c.last_out_fence = None;
                        timeout_ms = 8;
                    } else {
                        fence_slot = Some(nfds);
                        fds[nfds] = libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                        nfds += 1;
                    }
                } else {
                    timeout_ms = 8;
                }
            }
        }

        // SAFETY: `fds[..nfds]` are valid pollfds.
        let r = unsafe { libc::poll(fds.as_mut_ptr(), nfds as libc::nfds_t, timeout_ms) };
        if r < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            loge!("ikernel: scanout: poll failed: {}", std::io::Error::last_os_error());
            break;
        }

        // Stop requested.
        if fds[0].revents != 0 {
            break;
        }

        // Showing state changed.
        if fds[1].revents != 0 {
            drain_eventfd(wake.as_raw_fd());
            let show = showing_flag.load(Ordering::Acquire) && backend.showing();
            if let Some(c) = conn.as_mut() {
                if c.hello_done && c.last_sent_showing != Some(show) {
                    if !show {
                        c.release_all_held(&mut *backend);
                    }
                    if let Err(e) = c.send_ready(show, backend.refresh_mhz()) {
                        logi!("ikernel: scanout: connection ended on READY ({})", e);
                        if let Some(old) = conn.take() {
                            old.teardown(&mut *backend, false);
                        }
                    }
                }
            }
        }

        // Incoming connection on listener.
        if fds[2].revents & libc::POLLIN != 0 {
            while let Ok(Some(accepted)) = accept_nonblock(listen.as_raw_fd()) {
                if conn.is_some() {
                    // PROTOCOL.md: refuse a second concurrent connection at once.
                    logi!("ikernel: scanout: refusing second concurrent connection");
                    drop(accepted);
                } else {
                    logi!("ikernel: scanout: gpu host connected");
                    conn = Some(Connection::new(accepted, kms_owner.clone()));
                }
            }
        }

        // Active connection readable or hangup.
        if let Some(idx) = conn_slot {
            if fds[idx].revents != 0 {
                let mut drop_conn: Option<String> = None;
                if let Some(c) = conn.as_mut() {
                    let showing_allowed = showing_flag.load(Ordering::Acquire);
                    loop {
                        match recv_packet(c.fd.as_raw_fd()) {
                            RecvPacket::WouldBlock => break,
                            RecvPacket::Eof => {
                                drop_conn = Some("peer closed".into());
                                break;
                            }
                            RecvPacket::Proto(e) => {
                                drop_conn = Some(format!("protocol error: {e}"));
                                break;
                            }
                            RecvPacket::Io(e) => {
                                drop_conn = Some(format!("read error: {e}"));
                                break;
                            }
                            RecvPacket::Msg(pkt, fd) => {
                                if let Err(why) = c.handle_packet(pkt, fd, &mut *backend, showing_allowed) {
                                    drop_conn = Some(why);
                                    break;
                                }
                            }
                        }
                    }
                }
                if let Some(why) = drop_conn {
                    logi!("ikernel: scanout: connection ended ({})", why);
                    if let Some(old) = conn.take() {
                        old.teardown(&mut *backend, false);
                    }
                    continue;
                }
            }
        }

        // Out-fence signaled (or fallback timeout elapsed) while a pending frame waited after EBUSY.
        let (retry_busy, fence_ready) = match fence_slot {
            Some(idx) => {
                let ready = fds[idx].revents != 0;
                (ready, ready)
            }
            None => (r == 0 && conn.as_ref().is_some_and(|c| c.waiting_busy), false),
        };
        if retry_busy {
            let mut drop_conn = None;
            if let Some(c) = conn.as_mut() {
                if fence_ready {
                    c.last_out_fence = None;
                }
                c.waiting_busy = false;
                let show = showing_flag.load(Ordering::Acquire) && backend.showing();
                if let Err(e) = c.try_commit_pending(&mut *backend, show) {
                    drop_conn = Some(format!("commit retry failed: {e}"));
                }
            }
            if let Some(why) = drop_conn {
                logi!("ikernel: scanout: connection ended ({})", why);
                if let Some(old) = conn.take() {
                    old.teardown(&mut *backend, false);
                }
            }
        }
    }

    if let Some(c) = conn.take() {
        c.teardown(&mut *backend, true);
    }
    kms_owner.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Condvar, Mutex};

    fn dummy_fd() -> OwnedFd {
        // An eventfd acts as a valid kernel fd for SCM_RIGHTS and poll(POLLIN) tests.
        let fd = make_eventfd().unwrap();
        signal_eventfd(fd.as_raw_fd());
        fd
    }

    fn unsignaled_fd() -> OwnedFd {
        make_eventfd().unwrap()
    }

    fn recv_blocking(fd: RawFd) -> (Packet, Option<OwnedFd>) {
        let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd with 2 s test timeout.
        let r = unsafe { libc::poll(&mut p, 1, 2000) };
        assert!(r > 0, "timed out waiting for packet from scanout receiver");
        match recv_packet(fd) {
            RecvPacket::Msg(pkt, f) => (pkt, f),
            RecvPacket::Eof => panic!("unexpected EOF"),
            RecvPacket::Proto(e) => panic!("protocol error: {e}"),
            RecvPacket::Io(e) => panic!("io error: {e}"),
            RecvPacket::WouldBlock => panic!("unexpected EAGAIN after poll"),
        }
    }

    #[derive(Default)]
    struct FakeState {
        next_fb: u32,
        fail_import_for_modifier: Option<u64>,
        ebusy_flips_left: usize,
        ebusy_count: usize,
        fence_completed_checks: usize,
        imported: Vec<(u32, u32, u32, u32, u64)>,
        destroyed: Vec<u32>,
        flipped: Vec<(u32, bool)>,
        restored: usize,
        out_fences_to_signal: Vec<OwnedFd>,
    }

    struct FakeBackend {
        showing: bool,
        refresh_mhz: u32,
        state: Arc<(Mutex<FakeState>, Condvar)>,
    }

    impl FakeBackend {
        fn new(refresh_mhz: u32) -> (Box<Self>, Arc<(Mutex<FakeState>, Condvar)>) {
            let state = Arc::new((Mutex::new(FakeState { next_fb: 100, ..Default::default() }), Condvar::new()));
            (Box::new(Self { showing: true, refresh_mhz, state: state.clone() }), state)
        }
    }

    impl ScanoutBackend for FakeBackend {
        fn showing(&self) -> bool {
            self.showing
        }

        fn refresh_mhz(&self) -> u32 {
            self.refresh_mhz
        }

        fn import_buffer(
            &mut self,
            dmabuf_fd: RawFd,
            width: u32,
            height: u32,
            stride: u32,
            _offset: u32,
            fourcc: u32,
            modifier: u64,
        ) -> std::io::Result<ImportedFb> {
            assert!(dmabuf_fd >= 0);
            let mut s = self.state.0.lock().unwrap();
            if s.fail_import_for_modifier == Some(modifier) {
                return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
            }
            let fb_id = s.next_fb;
            s.next_fb += 1;
            s.imported.push((fb_id, width, height, stride, modifier));
            self.state.1.notify_all();
            Ok(ImportedFb { fb_id, handle: fb_id + 1000, fourcc, modifier })
        }

        fn destroy_buffer(&mut self, fb: ImportedFb) {
            let mut s = self.state.0.lock().unwrap();
            s.destroyed.push(fb.fb_id);
            self.state.1.notify_all();
        }

        fn flip(&mut self, fb_id: u32, in_fence_fd: Option<RawFd>) -> std::io::Result<Option<OwnedFd>> {
            let mut s = self.state.0.lock().unwrap();
            if s.ebusy_flips_left > 0 {
                s.ebusy_flips_left -= 1;
                s.ebusy_count += 1;
                return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
            }
            s.flipped.push((fb_id, in_fence_fd.is_some()));
            // Return an unsignaled eventfd if tests want to control signaling, else a signaled one.
            let out = if let Some(preset) = s.out_fences_to_signal.pop() { preset } else { dummy_fd() };
            self.state.1.notify_all();
            Ok(Some(out))
        }

        fn restore(&mut self) -> Option<OwnedFd> {
            let mut s = self.state.0.lock().unwrap();
            s.restored += 1;
            self.state.1.notify_all();
            Some(dummy_fd())
        }

        fn fence_completed(&self, fd: RawFd) -> bool {
            self.state.0.lock().unwrap().fence_completed_checks += 1;
            let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            // SAFETY: non-blocking poll check on test eventfd.
            unsafe { libc::poll(&mut p, 1, 0) > 0 && (p.revents & libc::POLLIN) != 0 }
        }
    }

    #[test]
    fn packet_encode_decode_matches_protocol_offsets() {
        let p = Packet {
            magic: MAGIC_BUFFER,
            version: PROTOCOL_VERSION,
            buffer: 0x0102_0304_0506_0708,
            seq: 42,
            flags: FLAG_ACQUIRE_FENCE,
            width: 1440,
            height: 3120,
            stride: 5760,
            offset: 64,
            fourcc: 0x3432_4241,
            refresh_mhz: 120_000,
            modifier: 0x0500_0000_0000_0001,
            time_ns: 9_876_543_210,
        };
        let raw = p.encode();
        assert_eq!(&raw[0..4], b"OSBF");
        assert_eq!(u32::from_le_bytes(raw[4..8].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(raw[8..16].try_into().unwrap()), 0x0102_0304_0506_0708);
        assert_eq!(u64::from_le_bytes(raw[48..56].try_into().unwrap()), 0x0500_0000_0000_0001);
        assert_eq!(Packet::decode(&raw), Ok(p));
        assert_eq!(Packet::decode(&raw[..63]), Err(ProtoError::BadLen(63)));
        let mut bad_ver = raw;
        bad_ver[4..8].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(Packet::decode(&bad_ver), Err(ProtoError::BadVersion(2)));
    }

    #[test]
    fn full_lifecycle_hello_buffer_frame_release_forget_and_stop() {
        let sock = format!("@oneios-scanout-test-lifecycle-{}", std::process::id());
        let (backend, state) = FakeBackend::new(120_000);
        let mut rx = ScanoutReceiver::start_with_backend(&sock, backend).unwrap();

        let client = connect_seqpacket(&sock).unwrap();

        // 1. HELLO -> READY(SHOWING, 120000)
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_HELLO,
                version: PROTOCOL_VERSION,
                width: 1440,
                height: 3120,
                fourcc: 0x3432_4241,
                refresh_mhz: 120_000,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let (ready, ready_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!(ready.magic, MAGIC_READY);
        assert_eq!(ready.flags, FLAG_SHOWING);
        assert_eq!(ready.refresh_mhz, 120_000);
        assert!(ready_fd.is_none());

        // 2. Second concurrent connection is refused immediately.
        let second = connect_seqpacket(&sock).unwrap();
        let mut p = libc::pollfd { fd: second.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: valid pollfd.
        assert!(unsafe { libc::poll(&mut p, 1, 2000) } > 0);
        assert!(matches!(recv_packet(second.as_raw_fd()), RecvPacket::Eof));
        drop(second);

        // 3. BUFFER 1 and BUFFER 2 (with UBWC modifier) imported once.
        let dmabuf1 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 11,
                width: 1440,
                height: 3120,
                stride: 5760,
                fourcc: 0x3432_4241,
                modifier: 0x0500_0000_0000_0001,
                ..Default::default()
            },
            Some(dmabuf1.as_raw_fd()),
        )
        .unwrap();
        let dmabuf2 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 22,
                width: 1440,
                height: 3120,
                stride: 5760,
                fourcc: 0x3432_4241,
                modifier: 0,
                ..Default::default()
            },
            Some(dmabuf2.as_raw_fd()),
        )
        .unwrap();

        // 4. FRAME 1 (buffer 11, with acquire fence) -> flipped, stays on screen.
        let acq1 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_FRAME,
                version: PROTOCOL_VERSION,
                buffer: 11,
                seq: 1,
                flags: FLAG_ACQUIRE_FENCE,
                ..Default::default()
            },
            Some(acq1.as_raw_fd()),
        )
        .unwrap();

        // 5. FORGET buffer 11 while it is still on screen: must NOT be destroyed yet!
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FORGET, version: PROTOCOL_VERSION, buffer: 11, ..Default::default() },
            None,
        )
        .unwrap();

        // 6. FRAME 2 (buffer 22, no acquire fence) -> flips fb 101, releases FRAME 1 with release fence,
        //    and retires forgotten buffer 11 (fb 100).
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 22, seq: 2, ..Default::default() },
            None,
        )
        .unwrap();

        let (rel1, rel1_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!(rel1.magic, MAGIC_RELEASED);
        assert_eq!((rel1.buffer, rel1.seq, rel1.flags), (11, 1, FLAG_RELEASE_FENCE));
        assert!(rel1.time_ns > 0);
        assert!(rel1_fd.is_some());

        {
            let s = state.0.lock().unwrap();
            assert_eq!(s.imported.len(), 2);
            assert_eq!(s.imported[0].4, 0x0500_0000_0000_0001);
            assert_eq!(s.flipped, [(100, true), (101, false)]);
            assert!(s.destroyed.contains(&100), "forgotten on-screen fb 100 must be destroyed after replacement");
        }

        // 7. Stop receiver: sends READY(showing=false), releases FRAME 2, restores dumb fb, destroys fb 101.
        rx.stop();
        let (pkt_a, _) = recv_blocking(client.as_raw_fd());
        assert_eq!(pkt_a.magic, MAGIC_READY);
        assert_eq!(pkt_a.flags, 0);
        let (pkt_b, rel2_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!(pkt_b.magic, MAGIC_RELEASED);
        assert_eq!((pkt_b.buffer, pkt_b.seq), (22, 2));
        assert!(rel2_fd.is_some());

        let s = state.0.lock().unwrap();
        assert_eq!(s.restored, 1);
        assert!(s.destroyed.contains(&101));
    }

    #[test]
    fn mailbox_skips_older_frame_on_ebusy_and_unimportable_buffer_releases_immediately() {
        let sock = format!("@oneios-scanout-test-mailbox-{}", std::process::id());
        let (backend, state) = FakeBackend::new(120_000);
        let fence_gate = unsignaled_fd();
        let fence_gate_tx = fence_gate.try_clone().unwrap();
        {
            let mut s = state.0.lock().unwrap();
            s.fail_import_for_modifier = Some(0xdead_beef);
            // Frame 1 succeeds (returns `fence_gate`), Frame 2 hits EBUSY while fence_gate is unsignaled,
            // Frame 3 arrives and skips Frame 2 via mailbox, then fence_gate signals and Frame 3 commits!
            s.out_fences_to_signal.push(fence_gate);
        }
        let mut rx = ScanoutReceiver::start_with_backend(&sock, backend).unwrap();
        let client = connect_seqpacket(&sock).unwrap();

        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_HELLO, version: PROTOCOL_VERSION, ..Default::default() },
            None,
        )
        .unwrap();
        let _ = recv_blocking(client.as_raw_fd()); // READY

        // Good buffer (id 1) and unimportable buffer (id 2).
        let d1 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 1,
                width: 100,
                height: 100,
                stride: 400,
                fourcc: 0x3432_4241,
                ..Default::default()
            },
            Some(d1.as_raw_fd()),
        )
        .unwrap();
        let d2 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 2,
                width: 100,
                height: 100,
                stride: 400,
                fourcc: 0x3432_4241,
                modifier: 0xdead_beef,
                ..Default::default()
            },
            Some(d2.as_raw_fd()),
        )
        .unwrap();

        // Frame on unimportable buffer 2 -> immediately RELEASED with time_ns=0 and its acquire fence.
        let acq_bad = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_FRAME,
                version: PROTOCOL_VERSION,
                buffer: 2,
                seq: 1,
                flags: FLAG_ACQUIRE_FENCE,
                ..Default::default()
            },
            Some(acq_bad.as_raw_fd()),
        )
        .unwrap();
        let (rel_bad, rel_bad_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel_bad.magic, rel_bad.buffer, rel_bad.seq, rel_bad.time_ns), (MAGIC_RELEASED, 2, 1, 0));
        assert!(rel_bad_fd.is_some());

        // Frame seq=2 commits (takes `fence_gate`).
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 1, seq: 2, ..Default::default() },
            None,
        )
        .unwrap();
        // Wait until seq=2 flipped before arming EBUSY for seq=3.
        {
            let mut s = state.0.lock().unwrap();
            while s.flipped.is_empty() {
                s = state.1.wait(s).unwrap();
            }
            s.ebusy_flips_left = 1;
        }

        // Frame seq=3 hits EBUSY and parks in `pending`.
        let acq3 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_FRAME,
                version: PROTOCOL_VERSION,
                buffer: 1,
                seq: 3,
                flags: FLAG_ACQUIRE_FENCE,
                ..Default::default()
            },
            Some(acq3.as_raw_fd()),
        )
        .unwrap();
        // Frame seq=4 arrives before fence_gate signals -> skips seq=3 immediately via mailbox!
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 1, seq: 4, ..Default::default() },
            None,
        )
        .unwrap();

        let (rel3, rel3_fd) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel3.magic, rel3.buffer, rel3.seq, rel3.time_ns), (MAGIC_RELEASED, 1, 3, 0));
        assert!(rel3_fd.is_some(), "skipped frame must carry its acquire fence back");

        // Signal fence_gate -> seq=4 commits and releases seq=2!
        signal_eventfd(fence_gate_tx.as_raw_fd());
        let (rel2, _) = recv_blocking(client.as_raw_fd());
        assert_eq!((rel2.magic, rel2.buffer, rel2.seq), (MAGIC_RELEASED, 1, 2));

        rx.stop();
    }

    #[test]
    fn protocol_error_closes_link_and_allows_reconnect() {
        let sock = format!("@oneios-scanout-test-protoerr-{}", std::process::id());
        let (backend, _) = FakeBackend::new(60_000);
        let mut rx = ScanoutReceiver::start_with_backend(&sock, backend).unwrap();

        // Send FRAME before HELLO -> receiver closes the connection.
        let c1 = connect_seqpacket(&sock).unwrap();
        send_packet(
            c1.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 1, seq: 1, ..Default::default() },
            None,
        )
        .unwrap();
        let mut p = libc::pollfd { fd: c1.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: valid pollfd.
        assert!(unsafe { libc::poll(&mut p, 1, 2000) } > 0);
        assert!(matches!(recv_packet(c1.as_raw_fd()), RecvPacket::Eof));
        drop(c1);

        // Reconnect works cleanly.
        let c2 = connect_seqpacket(&sock).unwrap();
        send_packet(
            c2.as_raw_fd(),
            &Packet { magic: MAGIC_HELLO, version: PROTOCOL_VERSION, ..Default::default() },
            None,
        )
        .unwrap();
        let (ready, _) = recv_blocking(c2.as_raw_fd());
        assert_eq!((ready.magic, ready.flags, ready.refresh_mhz), (MAGIC_READY, FLAG_SHOWING, 60_000));

        // set_showing(false) notifies READY without SHOWING; set_showing(true) restores SHOWING.
        rx.set_showing(false);
        let (r_off, _) = recv_blocking(c2.as_raw_fd());
        assert_eq!((r_off.magic, r_off.flags, r_off.refresh_mhz), (MAGIC_READY, 0, 60_000));
        rx.set_showing(true);
        let (r_on, _) = recv_blocking(c2.as_raw_fd());
        assert_eq!((r_on.magic, r_on.flags, r_on.refresh_mhz), (MAGIC_READY, FLAG_SHOWING, 60_000));

        rx.stop();
    }

    #[test]
    fn socketpair_scm_rights_roundtrip_and_fd_validation() {
        let mut sv = [-1i32; 2];
        // SAFETY: creates a local SOCK_SEQPACKET socketpair for testing wire transport.
        let rc =
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) };
        assert_eq!(rc, 0);
        // SAFETY: fresh descriptors from socketpair.
        let (a, b) = unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };

        let dmabuf = dummy_fd();
        let pkt = Packet {
            magic: MAGIC_BUFFER,
            version: PROTOCOL_VERSION,
            buffer: 99,
            width: 1440,
            height: 3120,
            stride: 5760,
            fourcc: 0x3432_4241,
            modifier: 0x0500_0000_0000_0001,
            ..Default::default()
        };
        send_packet(a.as_raw_fd(), &pkt, Some(dmabuf.as_raw_fd())).unwrap();
        let (got, got_fd) = recv_blocking(b.as_raw_fd());
        assert_eq!(got, pkt);
        assert!(got_fd.is_some());

        // Short packet is rejected as a protocol error.
        let short = [0u8; 16];
        // SAFETY: sends 16 bytes on our test socketpair.
        assert_eq!(unsafe { libc::send(a.as_raw_fd(), short.as_ptr().cast(), short.len(), 0) }, 16);
        assert!(matches!(recv_packet(b.as_raw_fd()), RecvPacket::Proto(ProtoError::BadLen(16))));
    }

    #[test]
    fn pre_signaled_fence_on_ebusy_clears_last_out_fence_and_backs_off() {
        let sock = format!("@oneios-scanout-test-ebusy-spin-{}", std::process::id());
        let (backend, state) = FakeBackend::new(120_000);
        let mut rx = ScanoutReceiver::start_with_backend(&sock, backend).unwrap();
        let kms_owner = rx.kms_owner();
        assert!(!kms_owner.load(Ordering::Acquire));

        let client = connect_seqpacket(&sock).unwrap();
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_HELLO, version: PROTOCOL_VERSION, ..Default::default() },
            None,
        )
        .unwrap();
        let _ = recv_blocking(client.as_raw_fd()); // READY

        let d1 = dummy_fd();
        send_packet(
            client.as_raw_fd(),
            &Packet {
                magic: MAGIC_BUFFER,
                version: PROTOCOL_VERSION,
                buffer: 1,
                width: 100,
                height: 100,
                stride: 400,
                fourcc: 0x3432_4241,
                ..Default::default()
            },
            Some(d1.as_raw_fd()),
        )
        .unwrap();

        // Frame 1 commits and stores a pre-signaled eventfd (`dummy_fd()`) as `last_out_fence`.
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 1, seq: 1, ..Default::default() },
            None,
        )
        .unwrap();
        {
            let mut s = state.0.lock().unwrap();
            while s.flipped.is_empty() {
                s = state.1.wait(s).unwrap();
            }
            assert!(kms_owner.load(Ordering::Acquire));
            // Force 3 consecutive EBUSY results on Frame 2; clearing `last_out_fence` on the first check must back
            // off for 3 x 8 ms instead of busy-spinning at 0 ms.
            s.ebusy_flips_left = 3;
        }

        let t0 = std::time::Instant::now();
        send_packet(
            client.as_raw_fd(),
            &Packet { magic: MAGIC_FRAME, version: PROTOCOL_VERSION, buffer: 1, seq: 2, ..Default::default() },
            None,
        )
        .unwrap();
        let (rel1, _) = recv_blocking(client.as_raw_fd());
        let elapsed = t0.elapsed();
        assert_eq!((rel1.magic, rel1.buffer, rel1.seq), (MAGIC_RELEASED, 1, 1));
        assert!(
            elapsed >= std::time::Duration::from_millis(15),
            "expected 8 ms backoff after clearing pre-signaled fence, got {:?}",
            elapsed
        );
        {
            let s = state.0.lock().unwrap();
            assert_eq!(s.ebusy_count, 3);
            assert_eq!(s.fence_completed_checks, 1, "last_out_fence must be cleared on the first signaled check");
            assert_eq!(s.flipped.len(), 2);
        }

        rx.stop();
        assert!(!kms_owner.load(Ordering::Acquire));
    }
}
