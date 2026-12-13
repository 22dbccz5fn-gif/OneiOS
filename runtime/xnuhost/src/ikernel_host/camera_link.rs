// SPDX-License-Identifier: MIT
//! Host camera stream link for `ikernel` (`<parent of ikernel-root>/camera.sock`, `SOCK_STREAM`).
//!
//! `ikernel`'s `/dev/idroid-camera-stream` (mode byte `5`, rear) and `/dev/idroid-camera-front-stream` (mode byte `7`,
//! front), opened by `cameracaptured` via `ISP.mediacapture`, connect here. On demand, this server spawns OneiOS's
//! `bin/oneios-camera` helper ([`onecamera::link::Camera`], which automatically selects Android AIDL `ICameraProvider`
//! HAL or Camera2 NDK with fallback), sends the 16-byte `[preview_w, preview_h, still_w, still_h]` LE header, and
//! streams NV12 frames (`[tag: u8 (0=preview, 1=still), ts_ns: u64 LE, Y, UV]`) on `Event::Frame` via `poll(2)` +
//! `eventfd` (zero polling loops).
//!
//! Rotation matches Android `SENSOR_ORIENTATION` to iOS landscape-right (`(orientation + 270) % 360`):
//! - `0°` (standard rear `90°` mount) with `stride == width`: zero-copy `sendmsg(2)` directly from the ring buffer.
//! - `90°` / `180°` (standard front `270°` mount) / `270°` (or row-padded `stride > width`): parallel multi-threaded
//!   row-strip packing/rotation (never single-threaded on the frame hot path).

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use onecamera::link::{Camera, Event};
use onecamera::proto::{
    OcCamera, OcFrame, OC_FACING_BACK, OC_FACING_FRONT, OC_FRAME_BYTES_MAX, OC_ROLE_FRONT, OC_ROLE_WIDE,
};
use xh_core::{loge, logi};

const MODE_BACK: u8 = 5;
const MODE_FRONT: u8 = 7;
const DEFAULT_W: u32 = 1280;
const DEFAULT_H: u32 = 720;
const DEFAULT_FPS: u32 = 30;
const HEADER_LEN: usize = 9; // tag (1) + timestamp_ns (8)
const START_ACK_TIMEOUT_MS: i32 = 8_000;
const STOP_ACK_TIMEOUT_MS: i32 = 2_000;

fn bind_stream(path: &str) -> io::Result<OwnedFd> {
    let cpath = CString::new(path).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = cpath.as_bytes_with_nul();
    if bytes.len() > addr.sun_path.len() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    for (d, &s) in addr.sun_path.iter_mut().zip(bytes.iter()) {
        *d = s as libc::c_char;
    }
    // SAFETY: unlinks stale socket path, binds AF_UNIX SOCK_STREAM listener.
    unsafe {
        let _ = libc::unlink(cpath.as_ptr());
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = OwnedFd::from_raw_fd(fd);
        let len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len()) as libc::socklen_t;
        if libc::bind(owned.as_raw_fd(), (&raw const addr).cast(), len) != 0 || libc::listen(owned.as_raw_fd(), 4) != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(owned)
    }
}

fn new_eventfd() -> io::Result<OwnedFd> {
    // SAFETY: creates a non-blocking, CLOEXEC eventfd.
    let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn signal_eventfd(fd: RawFd) {
    let one: u64 = 1;
    // SAFETY: writes 8 bytes to our eventfd.
    unsafe { libc::write(fd, (&raw const one).cast(), 8) };
}

fn drain_eventfd(fd: RawFd) {
    let mut val: u64 = 0;
    // SAFETY: non-blocking 8-byte read from eventfd.
    unsafe { libc::read(fd, (&raw mut val).cast(), 8) };
}

fn set_send_timeout(fd: RawFd, secs: libc::time_t) {
    let tv = libc::timeval { tv_sec: secs, tv_usec: 0 };
    // SAFETY: sets SO_SNDTIMEO on an open stream socket so a hung peer never blocks teardown.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&raw const tv).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
}

fn same_uid(fd: RawFd) -> bool {
    // SAFETY: getsockopt(SO_PEERCRED) fills ucred.
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len) == 0
            && cred.uid == libc::getuid()
    }
}

fn write_all_fd(fd: RawFd, mut data: &[u8]) -> bool {
    while !data.is_empty() {
        // SAFETY: send(MSG_NOSIGNAL) on an open stream socket.
        let n = unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), libc::MSG_NOSIGNAL) };
        if n < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        data = &data[n as usize..];
    }
    true
}

/// Zero-copy vectored write of two contiguous slices (`header` + `payload`) over `SOCK_STREAM`.
fn write_two_fd(fd: RawFd, mut first: &[u8], mut second: &[u8]) -> bool {
    while !first.is_empty() || !second.is_empty() {
        let mut iovs = [
            libc::iovec { iov_base: first.as_ptr().cast_mut().cast(), iov_len: first.len() },
            libc::iovec { iov_base: second.as_ptr().cast_mut().cast(), iov_len: second.len() },
        ];
        let (ptr, len) = if first.is_empty() {
            (iovs[1..].as_mut_ptr(), 1)
        } else if second.is_empty() {
            (iovs[..1].as_mut_ptr(), 1)
        } else {
            (iovs.as_mut_ptr(), 2)
        };
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_iov = ptr;
        hdr.msg_iovlen = len;
        // SAFETY: sendmsg(MSG_NOSIGNAL) with live slices on an open stream socket.
        let n = unsafe { libc::sendmsg(fd, &hdr, libc::MSG_NOSIGNAL) };
        if n < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        let sent = n as usize;
        if sent >= first.len() {
            let rem = sent - first.len();
            first = &[];
            second = &second[rem..];
        } else {
            first = &first[sent..];
        }
    }
    true
}

/// Maps Android `SENSOR_ORIENTATION` (`0`, `90`, `180`, `270`) to the clockwise rotation needed to match iOS's
/// landscape-right camera sensor convention (identical to iDroid `CameraLink.java`: `(mount + 270) % 360`).
/// Standard rear (`90°`) -> `0°` (zero-copy); standard front (`270°`) -> `180°`.
pub fn sensor_to_guest_rotation(sensor_orientation: u32) -> u32 {
    let snapped = (sensor_orientation / 90 * 90) % 360;
    (snapped + 270) % 360
}

/// Output `(width, height)` after applying a clockwise `rotation` (`0`, `90`, `180`, `270`).
pub fn rotated_dimensions(width: u32, height: u32, rotation: u32) -> (u32, u32) {
    if rotation == 90 || rotation == 270 {
        (height, width)
    } else {
        (width, height)
    }
}

/// Selects the best camera role, target capture resolution, and initial sensor orientation for `mode`
/// (`MODE_BACK` or `MODE_FRONT`). Falls back by lens facing if a non-standard Android device assigned a
/// different focal-length role (e.g. `Ultrawide` or `Tele3`) to its rear camera.
pub fn select_camera(mode: u8, cameras: &[OcCamera]) -> Option<(u32, u32, u32, u32)> {
    let (primary_role, wanted_facing) = match mode {
        MODE_BACK => (OC_ROLE_WIDE, OC_FACING_BACK as u32),
        MODE_FRONT => (OC_ROLE_FRONT, OC_FACING_FRONT as u32),
        _ => return None,
    };
    let chosen =
        cameras.iter().find(|c| c.role == primary_role).or_else(|| cameras.iter().find(|c| c.facing == wanted_facing));
    let (role, req_w, req_h, orientation) = match chosen {
        Some(c) => {
            let (w, h) = if c.max_width >= 2 && c.max_height >= 2 {
                (c.max_width.min(DEFAULT_W).max(320) & !1, c.max_height.min(DEFAULT_H).max(240) & !1)
            } else {
                (DEFAULT_W, DEFAULT_H)
            };
            (c.role, w, h, c.orientation)
        }
        None => {
            let default_orient = if mode == MODE_FRONT { 270 } else { 90 };
            (primary_role, DEFAULT_W, DEFAULT_H, default_orient)
        }
    };
    Some((role, req_w, req_h, orientation))
}

fn worker_count(rows: usize) -> usize {
    if rows < 32 {
        return 1;
    }
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(2, 4).min(rows)
}

/// Splits `dst` (containing `rows` rows of `row_bytes` bytes each) across parallel strips and invokes
/// `fill_strip(start_row, strip_buf)` on each strip. Uses multi-threaded workers for full frames (never
/// single-threaded on the hot path).
fn parallel_rows(dst: &mut [u8], rows: usize, row_bytes: usize, fill_strip: &(impl Fn(usize, &mut [u8]) + Sync)) {
    let workers = worker_count(rows);
    if workers <= 1 {
        fill_strip(0, dst);
        return;
    }
    let rows_per_worker = rows.div_ceil(workers);
    let chunk_bytes = rows_per_worker * row_bytes;
    std::thread::scope(|scope| {
        for (idx, strip) in dst.chunks_mut(chunk_bytes).enumerate() {
            let start_row = idx * rows_per_worker;
            scope.spawn(move || fill_strip(start_row, strip));
        }
    });
}

/// Packs and optionally rotates (`0`, `90`, `180`, `270` degrees clockwise) an NV12 frame (possibly row-padded with
/// `stride > width`) into iDroid's tightly packed wire packet:
/// `[tag: u8, ts_ns: u64 LE, Y (out_w * out_h), UV (out_w * out_h / 2)]`.
/// Preserves Cb/Cr byte order in UV pairs under all rotations and executes multi-threaded row-strip transforms for
/// full frames.
pub fn pack_nv12_rotated(
    tag: u8,
    ts_ns: u64,
    width: u32,
    height: u32,
    stride: u32,
    rotation: u32,
    src: &[u8],
    out: &mut Vec<u8>,
) -> bool {
    let w = width as usize;
    let h = height as usize;
    let s = stride as usize;
    let rot = (rotation / 90 * 90) % 360;
    if w < 2 || h < 2 || s < w || (w & 1) != 0 || (h & 1) != 0 {
        return false;
    }
    let y_src_bytes = s * h;
    let uv_rows = h / 2;
    let uv_src_bytes = s * uv_rows;
    if src.len() < y_src_bytes + uv_src_bytes {
        return false;
    }
    let src_y = &src[..y_src_bytes];
    let src_uv = &src[y_src_bytes..y_src_bytes + uv_src_bytes];
    let payload = w * h + w * uv_rows;
    out.resize(HEADER_LEN + payload, 0);
    out[0] = tag;
    out[1..HEADER_LEN].copy_from_slice(&ts_ns.to_le_bytes());

    let (dst_y, dst_uv) = out[HEADER_LEN..].split_at_mut(w * h);
    let cw = w / 2;
    let ch = h / 2;

    match rot {
        0 => {
            if s == w {
                dst_y.copy_from_slice(&src_y[..w * h]);
                dst_uv.copy_from_slice(&src_uv[..w * uv_rows]);
            } else {
                parallel_rows(dst_y, h, w, &|start_y, strip| {
                    for (local_y, dst_row) in strip.chunks_exact_mut(w).enumerate() {
                        let sy = start_y + local_y;
                        dst_row.copy_from_slice(&src_y[sy * s..sy * s + w]);
                    }
                });
                parallel_rows(dst_uv, ch, w, &|start_r, strip| {
                    for (local_r, dst_row) in strip.chunks_exact_mut(w).enumerate() {
                        let sr = start_r + local_r;
                        dst_row.copy_from_slice(&src_uv[sr * s..sr * s + w]);
                    }
                });
            }
        }
        180 => {
            let workers = worker_count(ch);
            if workers <= 1 {
                for (sy_idx, dst_row) in dst_y.chunks_exact_mut(w).enumerate() {
                    let sy = h - 1 - sy_idx;
                    let src_row = &src_y[sy * s..sy * s + w];
                    for (d, &v) in dst_row.iter_mut().zip(src_row.iter().rev()) {
                        *d = v;
                    }
                }
                for (sr_idx, dst_row) in dst_uv.chunks_exact_mut(w).enumerate() {
                    let sr = ch - 1 - sr_idx;
                    let src_row = &src_uv[sr * s..sr * s + w];
                    for (dp, sp) in dst_row.chunks_exact_mut(2).zip(src_row.chunks_exact(2).rev()) {
                        dp[0] = sp[0];
                        dp[1] = sp[1];
                    }
                }
            } else {
                // Process paired Y (2 rows) and UV (1 row) strips in one thread scope to halve per-frame thread spawns.
                let uv_rows_per_worker = ch.div_ceil(workers);
                let y_chunk_bytes = uv_rows_per_worker * 2 * w;
                let uv_chunk_bytes = uv_rows_per_worker * w;
                std::thread::scope(|scope| {
                    for (idx, (y_strip, uv_strip)) in
                        dst_y.chunks_mut(y_chunk_bytes).zip(dst_uv.chunks_mut(uv_chunk_bytes)).enumerate()
                    {
                        let start_uv = idx * uv_rows_per_worker;
                        let start_y = start_uv * 2;
                        scope.spawn(move || {
                            for (local_y, dst_row) in y_strip.chunks_exact_mut(w).enumerate() {
                                let sy = h - 1 - (start_y + local_y);
                                let src_row = &src_y[sy * s..sy * s + w];
                                for (d, &v) in dst_row.iter_mut().zip(src_row.iter().rev()) {
                                    *d = v;
                                }
                            }
                            for (local_r, dst_row) in uv_strip.chunks_exact_mut(w).enumerate() {
                                let sr = ch - 1 - (start_uv + local_r);
                                let src_row = &src_uv[sr * s..sr * s + w];
                                for (dp, sp) in dst_row.chunks_exact_mut(2).zip(src_row.chunks_exact(2).rev()) {
                                    dp[0] = sp[0];
                                    dp[1] = sp[1];
                                }
                            }
                        });
                    }
                });
            }
        }
        90 => {
            // 90 deg CW: out_w = h, out_h = w; dst(dx, dy) = src(dy, h - 1 - dx).
            parallel_rows(dst_y, w, h, &|start_dy, strip| {
                for (local_dy, dst_row) in strip.chunks_exact_mut(h).enumerate() {
                    let sx = start_dy + local_dy;
                    for (dx, d) in dst_row.iter_mut().enumerate() {
                        let sy = h - 1 - dx;
                        *d = src_y[sy * s + sx];
                    }
                }
            });
            // UV out has out_ch = cw rows of out_w = h bytes (ch UV pairs per row).
            parallel_rows(dst_uv, cw, h, &|start_dcy, strip| {
                for (local_dcy, dst_row) in strip.chunks_exact_mut(h).enumerate() {
                    let scx = start_dcy + local_dcy;
                    for (dcx, pair) in dst_row.chunks_exact_mut(2).enumerate() {
                        let scy = ch - 1 - dcx;
                        let off = scy * s + scx * 2;
                        pair[0] = src_uv[off];
                        pair[1] = src_uv[off + 1];
                    }
                }
            });
        }
        270 => {
            // 270 deg CW (90 deg CCW): out_w = h, out_h = w; dst(dx, dy) = src(w - 1 - dy, dx).
            parallel_rows(dst_y, w, h, &|start_dy, strip| {
                for (local_dy, dst_row) in strip.chunks_exact_mut(h).enumerate() {
                    let sx = w - 1 - (start_dy + local_dy);
                    for (dx, d) in dst_row.iter_mut().enumerate() {
                        *d = src_y[dx * s + sx];
                    }
                }
            });
            parallel_rows(dst_uv, cw, h, &|start_dcy, strip| {
                for (local_dcy, dst_row) in strip.chunks_exact_mut(h).enumerate() {
                    let scx = cw - 1 - (start_dcy + local_dcy);
                    for (dcx, pair) in dst_row.chunks_exact_mut(2).enumerate() {
                        let off = dcx * s + scx * 2;
                        pair[0] = src_uv[off];
                        pair[1] = src_uv[off + 1];
                    }
                }
            });
        }
        _ => return false,
    }
    true
}

/// Packs an unrotated NV12 frame (possibly row-padded with `stride > width`) into iDroid's tightly packed wire packet:
/// `[tag: u8, ts_ns: u64 LE, Y (width*height), UV (width*height/2)]`.
pub fn pack_nv12_packet(
    tag: u8,
    ts_ns: u64,
    width: u32,
    height: u32,
    stride: u32,
    src: &[u8],
    out: &mut Vec<u8>,
) -> bool {
    pack_nv12_rotated(tag, ts_ns, width, height, stride, 0, src, out)
}

type HelperFactory = Box<dyn Fn() -> Option<Camera> + Send + 'static>;

#[derive(Clone, Copy)]
struct ServerTimeouts {
    start_ack_ms: i32,
    stop_ack_ms: i32,
}

impl Default for ServerTimeouts {
    fn default() -> Self {
        Self { start_ack_ms: START_ACK_TIMEOUT_MS, stop_ack_ms: STOP_ACK_TIMEOUT_MS }
    }
}

/// Active `camera.sock` listener backed by `bin/oneios-camera`.
pub struct CameraServer {
    path: String,
    stop: OwnedFd,
    stopped: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl CameraServer {
    pub fn start(path: String, helper_path: String) -> Option<Self> {
        if !std::path::Path::new(&helper_path).is_file() {
            logi!("ikernel: camera: helper {} not present (camera.sock disabled)", helper_path);
            return None;
        }
        let helper_for_log = helper_path.clone();
        let factory: HelperFactory = Box::new(move || Camera::helper(&helper_path, None));
        let server = Self::start_with_factory(path.clone(), factory, ServerTimeouts::default())?;
        logi!("ikernel: camera: listening on {} (helper {})", path, helper_for_log);
        Some(server)
    }

    fn start_with_factory(path: String, factory: HelperFactory, timeouts: ServerTimeouts) -> Option<Self> {
        let listener = match bind_stream(&path) {
            Ok(fd) => fd,
            Err(e) => {
                loge!("ikernel: camera: cannot listen on {}: {}", path, e);
                return None;
            }
        };
        let stop = new_eventfd().ok()?;
        let Ok(stop_rx) = stop.try_clone() else { return None };
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_t = stopped.clone();
        let path_t = path.clone();
        let thread = std::thread::Builder::new()
            .name("xh-ik-camera".into())
            .spawn(move || serve_loop(listener, stop_rx, stopped_t, factory, timeouts, &path_t))
            .ok()?;
        Some(Self { path, stop, stopped, thread: Some(thread) })
    }

    pub fn stop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        signal_eventfd(self.stop.as_raw_fd());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Ok(cpath) = CString::new(self.path.as_str()) {
            // SAFETY: unlinks our socket path on shutdown.
            unsafe { libc::unlink(cpath.as_ptr()) };
        }
    }
}

impl Drop for CameraServer {
    fn drop(&mut self) {
        self.stop();
    }
}

struct HelperSession {
    camera: Camera,
    cameras: Vec<OcCamera>,
}

fn serve_loop(
    listener: OwnedFd,
    stop: OwnedFd,
    stopped: Arc<AtomicBool>,
    factory: HelperFactory,
    timeouts: ServerTimeouts,
    path: &str,
) {
    // Keep a single persistent `oneios-camera` helper across connections (it holds a camera HAL session only between
    // START and STOP) so Back <-> Front switches never spawn competing helpers against Samsung's AIDL HAL. Any wedged
    // or crashed helper is killed and reaped immediately via `Camera::close()`.
    let mut helper: Option<HelperSession> = None;
    while !stopped.load(Ordering::Acquire) {
        let mut fds = [
            libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: stop.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: blocks until a camera stream client connects or stop fires.
        let r = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if r <= 0 {
            continue;
        }
        if fds[1].revents != 0 || stopped.load(Ordering::Acquire) {
            break;
        }
        // SAFETY: accepts one SOCK_STREAM peer.
        let peer_fd = unsafe {
            libc::accept4(listener.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_CLOEXEC)
        };
        if peer_fd < 0 {
            continue;
        }
        // SAFETY: fresh descriptor.
        let peer = unsafe { OwnedFd::from_raw_fd(peer_fd) };
        if !same_uid(peer.as_raw_fd()) {
            continue;
        }
        stream_peer(peer, &listener, &stop, &stopped, &*factory, timeouts, &mut helper);
    }
    if let Some(h) = helper.take() {
        let _ = h.camera.stop();
        h.camera.close();
    }
    logi!("ikernel: camera: stopped ({})", path);
}

struct StreamNotify {
    frame_ready: AtomicBool,
    stream_err: AtomicI32,
    state_seq: AtomicU64,
    wake_fd: OwnedFd,
}

fn read_mode_byte(peer: RawFd, stop: RawFd, stopped: &AtomicBool) -> Option<u8> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if stopped.load(Ordering::Acquire) {
            return None;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return None;
        }
        let mut pfd = [
            libc::pollfd { fd: peer, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: stop, events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: bounded poll waiting for 1-byte stream selector or stop.
        let r = unsafe { libc::poll(pfd.as_mut_ptr(), 2, rem.as_millis().clamp(1, i32::MAX as u128) as i32) };
        if r < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if r == 0 || pfd[1].revents != 0 {
            return None;
        }
        let mut mode = 0u8;
        loop {
            // SAFETY: reads 1 byte from peer.
            let n = unsafe { libc::read(peer, (&raw mut mode).cast(), 1) };
            if n == 1 {
                return (mode == MODE_BACK || mode == MODE_FRONT).then_some(mode);
            }
            if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
    }
}

fn peer_already_closed(peer: RawFd) -> bool {
    let mut pfd = libc::pollfd { fd: peer, events: libc::POLLIN | libc::POLLHUP, revents: 0 };
    // SAFETY: zero-timeout check for premature peer hangup before opening HAL.
    let r = unsafe { libc::poll(&mut pfd, 1, 0) };
    r > 0 && (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
}

fn wait_stop_ack(
    camera: &Camera,
    notify: &StreamNotify,
    stop: &OwnedFd,
    stopped: &AtomicBool,
    target_seq: u64,
    timeout_ms: i32,
) -> bool {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1) as u64);
    while !stopped.load(Ordering::Acquire) {
        if camera.is_gone() {
            return false;
        }
        if notify.state_seq.load(Ordering::Acquire) >= target_seq && !camera.is_running() {
            return true;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let mut fds = [
            libc::pollfd { fd: notify.wake_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: stop.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: bounded poll waiting for helper's Kind::State stop acknowledgement.
        let r = unsafe { libc::poll(fds.as_mut_ptr(), 2, rem.as_millis().clamp(1, i32::MAX as u128) as i32) };
        if r < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if r == 0 || fds[1].revents != 0 {
            break;
        }
        if fds[0].revents != 0 {
            drain_eventfd(notify.wake_fd.as_raw_fd());
        }
    }
    !camera.is_gone() && !camera.is_running() && notify.state_seq.load(Ordering::Acquire) >= target_seq
}

fn close_helper(helper: &mut Option<HelperSession>) {
    if let Some(h) = helper.take() {
        h.camera.listen(None);
        h.camera.close();
    }
}

fn stream_peer(
    peer: OwnedFd,
    listener: &OwnedFd,
    stop: &OwnedFd,
    stopped: &AtomicBool,
    factory: &(dyn Fn() -> Option<Camera> + Send),
    timeouts: ServerTimeouts,
    helper: &mut Option<HelperSession>,
) {
    set_send_timeout(peer.as_raw_fd(), 2);
    // Read the 1-byte stream selector (5 = back, 7 = front).
    let Some(mode) = read_mode_byte(peer.as_raw_fd(), stop.as_raw_fd(), stopped) else {
        return;
    };

    if helper.as_ref().is_some_and(|h| h.camera.is_gone()) {
        logi!("ikernel: camera: previous helper exited; respawning");
        close_helper(helper);
    }
    if helper.is_none() {
        let Some(camera) = factory() else {
            loge!("ikernel: camera: failed to start helper");
            return;
        };
        let cameras = camera.list(8, Duration::from_secs(3));
        if camera.is_gone() {
            loge!("ikernel: camera: helper exited before listing cameras");
            camera.close();
            return;
        }
        if cameras.is_empty() {
            loge!("ikernel: camera: helper pid {} listed 0 cameras; recycling helper", camera.pid());
            camera.close();
            return;
        }
        *helper = Some(HelperSession { camera, cameras });
    }
    let Some(session) = helper.as_ref() else {
        return;
    };
    let Some((role, req_w, req_h, default_orientation)) = select_camera(mode, &session.cameras) else {
        return;
    };
    if peer_already_closed(peer.as_raw_fd()) {
        return;
    }

    let Ok(wake_fd) = new_eventfd() else {
        return;
    };
    let notify = Arc::new(StreamNotify {
        frame_ready: AtomicBool::new(false),
        stream_err: AtomicI32::new(0),
        state_seq: AtomicU64::new(0),
        wake_fd,
    });
    let notify_cb = notify.clone();
    session.camera.listen(Some(Arc::new(move |ev| {
        match ev {
            Event::Frame => notify_cb.frame_ready.store(true, Ordering::Release),
            Event::State(code) => {
                if code != 0 {
                    notify_cb.stream_err.store(code, Ordering::Release);
                }
                notify_cb.state_seq.fetch_add(1, Ordering::AcqRel);
            }
        }
        signal_eventfd(notify_cb.wake_fd.as_raw_fd());
    })));
    logi!(
        "ikernel: camera: mode {} -> starting role {} {}x{}@{} (helper pid {})",
        mode,
        role,
        req_w,
        req_h,
        DEFAULT_FPS,
        session.camera.pid()
    );
    if let Err(e) = session.camera.start(role, req_w, req_h, DEFAULT_FPS) {
        loge!("ikernel: camera: start role {} failed (errno {}); recycling helper", role, e);
        close_helper(helper);
        return;
    }

    let mut frame = OcFrame::default();
    let mut raw = vec![0u8; OC_FRAME_BYTES_MAX as usize];
    let mut packet = Vec::new();
    let mut header_sent = false;
    let mut stream_started = false;
    let mut recycle_helper = false;
    let mut still_pending = 0u32;
    let mut active_rotation = sensor_to_guest_rotation(default_orientation);
    let start_deadline = Instant::now() + Duration::from_millis(timeouts.start_ack_ms.max(1) as u64);

    while !stopped.load(Ordering::Acquire) {
        let poll_timeout_ms = if stream_started {
            -1
        } else {
            let rem = start_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                loge!(
                    "ikernel: camera: role {} start timed out after {} ms (helper pid {} wedged); recycling helper",
                    role,
                    timeouts.start_ack_ms,
                    session.camera.pid()
                );
                recycle_helper = true;
                break;
            }
            rem.as_millis().clamp(1, i32::MAX as u128) as i32
        };
        let mut fds = [
            libc::pollfd { fd: peer.as_raw_fd(), events: libc::POLLIN | libc::POLLHUP, revents: 0 },
            libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: stop.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: notify.wake_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: blocks event-driven until frame arrival, still request, camera switch, disconnect, stop, or start timeout.
        let r = unsafe { libc::poll(fds.as_mut_ptr(), 4, poll_timeout_ms) };
        if r < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if r == 0 && !stream_started {
            loge!(
                "ikernel: camera: role {} start timed out after {} ms (helper pid {} wedged); recycling helper",
                role,
                timeouts.start_ack_ms,
                session.camera.pid()
            );
            recycle_helper = true;
            break;
        }
        if fds[2].revents != 0 || stopped.load(Ordering::Acquire) {
            break;
        }
        // Preempt active stream immediately when guest opens a new camera connection (e.g. Back <-> Front switch).
        if fds[1].revents & libc::POLLIN != 0 {
            logi!("ikernel: camera: preempting role {} for incoming stream request", role);
            break;
        }
        if fds[0].revents != 0 {
            let mut peer_closed = (fds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0;
            if fds[0].revents & libc::POLLIN != 0 {
                let mut buf = [0u8; 16];
                loop {
                    // SAFETY: non-blocking drain of guest shutter commands (byte 1) or EOF.
                    let n =
                        unsafe { libc::recv(peer.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
                    if n == 0 {
                        peer_closed = true;
                        break;
                    }
                    if n < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::WouldBlock {
                            break;
                        }
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        peer_closed = true;
                        break;
                    }
                    for &b in &buf[..n as usize] {
                        if b == 1 {
                            still_pending = still_pending.saturating_add(1);
                        }
                    }
                }
            }
            if peer_closed {
                break;
            }
        }
        if fds[3].revents != 0 {
            drain_eventfd(notify.wake_fd.as_raw_fd());
        }
        let err = notify.stream_err.load(Ordering::Acquire);
        if err != 0 {
            loge!("ikernel: camera: role {} stream error (errno {}, helper pid {})", role, err, session.camera.pid());
            if err == libc::EPIPE {
                recycle_helper = true;
            }
            break;
        }
        if !stream_started && session.camera.is_running() {
            stream_started = true;
            let (aw, ah, afps) = session.camera.active_mode();
            logi!(
                "ikernel: camera: role {} started ({}x{}@{}, helper pid {})",
                role,
                aw,
                ah,
                afps,
                session.camera.pid()
            );
        }
        if !notify.frame_ready.swap(false, Ordering::AcqRel) {
            continue;
        }
        if session.camera.frame_for_role(role, &mut frame, &mut raw).is_err() {
            continue;
        }
        if frame.status != 0 || frame.bytes == 0 {
            continue;
        }
        stream_started = true;
        if !header_sent {
            active_rotation = sensor_to_guest_rotation(frame.orientation);
            let (out_w, out_h) = rotated_dimensions(frame.width, frame.height, active_rotation);
            let mut dims = [0u8; 16];
            dims[0..4].copy_from_slice(&out_w.to_le_bytes());
            dims[4..8].copy_from_slice(&out_h.to_le_bytes());
            dims[8..12].copy_from_slice(&out_w.to_le_bytes());
            dims[12..16].copy_from_slice(&out_h.to_le_bytes());
            if !write_all_fd(peer.as_raw_fd(), &dims) {
                break;
            }
            header_sent = true;
            logi!(
                "ikernel: camera: role {} streaming {}x{} NV12 (sensor {}°, rotate {}° -> {}x{})",
                role,
                frame.width,
                frame.height,
                frame.orientation,
                active_rotation,
                out_w,
                out_h
            );
        }
        let tag = if still_pending > 0 {
            still_pending -= 1;
            1u8
        } else {
            0u8
        };
        let used = (frame.bytes as usize).min(raw.len());
        let expected_tight = (frame.width as usize).saturating_mul(frame.height as usize) * 3 / 2;
        if active_rotation == 0 && frame.stride == frame.width && used >= expected_tight && expected_tight > 0 {
            // Zero-copy hot path for standard rear cameras (90° mount -> 0° rotation, stride == width).
            let mut hdr = [0u8; HEADER_LEN];
            hdr[0] = tag;
            hdr[1..HEADER_LEN].copy_from_slice(&frame.timestamp_ns.to_le_bytes());
            if !write_two_fd(peer.as_raw_fd(), &hdr, &raw[..expected_tight]) {
                break;
            }
        } else if pack_nv12_rotated(
            tag,
            frame.timestamp_ns,
            frame.width,
            frame.height,
            frame.stride,
            active_rotation,
            &raw[..used],
            &mut packet,
        ) && !write_all_fd(peer.as_raw_fd(), &packet)
        {
            break;
        }
    }

    // Stop Android camera capture and wait for helper's stop acknowledgement before reusing or closing so
    // HAL/NDK releases the device cleanly before a Back <-> Front switch or return to One UI. If the helper
    // is wedged (timed out on start or stop) or gone, kill and reap it immediately so HAL sessions never leak.
    if recycle_helper || session.camera.is_gone() {
        close_helper(helper);
        return;
    }
    let before_stop = notify.state_seq.load(Ordering::Acquire);
    // If Kind::Start's Kind::State has not arrived yet (before_stop == 0), expect 2 state replies (Start + Stop)
    // so a delayed Start ack is never mistaken for Stop and never leaks into the next connection.
    let target_seq = if before_stop == 0 { 2 } else { before_stop + 1 };
    let stop_ok = session.camera.stop().is_ok()
        && wait_stop_ack(&session.camera, &notify, stop, stopped, target_seq, timeouts.stop_ack_ms);
    let pid = session.camera.pid();
    session.camera.listen(None);
    if !stop_ok {
        loge!("ikernel: camera: helper pid {} did not acknowledge stop cleanly; killing and reaping", pid);
        close_helper(helper);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onecamera::proto::OC_ROLE_ULTRAWIDE;

    #[test]
    fn pack_nv12_strips_row_padding() {
        // 4x2 NV12 with stride 6 (Y: 2 rows of 6, UV: 1 row of 6).
        let mut src = vec![0u8; 6 * 2 + 6];
        src[0..4].copy_from_slice(&[1, 2, 3, 4]);
        src[6..10].copy_from_slice(&[5, 6, 7, 8]);
        src[12..16].copy_from_slice(&[9, 10, 11, 12]);
        let mut out = Vec::new();
        assert!(pack_nv12_packet(1, 0x1122_3344_5566_7788, 4, 2, 6, &src, &mut out));
        assert_eq!(out.len(), HEADER_LEN + 4 * 2 + 4);
        assert_eq!(out[0], 1);
        assert_eq!(u64::from_le_bytes(out[1..9].try_into().unwrap()), 0x1122_3344_5566_7788);
        assert_eq!(&out[9..], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    }

    #[test]
    fn sensor_rotation_matches_android_mounts() {
        assert_eq!(sensor_to_guest_rotation(90), 0); // standard rear -> zero-copy
        assert_eq!(sensor_to_guest_rotation(270), 180); // standard front -> 180 deg
        assert_eq!(sensor_to_guest_rotation(180), 90);
        assert_eq!(sensor_to_guest_rotation(0), 270);
        assert_eq!(rotated_dimensions(1280, 720, 0), (1280, 720));
        assert_eq!(rotated_dimensions(1280, 720, 180), (1280, 720));
        assert_eq!(rotated_dimensions(1280, 720, 90), (720, 1280));
        assert_eq!(rotated_dimensions(1280, 720, 270), (720, 1280));
    }

    #[test]
    fn pack_nv12_rotated_180_preserves_uv_pairs() {
        // 4x2 NV12: Y rows [1,2,3,4], [5,6,7,8]; UV row [(10,20), (30,40)].
        let src = [1u8, 2, 3, 4, 5, 6, 7, 8, 10, 20, 30, 40];
        let mut out = Vec::new();
        assert!(pack_nv12_rotated(0, 99, 4, 2, 4, 180, &src, &mut out));
        assert_eq!(out[0], 0);
        assert_eq!(u64::from_le_bytes(out[1..9].try_into().unwrap()), 99);
        // Y reversed: [8,7,6,5], [4,3,2,1]; UV pairs reversed without swapping U/V: [(30,40), (10,20)].
        assert_eq!(&out[9..], &[8, 7, 6, 5, 4, 3, 2, 1, 30, 40, 10, 20]);
    }

    #[test]
    fn pack_nv12_rotated_90_and_270_swap_dims_and_preserve_uv_pairs() {
        // 4x2 NV12 -> rotated 90 or 270 gives 2x4 NV12 (UV is 1 pair x 2 rows = 4 bytes).
        let src = [1u8, 2, 3, 4, 5, 6, 7, 8, 10, 20, 30, 40];
        let mut out90 = Vec::new();
        assert!(pack_nv12_rotated(1, 7, 4, 2, 4, 90, &src, &mut out90));
        // 90 deg CW: dst(dx, dy) = src(dy, 1 - dx)
        // dy=0: [5, 1], dy=1: [6, 2], dy=2: [7, 3], dy=3: [8, 4]
        // UV: dcy=0 -> (10,20), dcy=1 -> (30,40)
        assert_eq!(&out90[9..], &[5, 1, 6, 2, 7, 3, 8, 4, 10, 20, 30, 40]);

        let mut out270 = Vec::new();
        assert!(pack_nv12_rotated(1, 7, 4, 2, 4, 270, &src, &mut out270));
        // 270 deg CW: dst(dx, dy) = src(3 - dy, dx)
        // dy=0: [4, 8], dy=1: [3, 7], dy=2: [2, 6], dy=3: [1, 5]
        // UV: dcy=0 -> (30,40), dcy=1 -> (10,20)
        assert_eq!(&out270[9..], &[4, 8, 3, 7, 2, 6, 1, 5, 30, 40, 10, 20]);
    }

    #[test]
    fn pack_nv12_parallel_strip_path_matches_expected_for_large_frame() {
        // 64x64 exercises the multi-threaded strip path (>= 32 rows) for both Y (64 rows) and UV (32 rows).
        let (w, h) = (64usize, 64usize);
        let mut src = vec![0u8; w * h * 3 / 2];
        for y in 0..h {
            for x in 0..w {
                src[y * w + x] = ((x + y * 3) & 0xff) as u8;
            }
        }
        for r in 0..h / 2 {
            for p in 0..w / 2 {
                let off = w * h + r * w + p * 2;
                src[off] = (r * 2 + p) as u8; // U
                src[off + 1] = (200u8).wrapping_sub((r + p) as u8); // V
            }
        }
        let mut out = Vec::new();
        assert!(pack_nv12_rotated(0, 1234, w as u32, h as u32, w as u32, 180, &src, &mut out));
        assert_eq!(out.len(), HEADER_LEN + src.len());
        // Check corners of Y and UV after 180 deg rotation.
        assert_eq!(out[HEADER_LEN], src[(h - 1) * w + (w - 1)]);
        assert_eq!(out[HEADER_LEN + w * h - 1], src[0]);
        let uv_dst = &out[HEADER_LEN + w * h..];
        let last_uv = w * h + (h / 2 - 1) * w + (w / 2 - 1) * 2;
        assert_eq!(&uv_dst[0..2], &src[last_uv..last_uv + 2]);
        assert_eq!(&uv_dst[w * (h / 2) - 2..w * (h / 2)], &src[w * h..w * h + 2]);
    }

    #[test]
    fn select_camera_falls_back_by_facing_and_handles_zero_max_size() {
        let uw_only = [OcCamera {
            role: OC_ROLE_ULTRAWIDE,
            facing: OC_FACING_BACK as u32,
            orientation: 90,
            max_width: 1920,
            max_height: 1080,
            ..Default::default()
        }];
        assert_eq!(select_camera(MODE_BACK, &uw_only), Some((OC_ROLE_ULTRAWIDE, 1280, 720, 90)));

        let front_zero =
            [OcCamera { role: OC_ROLE_FRONT, facing: OC_FACING_FRONT as u32, orientation: 270, ..Default::default() }];
        assert_eq!(select_camera(MODE_FRONT, &front_zero), Some((OC_ROLE_FRONT, 1280, 720, 270)));

        assert_eq!(select_camera(99, &uw_only), None);
    }

    #[test]
    fn write_two_fd_streams_zero_copy_packet() {
        let mut fds = [-1i32; 2];
        // SAFETY: creates a local Unix stream socketpair for testing write_two_fd.
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) },
            0
        );
        let tx = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let rx = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        let mut hdr = [0u8; HEADER_LEN];
        hdr[0] = 1;
        hdr[1..HEADER_LEN].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        let payload = [10u8, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120];
        assert!(write_two_fd(tx.as_raw_fd(), &hdr, &payload));
        drop(tx);

        let mut got = vec![0u8; HEADER_LEN + payload.len()];
        let mut off = 0;
        while off < got.len() {
            let n = unsafe { libc::read(rx.as_raw_fd(), got[off..].as_mut_ptr().cast(), got.len() - off) };
            assert!(n > 0);
            off += n as usize;
        }
        assert_eq!(got[0], 1);
        assert_eq!(u64::from_le_bytes(got[1..9].try_into().unwrap()), 0x0102_0304_0506_0708);
        assert_eq!(&got[9..], &payload);
    }

    fn spawn_inproc_helper(
        hang_on_start: bool,
        spawns: Arc<AtomicU64>,
        live: Arc<AtomicU64>,
        joins: Arc<std::sync::Mutex<Vec<JoinHandle<()>>>>,
    ) -> Option<Camera> {
        use onecamera::core::Core;
        use onecamera::msg::{self, Kind, Msg};
        use onecamera::pod::Pod;
        use onecamera::proto::{Role, OC_MAX_CAMERAS};
        use onecamera::ring::CAM_RING_VERSION;
        use std::os::fd::AsFd;

        let (ours, theirs) = xh_core::fd::socket_pair(libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC).ok()?;
        let camera = Camera::from_socket(ours, 0)?;
        spawns.fetch_add(1, Ordering::AcqRel);
        live.fetch_add(1, Ordering::AcqRel);
        let live_t = live.clone();
        let handle = std::thread::spawn(move || {
            let fd = theirs.as_raw_fd();
            let on_frame = Box::new(move |seq: u64| {
                // SAFETY: `theirs` stays alive until this helper thread returns after Core::stop().
                let ch = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
                let _ = msg::send(ch, &Msg { seq, ..Msg::new(Kind::Frame) }, &[], None);
            });
            let mut core = Core::new(Some("test"), Some(on_frame), None).expect("test core");
            core.list().expect("test list");
            let ring = core.ring_fd().expect("ring fd");
            msg::send(theirs.as_fd(), &Msg { a: CAM_RING_VERSION, ..Msg::new(Kind::Hello) }, &[], Some(ring.as_fd()))
                .expect("hello");
            drop(ring);
            let list: Vec<OcCamera> = core
                .cameras()
                .iter()
                .filter(|c| c.role != Role::Other && c.role != Role::None)
                .take(OC_MAX_CAMERAS as usize)
                .map(|c| c.to_wire())
                .collect();
            let payload: Vec<u8> = list.iter().flat_map(|c| c.as_bytes().to_vec()).collect();
            msg::send(theirs.as_fd(), &Msg { a: list.len() as u32, ..Msg::new(Kind::Cameras) }, &payload, None)
                .expect("cameras");

            loop {
                let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                let r = unsafe { libc::poll(&mut pfd, 1, -1) };
                if r <= 0 {
                    break;
                }
                let mut m = Msg::default();
                let got = unsafe {
                    libc::recv(fd, m.as_bytes_mut().as_mut_ptr().cast(), std::mem::size_of::<Msg>(), libc::MSG_DONTWAIT)
                };
                if got <= 0 {
                    break;
                }
                match Kind::from_wire(m.kind) {
                    Some(Kind::Start) => {
                        if hang_on_start {
                            // Simulate a helper wedged inside HalBackend::open until its socket closes.
                            loop {
                                let mut wait_hup = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                                let _ = unsafe { libc::poll(&mut wait_hup, 1, -1) };
                                if (wait_hup.revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
                                    break;
                                }
                                let mut drain = [0u8; 64];
                                let n = unsafe {
                                    libc::recv(fd, drain.as_mut_ptr().cast(), drain.len(), libc::MSG_DONTWAIT)
                                };
                                if n <= 0 {
                                    break;
                                }
                            }
                            break;
                        }
                        let rc = match core.by_role(m.a) {
                            Some(i) => core.start(i, m.b as i32, m.c as i32, m.d as i32),
                            None => Err(libc::ENODEV),
                        };
                        let st = Msg {
                            status: rc.err().unwrap_or(0) as u32,
                            a: u32::from(core.running()),
                            b: core.width() as u32,
                            c: core.height() as u32,
                            d: core.fps() as u32,
                            ..Msg::new(Kind::State)
                        };
                        let _ = msg::send(theirs.as_fd(), &st, &[], None);
                    }
                    Some(Kind::Stop) => {
                        core.stop();
                        let st = Msg { status: 0, a: 0, ..Msg::new(Kind::State) };
                        let _ = msg::send(theirs.as_fd(), &st, &[], None);
                    }
                    _ => {}
                }
            }
            core.stop();
            drop(theirs);
            live_t.fetch_sub(1, Ordering::AcqRel);
        });
        joins.lock().unwrap().push(handle);
        Some(camera)
    }

    fn connect_unix_client(path: &str) -> std::os::unix::net::UnixStream {
        let s = std::os::unix::net::UnixStream::connect(path).expect("connect camera.sock");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        s
    }

    #[test]
    fn camera_server_handshake_streams_and_reuses_single_helper_across_back_and_front_switch() {
        use std::io::{Read, Write};

        let sock_path = format!("/tmp/oneios-cam-link-test-{}-reuse.sock", std::process::id());
        let spawns = Arc::new(AtomicU64::new(0));
        let live = Arc::new(AtomicU64::new(0));
        let joins = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (spawns_f, live_f, joins_f) = (spawns.clone(), live.clone(), joins.clone());

        let mut server = CameraServer::start_with_factory(
            sock_path.clone(),
            Box::new(move || spawn_inproc_helper(false, spawns_f.clone(), live_f.clone(), joins_f.clone())),
            ServerTimeouts::default(),
        )
        .expect("start CameraServer");

        // 1. Back camera (mode 5): 16-byte header -> preview frame (tag 0) -> shutter (byte 1) -> still frame (tag 1).
        let mut back = connect_unix_client(&sock_path);
        back.write_all(&[MODE_BACK]).unwrap();
        let mut hdr = [0u8; 16];
        back.read_exact(&mut hdr).unwrap();
        let pw = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let ph = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        let sw = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
        let sh = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
        assert_eq!((pw, ph, sw, sh), (1280, 720, 1280, 720));

        let payload_len = (pw as usize) * (ph as usize) * 3 / 2;
        let mut pkt = vec![0u8; HEADER_LEN + payload_len];
        back.read_exact(&mut pkt).unwrap();
        assert_eq!(pkt[0], 0); // preview tag
        assert_ne!(u64::from_le_bytes(pkt[1..9].try_into().unwrap()), 0);

        back.write_all(&[1u8]).unwrap();
        let mut saw_still = false;
        for _ in 0..8 {
            back.read_exact(&mut pkt).unwrap();
            if pkt[0] == 1 {
                saw_still = true;
                break;
            }
        }
        assert!(saw_still, "expected still frame with tag 1 after shutter byte");
        assert_eq!(spawns.load(Ordering::Acquire), 1);

        // 2. Front camera (mode 7) connects while back is still open: preempts back and REUSES the same helper.
        let mut front = connect_unix_client(&sock_path);
        front.write_all(&[MODE_FRONT]).unwrap();
        front.read_exact(&mut hdr).unwrap();
        let fw = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let fh = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        assert_eq!((fw, fh), (1280, 720));
        front.read_exact(&mut pkt).unwrap();
        assert_eq!(pkt[0], 0);
        assert_eq!(spawns.load(Ordering::Acquire), 1, "Back <-> Front switch must reuse single persistent helper");

        drop(back);
        drop(front);
        server.stop();
        for h in joins.lock().unwrap().drain(..) {
            h.join().unwrap();
        }
        assert_eq!(live.load(Ordering::Acquire), 0, "zero leaked helpers after CameraServer::stop()");
    }

    #[test]
    fn camera_server_kills_wedged_helper_on_start_timeout_and_recovers_on_next_open() {
        use std::io::{Read, Write};

        let sock_path = format!("/tmp/oneios-cam-link-test-{}-wedge.sock", std::process::id());
        let spawns = Arc::new(AtomicU64::new(0));
        let live = Arc::new(AtomicU64::new(0));
        let joins = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (spawns_f, live_f, joins_f) = (spawns.clone(), live.clone(), joins.clone());

        let mut server = CameraServer::start_with_factory(
            sock_path.clone(),
            Box::new(move || {
                // First helper wedges on Kind::Start (reproducing Boot #15 pid 929); second helper works normally.
                let is_first = spawns_f.load(Ordering::Acquire) == 0;
                spawn_inproc_helper(is_first, spawns_f.clone(), live_f.clone(), joins_f.clone())
            }),
            ServerTimeouts { start_ack_ms: 150, stop_ack_ms: 150 },
        )
        .expect("start CameraServer");

        // First client hits wedged helper -> server times out start, closes/kills wedged helper, closes peer.
        let mut first = connect_unix_client(&sock_path);
        first.write_all(&[MODE_BACK]).unwrap();
        let mut hdr = [0u8; 16];
        assert!(first.read_exact(&mut hdr).is_err(), "wedged helper must fail cleanly after start timeout");
        drop(first);

        // Second client immediately spawns a fresh helper and streams frames cleanly.
        let mut second = connect_unix_client(&sock_path);
        second.write_all(&[MODE_BACK]).unwrap();
        second.read_exact(&mut hdr).unwrap();
        let pw = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let ph = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        assert_eq!((pw, ph), (1280, 720));
        let mut pkt = vec![0u8; HEADER_LEN + (pw as usize) * (ph as usize) * 3 / 2];
        second.read_exact(&mut pkt).unwrap();
        assert_eq!(pkt[0], 0);
        assert_eq!(spawns.load(Ordering::Acquire), 2, "wedged helper must be replaced by a fresh one");

        drop(second);
        server.stop();
        for h in joins.lock().unwrap().drain(..) {
            h.join().unwrap();
        }
        assert_eq!(live.load(Ordering::Acquire), 0, "zero leaked helpers after wedged recovery + stop");
    }

    #[test]
    fn camera_server_reopens_cleanly_after_stop_and_recycles_empty_list_helper() {
        use onecamera::msg::{self, Kind, Msg};
        use onecamera::ring::CAM_RING_VERSION;
        use std::io::{Read, Write};
        use std::os::fd::AsFd;

        let sock_path = format!("/tmp/oneios-cam-link-test-{}-reopen.sock", std::process::id());
        let spawns = Arc::new(AtomicU64::new(0));
        let live = Arc::new(AtomicU64::new(0));
        let joins = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (spawns_f, live_f, joins_f) = (spawns.clone(), live.clone(), joins.clone());

        let mut server = CameraServer::start_with_factory(
            sock_path.clone(),
            Box::new(move || {
                // First helper lists 0 cameras (must be recycled); second helper serves Back -> Stop -> Front -> Back.
                if spawns_f.load(Ordering::Acquire) == 0 {
                    let (ours, theirs) = xh_core::fd::socket_pair(libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC).ok()?;
                    let camera = Camera::from_socket(ours, 0)?;
                    spawns_f.fetch_add(1, Ordering::AcqRel);
                    live_f.fetch_add(1, Ordering::AcqRel);
                    let live_t = live_f.clone();
                    let handle = std::thread::spawn(move || {
                        let ring = onecamera::ring::RingWriter::create(4, OC_FRAME_BYTES_MAX).unwrap();
                        let rfd = ring.fd().try_clone_to_owned().unwrap();
                        let _ = msg::send(
                            theirs.as_fd(),
                            &Msg { a: CAM_RING_VERSION, ..Msg::new(Kind::Hello) },
                            &[],
                            Some(rfd.as_fd()),
                        );
                        let _ = msg::send(theirs.as_fd(), &Msg { a: 0, ..Msg::new(Kind::Cameras) }, &[], None);
                        let mut buf = [0u8; 32];
                        let _ = msg::recv(theirs.as_fd(), &mut buf);
                        drop(theirs);
                        live_t.fetch_sub(1, Ordering::AcqRel);
                    });
                    joins_f.lock().unwrap().push(handle);
                    return Some(camera);
                }
                spawn_inproc_helper(false, spawns_f.clone(), live_f.clone(), joins_f.clone())
            }),
            ServerTimeouts::default(),
        )
        .expect("start CameraServer");

        // Attempt 1 hits 0-camera helper -> closed cleanly and helper recycled.
        let mut empty_client = connect_unix_client(&sock_path);
        empty_client.write_all(&[MODE_BACK]).unwrap();
        let mut hdr = [0u8; 16];
        assert!(empty_client.read_exact(&mut hdr).is_err());
        drop(empty_client);

        // Attempt 2..4: Back -> clean Stop -> Front -> clean Stop -> Back, all reusing the second helper.
        for mode in [MODE_BACK, MODE_FRONT, MODE_BACK] {
            let mut client = connect_unix_client(&sock_path);
            client.write_all(&[mode]).unwrap();
            client.read_exact(&mut hdr).unwrap();
            let w = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
            let h = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
            assert_eq!((w, h), (1280, 720));
            let mut pkt = vec![0u8; HEADER_LEN + (w as usize) * (h as usize) * 3 / 2];
            client.read_exact(&mut pkt).unwrap();
            assert_eq!(pkt[0], 0);
            drop(client);
        }
        assert_eq!(
            spawns.load(Ordering::Acquire),
            2,
            "empty helper recycled once; persistent helper reused across reopen"
        );

        server.stop();
        for h in joins.lock().unwrap().drain(..) {
            h.join().unwrap();
        }
        assert_eq!(live.load(Ordering::Acquire), 0);
    }
}
