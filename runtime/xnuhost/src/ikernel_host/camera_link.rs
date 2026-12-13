// SPDX-License-Identifier: MIT
//! Host camera stream link for `ikernel` (`<parent of ikernel-root>/camera.sock`, `SOCK_STREAM`).
//!
//! `ikernel`'s `/dev/idroid-camera-stream` (mode byte `5`, rear) and `/dev/idroid-camera-front-stream` (mode byte `7`,
//! front), opened by `cameracaptured` via `ISP.mediacapture`, connect here. On demand, this server spawns OneiOS's
//! `bin/oneios-camera` helper ([`onecamera::link::Camera`]), sends the 16-byte `[preview_w, preview_h, still_w,
//! still_h]` LE header, and streams NV12 frames (`[tag: u8 (0=preview, 1=still), ts_ns: u64 LE, Y, UV]`) on
//! `Event::Frame` via a `Condvar` (zero polling loops).

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use onecamera::link::{Camera, Event};
use onecamera::proto::{OcFrame, OC_FRAME_BYTES_MAX, OC_ROLE_FRONT, OC_ROLE_WIDE};
use xh_core::{loge, logi};

const MODE_BACK: u8 = 5;
const MODE_FRONT: u8 = 7;
const DEFAULT_W: u32 = 1280;
const DEFAULT_H: u32 = 720;
const DEFAULT_FPS: u32 = 30;
const HEADER_LEN: usize = 9; // tag (1) + timestamp_ns (8)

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

/// Packs an NV12 frame (possibly row-padded with `stride > width`) into iDroid's tightly packed wire packet:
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
    let w = width as usize;
    let h = height as usize;
    let s = stride as usize;
    if w == 0 || h == 0 || s < w || (h & 1) != 0 {
        return false;
    }
    let y_src_bytes = s * h;
    let uv_rows = h / 2;
    let uv_src_bytes = s * uv_rows;
    if src.len() < y_src_bytes + uv_src_bytes {
        return false;
    }
    let payload = w * h + w * uv_rows;
    out.clear();
    out.reserve(HEADER_LEN + payload);
    out.push(tag);
    out.extend_from_slice(&ts_ns.to_le_bytes());
    if s == w {
        out.extend_from_slice(&src[..payload]);
    } else {
        for row in 0..h {
            let off = row * s;
            out.extend_from_slice(&src[off..off + w]);
        }
        for row in 0..uv_rows {
            let off = y_src_bytes + row * s;
            out.extend_from_slice(&src[off..off + w]);
        }
    }
    true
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
        let listener = match bind_stream(&path) {
            Ok(fd) => fd,
            Err(e) => {
                loge!("ikernel: camera: cannot listen on {}: {}", path, e);
                return None;
            }
        };
        // SAFETY: creates eventfd for clean shutdown.
        let efd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if efd < 0 {
            return None;
        }
        // SAFETY: fresh descriptor.
        let stop = unsafe { OwnedFd::from_raw_fd(efd) };
        let Ok(stop_rx) = stop.try_clone() else { return None };
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_t = stopped.clone();
        let path_t = path.clone();
        logi!("ikernel: camera: listening on {} (helper {})", path, helper_path);
        let thread = std::thread::Builder::new()
            .name("xh-ik-camera".into())
            .spawn(move || serve_loop(listener, stop_rx, stopped_t, &helper_path, &path_t))
            .ok()?;
        Some(Self { path, stop, stopped, thread: Some(thread) })
    }

    pub fn stop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let one: u64 = 1;
        // SAFETY: wakes poll(2) in serve_loop.
        unsafe { libc::write(self.stop.as_raw_fd(), (&raw const one).cast(), 8) };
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

fn serve_loop(listener: OwnedFd, stop: OwnedFd, stopped: Arc<AtomicBool>, helper_path: &str, path: &str) {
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
        stream_peer(peer, &stop, &stopped, helper_path);
    }
    logi!("ikernel: camera: stopped ({})", path);
}

fn stream_peer(peer: OwnedFd, stop: &OwnedFd, stopped: &AtomicBool, helper_path: &str) {
    // Read the 1-byte stream selector (5 = back, 7 = front).
    let mut mode = 0u8;
    let mut pfd = [
        libc::pollfd { fd: peer.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: stop.as_raw_fd(), events: libc::POLLIN, revents: 0 },
    ];
    // SAFETY: wait up to 5 s for mode byte or stop.
    if unsafe { libc::poll(pfd.as_mut_ptr(), 2, 5_000) } <= 0 || pfd[1].revents != 0 {
        return;
    }
    // SAFETY: reads 1 byte from peer.
    if unsafe { libc::read(peer.as_raw_fd(), (&raw mut mode).cast(), 1) } != 1 {
        return;
    }
    let role = match mode {
        MODE_BACK => OC_ROLE_WIDE,
        MODE_FRONT => OC_ROLE_FRONT,
        _ => return,
    };

    let Some(camera) = Camera::helper(helper_path, None) else {
        loge!("ikernel: camera: failed to start helper {}", helper_path);
        return;
    };
    let cameras = camera.list(8, Duration::from_secs(3));
    let (req_w, req_h) = cameras
        .iter()
        .find(|c| c.role == role)
        .map(|c| (c.max_width.min(DEFAULT_W).max(320), c.max_height.min(DEFAULT_H).max(240)))
        .unwrap_or((DEFAULT_W, DEFAULT_H));

    let notify = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let notify_cb = notify.clone();
    camera.listen(Some(Arc::new(move |ev| {
        let (lock, cv) = &*notify_cb;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        match ev {
            Event::Frame => st.0 = true,
            Event::State(code) if code != 0 => st.1 = true,
            _ => {}
        }
        cv.notify_all();
    })));
    if let Err(e) = camera.start(role, req_w, req_h, DEFAULT_FPS) {
        loge!("ikernel: camera: start role {} failed (errno {})", role, e);
        camera.close();
        return;
    }

    let mut frame = OcFrame::default();
    let mut raw = vec![0u8; OC_FRAME_BYTES_MAX as usize];
    let mut packet = Vec::new();
    let mut header_sent = false;
    let mut still_pending = false;

    while !stopped.load(Ordering::Acquire) {
        // Non-blocking check for guest still-shot request (byte 1) or peer disconnect.
        let mut req_b = 0u8;
        // SAFETY: MSG_DONTWAIT read of 1 byte.
        let rr = unsafe { libc::recv(peer.as_raw_fd(), (&raw mut req_b).cast(), 1, libc::MSG_DONTWAIT) };
        if rr == 0 {
            break;
        }
        if rr == 1 && req_b == 1 {
            still_pending = true;
        }

        let (lock, cv) = &*notify;
        {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            while !st.0 && !st.1 && !stopped.load(Ordering::Acquire) {
                let (guard, _) = cv.wait_timeout(st, Duration::from_millis(200)).unwrap_or_else(|e| e.into_inner());
                st = guard;
                // Check peer hangup cleanly without spinning.
                let mut chk = libc::pollfd { fd: peer.as_raw_fd(), events: libc::POLLIN | libc::POLLHUP, revents: 0 };
                if unsafe { libc::poll(&mut chk, 1, 0) } > 0 && (chk.revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
                    st.1 = true;
                    break;
                }
            }
            if st.1 {
                break;
            }
            st.0 = false;
        }
        if stopped.load(Ordering::Acquire) {
            break;
        }
        if camera.frame_for_role(role, &mut frame, &mut raw).is_err() {
            continue;
        }
        if frame.status != 0 || frame.bytes == 0 {
            continue;
        }
        if !header_sent {
            let mut dims = [0u8; 16];
            dims[0..4].copy_from_slice(&frame.width.to_le_bytes());
            dims[4..8].copy_from_slice(&frame.height.to_le_bytes());
            dims[8..12].copy_from_slice(&frame.width.to_le_bytes());
            dims[12..16].copy_from_slice(&frame.height.to_le_bytes());
            if !write_all_fd(peer.as_raw_fd(), &dims) {
                break;
            }
            header_sent = true;
            logi!("ikernel: camera: role {} streaming {}x{} NV12", role, frame.width, frame.height);
        }
        let tag = if still_pending {
            still_pending = false;
            1u8
        } else {
            0u8
        };
        let used = (frame.bytes as usize).min(raw.len());
        if pack_nv12_packet(tag, frame.timestamp_ns, frame.width, frame.height, frame.stride, &raw[..used], &mut packet)
        {
            if !write_all_fd(peer.as_raw_fd(), &packet) {
                break;
            }
        }
    }
    let _ = camera.stop();
    camera.close();
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
