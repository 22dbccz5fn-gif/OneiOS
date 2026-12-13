// SPDX-License-Identifier: MIT
//! The children's output into xnuhost.log, and the lines that say a link is up.
//!
//! ikernel listens on the panel link once backboardd opens the framebuffer and on the audio link once audiomxd opens
//! the speaker, and says so: `ikernel: panel link on 127.0.0.1:27042`, `ikernel: audio link on 127.0.0.1:27043` (the
//! C reference's text, which the Rust port keeps one to one). A process that serves a link again (backboardd
//! restarted) says it again. The GPU host says `gpu-host: listening on SOCKET`. xnuhost connects when it reads the
//! line: no connect is retried on a timer.

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd};

/// A line that says a link listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Panel(SocketAddr),
    Audio(SocketAddr),
    /// `ikernel: volume link on PATH` (when audiomxd opens the speaker's volume device)
    Volume(String),
    GpuHost,
}

/// The event a line says, if any.
pub fn parse(line: &str) -> Option<Event> {
    let addr = |rest: &str| rest.split_whitespace().next()?.parse::<SocketAddr>().ok();
    if let Some(rest) = line.strip_prefix("ikernel: panel link on ") {
        return addr(rest).map(Event::Panel);
    }
    if let Some(rest) = line.strip_prefix("ikernel: audio link on ") {
        return addr(rest).map(Event::Audio);
    }
    if let Some(rest) = line.strip_prefix("ikernel: volume link on ") {
        let p = rest.trim();
        return (p.starts_with('/') && !p.contains(' ')).then(|| Event::Volume(p.to_owned()));
    }
    if line.starts_with("gpu-host: listening on ") {
        return Some(Event::GpuHost);
    }
    None
}

/// The longest line logged whole; a longer one is cut (iOS's processes write to the same pipe).
const LINE_MAX: usize = 2048;

/// Reads `fd` until the child and its descendants close it: each line to the log (prefixed `who` unless it already
/// names its program), each event to `on_event`. Runs on its own thread.
pub fn follow(fd: OwnedFd, who: &'static str, on_event: impl Fn(Event)) {
    let file = std::fs::File::from(fd);
    let mut reader = BufReader::with_capacity(64 << 10, file);
    let mut buf = Vec::with_capacity(256);
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        while buf.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            buf.pop();
        }
        buf.truncate(LINE_MAX);
        let line = String::from_utf8_lossy(&buf);
        if line.starts_with(who) || line.starts_with("gpu-host:") || line.starts_with("ikernel:") {
            xh_core::logi!("{}", line);
        } else {
            xh_core::logi!("{}: {}", who, line);
        }
        if let Some(e) = parse(&line) {
            on_event(e);
        }
    }
}

/// Reads `fd` until a line that `wanted` takes, at most `timeout_ms` (one poll per read: a blocking wait with a
/// deadline, not a timer loop). The lines read go to the log. False: the deadline, or the pipe ended.
pub fn wait_for(fd: &OwnedFd, timeout_ms: u64, wanted: impl Fn(&str) -> bool) -> bool {
    let deadline = xh_core::time::monotonic_ms() + timeout_ms;
    let mut pending = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let left = deadline.saturating_sub(xh_core::time::monotonic_ms());
        if left == 0 {
            return false;
        }
        let mut p = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        let r = unsafe { libc::poll(&mut p, 1, left.min(i32::MAX as u64) as i32) };
        if r < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if r <= 0 {
            return false;
        }
        // SAFETY: reads into `chunk`. Only what is there: the rest of the output stays for `follow`.
        let n = unsafe { libc::read(fd.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
        if n <= 0 {
            return false;
        }
        pending.extend_from_slice(&chunk[..n as usize]);
        while let Some(end) = pending.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = pending.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line[..line.len() - 1]).into_owned();
            xh_core::logi!("{}", line);
            if wanted(&line) {
                return true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_lines() {
        assert_eq!(
            parse("ikernel: panel link on 127.0.0.1:27042"),
            Some(Event::Panel("127.0.0.1:27042".parse().unwrap()))
        );
        assert_eq!(
            parse("ikernel: audio link on 127.0.0.1:27043"),
            Some(Event::Audio("127.0.0.1:27043".parse().unwrap()))
        );
        assert_eq!(parse("gpu-host: listening on @oneios-ikernel-gpu"), Some(Event::GpuHost));
        assert_eq!(parse("ikernel: volume link on /img/volume.sock"), Some(Event::Volume("/img/volume.sock".into())));
        assert_eq!(parse("ikernel: volume link on relative"), None);
        assert_eq!(parse("ikernel: panel link: cannot listen on 127.0.0.1:27042: errno 98"), None);
        assert_eq!(parse("ikernel: panel link on nowhere"), None);
        assert_eq!(parse("launchd: hello"), None);
    }

    #[test]
    fn wait_for_a_line_then_the_rest_stays() {
        let (r, w) = {
            let mut fds = [0; 2];
            // SAFETY: a test pipe.
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            use std::os::fd::FromRawFd;
            // SAFETY: fresh descriptors.
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
        };
        let text = b"gpu-host: starting\ngpu-host: listening on @x\n";
        // SAFETY: writes to our pipe.
        unsafe { libc::write(w.as_raw_fd(), text.as_ptr().cast(), text.len()) };
        assert!(wait_for(&r, 1000, |l| parse(l) == Some(Event::GpuHost)));
        assert!(!wait_for(&r, 10, |_| true), "nothing more: the deadline");
        drop(w);
        assert!(!wait_for(&r, 1000, |_| true), "closed");
    }
}
