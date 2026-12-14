// SPDX-License-Identifier: MIT
//! Native AWDL uses a Linux Ethernet TAP and the same Wonder and protocol engines as hosted XNU.
use std::ffi::{c_char, c_void, CStr};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Instant;

use onebridges::proto::wire::Wire;
use onebridges::wifi::awdl::{awdl_data_token, tx_outcome, AwdlSession};
use onebridges::wifi::proto::{OwAwdlEnable, OwAwdlRx, OwAwdlTx, OW_AWDL_RX, OW_AWDL_RX_HAS_TSF};
use onebridges::wifi::wlan::PhoneWonder;
use onebridges::wifi::wonder::freq_ok;

use super::awdl_tap::{AwdlTap, FRAME_MAX};
use super::net_uplink::{listen_seqpacket, CTL_REPLY};
use xh_core::{loge, logi};

const OP: u16 = 17;
const LIMIT: usize = 4096;
const MAX_CLIENTS: usize = 16;
const CREATE: i32 = 94;
const DELETE: i32 = 95;
const CAPS: i32 = 12;
const VIF_STATE: i32 = 503;
const P2P_OPTIONS: i32 = 389;

struct Request<'a> {
    parent: bool,
    set: bool,
    kind: i32,
    val: i32,
    len: usize,
    input: &'a [u8],
}

impl<'a> Request<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        let (hdr, input) = data.split_at_checked(12)?;
        let len = u16::from_le_bytes(hdr[2..4].try_into().ok()?) as usize;
        let set = hdr[1] == 1;
        if hdr[0] > 1 || hdr[1] > 1 || len > LIMIT || input.len() != if set { len } else { 0 } {
            return None;
        }
        Some(Self {
            parent: hdr[0] == 0,
            set,
            kind: i32::from_le_bytes(hdr[4..8].try_into().ok()?),
            val: i32::from_le_bytes(hdr[8..12].try_into().ok()?),
            len,
            input,
        })
    }
}

unsafe extern "C" {
    fn oneios_native_awdl_new(
        ctx: *mut c_void,
        mac: *const u8,
        channels: u16,
        infra: u16,
        country: *const u8,
        now: u64,
    ) -> *mut c_void;
    fn oneios_native_awdl_free(core: *mut c_void);
    fn oneios_native_awdl_request(
        core: *mut c_void,
        parent: i32,
        set: i32,
        kind: i32,
        val: *mut i32,
        data: *mut u8,
        len: *mut u32,
        capacity: u32,
        now: u64,
    ) -> i32;
    fn oneios_native_awdl_infra(core: *mut c_void, freq: u16, now: u64);
    fn oneios_native_awdl_timer(core: *mut c_void, now: u64) -> u64;
    fn oneios_native_awdl_output(core: *mut c_void, eth: *mut u8, len: usize, now: u64);
    fn oneios_native_awdl_rx(core: *mut c_void, frame: *const u8, len: usize, tsf: u64, freq: u16, rssi: i8, now: u64);
    fn oneios_native_awdl_done(core: *mut c_void, token: u16, outcome: i32, now: u64);
}

struct Radio {
    wonder: AwdlSession<PhoneWonder>,
    tap: AwdlTap,
    mac: [u8; 6],
    infra: u16,
    channels: u16,
    completions: Vec<(u16, u8)>,
}

// C calls these synchronously, exclusively on the worker, with the stable Box<Radio> pointer.
#[unsafe(no_mangle)]
unsafe extern "C" fn native_awdl_radio_start(ctx: *mut Radio, air: *mut u8) -> i32 {
    let radio = unsafe { &mut *ctx };
    let requested = if freq_ok(u32::from(radio.infra)) { radio.infra } else { 5745 };
    let state = radio.wonder.enable(&OwAwdlEnable { enable: 1, freq_mhz: requested, mac: radio.mac, pad: 0 });
    if state.running == 0 {
        return if state.error == 0 { libc::EIO } else { -state.error };
    }
    if state.mac == [0; 6] || state.mac[0] & 1 != 0 {
        radio.wonder.disable();
        return libc::EADDRNOTAVAIL;
    }
    unsafe { std::ptr::copy_nonoverlapping(state.mac.as_ptr(), air, 6) };
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn native_awdl_radio_stop(ctx: *mut Radio) {
    let radio = unsafe { &mut *ctx };
    radio.wonder.disable();
    radio.completions.clear();
}

#[unsafe(no_mangle)]
unsafe extern "C" fn native_awdl_tune(ctx: *mut Radio, freq: u16) {
    let radio = unsafe { &mut *ctx };
    if freq_ok(u32::from(freq)) && freq != radio.wonder.active_freq() {
        let _ = radio.wonder.set_channel_with_dwell(freq, 65_536);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn native_awdl_transmit(
    ctx: *mut Radio,
    frame: *const u8,
    len: usize,
    freq: u16,
    dwell: u64,
    no_ack: i32,
) -> i32 {
    let radio = unsafe { &mut *ctx };
    let frame = unsafe { std::slice::from_raw_parts(frame, len) };
    let freq = if freq_ok(u32::from(freq)) { freq } else { radio.wonder.active_freq() };
    let hdr = OwAwdlTx { freq_mhz: freq, flags: u16::from(no_ack != 0), stay_us: dwell.min(u32::MAX as u64) as u32 };
    // The shared TX helper attempts transmission even if retuning fails. Keep native frames in their intended slot.
    let result = if freq == radio.wonder.active_freq() {
        radio.wonder.tx(&hdr, frame)
    } else {
        radio.wonder.set_channel_with_dwell(freq, hdr.stay_us).and_then(|()| radio.wonder.tx(&hdr, frame))
    };
    if let Some(token) = awdl_data_token(frame) {
        // The core marks the frame in flight after returning from this callback.
        radio.completions.push((token, tx_outcome(result)));
        return 0;
    }
    result.err().unwrap_or(0)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn native_awdl_deliver(ctx: *mut Radio, frame: *const u8, len: usize) {
    let radio = unsafe { &mut *ctx };
    let frame = unsafe { std::slice::from_raw_parts(frame, len) };
    let _ = radio.tap.write_frame(frame);
}

#[unsafe(no_mangle)]
unsafe extern "C" fn native_awdl_log(_: *mut Radio, line: *const c_char) {
    let line = unsafe { CStr::from_ptr(line) };
    logi!("ikernel: native awdl: {}", line.to_string_lossy());
}

struct Worker {
    radio: Box<Radio>,
    core: Option<NonNull<c_void>>,
    started: Instant,
    powered: bool,
    country: [u8; 2],
    created: bool,
}

impl Worker {
    fn now(&self) -> u64 {
        self.started.elapsed().as_micros() as u64
    }

    fn clear(&mut self) {
        self.created = false;
        if let Some(core) = self.core.take() {
            // Frees the core before its callback context can be dropped.
            unsafe { oneios_native_awdl_free(core.as_ptr()) };
        }
    }

    fn station(&mut self, powered: bool, freq: u16) {
        self.powered = powered;
        if !powered {
            self.clear();
        }
        if self.radio.infra != freq {
            self.radio.infra = freq;
            if let Some(core) = self.core {
                unsafe { oneios_native_awdl_infra(core.as_ptr(), freq, self.now()) };
            }
        }
    }

    fn request(&mut self, request: Request<'_>) -> Result<(i32, Vec<u8>), i32> {
        let Request { parent, set, kind, mut val, len, input } = request;
        if parent && !set && kind == CAPS {
            let mut caps = vec![0; len.min(12)];
            if let Some(byte) = caps.get_mut(4) {
                *byte = 1;
            }
            return Ok((val, caps));
        }
        if !self.powered {
            return Err(libc::ENETDOWN);
        }
        if parent && set && kind == CREATE {
            if input.len() != 32 || input[..4] != [0; 4] || input[4] & 1 != 0 || input[12..16] != 6u32.to_le_bytes() {
                return Err(libc::EINVAL);
            }
            self.created = true;
            let mut data = input.to_vec();
            data[4..10].copy_from_slice(&self.radio.mac);
            data[16..].fill(0);
            data[16..21].copy_from_slice(b"awdl0");
            return Ok((val, data));
        }
        if set && kind == DELETE {
            if input.len() != 20 || input[..4] != 1u32.to_le_bytes() || !input[4..].starts_with(b"awdl0\0") {
                return Err(libc::EINVAL);
            }
            self.clear();
            return Ok((val, Vec::new()));
        }
        if parent && !matches!(kind, VIF_STATE | P2P_OPTIONS) {
            return Err(libc::EOPNOTSUPP);
        }
        if !parent && !self.created {
            return Err(libc::ENXIO);
        }
        let now = self.now();
        if self.core.is_none() {
            let radio = &mut *self.radio;
            let mac = radio.mac;
            self.core = NonNull::new(unsafe {
                oneios_native_awdl_new(
                    (radio as *mut Radio).cast(),
                    mac.as_ptr(),
                    radio.channels,
                    radio.infra,
                    self.country.as_ptr(),
                    now,
                )
            });
        }
        let core = self.core.ok_or(libc::ENOMEM)?;
        let mut data = vec![0; len];
        data[..input.len()].copy_from_slice(input);
        let mut written = input.len() as u32;
        let rc = unsafe {
            oneios_native_awdl_request(
                core.as_ptr(),
                i32::from(parent),
                i32::from(set),
                kind,
                &mut val,
                data.as_mut_ptr(),
                &mut written,
                len as u32,
                now,
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        data.truncate(if set { 0 } else { written as usize });
        Ok((val, data))
    }

    fn timer(&mut self) -> i32 {
        let Some(core) = self.core else { return -1 };
        let now = self.now();
        for (token, outcome) in self.radio.completions.drain(..) {
            unsafe { oneios_native_awdl_done(core.as_ptr(), token, i32::from(outcome), now) };
        }
        let next = unsafe { oneios_native_awdl_timer(core.as_ptr(), now) };
        if !self.radio.completions.is_empty() {
            return 0;
        }
        if next == u64::MAX {
            return -1;
        }
        next.saturating_sub(self.now()).div_ceil(1000).clamp(1, i32::MAX as u64) as i32
    }

    fn read_tap(&mut self) {
        let mut frame = [0; FRAME_MAX];
        for _ in 0..32 {
            let Ok(n) = self.radio.tap.read_frame(&mut frame) else { break };
            if n == 0 {
                break;
            }
            if let Some(core) = self.core.filter(|_| self.radio.wonder.is_running()) {
                unsafe { oneios_native_awdl_output(core.as_ptr(), frame.as_mut_ptr(), n, self.now()) };
            }
        }
    }

    fn read_radio(&mut self) {
        let Some(core) = self.core else { return };
        let mut frame = [0; 8192];
        for _ in 0..32 {
            match self.radio.wonder.recv_once(0, &mut frame) {
                Ok(Some(packet)) => {
                    let Some((OW_AWDL_RX, payload)) = onebridges::wifi::awdl::parse_guest_control(&packet) else {
                        continue;
                    };
                    let Some((hdr, mpdu)) = payload.split_at_checked(OwAwdlRx::SIZE) else { continue };
                    let Some(rx) = OwAwdlRx::parse(hdr) else { continue };
                    let tsf = if rx.flags & OW_AWDL_RX_HAS_TSF != 0 { rx.tsf_us } else { 0 };
                    unsafe {
                        oneios_native_awdl_rx(
                            core.as_ptr(),
                            mpdu.as_ptr(),
                            mpdu.len(),
                            tsf,
                            rx.freq_mhz,
                            rx.rssi_dbm,
                            self.now(),
                        );
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    loge!("ikernel: native awdl: Wonder receive failed ({error})");
                    self.clear();
                    break;
                }
            }
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.clear();
    }
}

pub(super) struct AwdlLink {
    pub(super) wake: Arc<OwnedFd>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    path: String,
}

impl AwdlLink {
    pub(super) fn start(
        station: &str,
        scratch: &str,
        mac: [u8; 6],
        country: [u8; 2],
        state: impl Fn() -> (bool, u16) + Send + 'static,
    ) -> io::Result<Option<Self>> {
        let Some(ops) = PhoneWonder::open() else { return Ok(None) };
        let mut wonder = AwdlSession::new(ops, station, mac);
        let caps = wonder.probe();
        if caps.capable == 0 {
            return Ok(None);
        }
        let tap = AwdlTap::open(mac)?;
        let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let wake = Arc::new(unsafe { OwnedFd::from_raw_fd(raw) });
        let stop = Arc::new(AtomicBool::new(false));
        let path = format!("{scratch}/awdl.sock");
        let listener = listen_seqpacket(&path)?;
        let radio = Box::new(Radio {
            wonder,
            tap,
            mac,
            infra: 0,
            channels: (caps.channels_mask & 7) as u16,
            completions: Vec::new(),
        });
        let (wake_fd, stopping) = (wake.clone(), stop.clone());
        let thread = std::thread::Builder::new().name("ikernel-awdl".into()).spawn(move || {
            let mut worker =
                Worker { radio, core: None, started: Instant::now(), powered: false, country, created: false };
            serve(&mut worker, listener, wake_fd, stopping, state);
        });
        match thread {
            Ok(thread) => {
                logi!("ikernel: native awdl: awdl0 TAP and {path} ready");
                Ok(Some(Self { wake, stop, thread: Some(thread), path }))
            }
            Err(error) => {
                let _ = std::fs::remove_file(path);
                Err(error)
            }
        }
    }
}

pub(super) fn wake(fd: RawFd) {
    let one = 1u64;
    unsafe { libc::write(fd, (&raw const one).cast(), size_of::<u64>()) };
}

impl Drop for AwdlLink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        wake(self.wake.as_raw_fd());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

fn pollfd(fd: RawFd) -> libc::pollfd {
    libc::pollfd { fd, events: libc::POLLIN, revents: 0 }
}

fn serve(
    worker: &mut Worker,
    listener: OwnedFd,
    wake: Arc<OwnedFd>,
    stop: Arc<AtomicBool>,
    state: impl Fn() -> (bool, u16),
) {
    let mut clients = Vec::<(OwnedFd, Instant)>::with_capacity(MAX_CLIENTS);
    let mut fds = Vec::with_capacity(4 + MAX_CLIENTS);
    while !stop.load(Ordering::Acquire) {
        let (powered, freq) = state();
        worker.station(powered, freq);
        let timeout = worker.timer();
        let timeout = clients.first().map_or(timeout, |(_, expires)| {
            let due = expires.saturating_duration_since(Instant::now()).as_micros().div_ceil(1000).min(i32::MAX as u128)
                as i32;
            if timeout < 0 {
                due
            } else {
                timeout.min(due)
            }
        });
        fds.clear();
        fds.extend([
            pollfd(wake.as_raw_fd()),
            pollfd(listener.as_raw_fd()),
            pollfd(worker.radio.tap.as_raw_fd()),
            pollfd(worker.radio.wonder.rx_handle().unwrap_or(-1)),
        ]);
        fds.extend(clients.iter().map(|(fd, _)| pollfd(fd.as_raw_fd())));
        if let Err(error) = xh_core::fd::poll_slice(&mut fds, timeout, false) {
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            loge!("ikernel: native awdl: poll failed: {error}");
            break;
        }
        if stop.load(Ordering::Acquire) {
            break;
        }
        if fds[0].revents != 0 {
            let mut count = 0u64;
            unsafe { libc::read(wake.as_raw_fd(), (&raw mut count).cast(), size_of::<u64>()) };
            let (powered, freq) = state();
            worker.station(powered, freq);
        }
        if fds[2].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            loge!("ikernel: native awdl: TAP became unavailable");
            break;
        }
        if fds[2].revents & libc::POLLIN != 0 {
            worker.read_tap();
        }
        if fds[3].revents != 0 {
            worker.read_radio();
        }
        let now = Instant::now();
        let mut ready = fds[4..].iter();
        clients.retain(|(fd, expires)| {
            let Some(poll) = ready.next() else { return false };
            if poll.revents & libc::POLLIN != 0 {
                respond(fd.as_raw_fd(), worker);
                false
            } else {
                poll.revents == 0 && *expires > now
            }
        });
        if fds[1].revents & libc::POLLIN != 0 {
            for _ in 0..MAX_CLIENTS {
                let fd = unsafe {
                    libc::accept4(
                        listener.as_raw_fd(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    )
                };
                if fd < 0 {
                    break;
                }
                let fd = unsafe { OwnedFd::from_raw_fd(fd) };
                if clients.len() < MAX_CLIENTS {
                    clients.push((fd, now + std::time::Duration::from_secs(2)));
                }
            }
        }
    }
}

fn respond(fd: RawFd, worker: &mut Worker) {
    let mut data = [0u8; 8 + 12 + LIMIT];
    let n = unsafe { libc::recv(fd, data.as_mut_ptr().cast(), data.len(), libc::MSG_TRUNC | libc::MSG_DONTWAIT) };
    if n < 8 || n as usize > data.len() || data[..2] != OP.to_le_bytes() {
        return;
    }
    let request = Request::parse(&data[8..n as usize]);
    let result = request.ok_or(libc::EINVAL).and_then(|req| worker.request(req));
    let mut reply = Vec::with_capacity(16 + LIMIT);
    reply.extend_from_slice(&(OP | CTL_REPLY).to_le_bytes());
    reply.extend_from_slice(&[0; 2]);
    reply.extend_from_slice(&data[4..8]);
    match result {
        Ok((val, body)) => {
            reply.extend_from_slice(&0i32.to_le_bytes());
            reply.extend_from_slice(&val.to_le_bytes());
            reply.extend_from_slice(&body);
        }
        Err(error) => reply.extend_from_slice(&(-error).to_le_bytes()),
    }
    unsafe { libc::send(fd, reply.as_ptr().cast(), reply.len(), libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn awdl_control_validates_direction_and_exact_packet_length() {
        let mut request = [0; 32];
        request[0] = 1;
        request[1] = 1;
        request[2..4].copy_from_slice(&20u16.to_le_bytes());
        request[4..8].copy_from_slice(&VIF_STATE.to_le_bytes());
        request[8..12].copy_from_slice(&(-7i32).to_le_bytes());
        let parsed = Request::parse(&request).unwrap();
        assert!(!parsed.parent && parsed.set);
        assert_eq!((parsed.kind, parsed.val, parsed.input.len()), (VIF_STATE, -7, 20));
        assert!(Request::parse(&request[..31]).is_none());
        request[1] = 0;
        assert!(Request::parse(&request).is_none());
        assert_eq!(Request::parse(&request[..12]).unwrap().len, 20);
        request[0] = 2;
        assert!(Request::parse(&request[..12]).is_none());
    }
}
