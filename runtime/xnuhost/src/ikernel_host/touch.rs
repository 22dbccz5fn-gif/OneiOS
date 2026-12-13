// SPDX-License-Identifier: MIT
//! Touch and the side keys to ikernel's panel link ('IDTM' + 'IDTC', 'IDKY'), read from /dev/input/event* with
//! OneiOS's evdev helpers. Nothing is ever grabbed: the side keys (event0, event2, event4 on the S24 Ultra) reach One
//! UI's switch readers as well, so the way back always works; the touchscreen is read beside whoever else reads it.
//!
//! One thread blocks in one poll on the devices and a stop eventfd. Touch follows the multitouch protocol B: each
//! SYN_REPORT sends the frame's time ('IDTM', the kernel's CLOCK_MONOTONIC stamp) and one 'IDTC' per slot that
//! changed (finger = slot, x and y 0..1 across the panel from the device's axis ranges), in one write. After
//! SYN_DROPPED the events up to the next SYN_REPORT are dropped and the slots are read again (EVIOCGMTSLOTS): the
//! difference goes out as a frame of its own, so a lift lost in the drop does not leave a finger down in iOS.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;

use xh_core::evdev::{self, codes::*, InputEvent};
use xh_core::{loge, logi};

use super::panel::{self, Panel};
use super::wire::{self, Phase};

pub const SLOTS: usize = 16;

/// An axis range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Axis {
    pub min: i32,
    pub max: i32,
}

impl Axis {
    pub fn unit(&self, v: i32) -> f32 {
        if self.max <= self.min {
            return 0.0;
        }
        ((v - self.min) as f32 / (self.max - self.min) as f32).clamp(0.0, 1.0)
    }
}

/// A slot as the device says it and as ikernel was last told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Slot {
    id: i32,
    x: i32,
    y: i32,
    sent_id: i32,
    sent: (i32, i32),
}

impl Default for Slot {
    fn default() -> Self {
        Slot { id: -1, x: 0, y: 0, sent_id: -1, sent: (0, 0) }
    }
}

/// The touchscreen's state machine: evdev events in, panel-link records out (pure, for the tests).
pub struct Touch {
    pub ax: Axis,
    pub ay: Axis,
    slots: [Slot; SLOTS],
    cur: usize,
    dropping: bool,
}

impl Touch {
    pub fn new(ax: Axis, ay: Axis) -> Touch {
        Touch { ax, ay, slots: [Slot::default(); SLOTS], cur: 0, dropping: false }
    }

    /// One event; at SYN_REPORT the records of the frame (empty when nothing changed). `resync` reads the device's
    /// slots again after a drop: per slot (tracking id, x, y).
    pub fn event(&mut self, e: &InputEvent, resync: &mut dyn FnMut() -> Option<[(i32, i32, i32); SLOTS]>) -> Vec<u8> {
        match (e.kind, e.code) {
            (EV_SYN, SYN_DROPPED) => {
                self.dropping = true;
                return Vec::new();
            }
            (EV_SYN, SYN_REPORT) => {
                if self.dropping {
                    self.dropping = false;
                    if let Some(state) = resync() {
                        for (s, (id, x, y)) in self.slots.iter_mut().zip(state) {
                            (s.id, s.x, s.y) = (id, x, y);
                        }
                    }
                }
                let ns = e.sec as u64 * 1_000_000_000 + e.usec as u64 * 1000;
                return self.frame(ns);
            }
            _ if self.dropping => {}
            (EV_ABS, ABS_MT_SLOT) => self.cur = (e.value.max(0) as usize).min(SLOTS - 1),
            (EV_ABS, ABS_MT_TRACKING_ID) => self.slots[self.cur].id = e.value,
            (EV_ABS, ABS_MT_POSITION_X) => self.slots[self.cur].x = e.value,
            (EV_ABS, ABS_MT_POSITION_Y) => self.slots[self.cur].y = e.value,
            _ => {}
        }
        Vec::new()
    }

    fn frame(&mut self, ns: u64) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, s) in self.slots.iter_mut().enumerate() {
            let phase = if s.sent_id >= 0 && s.id < 0 {
                Phase::Up
            } else if s.sent_id >= 0 && s.id != s.sent_id {
                // a new contact in the same slot within one frame: the old one lifts first
                out.extend_from_slice(&wire::touch(
                    i as u32,
                    Phase::Up,
                    self.ax.unit(s.sent.0),
                    self.ay.unit(s.sent.1),
                ));
                Phase::Down
            } else if s.sent_id < 0 && s.id >= 0 {
                Phase::Down
            } else if s.id >= 0 && (s.x, s.y) != s.sent {
                Phase::Move
            } else {
                continue;
            };
            let (x, y) = if phase == Phase::Up { s.sent } else { (s.x, s.y) };
            out.extend_from_slice(&wire::touch(i as u32, phase, self.ax.unit(x), self.ay.unit(y)));
            s.sent_id = s.id;
            s.sent = (s.x, s.y);
        }
        if out.is_empty() {
            return out;
        }
        let mut framed = wire::time(ns).to_vec();
        framed.extend_from_slice(&out);
        framed
    }
}

/// A side key's record, None for anything else (autorepeat included).
pub fn key_record(e: &InputEvent) -> Option<[u8; 20]> {
    if e.kind != EV_KEY || e.value == 2 {
        return None;
    }
    panel::key_usage(e.code).map(|u| wire::key(wire::PAGE_CONSUMER, u, e.value != 0))
}

struct Device {
    path: String,
    fd: OwnedFd,
    touch: Option<Touch>,
}

fn resync(fd: RawFd) -> Option<[(i32, i32, i32); SLOTS]> {
    let ids = evdev::mt_slots(fd, ABS_MT_TRACKING_ID)?;
    let xs = evdev::mt_slots(fd, ABS_MT_POSITION_X)?;
    let ys = evdev::mt_slots(fd, ABS_MT_POSITION_Y)?;
    let mut out = [(-1, 0, 0); SLOTS];
    for i in 0..SLOTS {
        out[i] = (ids[i], xs[i], ys[i]);
    }
    Some(out)
}

fn open_devices() -> Vec<Device> {
    let mut out: Vec<Device> = Vec::new();
    let mut have_touch = false;
    for i in 0..32 {
        let Some((path, fd)) = evdev::open(i) else { continue };
        let raw = fd.as_raw_fd();
        let (mut abs, mut key, mut props) = ([0u8; 8], [0u8; 96], [0u8; 8]);
        evdev::bits(raw, EV_ABS, &mut abs);
        evdev::bits(raw, EV_KEY, &mut key);
        let direct = evdev::props(raw, &mut props) && evdev::bit(&props, INPUT_PROP_DIRECT as usize);
        let name = evdev::name(raw, 63).unwrap_or_default();
        let mt = evdev::bit(&abs, ABS_MT_POSITION_X as usize) && evdev::bit(&abs, ABS_MT_POSITION_Y as usize);
        let touch = mt && direct && !have_touch;
        let keys = [KEY_VOLUMEDOWN, KEY_VOLUMEUP, KEY_POWER].iter().any(|&k| evdev::bit(&key, k as usize));
        if !touch && !keys {
            continue;
        }
        evdev::clock_monotonic(raw);
        let t = if touch {
            let a = |axis| {
                evdev::abs(raw, axis).map_or(Axis { min: 0, max: 0 }, |i| Axis { min: i.minimum, max: i.maximum })
            };
            have_touch = true;
            let (ax, ay) = (a(ABS_MT_POSITION_X), a(ABS_MT_POSITION_Y));
            logi!(
                "ikernel: input {} \"{}\" touch (x {}..{}, y {}..{}), not grabbed",
                path,
                name,
                ax.min,
                ax.max,
                ay.min,
                ay.max
            );
            Some(Touch::new(ax, ay))
        } else {
            logi!("ikernel: input {} \"{}\" keys, not grabbed", path, name);
            None
        };
        out.push(Device { path, fd, touch: t });
    }
    out
}

/// The reader: its thread and its stop.
pub struct Reader {
    stop: OwnedFd,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Reader {
    /// Starts the reader; None when no device was found or no thread could be made.
    pub fn start(
        panel: Arc<Panel>,
        on_power_key: Box<dyn Fn() + Send + Sync>,
        on_touch: Box<dyn Fn() + Send + Sync>,
    ) -> Option<Reader> {
        let devices = open_devices();
        if devices.is_empty() {
            logi!("ikernel: input: no touchscreen or side key under /dev/input");
            return None;
        }
        // SAFETY: a new eventfd.
        let efd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if efd < 0 {
            loge!("ikernel: input: eventfd: {}", std::io::Error::last_os_error());
            return None;
        }
        // SAFETY: a fresh descriptor of ours.
        let stop = unsafe { OwnedFd::from_raw_fd(efd) };
        let stop_raw = stop.as_raw_fd();
        let thread = std::thread::Builder::new()
            .name("xh-ik-input".into())
            .spawn(move || read_main(devices, stop_raw, panel, on_power_key, on_touch))
            .map_err(|e| loge!("ikernel: input thread: {}", e))
            .ok()?;
        Some(Reader { stop, thread: Some(thread) })
    }

    pub fn stop(&mut self) {
        let one: u64 = 1;
        // SAFETY: writes 8 bytes to our eventfd.
        unsafe { libc::write(self.stop.as_raw_fd(), (&one as *const u64).cast(), 8) };
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.stop();
    }
}

fn read_main(
    mut devices: Vec<Device>,
    stop: RawFd,
    panel: Arc<Panel>,
    on_power_key: Box<dyn Fn() + Send + Sync>,
    on_touch: Box<dyn Fn() + Send + Sync>,
) {
    let mut events = [InputEvent::default(); 64];
    loop {
        let mut fds: Vec<libc::pollfd> =
            devices.iter().map(|d| libc::pollfd { fd: d.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 }).collect();
        fds.push(libc::pollfd { fd: stop, events: libc::POLLIN, revents: 0 });
        // SAFETY: valid pollfds; blocks until one is ready.
        let r = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if r < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            loge!("ikernel: input: poll: {}", std::io::Error::last_os_error());
            return;
        }
        if fds.last().is_some_and(|p| p.revents != 0) {
            return;
        }
        let mut gone = Vec::new();
        for (i, p) in fds[..devices.len()].iter().enumerate() {
            if p.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                gone.push(i);
                continue;
            }
            if p.revents & libc::POLLIN == 0 {
                continue;
            }
            let d = &mut devices[i];
            let raw = d.fd.as_raw_fd();
            while let Some(n) = evdev::read(raw, &mut events) {
                for e in &events[..n] {
                    if e.kind == EV_KEY && e.code == KEY_POWER && e.value == 1 {
                        on_power_key();
                    }
                    let out = match d.touch.as_mut() {
                        Some(t) if e.kind != EV_KEY => t.event(e, &mut || resync(raw)),
                        _ => key_record(e).map(|r| r.to_vec()).unwrap_or_default(),
                    };
                    if !out.is_empty() {
                        if d.touch.is_some() && e.kind != EV_KEY {
                            on_touch();
                        }
                        panel.send(&out); // no link yet (or it ended): the event is not iOS's to see
                    }
                }
            }
        }
        for i in gone.into_iter().rev() {
            logi!("ikernel: input {} is gone", devices[i].path);
            devices.remove(i);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: u16, code: u16, value: i32) -> InputEvent {
        InputEvent { sec: 1, usec: 500, kind, code, value }
    }

    fn records(b: &[u8]) -> Vec<wire::ClientMsg> {
        let mut out = Vec::new();
        let mut i = 0;
        while let Some((m, n)) = wire::ClientMsg::decode(&b[i..]).unwrap() {
            out.push(m);
            i += n;
        }
        out
    }

    #[test]
    fn down_move_up_with_the_scan_time() {
        let mut t = Touch::new(Axis { min: 0, max: 1000 }, Axis { min: 0, max: 2000 });
        let mut none = || None;
        for e in [ev(EV_ABS, ABS_MT_SLOT, 1), ev(EV_ABS, ABS_MT_TRACKING_ID, 7), ev(EV_ABS, ABS_MT_POSITION_X, 500)] {
            assert!(t.event(&e, &mut none).is_empty());
        }
        t.event(&ev(EV_ABS, ABS_MT_POSITION_Y, 500), &mut none);
        let r = records(&t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none));
        assert_eq!(r[0], wire::ClientMsg::Time(1_000_500_000));
        assert_eq!(r[1], wire::ClientMsg::Touch { finger: 1, phase: Phase::Down as u32, x: 0.5, y: 0.25 });
        assert!(t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none).is_empty(), "nothing changed: nothing sent");
        t.event(&ev(EV_ABS, ABS_MT_POSITION_X, 1000), &mut none);
        let r = records(&t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none));
        assert_eq!(r[1], wire::ClientMsg::Touch { finger: 1, phase: Phase::Move as u32, x: 1.0, y: 0.25 });
        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, -1), &mut none);
        let r = records(&t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none));
        assert_eq!(r[1], wire::ClientMsg::Touch { finger: 1, phase: Phase::Up as u32, x: 1.0, y: 0.25 });
    }

    #[test]
    fn a_drop_resyncs_and_lifts_the_lost_finger() {
        let mut t = Touch::new(Axis { min: 0, max: 100 }, Axis { min: 0, max: 100 });
        let mut none = || None;
        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, 3), &mut none);
        t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut none);
        t.event(&ev(EV_SYN, SYN_DROPPED, 0), &mut none);
        t.event(&ev(EV_ABS, ABS_MT_TRACKING_ID, 9), &mut none); // dropped
        let mut lifted = || Some([(-1, 0, 0); SLOTS]);
        let r = records(&t.event(&ev(EV_SYN, SYN_REPORT, 0), &mut lifted));
        assert_eq!(r.len(), 2);
        assert_eq!(r[1], wire::ClientMsg::Touch { finger: 0, phase: Phase::Up as u32, x: 0.0, y: 0.0 });
    }

    #[test]
    fn keys_and_no_autorepeat() {
        assert_eq!(
            records(&key_record(&ev(EV_KEY, KEY_VOLUMEUP, 1)).unwrap()),
            [wire::ClientMsg::Key { page: 0x0c, usage: 0xe9, down: true }]
        );
        assert!(key_record(&ev(EV_KEY, KEY_VOLUMEUP, 2)).is_none());
        assert!(key_record(&ev(EV_KEY, KEY_MUTE, 1)).is_none());
    }
}
