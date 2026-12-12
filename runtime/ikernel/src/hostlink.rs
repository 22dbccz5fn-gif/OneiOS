// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/hostlink.h, kernel/hostlink.cpp (G5). The host's end of the device's panel, speaker, battery gauge, torch
//! and volume.
//!
//! The host's end of the device's panel. The phone has a display and a touch sensor wired
//! to the SoC; here both end at a TCP socket on the loopback interface, where host programs
//! (the Android app showing the screen, a tool beside it) take the frames the framebuffer
//! presents and send the touches the digitizer reports.
//!
//! Server to client, 16-byte headers:
//!   a frame: u32 'IDFB', u32 width, u32 height, u32 sequence, then width * height * 4
//!     bytes of RGBA (sent when the picture is not the one sent last);
//!   the panel's power: u32 'IDPW', u32 on, u32 refresh rate, u32 0 (off: the screen is dark
//!     whatever the last frame was; the rate, in Hz, is how often iOS draws at most, which
//!     is what the client's screen should refresh at: 0 from a server that does not say);
//!   a motion sensor's rate: u32 'IDSR', u32 sensor (1 accelerometer, 2 gyro, 3 magnetometer,
//!     4 device motion, 5 orientation), u32 microseconds between the samples iOS wants of it,
//!     0: none (sensor off), u32 0. Sent when it changes and, for the sensors that are on, to
//!     a client that connects.
//! Client to server, 20 bytes each but 'IDDM':
//!   a touch change: u32 'IDTC', u32 finger, u32 phase (0 down, 1 move, 2 up, 3 cancel), f32 x,
//!     f32 y (0..1 across the panel, origin top left);
//!   when the touch changes and sensor samples that follow happened: u32 'IDTM', u64
//!     nanoseconds of the host's monotonic clock (CLOCK_MONOTONIC, which Android's input
//!     events are stamped with), u64 0. A screen gives a frame's samples all at once:
//!     without their times iOS sees them bunched, and a finger's speed is taken from the
//!     times. 0, and a client that never says: each happened when it arrived;
//!   a button change: u32 'IDKY', u32 HID usage page, u32 usage, u32 down, u32 0;
//!   a wheel's turn: u32 'IDCR', f32 how far (a watch's Digital Crown: positive scrolls
//!     down, in the units of a scroll event, about a point each), then zeros;
//!   a motion sensor's sample: u32 'IDSN', u32 sensor (as 'IDSR'), f32 x, f32 y, f32 z, in
//!     iOS's terms: the device's axes (x to the right, y to the top of the screen, z out of
//!     it), and g (the phone lying face up reads z -1), radians a second (counterclockwise
//!     about the axis seen from its end), microtesla. Orientation: x is which way up the phone
//!     is held, as UIDeviceOrientation numbers it (1 portrait, 2 upside down, 3 landscape with
//!     the top to the left, 4 to the right, 5 face up, 6 face down), sent when it changes;
//!   a device motion sample, 48 bytes: u32 'IDDM', f32 attitude (a quaternion x, y, z, w, from
//!     a reference frame with z vertical to the device's axes), f32 rotation rate x, y, z
//!     (radians a second, without the gyro's bias), f32 user acceleration x, y, z (g, without
//!     gravity, as the accelerometer's), u32 0;
//!   which pictures it takes: u32 'IDNP', u32 1, then zeros: none that the GPU's host shows
//!     itself (the display link, kernel/display_link.h), which the app that shows those has
//!     no use for. With u32 0, every picture again.
//! All little-endian. The process whose framebuffer or digitizer client comes first
//! (backboardd) serves the socket.
//!
//! The speaker ends at a second socket, on the port after the panel's. The audio driver in
//! the guest (guest/audio) writes what the audio server mixes for the built-in speaker to
//! /dev/idroid-audio: 16 bytes that say what the samples are (u32 'IDAU', u32 sample rate,
//! u32 channels, u32 bits per sample), then interleaved PCM, one write per IO cycle while
//! there is sound. The process that opens the device (audiomxd) serves the socket: a client
//! gets the 16 bytes, then the samples as they are played. One that does not keep up loses
//! whole cycles, never part of one.
//!
//! The battery's fuel gauge uses a Unix socket in the Android app's private directory.
//! The host's battery (Android's BatteryManager) is the phone's. The client writes one 40-byte
//! record whenever it changes: u32 'IDBT', then i32 each: percent, BatteryManager status,
//! plugged (BatteryManager.BATTERY_PLUGGED_* bits), present, temperature (0.1 degrees
//! Celsius), millivolts, milliamps (into the battery: negative while it discharges), the
//! charge left in mAh and the charge cycles (-1 each: not known). The first process (launchd)
//! serves it from the start: a process reads whether there is a battery once (MobileGestalt's
//! gas-gauge-battery, from BatteryInstalled), so the first reading must come before them.
//!
//! The camera LED torch uses a second Unix socket in the Android app's private directory
//! (--torch-socket, served from the first process). Client (Android's TorchLink) to server,
//! 16-byte status records: u32 'IDTS', u32 flags (bit 0 available, bit 1 on, bit 2 has flash,
//! bit 3 capability reported, bit 4 bridge enabled),
//! u32 max strength (API 33+ FLASH_INFO_STRENGTH_MAXIMUM_LEVEL, 1 if on/off only, 0 if no
//! flash), f32 level (0..1). Server to client, 12-byte request records: u32 'IDTR', u32 op
//! (0: explicit off, 1: on, 2: release if still owned by iDroid), f32 level (0..1). All
//! little-endian; peer UID checked with SO_PEERCRED. Guest processes open /dev/idroid-torch
//! (kernel/torch.h) to read status and write requests (op 0 or 1).

use core::ffi::{c_char, c_int, c_short, CStr};
use core::sync::atomic::{AtomicI32, AtomicPtr};

pub const kDefaultPort: c_int = 27042;
/// --panel-port; 0: no socket.
pub static g_port: AtomicI32 = AtomicI32::new(kDefaultPort);
/// --refresh: the panel's refresh rate.
pub static g_refresh_hz: AtomicI32 = AtomicI32::new(60);

/// The motion sensors, by their number in 'IDSR' and 'IDSN' (enum Sensor : int).
pub type Sensor = c_int;
pub const kAccelerometer: Sensor = 1;
pub const kGyro: Sensor = 2;
pub const kMagnetometer: Sensor = 3;
pub const kDeviceMotion: Sensor = 4;
pub const kOrientation: Sensor = 5;
pub const kSensors: c_int = 5;

/// Input::Kind (an unscoped enum of struct Input's): `input::kTouch` is C++'s `Input::kTouch`.
pub mod input {
    pub type Kind = u32;
    pub const kTouch: Kind = 0;
    pub const kKey: Kind = 1;
    pub const kDisconnected: Kind = 2;
    pub const kWheel: Kind = 3;
    pub const kSensor: Kind = 4;
    pub const kDeviceMotion: Kind = 5;
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Input {
    pub kind: input::Kind,
    pub source: c_int, // panel connection that owns the contact until lift or disconnect
    pub a: u32,        // touch: finger; key: usage page << 16 | usage; sensor: Sensor
    pub b: u32,        // touch: phase; key: down
    pub x: f32,        // touch: x, y; wheel: y, how far; sensor: x, y, z
    pub y: f32,
    pub z: f32,
    pub motion: [f32; 10], // device motion: attitude x, y, z, w, rotation rate, user acceleration
    pub time_ns: u64,      // touch, sensor, device motion: when, on the host's monotonic clock (0: now)
}
pub type InputSink = fn(&Input);

/// Starts serving (once per process). Input goes to the sink, on the link's thread.
pub fn start() {
    todo_port!("hostlink.cpp: start")
}
pub fn set_input_sink(sink: InputSink) {
    todo_port!("hostlink.cpp: set_input_sink", sink)
}

/// Serves the battery link from the first process, which lives as long as the system: the
/// gauge has its first reading before the processes that read it start. Readings go to
/// kernel/battery.h.
pub fn serve_battery(path: &CStr) -> bool {
    todo_port!("hostlink.cpp: serve_battery", path)
}
pub fn battery_before_fork() {
    todo_port!("hostlink.cpp: battery_before_fork")
}
pub fn battery_after_fork(child: bool) {
    todo_port!("hostlink.cpp: battery_after_fork", child)
}

/// Serves the torch link from the first process. Status goes to and requests come from
/// kernel/torch.h.
pub fn serve_torch(path: &CStr) -> bool {
    todo_port!("hostlink.cpp: serve_torch", path)
}
pub fn torch_before_fork() {
    todo_port!("hostlink.cpp: torch_before_fork")
}
pub fn torch_after_fork(child: bool) {
    todo_port!("hostlink.cpp: torch_after_fork", child)
}

/// Internal poll-loop state for the torch link (exposed for host unit testing).
#[derive(Clone, Copy, Debug)]
pub struct TorchSession {
    pub ls: c_int,
    pub wake: c_int,
    pub uid: u32,
    pub self_host_pid: i32,
    pub client: c_int,
    pub owner_pidfd: c_int,
    pub watched_pid: i32,
    pub rec: [u8; 16],
    pub have: usize,
    pub sent_cmd_gen: u32,
}

impl Default for TorchSession {
    fn default() -> Self {
        Self {
            ls: -1,
            wake: -1,
            uid: 0,
            self_host_pid: 0,
            client: -1,
            owner_pidfd: -1,
            watched_pid: 0,
            rec: [0; 16],
            have: 0,
            sent_cmd_gen: 0,
        }
    }
}

impl TorchSession {
    pub fn clear_owner_watch(&mut self) {
        todo_port!("hostlink.cpp: TorchSession::clear_owner_watch")
    }
    pub fn sync_owner_watch(&mut self, op: u32, owner_pid: i32) -> bool {
        todo_port!("hostlink.cpp: TorchSession::sync_owner_watch", op, owner_pid)
    }
    pub fn drop_client(&mut self) {
        todo_port!("hostlink.cpp: TorchSession::drop_client")
    }
    pub fn send_desired(&mut self) {
        todo_port!("hostlink.cpp: TorchSession::send_desired")
    }
    #[allow(clippy::too_many_arguments)]
    pub fn handle_poll(
        &mut self,
        ls_revents: c_short,
        wake_revents: c_short,
        client_revents: c_short,
        owner_revents: c_short,
        polled_client: c_int,
        polled_owner_pidfd: c_int,
        polled_owner_pid: i32,
    ) -> bool {
        todo_port!(
            "hostlink.cpp: TorchSession::handle_poll",
            ls_revents,
            wake_revents,
            client_revents,
            owner_revents,
            polled_client,
            polled_owner_pidfd,
            polled_owner_pid
        )
    }
    pub fn shutdown(&mut self) {
        todo_port!("hostlink.cpp: TorchSession::shutdown")
    }
}

/// The panel is switched on or off (it starts on).
pub fn power(on: bool) {
    todo_port!("hostlink.cpp: power", on)
}

/// How often iOS wants a motion sensor's samples (microseconds between them, 0: none).
pub fn sensor_interval(sensor: Sensor, us: u32) {
    todo_port!("hostlink.cpp: sensor_interval", sensor, us)
}

/// The picture: what the framebuffer shows now, BGRA8 or RGBA16F rows. The link
/// reads it between lock and unlock (lock: false if there is none), when it is told the
/// picture changed and has a client to send it to: at most kMaxFps times a second, and
/// not at all if what it reads is what it sent last.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Picture {
    pub pixels: *const u8,
    pub width: u32,
    pub height: u32,
    pub bytes_per_row: u64,
    pub rgba16f: bool,
}
pub const kMaxFps: c_int = 30;
pub fn set_scanout(lock: fn(&mut Picture) -> bool, unlock: fn()) {
    todo_port!("hostlink.cpp: set_scanout", lock, unlock)
}
/// The picture changed. `shown_by_host`: the GPU's host shows this one itself, so only a client
/// that takes those too reads it. (C++ default false.)
pub fn changed(shown_by_host: bool) {
    todo_port!("hostlink.cpp: changed", shown_by_host)
}

/// Opens the speaker (kAudioDevice in devfs): the descriptor the guest writes to, with
/// O_CLOEXEC if asked. Writes never wait. -1 with errno on failure.
pub const kAudioDevice: &CStr = c"/dev/idroid-audio";
pub fn audio_open(cloexec: bool) -> c_int {
    todo_port!("hostlink.cpp: audio_open", cloexec)
}

/// The speaker's volume, from the driver in the guest to the app that plays its sound:
/// /dev/idroid-volume, 8-byte records, u32 'IDVL' and f32 (0..1), one when iOS's volume
/// changes. The app reads them from a socket beside the root (g_volume_socket).
pub const kVolumeDevice: &CStr = c"/dev/idroid-volume";
pub const kVolumeMagic: u32 = 0x4C564449; // 'IDVL'
/// Beside the root: the app connects there (null until main sets it).
pub static g_volume_socket: AtomicPtr<c_char> = AtomicPtr::new(core::ptr::null_mut());
pub fn volume_open(cloexec: bool) -> c_int {
    todo_port!("hostlink.cpp: volume_open", cloexec)
}
pub fn volume_before_fork() {
    todo_port!("hostlink.cpp: volume_before_fork")
}
pub fn volume_after_fork(child: bool) {
    todo_port!("hostlink.cpp: volume_after_fork", child)
}
