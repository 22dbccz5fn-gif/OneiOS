// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/iokit.cpp, kernel/iokit.h. G6 (docs/port-handoff/g6.md).
//!
//! IOKit, as the kernel side of IOKitLib sees it: the registry (loaded from
//! /System/Library/Caches/idroid/registry.bin, built by tools/fwprep/registry.go), matching,
//! properties in binary and XML form, iterators and user-client connections.

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};

use crate::global::Global;
use crate::shm;

// Optional CLI override for the built-in panel geometry (--panel WxH[@PPI]); 0 falls back to identity::get().
// Built-in panel geometry reported by IOMobileFramebufferShim and touch rim detection
// (defaults to iPhone14,7: 1170 x 2532 at 460 ppi; overridable with --panel WxH[@PPI]).
pub static g_panel_width: AtomicU32 = AtomicU32::new(0);
pub static g_panel_height: AtomicU32 = AtomicU32::new(0);
pub static g_panel_ppi: AtomicU32 = AtomicU32::new(0);
/// Degrees (0, 90, 180, 270) applied to touch-as-trackpad deltas.
pub static g_touch_rotate: AtomicI32 = AtomicI32::new(0);

static g_panel_on: Global<*const AtomicBool> = Global::new(core::ptr::null());

/// Allocate the built-in display state once, before the first guest fork.
pub fn init_panel_power() {
    // As iBoot leaves the display. All IOMobileFramebuffer clients see the same panel.
    let p = shm::alloc(core::mem::size_of::<AtomicBool>()) as *mut AtomicBool;
    // SAFETY: a fresh arena block of the right size; start-up, one thread.
    unsafe {
        p.write(AtomicBool::new(true));
        *g_panel_on.get() = p;
    }
}

// Whether this process has met `key` before: for a diagnostic that says the same thing each
// time it is asked. (No lock: a fork may come at any moment. With no room left: no.)
fn said_before(mut key: u64) -> bool {
    static seen: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];
    key |= 1;
    for k in 0..8u64 {
        let slot = &seen[(key.wrapping_add(k) % 512) as usize];
        let have = slot.load(Ordering::Relaxed);
        if have == key {
            return true;
        }
        if have == 0 {
            match slot.compare_exchange(0, key, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return false,
                Err(h) if h == key => return true,
                Err(_) => {}
            }
        }
    }
    false
}

// ---- HID event records shared across processes ----------------------------------------------

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct HidEventHeader {
    timestamp: u64,
    sender: u64,
    options: u32,
    attribute_length: u32,
    event_count: u32,
}

// Device motion as the AOP reports it: CoreMotion's report, version 3, in a vendor-defined
// event of the motion page.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DeviceMotionReport {
    version: u8,
    status_low: u8,
    status_high: u8,
    reserved: [u8; 9],
    attitude: [f32; 4], // quaternion x, y, z, w
    rotation_rate: [f32; 3],
    user_acceleration: [f32; 3],
    trailer: [u8; 8],
}
const _: () = assert!(core::mem::size_of::<DeviceMotionReport>() == 60);

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct HidDeviceMotionEvent {
    h: HidEventHeader,
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    usage_page: u16,
    usage: u16,
    version: u32,
    length: u32,
    report: DeviceMotionReport,
}
const _: () = assert!(core::mem::size_of::<HidDeviceMotionEvent>() == 116);

// The latest device motion, for the FastPath clients of every process (shared memory, made
// before the first fork). time_ns: when, on the host's monotonic clock.
#[repr(C)]
struct LatestMotion {
    lock: shm::Lock,
    time_ns: u64,
    event: HidDeviceMotionEvent,
}
static g_latest_motion: Global<*mut LatestMotion> = Global::new(core::ptr::null_mut());

// User devices and the event system live in different guest processes. Deliver reports
// in order to the process that owns the consumer service's IODataQueue and Mach port.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ButtonReport {
    timestamp: u64,
    down: bool,
}
#[repr(C)]
struct ButtonReports {
    lock: shm::Lock,
    changed: AtomicU32,
    head: u32,
    count: u32,
    pending: [ButtonReport; 32],
}
static g_buttons: Global<*mut ButtonReports> = Global::new(core::ptr::null_mut());

/// Allocates the shared input queue before guest processes fork.
pub fn init_input() {
    // SAFETY: start-up, one thread.
    unsafe { *g_buttons.get() = shm::make::<ButtonReports>(1) };
}

/// Before the first fork: the latest device motion, which the process that takes the host's
/// samples (backboardd) writes and the FastPath clients of every process (locationd) read.
pub fn init() {
    // SAFETY: start-up, one thread.
    unsafe { *g_latest_motion.get() = shm::make::<LatestMotion>(1) };
}
