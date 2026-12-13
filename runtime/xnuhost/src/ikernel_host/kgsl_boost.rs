// SPDX-License-Identifier: MIT
//! Event-driven KGSL interactive GPU floor boost for `xnuhost --mode ikernel`.
//!
//! Mirrors hosted `gpu3d_kgsl`'s `gpu-level=hold` contract on Qualcomm Adreno GPUs:
//! - Saves One UI's original `/sys/class/kgsl/kgsl-3d0/min_pwrlevel` at session start and always restores it when
//!   idle, on display off (`IDPW(0)`), and at session exit (`Bridge::stop()` / `Drop`).
//! - Raises `min_pwrlevel` to the ~63% interactive mid-tier floor (`pick_mid_level`, e.g. 629 MHz / idx 7 on S24 Ultra)
//!   and pokes `touch_wake` on touch input or sustained animation flips (consecutive frames <= 35 ms apart), holding for
//!   `hold_ms` (`gpu-anim-hold-ms`, default 1200 ms on S24 Ultra) so 120 Hz animations never stall at the 231 MHz idle
//!   floor while idle clock ticks leave the GPU at governor minimum.
//! - Zero polling: one `Condvar` watchdog thread sleeps indefinitely when idle and wakes once at `hold_until`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use xh_core::logi;

use crate::config::GpuLevel;
use crate::gpu3d_kgsl::policy::{parse_frequencies, pick_mid_level};

const FREQS_PATH: &str = "/sys/class/kgsl/kgsl-3d0/gpu_available_frequencies";
const MIN_PWRLEVEL_PATH: &str = "/sys/class/kgsl/kgsl-3d0/min_pwrlevel";
const TOUCH_WAKE_PATH: &str = "/sys/class/kgsl/kgsl-3d0/touch_wake";

/// Minimum spacing between redundant `touch_wake` writes during continuous finger motion.
const TOUCH_WAKE_COOLDOWN_NS: u64 = 50_000_000;
/// Two frames closer than this (35 ms, > ~28 Hz) indicate an active animation rather than a still/clock tick.
const ANIM_FRAME_GAP_NS: u64 = 35_000_000;
/// Default hold duration when `gpu-level=hold|deadline` is active and `gpu-anim-hold-ms` was left at 0.
const DEFAULT_HOLD_MS: u64 = 1200;

trait Sysfs: Send + Sync {
    fn write_min_pwrlevel(&self, idx: usize) -> bool;
    fn poke_touch_wake(&self);
}

struct RealSysfs {
    touch_wake_ok: bool,
}

impl Sysfs for RealSysfs {
    fn write_min_pwrlevel(&self, idx: usize) -> bool {
        std::fs::write(MIN_PWRLEVEL_PATH, format!("{idx}\n")).is_ok()
    }

    fn poke_touch_wake(&self) {
        if self.touch_wake_ok {
            let _ = std::fs::write(TOUCH_WAKE_PATH, "1\n");
        }
    }
}

struct State {
    active: bool,
    display_on: bool,
    stop: bool,
    hold_until_ns: u64,
    last_frame_ns: u64,
}

struct Inner {
    orig_idx: usize,
    mid_idx: usize,
    hold_ns: u64,
    sysfs: Box<dyn Sysfs>,
    last_touch_wake_ns: AtomicU64,
    stopped: AtomicBool,
    state: Mutex<State>,
    wake: Condvar,
}

impl Inner {
    fn set_floor_locked(&self, st: &mut State, on: bool) {
        if st.active == on {
            return;
        }
        let idx = if on { self.mid_idx } else { self.orig_idx };
        if self.sysfs.write_min_pwrlevel(idx) {
            st.active = on;
        }
    }

    fn arm_at(&self, now_ns: u64, wake_touch: bool) {
        if wake_touch {
            let prev = self.last_touch_wake_ns.load(Ordering::Relaxed);
            if now_ns.saturating_sub(prev) >= TOUCH_WAKE_COOLDOWN_NS
                && self.last_touch_wake_ns.compare_exchange(prev, now_ns, Ordering::Relaxed, Ordering::Relaxed).is_ok()
            {
                self.sysfs.poke_touch_wake();
            }
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.stop || !st.display_on {
            return;
        }
        st.hold_until_ns = st.hold_until_ns.max(now_ns.saturating_add(self.hold_ns));
        self.set_floor_locked(&mut st, true);
        self.wake.notify_one();
    }

    fn on_frame_at(&self, now_ns: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.stop || !st.display_on {
            return;
        }
        let prev = st.last_frame_ns;
        st.last_frame_ns = now_ns;
        if prev != 0 && now_ns.saturating_sub(prev) <= ANIM_FRAME_GAP_NS {
            st.hold_until_ns = st.hold_until_ns.max(now_ns.saturating_add(self.hold_ns));
            self.set_floor_locked(&mut st, true);
            self.wake.notify_one();
        }
    }

    fn on_display_power(&self, on: bool) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.display_on = on;
        if !on {
            st.hold_until_ns = 0;
            st.last_frame_ns = 0;
            self.set_floor_locked(&mut st, false);
            self.wake.notify_one();
        }
    }

    fn watchdog_step(&self, now_ns: u64) -> Option<Option<Duration>> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.stop {
            self.set_floor_locked(&mut st, false);
            return None;
        }
        if !st.active {
            return Some(None);
        }
        if !st.display_on || now_ns >= st.hold_until_ns {
            st.hold_until_ns = 0;
            self.set_floor_locked(&mut st, false);
            return Some(None);
        }
        Some(Some(Duration::from_nanos(st.hold_until_ns - now_ns)))
    }
}

/// Interactive KGSL floor boost handle shared by `touch.rs`, `scanout_link.rs`, `panel.rs`, and `bridge.rs`.
pub struct KgslBoost {
    inner: Arc<Inner>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl KgslBoost {
    /// Probes KGSL sysfs and starts the zero-polling watchdog when `level` requests a hold (`Hold` or `Deadline`).
    /// Returns `None` on non-KGSL hosts, when `gpu-level=governor`, or when `min_pwrlevel` is not writable.
    pub fn start(level: GpuLevel, anim_hold_ms: u32) -> Option<Arc<Self>> {
        if matches!(level, GpuLevel::Governor) {
            logi!("ikernel: gpu boost: off (gpu-level=governor)");
            return None;
        }
        let freqs_raw = xh_core::fs::read_bytes(FREQS_PATH, 4096).ok()?;
        let freqs = parse_frequencies(&String::from_utf8_lossy(&freqs_raw));
        let mid = pick_mid_level(&freqs)?;
        let raw = xh_core::fs::read_bytes(MIN_PWRLEVEL_PATH, 31).ok()?;
        let orig_idx = String::from_utf8_lossy(&raw).trim().parse::<usize>().ok()?;
        if orig_idx <= mid.pwrlevel_idx {
            return None;
        }
        // Verify write permission with a no-op write of the original value.
        std::fs::write(MIN_PWRLEVEL_PATH, format!("{orig_idx}\n")).ok()?;
        let touch_wake_ok = std::fs::OpenOptions::new().write(true).open(TOUCH_WAKE_PATH).is_ok();
        let hold_ms = if anim_hold_ms > 0 { u64::from(anim_hold_ms) } else { DEFAULT_HOLD_MS };
        logi!(
            "ikernel: gpu boost: KGSL min_pwrlevel floor {} MHz (idx {}, orig {}, hold {} ms, touch_wake={})",
            mid.freq_hz / 1_000_000,
            mid.pwrlevel_idx,
            orig_idx,
            hold_ms,
            if touch_wake_ok { "on" } else { "off" }
        );
        Some(Self::with_sysfs(orig_idx, mid.pwrlevel_idx, hold_ms, Box::new(RealSysfs { touch_wake_ok }), true))
    }

    fn with_sysfs(
        orig_idx: usize,
        mid_idx: usize,
        hold_ms: u64,
        sysfs: Box<dyn Sysfs>,
        spawn_watchdog: bool,
    ) -> Arc<Self> {
        let inner = Arc::new(Inner {
            orig_idx,
            mid_idx,
            hold_ns: hold_ms.saturating_mul(1_000_000),
            sysfs,
            last_touch_wake_ns: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            state: Mutex::new(State {
                active: false,
                display_on: true,
                stop: false,
                hold_until_ns: 0,
                last_frame_ns: 0,
            }),
            wake: Condvar::new(),
        });
        let thread = if spawn_watchdog {
            let w = inner.clone();
            std::thread::Builder::new()
                .name("xh-ik-kgsl".into())
                .spawn(move || loop {
                    let wait = match w.watchdog_step(xh_core::time::monotonic_ns()) {
                        None => break,
                        Some(d) => d,
                    };
                    let st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                    if st.stop {
                        drop(st);
                        continue;
                    }
                    match wait {
                        None => {
                            if !st.active {
                                drop(w.wake.wait(st).unwrap_or_else(|e| e.into_inner()));
                            }
                        }
                        Some(dur) => {
                            drop(w.wake.wait_timeout(st, dur).unwrap_or_else(|e| e.into_inner()));
                        }
                    }
                })
                .ok()
        } else {
            None
        };
        Arc::new(Self { inner, thread: Mutex::new(thread) })
    }

    /// Touch activity: wakes KGSL and holds the interactive GPU floor for `hold_ms`.
    pub fn on_touch(&self) {
        self.inner.arm_at(xh_core::time::monotonic_ns(), true);
    }

    /// Scanout frame flip: holds the interactive GPU floor during active animations (not isolated idle ticks).
    pub fn on_frame(&self) {
        self.inner.on_frame_at(xh_core::time::monotonic_ns());
    }

    /// Display power change (`IDPW`): immediately drops the floor when the panel turns off.
    pub fn on_display_power(&self, on: bool) {
        self.inner.on_display_power(on);
    }

    /// Restores One UI's original `min_pwrlevel` and stops the watchdog thread. Idempotent.
    pub fn stop(&self) {
        if self.inner.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.stop = true;
            st.hold_until_ns = 0;
            self.inner.set_floor_locked(&mut st, false);
            self.inner.wake.notify_all();
        }
        if let Some(t) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = t.join();
        }
    }
}

impl Drop for KgslBoost {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockSysfs {
        writes: Arc<Mutex<Vec<usize>>>,
        wakes: Arc<AtomicU64>,
    }

    impl Sysfs for MockSysfs {
        fn write_min_pwrlevel(&self, idx: usize) -> bool {
            self.writes.lock().unwrap().push(idx);
            true
        }

        fn poke_touch_wake(&self) {
            self.wakes.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn touch_and_animation_boost_then_restore_on_idle_and_display_off() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let wakes = Arc::new(AtomicU64::new(0));
        let boost = KgslBoost::with_sysfs(
            13,
            7,
            1200,
            Box::new(MockSysfs { writes: writes.clone(), wakes: wakes.clone() }),
            false,
        );

        // Isolated clock-tick frames (60 s apart) do not raise the GPU floor.
        boost.inner.on_frame_at(1_000_000_000);
        boost.inner.on_frame_at(61_000_000_000);
        assert!(writes.lock().unwrap().is_empty());

        // Consecutive animation frames (8.3 ms apart) raise the floor to idx 7 (629 MHz).
        boost.inner.on_frame_at(61_008_333_333);
        assert_eq!(*writes.lock().unwrap(), vec![7]);

        // Before hold expiry, watchdog reports remaining wait; after expiry, restores orig idx 13.
        let rem = boost.inner.watchdog_step(61_500_000_000).unwrap();
        assert!(rem.is_some());
        assert_eq!(*writes.lock().unwrap(), vec![7]);
        let idle = boost.inner.watchdog_step(62_300_000_000).unwrap();
        assert!(idle.is_none());
        assert_eq!(*writes.lock().unwrap(), vec![7, 13]);

        // Touch pokes touch_wake (cooldown-gated) and re-arms floor; display off drops immediately.
        boost.inner.arm_at(70_000_000_000, true);
        boost.inner.arm_at(70_010_000_000, true);
        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        assert_eq!(*writes.lock().unwrap(), vec![7, 13, 7]);
        boost.on_display_power(false);
        assert_eq!(*writes.lock().unwrap(), vec![7, 13, 7, 13]);

        // Touch while display is off does nothing.
        boost.inner.arm_at(71_000_000_000, true);
        assert_eq!(*writes.lock().unwrap(), vec![7, 13, 7, 13]);

        // Re-enable display, boost, and verify stop() restores orig idx 13.
        boost.on_display_power(true);
        boost.inner.arm_at(72_000_000_000, true);
        assert_eq!(*writes.lock().unwrap(), vec![7, 13, 7, 13, 7]);
        boost.stop();
        assert_eq!(*writes.lock().unwrap(), vec![7, 13, 7, 13, 7, 13]);
    }
}
