// SPDX-License-Identifier: MIT
//! The motion sensors to ikernel's panel link ('IDSN'), from OneiOS's sensor hub bridge (onebridges::sensors: the
//! S24 Ultra's SSC over QRTR, no Android framework). iOS asks for each sensor with 'IDSR' (microseconds between
//! samples, 0 off): a sensor iOS has not asked for, or turned off, sends nothing, and an asked one is sent at most at
//! its interval (the hub streams at its own rate; samples in between are dropped here, never queued).
//!
//! Units, iOS's (CoreMotion): the accelerometer is the gravity vector in g (face up on a table z = -1; Android reads
//! the reaction to gravity, so the sign turns round), the gyroscope rad/s, the magnetometer microtesla. The phone's
//! frame is the panel's: both are portrait, y up the panel.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use onebridges::sensors::{self, Motion};
use xh_core::{loge, logi};

use super::panel::Panel;
use super::wire::{self, Sensor};

const STANDARD_GRAVITY: f32 = 9.80665;

/// The samples iOS gets from one hub reading.
pub fn samples(m: &Motion) -> Vec<(Sensor, [f32; 3])> {
    let mut out = vec![(Sensor::Accelerometer, m.accel.map(|v| -v / STANDARD_GRAVITY))];
    if m.have_gyro {
        out.push((Sensor::Gyro, m.gyro));
    }
    if m.have_mag {
        out.push((Sensor::Magnetometer, m.mag));
    }
    out
}

/// Each sensor's asked interval and when it was last sent.
#[derive(Default)]
pub struct Rates {
    interval_us: [AtomicU32; 5],
    last_ns: [AtomicU64; 5],
}

impl Rates {
    pub fn set(&self, s: Sensor, interval_us: u32) {
        self.interval_us[s.index()].store(interval_us, Ordering::Relaxed);
        self.last_ns[s.index()].store(0, Ordering::Relaxed);
    }

    /// Whether a sample of `s` at `now_ns` goes out (and it is then counted as sent).
    pub fn due(&self, s: Sensor, now_ns: u64) -> bool {
        let iv = u64::from(self.interval_us[s.index()].load(Ordering::Relaxed)) * 1000;
        if iv == 0 {
            return false;
        }
        let last = self.last_ns[s.index()].load(Ordering::Relaxed);
        if last != 0 && now_ns < last + iv {
            return false;
        }
        self.last_ns[s.index()].store(now_ns, Ordering::Relaxed);
        true
    }

    pub fn any(&self) -> bool {
        self.interval_us.iter().any(|i| i.load(Ordering::Relaxed) != 0)
    }
}

/// The adapter: the hub (when it opened) and the rates.
pub struct Sensors {
    pub rates: Arc<Rates>,
    hub: Option<Arc<sensors::Hub>>,
}

impl Sensors {
    /// Opens the hub and streams the motion sensors into `panel`. A phone without the hub: no sensors (one line).
    pub fn start_with_rates(panel: Arc<Panel>, rates: Arc<Rates>) -> Sensors {
        let o = sensors::Options { light: false, pressure: false, proximity: false, ..sensors::Options::default() };
        let hub = match sensors::Hub::open(&o) {
            Ok(h) => Arc::new(h),
            Err(e) => {
                loge!("ikernel: sensors: the hub did not open ({}): iOS gets no motion", e);
                return Sensors { rates, hub: None };
            }
        };
        let r = rates.clone();
        let motion: sensors::MotionFn = Arc::new(move |m: &Motion| {
            if !r.any() {
                return true;
            }
            let now = xh_core::time::monotonic_ns();
            let mut recs: Vec<u8> = Vec::with_capacity(80);
            for (s, xyz) in samples(m) {
                if r.due(s, now) {
                    recs.extend_from_slice(&wire::sensor(s, xyz));
                }
            }
            if !recs.is_empty() {
                let mut framed = wire::time(now).to_vec();
                framed.extend_from_slice(&recs);
                panel.send(&framed);
            }
            true
        });
        if !hub.start(Some(motion), None) {
            loge!("ikernel: sensors: the hub did not start: iOS gets no motion");
            return Sensors { rates, hub: None };
        }
        logi!("ikernel: sensors: hub streaming at {} Hz; sent at the rates iOS asks ('IDSR')", hub.hz());
        Sensors { rates, hub: Some(hub) }
    }

    /// A rate from the panel link.
    pub fn on_rate(rates: &Rates, s: Sensor, interval_us: u32) {
        rates.set(s, interval_us);
        logi!(
            "ikernel: sensors: iOS asks {:?} every {} us{}",
            s,
            interval_us,
            if interval_us == 0 { " (off)" } else { "" }
        );
    }

    pub fn running(&self) -> bool {
        self.hub.is_some()
    }
}

impl Drop for Sensors {
    fn drop(&mut self) {
        if let Some(h) = self.hub.take() {
            h.close(); // the streams stop and the hub's thread ends
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ios_units_and_signs() {
        let m = Motion {
            accel: [0.0, 0.0, STANDARD_GRAVITY],
            gyro: [0.1, 0.2, 0.3],
            mag: [1.0, 2.0, 3.0],
            have_gyro: true,
            have_mag: false,
        };
        let s = samples(&m);
        assert_eq!(s[0], (Sensor::Accelerometer, [-0.0, -0.0, -1.0]), "face up: z = -1 g");
        assert_eq!(s[1], (Sensor::Gyro, [0.1, 0.2, 0.3]));
        assert_eq!(s.len(), 2, "no magnetometer: none sent");
    }

    #[test]
    fn only_asked_sensors_at_their_interval() {
        let r = Rates::default();
        assert!(!r.any());
        assert!(!r.due(Sensor::Gyro, 1_000));
        r.set(Sensor::Gyro, 10_000); // 100 Hz
        assert!(r.due(Sensor::Gyro, 1_000_000));
        assert!(!r.due(Sensor::Gyro, 5_000_000), "5 ms later: dropped");
        assert!(r.due(Sensor::Gyro, 11_000_000));
        assert!(!r.due(Sensor::Accelerometer, 11_000_000), "not asked");
        r.set(Sensor::Gyro, 0);
        assert!(!r.due(Sensor::Gyro, 100_000_000), "turned off");
    }
}
