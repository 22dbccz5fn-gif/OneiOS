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

use onebridges::brightness::Bright;
use onebridges::sensors::{self, Motion};
use xh_core::{loge, logi};

use super::panel::Panel;
use super::thermal_link::{Environment, EnvironmentalSample};
use super::wire::{self, Sensor};

const STANDARD_GRAVITY: f32 = 9.80665;

/// The samples iOS gets from one hub reading.
fn motion_samples(m: &Motion) -> [Option<(Sensor, [f32; 3])>; 3] {
    [
        Some((Sensor::Accelerometer, m.accel.map(|v| -v / STANDARD_GRAVITY))),
        m.have_gyro.then_some((Sensor::Gyro, m.gyro)),
        m.have_mag.then_some((Sensor::Magnetometer, m.mag)),
    ]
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
    hub: Arc<sensors::Hub>,
}

impl Sensors {
    /// Discover the hub before opening Bright, so the front SSC light sensor can replace rear evdev.
    pub fn open(options: &sensors::Options) -> Option<Arc<sensors::Hub>> {
        match sensors::Hub::open(options) {
            Ok(h) => Some(Arc::new(h)),
            Err(e) => {
                loge!("ikernel: sensors: the SSC hub did not open: {}", e);
                None
            }
        }
    }

    pub fn start(
        hub: Arc<sensors::Hub>,
        panel: Arc<Panel>,
        rates: Arc<Rates>,
        bright: Option<Arc<Bright>>,
        environment: Arc<Environment>,
    ) -> Option<Self> {
        let r = rates.clone();
        let mut listeners = sensors::Listeners::default();
        listeners.motion = Some(Arc::new(move |m: &Motion| {
            if !r.any() {
                return true;
            }
            let now = xh_core::time::monotonic_ns();
            let mut frame = [0u8; 80];
            let mut len = 20;
            for (sensor, xyz) in motion_samples(m).into_iter().flatten() {
                if r.due(sensor, now) {
                    frame[len..len + 20].copy_from_slice(&wire::sensor(sensor, xyz));
                    len += 20;
                }
            }
            if len > 20 {
                frame[..20].copy_from_slice(&wire::time(now));
                return panel.send(&frame[..len]);
            }
            true
        }));
        if hub.has(sensors::Kind::Light) {
            let out = environment.clone();
            listeners.light = Some(Arc::new(move |millilux| {
                if let Some(bright) = &bright {
                    bright.als_feed(millilux);
                } else {
                    out.publish(EnvironmentalSample::Light { millilux, clear: 0, ir: 0 });
                }
            }));
        }
        if hub.has(sensors::Kind::Pressure) {
            let out = environment.clone();
            listeners.pressure = Some(Arc::new(move |pascals| out.publish(EnvironmentalSample::Pressure(pascals))));
        }
        if hub.has(sensors::Kind::Proximity) {
            listeners.proximity = Some(Arc::new(move |near, raw| {
                environment.publish(EnvironmentalSample::Proximity { near, raw });
            }));
        }
        if !hub.start_with(listeners) {
            loge!("ikernel: sensors: the SSC hub did not start");
            return None;
        }
        let kinds = hub.found().sensors.iter().map(|(kind, ..)| kind.name()).collect::<Vec<_>>();
        logi!(
            "ikernel: sensors: SSC streaming {} at {} Hz for motion (IDSR limits delivery)",
            kinds.join(", "),
            hub.hz()
        );
        Some(Self { hub })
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
}

impl Drop for Sensors {
    fn drop(&mut self) {
        self.hub.close();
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
        let s: Vec<_> = motion_samples(&m).into_iter().flatten().collect();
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
