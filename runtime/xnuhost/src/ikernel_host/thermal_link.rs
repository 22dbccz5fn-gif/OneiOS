// SPDX-License-Identifier: MIT
//! Host thermal monitoring and backlight/ALS sync for `ikernel`.
//!
//! - **Thermal monitoring**: reuses [`onebridges::thermal::Thermal`] (Samsung `lrp`/`sec-ap-thermistor` + thermal
//!   zones, with automatic Treble `IThermal` HAL / `/sys/class/thermal` fallback). Emits the standard `thermal:` log
//!   lines parsed by `oneios-tool log summary` and `oneios-tool log thermal` (`thermal: on: ...`, level transitions,
//!   `30 s: host CPU ...`, `30 s clocks: ...`). Never caps GPU or CPU clocks (`cap_off = true` in `ikernel` mode)
//!   and never writes `/sys/power` or kernel thermal trips, preserving all kernel hardware thermal safeguards.
//! - **Backlight & ALS sync**: binds a listener onto [`onebridges::brightness::Bright`] (fed either by the front SSC
//!   ambient light sensor via `Bright::als_feed` or by `als_rear` evdev) and forwards ambient light updates into
//!   `ikernel`'s panel link as `IDTM` + `IDSN` (`sensor = SENSOR_ALS = 6`, `[lux, clear, ir]`), plus optional
//!   auto-brightness synchronization while iOS's display is on. Cleanly restores backlight and touch/pen IC state on
//!   [`ThermalAlsLink::stop`].

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use onebridges::brightness::{self, AlsSample, Bright, FULL as BRIGHT_FULL};
use onebridges::thermal::{
    level_name, Options as ThermalOptions, State as ThermalState, Thermal, BY_BATTERY, BY_SKIN, BY_SOC, NOMINAL,
    UNKNOWN,
};
use xh_core::{loge, logi};

use super::control_link::ControlReporter;
use super::panel::Panel;
use super::wire;

/// Environmental `IDSN` IDs following the motion IDs 1 through 5.
pub const SENSOR_ALS: u32 = 6;
pub const SENSOR_PROXIMITY: u32 = 7;
pub const SENSOR_PRESSURE: u32 = 8;

#[derive(Clone, Copy, Debug)]
pub enum EnvironmentalSample {
    Light { millilux: u32, clear: u32, ir: u32 },
    Proximity { near: bool, raw: u32 },
    Pressure(u32), // pascals
}

impl EnvironmentalSample {
    fn sensor(self) -> u32 {
        match self {
            Self::Light { .. } => SENSOR_ALS,
            Self::Proximity { .. } => SENSOR_PROXIMITY,
            Self::Pressure(_) => SENSOR_PRESSURE,
        }
    }

    fn encode(self) -> [u8; 20] {
        let values = match self {
            Self::Light { millilux, clear, ir } => [als_millilux_to_lux(millilux), clear as f32, ir as f32],
            Self::Proximity { near, raw } => [f32::from(u8::from(near)), raw as f32, 0.0],
            Self::Pressure(pascals) => [pascals as f32, 0.0, 0.0],
        };
        let [x, y, z] = values.map(f32::to_bits);
        let mut record = [0u8; 20];
        for (out, word) in record.chunks_exact_mut(4).zip([wire::IDSN, self.sensor(), x, y, z]) {
            out.copy_from_slice(&word.to_le_bytes());
        }
        record
    }
}

/// Light and proximity report on change, so retain their first sample even before the panel connects.
pub struct Environment {
    panel: Arc<Panel>,
    latest: Mutex<[Option<EnvironmentalSample>; 3]>,
}

impl Environment {
    pub fn new(panel: Arc<Panel>) -> Self {
        Self { panel, latest: Mutex::new([None; 3]) }
    }

    pub fn publish(&self, sample: EnvironmentalSample) {
        let mut latest = self.latest.lock().unwrap_or_else(|e| e.into_inner());
        latest[(sample.sensor() - SENSOR_ALS) as usize] = Some(sample);
        self.send(sample);
    }

    pub fn replay(&self) {
        let latest = self.latest.lock().unwrap_or_else(|e| e.into_inner());
        for &sample in latest.iter().flatten() {
            self.send(sample);
        }
    }

    fn send(&self, sample: EnvironmentalSample) {
        let mut frame = [0u8; 40];
        frame[..20].copy_from_slice(&wire::time(xh_core::time::monotonic_ns()));
        frame[20..].copy_from_slice(&sample.encode());
        self.panel.send(&frame);
    }
}

/// Upper bound for reported ambient light in lux (direct sunlight ~100,000 lux).
pub const MAX_ALS_LUX: f32 = 100_000.0;

/// Minimum auto-brightness level on `0..=65535` (10%, never turns panel off).
const AUTO_BRIGHT_MIN: u32 = 6_553;
/// Smooth fade duration (ms) when host-side auto-brightness adjusts the panel.
const AUTO_BRIGHT_FADE_MS: u32 = 400;

/// Formats a temperature in tenths of a degree Celsius (e.g. `384 -> "38.4 C"`, `UNKNOWN -> "-"`).
pub fn format_deci(tenths_c: i32) -> String {
    if tenths_c == UNKNOWN {
        return "-".to_owned();
    }
    let sign = if tenths_c < 0 { "-" } else { "" };
    let abs = tenths_c.unsigned_abs();
    format!("{sign}{}.{} C", abs / 10, abs % 10)
}

/// Maps a thermal bridge [`ThermalState`] to Apple's `OSThermalNotification.h` pressure level
/// (`0` nominal, `10` light, `20` moderate, `30` heavy, `40` trapping, `50` sleeping).
pub fn pressure_level(state: &ThermalState) -> u32 {
    state.level
}

/// Formats one concise `thermal:` status snapshot matching `oneios-tool log summary` / `log thermal` conventions.
pub fn format_snapshot(state: &ThermalState) -> String {
    let mut reasons = Vec::new();
    if state.reason & BY_SKIN != 0 {
        reasons.push("case");
    }
    if state.reason & BY_SOC != 0 {
        reasons.push("SoC");
    }
    if state.reason & BY_BATTERY != 0 {
        reasons.push("battery");
    }
    let by = if reasons.is_empty() { String::new() } else { format!(" (by {})", reasons.join(" ")) };
    let zone = if state.raw.soc_zone.is_empty() { "-" } else { &state.raw.soc_zone };
    format!(
        "thermal: {}{}: case {}, SoC {} ({}), battery {}",
        level_name(state.level),
        by,
        format_deci(state.raw.skin),
        format_deci(state.raw.soc),
        zone,
        format_deci(state.raw.battery)
    )
}

/// Converts millilux (as produced by [`onebridges::brightness`] / [`onebridges::sensors`]) to clamped lux.
pub fn als_millilux_to_lux(millilux: u32) -> f32 {
    (millilux as f32 / 1000.0).clamp(0.0, MAX_ALS_LUX)
}

/// Maps ambient illuminance in lux (`0..=100_000`) to a perceptual backlight slider level (`0..=65535`).
/// Uses a smooth logarithmic curve (`ln(1 + lux) / ln(1 + 20_000)`) clamped to `[AUTO_BRIGHT_MIN, BRIGHT_FULL]`.
pub fn als_lux_to_backlight_level(lux: f32) -> u32 {
    if !lux.is_finite() || lux <= 0.0 {
        return AUTO_BRIGHT_MIN;
    }
    let clamped = lux.min(MAX_ALS_LUX);
    let norm = ((1.0 + clamped).ln() / (1.0f32 + 20_000.0).ln()).clamp(0.0, 1.0);
    let span = (BRIGHT_FULL - AUTO_BRIGHT_MIN) as f32;
    (AUTO_BRIGHT_MIN as f32 + span * norm).round().clamp(AUTO_BRIGHT_MIN as f32, BRIGHT_FULL as f32) as u32
}

/// Encodes one ambient light reading as a 20-byte `IDSN` panel-link record (`sensor = SENSOR_ALS = 6`).
pub fn encode_als_sensor(millilux: u32, clear: u32, ir: u32) -> [u8; 20] {
    EnvironmentalSample::Light { millilux, clear, ir }.encode()
}

fn write_pressure_file(path: &str, level: u32) {
    if let Err(e) = std::fs::write(path, format!("{level}\n")) {
        loge!("ikernel: thermal: cannot write {}: {}", path, e);
    }
}

/// Configuration for [`ThermalAlsLink`].
#[derive(Clone, Debug)]
pub struct ThermalConfig {
    /// Optional status file (e.g. `<scratch>/thermal.level`) updated with Apple's thermal pressure level (`0..50`).
    pub pressure_file: Option<String>,
    /// Forward ambient light sensor updates to `ikernel` via `IDTM` + `IDSN(SENSOR_ALS)`.
    pub emit_als_wire: bool,
    /// When true, also drive panel backlight smoothly from ambient light while iOS's display is on.
    /// Defaults to `false` so manual backlight levels are preserved unless explicitly opted in.
    pub auto_brightness: bool,
    /// Optional thermal cap dwell override (ms); ignored while `cap_off` is true.
    pub cap_dwell_ms: u32,
    /// Optional control-link telemetry reporter for `OneiOS.app` (`telemetry.json` + `recent.log`).
    pub control: Option<ControlReporter>,
}

impl Default for ThermalConfig {
    fn default() -> Self {
        Self { pressure_file: None, emit_als_wire: true, auto_brightness: false, cap_dwell_ms: 0, control: None }
    }
}

fn publish_control(control: &ControlReporter, state: &ThermalState) {
    use super::control_link::Thermal as ControlThermal;
    let temp = |value| (value != UNKNOWN).then(|| f64::from(value) / 10.0);
    control.record_line(&format_snapshot(state));
    control.report(|report| {
        report.thermal = ControlThermal {
            state: Some(level_name(state.level)),
            soc_c: temp(state.raw.soc),
            case_c: temp(state.raw.skin),
            battery_c: temp(state.raw.battery),
            ..ControlThermal::default()
        };
    });
}

/// Active thermal monitor and ALS/backlight synchronizer for `ikernel` mode.
pub struct ThermalAlsLink {
    thermal: Mutex<Option<Thermal>>,
    bright: Mutex<Option<Arc<Bright>>>,
    owns_bright: bool,
    pressure_file: Option<String>,
    level: Arc<AtomicU32>,
    last_millilux: Arc<AtomicU32>,
}

impl ThermalAlsLink {
    /// Opens [`onebridges::thermal::Thermal`] (with `cap_off = true`: never caps CPU or GPU) and attaches an ALS
    /// listener to `bright` (if present). `owns_bright` controls whether [`Self::stop`] also calls `bright.shutdown()`.
    pub fn start(
        environment: Arc<Environment>,
        bright: Option<Arc<Bright>>,
        owns_bright: bool,
        cfg: ThermalConfig,
    ) -> Self {
        Self::start_with_als_cb(environment, bright, owns_bright, cfg, None)
    }

    /// Starts thermal + ALS sync with an optional extra ALS callback (used by `BrightnessServer`).
    pub fn start_with_als_cb(
        environment: Arc<Environment>,
        bright: Option<Arc<Bright>>,
        owns_bright: bool,
        cfg: ThermalConfig,
        on_als: Option<Arc<dyn Fn(u32, u32, u32) + Send + Sync>>,
    ) -> Self {
        let mut topts = ThermalOptions::from_env();
        // ikernel mode gives iOS every CPU and never caps GPU/CPU clocks (options.rs).
        // Kernel junction trips and LMh remain completely untouched.
        topts.cap_off = true;
        if cfg.cap_dwell_ms != 0 {
            topts.cap_dwell_ms = cfg.cap_dwell_ms;
        }
        let thermal = Thermal::open(&topts);
        Self::start_with_thermal_and_cb(environment, thermal, bright, owns_bright, cfg, on_als)
    }

    /// Testable constructor taking an already-opened [`Thermal`] and [`Bright`].
    pub fn start_with_thermal(
        environment: Arc<Environment>,
        thermal: Option<Thermal>,
        bright: Option<Arc<Bright>>,
        owns_bright: bool,
        cfg: ThermalConfig,
    ) -> Self {
        Self::start_with_thermal_and_cb(environment, thermal, bright, owns_bright, cfg, None)
    }

    fn start_with_thermal_and_cb(
        environment: Arc<Environment>,
        thermal: Option<Thermal>,
        bright: Option<Arc<Bright>>,
        owns_bright: bool,
        cfg: ThermalConfig,
        on_als: Option<Arc<dyn Fn(u32, u32, u32) + Send + Sync>>,
    ) -> Self {
        let level = Arc::new(AtomicU32::new(NOMINAL));
        let last_millilux = Arc::new(AtomicU32::new(0));

        if let Some(t) = &thermal {
            let init = t.get();
            let init_lvl = pressure_level(&init);
            level.store(init_lvl, Ordering::Relaxed);
            if let Some(p) = &cfg.pressure_file {
                write_pressure_file(p, init_lvl);
            }
            logi!("ikernel: {}", format_snapshot(&init));
            if let Some(control) = &cfg.control {
                publish_control(control, &init);
            }

            let level_cb = level.clone();
            let file_cb = cfg.pressure_file.clone();
            let control_cb = cfg.control.clone();
            t.on_report(Some(Arc::new(move |st: &ThermalState| {
                let lvl = pressure_level(st);
                let prev = level_cb.swap(lvl, Ordering::Relaxed);
                if let Some(p) = &file_cb {
                    if lvl != prev {
                        write_pressure_file(p, lvl);
                    }
                }
                if let Some(control) = &control_cb {
                    publish_control(control, st);
                }
            })));
        } else {
            logi!("ikernel: thermal: off (no readable thermal sensors)");
        }

        if let Some(br) = &bright {
            let mlx_cb = last_millilux.clone();
            let emit_wire = cfg.emit_als_wire;
            let auto_bl = cfg.auto_brightness;
            let br_weak = Arc::downgrade(br);
            br.listen(Some(Arc::new(move |sample: &AlsSample| {
                mlx_cb.store(sample.millilux, Ordering::Relaxed);
                if let Some(cb) = &on_als {
                    cb(sample.millilux, sample.clear, sample.ir);
                }
                if emit_wire {
                    environment.publish(EnvironmentalSample::Light {
                        millilux: sample.millilux,
                        clear: sample.clear,
                        ir: sample.ir,
                    });
                }
                if auto_bl && brightness::display_on() {
                    if let Some(b) = br_weak.upgrade() {
                        let lux = als_millilux_to_lux(sample.millilux);
                        b.set(als_lux_to_backlight_level(lux), false, AUTO_BRIGHT_FADE_MS);
                    }
                }
            })));
            logi!(
                "ikernel: brightness/als: attached (als={}, wire={}, auto-brightness={})",
                br.info().als,
                cfg.emit_als_wire,
                cfg.auto_brightness
            );
        }

        Self {
            thermal: Mutex::new(thermal),
            bright: Mutex::new(bright),
            owns_bright,
            pressure_file: cfg.pressure_file,
            level,
            last_millilux,
        }
    }

    /// Feeds a front SSC ambient light reading (millilux) into the attached [`Bright`] bridge.
    pub fn als_feed(&self, millilux: u32) {
        if let Some(br) = self.bright.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            br.als_feed(millilux);
        }
    }

    /// Latest iOS thermal pressure level (`0, 10, 20, 30, 40, 50`).
    pub fn current_level(&self) -> u32 {
        self.level.load(Ordering::Relaxed)
    }

    /// Latest observed ambient light reading in millilux.
    pub fn last_millilux(&self) -> u32 {
        self.last_millilux.load(Ordering::Relaxed)
    }

    /// Latest full thermal state snapshot if the thermal bridge is active.
    pub fn snapshot(&self) -> Option<ThermalState> {
        self.thermal.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(Thermal::get)
    }

    /// Stops the thermal monitor thread, detaches the ALS listener, removes any pressure file,
    /// and (when `owns_bright` is true) shuts down `Bright` to restore One UI's panel backlight and touch/pen ICs.
    pub fn stop(&mut self) {
        if let Some(t) = self.thermal.lock().unwrap_or_else(|e| e.into_inner()).take() {
            t.on_report(None);
            t.close();
        }
        if let Some(br) = self.bright.lock().unwrap_or_else(|e| e.into_inner()).take() {
            br.listen(None);
            if self.owns_bright {
                br.shutdown();
            }
        }
        if let Some(path) = &self.pressure_file {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for ThermalAlsLink {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onebridges::thermal::{Raw, HEAVY, SLEEPING};
    use std::io::Read;
    use std::net::TcpListener;

    #[test]
    fn thermal_snapshot_formatting_and_pressure_levels() {
        assert_eq!(format_deci(UNKNOWN), "-");
        assert_eq!(format_deci(384), "38.4 C");
        assert_eq!(format_deci(-15), "-1.5 C");
        assert_eq!(format_deci(0), "0.0 C");

        let mut st = ThermalState {
            level: HEAVY,
            reason: BY_SOC,
            raw: Raw { skin: 412, soc: 963, soc_zone: "cpu-1-2-0".into(), battery: 365, ..Raw::default() },
            ..ThermalState::default()
        };
        assert_eq!(pressure_level(&st), 30);
        assert_eq!(
            format_snapshot(&st),
            "thermal: heavy (by SoC): case 41.2 C, SoC 96.3 C (cpu-1-2-0), battery 36.5 C"
        );

        st.level = SLEEPING;
        st.reason = BY_SKIN | BY_BATTERY;
        st.raw.soc = UNKNOWN;
        st.raw.soc_zone.clear();
        assert_eq!(pressure_level(&st), 50);
        assert_eq!(format_snapshot(&st), "thermal: sleeping (by case battery): case 41.2 C, SoC - (-), battery 36.5 C");
    }

    #[test]
    fn als_lux_mapping_and_idsn_wire_encoding() {
        assert_eq!(als_millilux_to_lux(0), 0.0);
        assert!((als_millilux_to_lux(250_500) - 250.5).abs() < 0.01);
        assert_eq!(als_millilux_to_lux(u32::MAX), MAX_ALS_LUX);

        // Auto-brightness curve is monotonic and bounded.
        let l_dark = als_lux_to_backlight_level(0.0);
        let l_room = als_lux_to_backlight_level(300.0);
        let l_out = als_lux_to_backlight_level(10_000.0);
        let l_sun = als_lux_to_backlight_level(50_000.0);
        assert_eq!(l_dark, AUTO_BRIGHT_MIN);
        assert!(l_dark < l_room && l_room < l_out && l_out <= l_sun);
        assert_eq!(l_sun, BRIGHT_FULL);
        assert_eq!(als_lux_to_backlight_level(f32::NAN), AUTO_BRIGHT_MIN);
        assert_eq!(als_lux_to_backlight_level(-5.0), AUTO_BRIGHT_MIN);

        // IDSN encoding matches ikernel's 20-byte panel link layout.
        let pkt = encode_als_sensor(123_500, 42, 7);
        let (msg, len) = wire::ClientMsg::decode(&pkt).unwrap().unwrap();
        assert_eq!(len, 20);
        assert_eq!(msg, wire::ClientMsg::Sensor { sensor: SENSOR_ALS, xyz: [123.5, 42.0, 7.0] });
    }

    #[test]
    fn thermal_als_link_forwards_als_to_panel_and_restores_backlight() {
        let dir = std::env::temp_dir().join(format!("oneios-ik-thermal-als-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bl_dir = dir.join("backlight/panel");
        std::fs::create_dir_all(&bl_dir).unwrap();
        std::fs::write(bl_dir.join("max_brightness"), "1000\n").unwrap();
        std::fs::write(bl_dir.join("brightness"), "400\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let panel = Panel::new(2, Box::new(|_, _| {}), Box::new(|_, _| {}));
        panel.connect(addr);
        let (mut server, _) = listener.accept().unwrap();
        server.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();

        let bo = brightness::Options {
            backlight_dir: Some(dir.join("backlight")),
            touch_dir: Some(dir.join("no-sec")),
            als_external: Some("test-ssc-als".into()),
            ..brightness::Options::default()
        };
        let bright = Arc::new(Bright::open(&bo).expect("fake panel opens"));
        let pressure_file = dir.join("thermal.level").display().to_string();

        let mut link = ThermalAlsLink::start_with_thermal(
            Arc::new(Environment::new(panel.clone())),
            None,
            Some(bright),
            true,
            ThermalConfig {
                pressure_file: Some(pressure_file.clone()),
                emit_als_wire: true,
                auto_brightness: false,
                cap_dwell_ms: 0,
                control: None,
            },
        );

        link.als_feed(350_000); // 350.0 lux
        assert_eq!(link.last_millilux(), 350_000);

        let mut got = [0u8; 40];
        server.read_exact(&mut got).unwrap();
        let (m0, n0) = wire::ClientMsg::decode(&got).unwrap().unwrap();
        assert_eq!(n0, 20);
        assert!(matches!(m0, wire::ClientMsg::Time(_)));
        let (m1, n1) = wire::ClientMsg::decode(&got[20..]).unwrap().unwrap();
        assert_eq!(n1, 20);
        assert_eq!(m1, wire::ClientMsg::Sensor { sensor: SENSOR_ALS, xyz: [350.0, 0.0, 0.0] });

        link.stop();
        panel.close();
        // Saved One UI backlight value (400) was restored on shutdown.
        assert_eq!(std::fs::read_to_string(bl_dir.join("brightness")).unwrap().trim(), "400");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn environmental_samples_received_before_connect_replay_with_latest_values() {
        let panel = Panel::new(2, Box::new(|_, _| {}), Box::new(|_, _| {}));
        let environment = Environment::new(panel.clone());
        environment.publish(EnvironmentalSample::Proximity { near: true, raw: 310 });
        environment.publish(EnvironmentalSample::Proximity { near: false, raw: 42 });
        environment.publish(EnvironmentalSample::Pressure(101_325));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        panel.connect(listener.local_addr().unwrap());
        let (mut server, _) = listener.accept().unwrap();
        server.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
        environment.replay();

        for (sensor, xyz) in [(SENSOR_PROXIMITY, [0.0, 42.0, 0.0]), (SENSOR_PRESSURE, [101_325.0, 0.0, 0.0])] {
            let mut frame = [0; 40];
            server.read_exact(&mut frame).unwrap();
            assert!(matches!(wire::ClientMsg::decode(&frame).unwrap(), Some((wire::ClientMsg::Time(_), 20))));
            assert_eq!(
                wire::ClientMsg::decode(&frame[20..]).unwrap(),
                Some((wire::ClientMsg::Sensor { sensor, xyz }, 20))
            );
        }
        panel.close();
    }
}
