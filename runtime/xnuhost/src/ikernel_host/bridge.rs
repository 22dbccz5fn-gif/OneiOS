// SPDX-License-Identifier: MIT
//! The adapters together: OneiOS's drivers on one side, ikernel's links on the other. The supervisor (run.rs) makes
//! the bridge once the panel is up and before ikernel starts: the device readers start, the scratch folder is watched
//! for the battery and torch sockets (unixlink.rs), and every link line of the children's logs (childlog.rs) connects
//! its link then, no timer. At the end the bridge stops before the children are killed.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use onebridges::audio::{AudioBackend, AudioHelper};
use onebridges::brightness::{self as bright, Bright};
use onebridges::sensors::{self as ssc, Kind as SensorKind};
use xh_core::{loge, logi};

use crate::config::GpuLevel;

use super::baseband_link::BasebandServer;
use super::brightness_link::BrightnessServer;
use super::bt_link::BtServer;
use super::camera_link::CameraServer;
use super::cell_link::CellLink;
use super::childlog::Event;
use super::control_link::{BridgeState, Bridges, ControlReporter};
use super::devices::{self, Battery, Volume};
use super::gnss_link::GnssServer;
use super::haptic::HapticServer;
use super::kgsl_boost::KgslBoost;
use super::net_uplink::NetUplink;
use super::panel::Panel;
use super::pen_link::{PenConfig, PenMode, PenReader};
use super::scanout_link::ScanoutReceiver;
use super::sensors::{Rates, Sensors};
use super::thermal_link::{Environment, ThermalAlsLink, ThermalConfig};
use super::touch::Reader;
use super::unixlink::{self, Watch};

/// Where the bridge finds its helpers and ikernel's sockets.
#[derive(Clone, Debug)]
pub struct Paths {
    /// `<runtime>/bin`: oneios-audio, oneios-camera
    pub bin: String,
    /// ikernel's scratch folder: battery.sock, torch.sock, bt.sock, resolv.conf
    pub scratch: String,
    /// Parent directory of `ikernel-root` (for `network-v4`; empty to skip writing it)
    pub root_parent: String,
    pub battery_socket: String,
    pub torch_socket: String,
    /// Host-served haptics socket (`<parent of ikernel-root>/haptic.sock`, empty to disable in tests)
    pub haptic_socket: String,
    /// Host-served camera stream socket (`<parent of ikernel-root>/camera.sock`, empty to disable in tests)
    pub camera_socket: String,
    /// Host-served H4 Bluetooth HCI socket (`<scratch>/bt.sock`, empty to disable in tests)
    pub bt_socket: String,
    /// Host-served brightness & ALS socket (`<scratch>/brightness.sock`, empty to disable in tests)
    pub brightness_socket: String,
    /// Host-served GNSS/GPS HAL socket (`<scratch>/gnss.sock`, empty to disable in tests)
    pub gnss_socket: String,
    /// Host-served Cellular Baseband QMUX/QRTR socket (`<scratch>/baseband.sock`, empty to disable)
    pub baseband_socket: String,
    /// Opt-in gate for Boot #19 A/B validation (`native-cellular=1` / `ONEIOS_IKERNEL_BASEBAND=1`)
    pub baseband_enabled: bool,
    /// Use simulated QRTR/QMUX endpoint (`ONEIOS_BASEBAND_SIM=1`, host tests)
    pub baseband_sim: bool,
    /// Use simulated Bluetooth controller (`bluetooth=sim`, host tests)
    pub bt_sim: bool,
    /// Disable Bluetooth bridge (`bluetooth=virtual`)
    pub bt_disabled: bool,
    /// Enable S Pen reader (`pen=auto`)
    pub pen_enabled: bool,
    pub pen_rotate: Option<u32>,
    pub pen_mirror: bool,
    pub panel_width: u32,
    pub panel_height: u32,
    /// Host-written thermal pressure level file (`<scratch>/thermal.level`, empty to disable)
    pub thermal_level_file: String,
    pub thermal_cap_dwell_ms: u32,
    pub sensor_hub: Option<ssc::Options>,
    pub require_ssc_light: bool,
    pub cell_iradio: bool,
    /// GPU host zero-copy scanout link (`@oneios-scanout`; empty to disable in tests)
    pub scanout_socket: String,
    /// Panel refresh rate in Hz (reported in scanout `READY` as `refresh_mhz`)
    pub panel_hz: u32,
    /// GPU clock floor policy (`gpu-level=hold|deadline|governor`)
    pub gpu_level: GpuLevel,
    /// Animation boost hold duration in milliseconds (`gpu-anim-hold-ms`)
    pub gpu_anim_hold_ms: u32,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            bin: String::new(),
            scratch: String::new(),
            root_parent: String::new(),
            battery_socket: String::new(),
            torch_socket: String::new(),
            haptic_socket: String::new(),
            camera_socket: String::new(),
            bt_socket: String::new(),
            brightness_socket: String::new(),
            gnss_socket: String::new(),
            baseband_socket: String::new(),
            baseband_enabled: false,
            baseband_sim: false,
            bt_sim: false,
            bt_disabled: false,
            pen_enabled: false,
            pen_rotate: None,
            pen_mirror: false,
            panel_width: 0,
            panel_height: 0,
            thermal_level_file: String::new(),
            thermal_cap_dwell_ms: 0,
            sensor_hub: None,
            require_ssc_light: false,
            cell_iradio: false,
            scanout_socket: String::new(),
            panel_hz: 0,
            gpu_level: GpuLevel::Governor,
            gpu_anim_hold_ms: 0,
        }
    }
}

pub struct Bridge {
    pub panel: Arc<Panel>,
    paths: Paths,
    control: Option<ControlReporter>,
    rates: Arc<Rates>,
    bright: Arc<Mutex<Option<Arc<Bright>>>>,
    kgsl: Arc<Mutex<Option<Arc<KgslBoost>>>>,
    net_uplink: Mutex<Option<NetUplink>>,
    cell: Mutex<Option<CellLink>>,
    input: Mutex<Option<Reader>>,
    pen: Mutex<Option<PenReader>>,
    sensors: Mutex<Option<Sensors>>,
    environment: Arc<Environment>,
    environmental_mask: AtomicU8,
    bt: Mutex<Option<BtServer>>,
    brightness_link: Mutex<Option<Arc<BrightnessServer>>>,
    gnss: Mutex<Option<GnssServer>>,
    baseband: Mutex<Option<BasebandServer>>,
    thermal_als: Mutex<Option<ThermalAlsLink>>,
    battery: Arc<Mutex<Battery>>,
    volume: Arc<Volume>,
    audio: Arc<Mutex<Option<AudioHelper>>>,
    haptic: Mutex<Option<HapticServer>>,
    camera: Mutex<Option<CameraServer>>,
    scanout: Mutex<Option<ScanoutReceiver>>,
    watch_stop: Mutex<Option<OwnedFd>>,
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn environmental_sensor_mask(has: impl Fn(SensorKind) -> bool) -> u8 {
    u8::from(has(SensorKind::Light))
        | (u8::from(has(SensorKind::Proximity)) << 1)
        | (u8::from(has(SensorKind::Pressure)) << 2)
}

impl Bridge {
    pub fn new(cpus: usize, paths: Paths) -> Arc<Bridge> {
        Self::new_with_control(cpus, paths, None)
    }

    pub fn new_with_control(cpus: usize, paths: Paths, control: Option<ControlReporter>) -> Arc<Bridge> {
        let rates = Arc::new(Rates::default());
        let r = rates.clone();
        let bright: Arc<Mutex<Option<Arc<Bright>>>> = Arc::new(Mutex::new(None));
        let br = bright.clone();
        let kgsl: Arc<Mutex<Option<Arc<KgslBoost>>>> = Arc::new(Mutex::new(None));
        let kg = kgsl.clone();
        let in_aod = Arc::new(AtomicBool::new(false));
        let in_aod_cb = in_aod.clone();
        let control_power = control.clone();
        let panel = Panel::new(
            cpus,
            Box::new(move |s, us| Sensors::on_rate(&r, s, us)),
            Box::new(move |on, hz| {
                const AOD_DIM_LEVEL: u32 = 4096;
                const NORMAL_WAKE_LEVEL: u32 = 32768;
                let mode = super::panel::classify_power(on, hz);
                if let Some(c) = &control_power {
                    let is_aod = matches!(mode, super::panel::PowerMode::Aod);
                    let is_off = matches!(mode, super::panel::PowerMode::Off);
                    c.report(|r| {
                        r.display.aod = Some(is_aod);
                        if is_off {
                            r.display.fps = None;
                        }
                    });
                }
                match mode {
                    super::panel::PowerMode::Off => {
                        in_aod_cb.store(false, Ordering::Release);
                        ssc::display(false);
                        if let Some(b) = br.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                            b.display(false, Some("ikernel IDPW"));
                        }
                        if let Some(k) = kg.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                            k.on_display_power(false);
                        }
                    }
                    super::panel::PowerMode::Aod => {
                        in_aod_cb.store(true, Ordering::Release);
                        ssc::display(true);
                        if let Some(b) = br.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                            b.display(true, Some("ikernel IDPW (AOD)"));
                            b.set(AOD_DIM_LEVEL, false, 200);
                        }
                        if let Some(k) = kg.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                            k.on_display_power(true);
                        }
                    }
                    super::panel::PowerMode::On => {
                        let was_aod = in_aod_cb.swap(false, Ordering::AcqRel);
                        ssc::display(true);
                        if let Some(b) = br.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                            b.display(true, Some("ikernel IDPW"));
                            if was_aod {
                                b.set(NORMAL_WAKE_LEVEL, false, 150);
                            }
                        }
                        if let Some(k) = kg.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                            k.on_display_power(true);
                        }
                    }
                }
            }),
        );
        let environment = Arc::new(Environment::new(panel.clone()));
        Arc::new(Bridge {
            panel,
            paths,
            control,
            rates,
            bright,
            kgsl,
            net_uplink: Mutex::new(None),
            cell: Mutex::new(None),
            input: Mutex::new(None),
            pen: Mutex::new(None),
            sensors: Mutex::new(None),
            environment,
            environmental_mask: AtomicU8::new(0),
            bt: Mutex::new(None),
            brightness_link: Mutex::new(None),
            gnss: Mutex::new(None),
            baseband: Mutex::new(None),
            thermal_als: Mutex::new(None),
            battery: Arc::new(Mutex::new(Battery::open())),
            volume: Arc::new(Volume::default()),
            audio: Arc::new(Mutex::new(None)),
            haptic: Mutex::new(None),
            camera: Mutex::new(None),
            scanout: Mutex::new(None),
            watch_stop: Mutex::new(None),
        })
    }

    pub fn resolv_conf(&self) -> Option<String> {
        self.net_uplink.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|u| u.resolv_conf_path().to_owned())
    }

    pub fn environmental_mask(&self) -> u8 {
        self.environmental_mask.load(Ordering::Relaxed)
    }

    /// The device readers (backlight/touch IC, touch and side keys never grabbed, motion sensors), the zero-copy
    /// scanout listener (`@oneios-scanout`, bound before the GPU host starts), and the watch on the scratch folder.
    /// Before ikernel and the GPU host start, so their sockets are not missed.
    pub fn start_devices(&self) {
        if !self.paths.scratch.is_empty() {
            let root_parent = (!self.paths.root_parent.is_empty()).then_some(self.paths.root_parent.as_str());
            *self.net_uplink.lock().unwrap_or_else(|e| e.into_inner()) =
                NetUplink::start(&self.paths.scratch, root_parent);
        }
        if self.paths.cell_iradio {
            *self.cell.lock().unwrap_or_else(|e| e.into_inner()) = CellLink::start();
        }
        let boost = KgslBoost::start(self.paths.gpu_level, self.paths.gpu_anim_hold_ms);
        if let (Some(k), Some(control)) = (&boost, &self.control) {
            k.set_control_reporter(control.clone());
        }
        *self.kgsl.lock().unwrap_or_else(|e| e.into_inner()) = boost.clone();
        if !self.paths.scanout_socket.is_empty() {
            match ScanoutReceiver::start_drm_with_control(
                &self.paths.scanout_socket,
                self.paths.panel_hz,
                boost.clone(),
                self.control.clone(),
            ) {
                Ok(rx) => *self.scanout.lock().unwrap_or_else(|e| e.into_inner()) = Some(rx),
                Err(e) => loge!("ikernel: scanout: cannot listen on {}: {}", self.paths.scanout_socket, e),
            }
        }
        let mut bo = bright::Options::from_env();
        if self.paths.pen_enabled && PenReader::probe_present() {
            bo.pen_ic = true;
        }
        let hub = self.paths.sensor_hub.clone().and_then(|mut options| {
            options.light &= !bo.no_als;
            Sensors::open(&options)
        });
        let mask = environmental_sensor_mask(|kind| hub.as_ref().is_some_and(|hub| hub.has(kind)));
        let front_light = mask & 1 != 0;
        if front_light {
            bo.als_external = Some("the sensor hub's front ambient_light (SSC, on change)".into());
        } else if self.paths.require_ssc_light {
            bo.no_als = true;
        }
        let bright_arc = Bright::open(&bo).map(Arc::new);
        *self.bright.lock().unwrap_or_else(|e| e.into_inner()) = bright_arc.clone();
        let bright_srv = if !self.paths.brightness_socket.is_empty() {
            bright_arc
                .as_ref()
                .and_then(|b| BrightnessServer::start(self.paths.brightness_socket.clone(), b.clone()))
                .map(Arc::new)
        } else {
            None
        };
        *self.brightness_link.lock().unwrap_or_else(|e| e.into_inner()) = bright_srv.clone();
        let br = self.bright.clone();
        let on_power_key = Box::new(move || {
            if let Some(b) = br.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                b.key();
            }
        });
        let kg_touch = boost.clone();
        let on_touch = Box::new(move || {
            if let Some(k) = &kg_touch {
                k.on_touch();
            }
        });
        *self.input.lock().unwrap_or_else(|e| e.into_inner()) =
            Reader::start(self.panel.clone(), on_power_key, on_touch);
        if self.paths.pen_enabled {
            let kg_pen = boost;
            let on_pen_touch = Box::new(move || {
                if let Some(k) = &kg_pen {
                    k.on_touch();
                }
            });
            let pcfg = PenConfig {
                rotate: self.paths.pen_rotate,
                mirror: self.paths.pen_mirror,
                panel_width: self.paths.panel_width.max(1),
                panel_height: self.paths.panel_height.max(1),
                mode: PenMode::TouchCompat,
            };
            *self.pen.lock().unwrap_or_else(|e| e.into_inner()) =
                PenReader::start(self.panel.clone(), pcfg, on_pen_touch);
        }
        if !self.paths.bt_disabled && !self.paths.bt_socket.is_empty() {
            *self.bt.lock().unwrap_or_else(|e| e.into_inner()) =
                BtServer::start(self.paths.bt_socket.clone(), self.paths.bt_sim);
        }
        if !self.paths.gnss_socket.is_empty() {
            *self.gnss.lock().unwrap_or_else(|e| e.into_inner()) = GnssServer::start(self.paths.gnss_socket.clone());
        }
        if self.paths.baseband_enabled && !self.paths.baseband_socket.is_empty() {
            *self.baseband.lock().unwrap_or_else(|e| e.into_inner()) =
                BasebandServer::start(self.paths.baseband_socket.clone(), self.paths.baseband_sim);
        }
        let on_als = bright_srv.as_ref().map(|s| {
            let weak = Arc::downgrade(s);
            Arc::new(move |mlx, clear, ir| {
                if let Some(srv) = weak.upgrade() {
                    srv.notify_als_channels(mlx, clear, ir);
                }
            }) as Arc<dyn Fn(u32, u32, u32) + Send + Sync>
        });
        let tcfg = ThermalConfig {
            pressure_file: (!self.paths.thermal_level_file.is_empty()).then(|| self.paths.thermal_level_file.clone()),
            emit_als_wire: true,
            auto_brightness: false,
            cap_dwell_ms: self.paths.thermal_cap_dwell_ms,
            control: self.control.clone(),
        };
        *self.thermal_als.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(ThermalAlsLink::start_with_als_cb(self.environment.clone(), bright_arc.clone(), false, tcfg, on_als));
        let s = hub.and_then(|hub| {
            Sensors::start(hub, self.panel.clone(), self.rates.clone(), bright_arc.clone(), self.environment.clone())
        });
        let available = (if s.is_some() { mask } else { 0 })
            | u8::from(!front_light && bright_arc.as_ref().is_some_and(|bright| bright.info().als));
        self.environmental_mask.store(available, Ordering::Relaxed);
        *self.sensors.lock().unwrap_or_else(|e| e.into_inner()) = s;
        if !self.paths.haptic_socket.is_empty() {
            *self.haptic.lock().unwrap_or_else(|e| e.into_inner()) =
                HapticServer::start(self.paths.haptic_socket.clone());
        }
        if !self.paths.camera_socket.is_empty() {
            let helper = format!("{}/oneios-camera", self.paths.bin);
            *self.camera.lock().unwrap_or_else(|e| e.into_inner()) =
                CameraServer::start(self.paths.camera_socket.clone(), helper);
        }
        if let Some(control) = &self.control {
            let state_of = |configured: bool, running: bool| {
                if !configured {
                    BridgeState::Disabled
                } else if running {
                    BridgeState::Ready
                } else {
                    BridgeState::Unavailable
                }
            };
            let wifi = {
                let net = self.net_uplink.lock().unwrap_or_else(|e| e.into_inner());
                match net.as_ref() {
                    Some(u) if u.live().is_some() => BridgeState::Ready,
                    Some(_) => BridgeState::Idle,
                    None if self.paths.scratch.is_empty() => BridgeState::Disabled,
                    None => BridgeState::Unavailable,
                }
            };
            let bt = state_of(
                !self.paths.bt_disabled && !self.paths.bt_socket.is_empty(),
                self.bt.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            );
            let camera = state_of(
                !self.paths.camera_socket.is_empty(),
                self.camera.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            );
            let gnss = state_of(
                !self.paths.gnss_socket.is_empty(),
                self.gnss.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            );
            let baseband = state_of(
                self.paths.baseband_enabled && !self.paths.baseband_socket.is_empty(),
                self.baseband.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            );
            let brightness = state_of(
                !self.paths.brightness_socket.is_empty(),
                self.brightness_link.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            );
            let haptics = state_of(
                !self.paths.haptic_socket.is_empty(),
                self.haptic.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            );
            let dt2w = self.input.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|r| r.dt2w_enabled());
            let vrr = crate::display::panel_vrr_active();
            control.report(|r| {
                r.display.dt2w = dt2w;
                r.display.vrr = vrr;
                r.bridges = Bridges { wifi, bt, camera, audio: BridgeState::Idle, gnss, baseband, brightness, haptics };
            });
        }
        self.start_watch();
    }

    fn start_watch(&self) {
        let watch = match Watch::new(&self.paths.scratch) {
            Ok(w) => w,
            Err(e) => {
                loge!("ikernel: cannot watch {} for the battery and torch links: {}", self.paths.scratch, e);
                return;
            }
        };
        // SAFETY: a new eventfd.
        let efd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if efd < 0 {
            return;
        }
        // SAFETY: fresh descriptor.
        let stop = unsafe { OwnedFd::from_raw_fd(efd) };
        let Ok(stop2) = stop.try_clone() else { return };
        *self.watch_stop.lock().unwrap_or_else(|e| e.into_inner()) = Some(stop);
        let (paths, battery) = (self.paths.clone(), self.battery.clone());
        let spawned = std::thread::Builder::new().name("xh-ik-links".into()).spawn(move || {
            let names = [base(&paths.battery_socket).to_owned(), base(&paths.torch_socket).to_owned()];
            let names: [&str; 2] = [&names[0], &names[1]];
            while let Some(i) = watch.next(&names, Some(&stop2)) {
                let path = if i == 0 { &paths.battery_socket } else { &paths.torch_socket };
                let sock = match unixlink::connect_listening(path) {
                    Ok(s) => s,
                    Err(e) => {
                        loge!("ikernel: cannot connect to {}: {}", path, e);
                        continue;
                    }
                };
                if i == 0 {
                    battery.lock().unwrap_or_else(|e| e.into_inner()).connected(sock);
                } else {
                    let helper = format!("{}/oneios-camera", paths.bin);
                    let t = std::thread::Builder::new()
                        .name("xh-ik-torch".into())
                        .spawn(move || devices::torch_main(sock, helper));
                    if let Err(e) = t {
                        loge!("ikernel: torch thread: {}", e);
                    }
                }
            }
        });
        if let Err(e) = spawned {
            loge!("ikernel: link watch thread: {}", e);
        }
    }

    /// A link line of a child's log.
    pub fn on_event(&self, e: Event) {
        match e {
            Event::Panel(addr) => {
                self.panel.connect(addr);
                self.environment.replay();
            }
            Event::Audio(addr) => {
                let (helper, volume, audio, control) = (
                    format!("{}/oneios-audio", self.paths.bin),
                    self.volume.clone(),
                    self.audio.clone(),
                    self.control.clone(),
                );
                let t = std::thread::Builder::new()
                    .name("xh-ik-audio".into())
                    .spawn(move || devices::audio_main(addr, helper, volume, audio, control));
                if let Err(e) = t {
                    loge!("ikernel: audio thread: {}", e);
                }
            }
            Event::Volume(path) => {
                let volume = self.volume.clone();
                let t = std::thread::Builder::new()
                    .name("xh-ik-volume".into())
                    .spawn(move || devices::volume_main(path, volume));
                if let Err(e) = t {
                    loge!("ikernel: volume thread: {}", e);
                }
            }
            Event::GpuHost => logi!("ikernel: gpu host up"),
        }
    }

    /// The readers stopped and the links closed (the end, before the children are killed). Twice is harmless.
    pub fn stop(&self) {
        if let Some(mut cell) = self.cell.lock().unwrap_or_else(|e| e.into_inner()).take() {
            cell.stop();
        }
        if let Some(mut s) = self.scanout.lock().unwrap_or_else(|e| e.into_inner()).take() {
            s.stop();
        }
        if let Some(stop) = self.watch_stop.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let one: u64 = 1;
            // SAFETY: writes 8 bytes to our eventfd (the watch thread then ends; the descriptor closes here).
            unsafe { libc::write(stop.as_raw_fd(), (&one as *const u64).cast(), 8) };
        }
        if let Some(mut r) = self.input.lock().unwrap_or_else(|e| e.into_inner()).take() {
            r.stop();
        }
        if let Some(mut p) = self.pen.lock().unwrap_or_else(|e| e.into_inner()).take() {
            p.stop();
        }
        if let Some(mut b) = self.bt.lock().unwrap_or_else(|e| e.into_inner()).take() {
            b.stop();
        }
        if let Some(mut g) = self.gnss.lock().unwrap_or_else(|e| e.into_inner()).take() {
            g.stop();
        }
        if let Some(mut bb) = self.baseband.lock().unwrap_or_else(|e| e.into_inner()).take() {
            bb.stop();
        }
        self.sensors.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(mut ta) = self.thermal_als.lock().unwrap_or_else(|e| e.into_inner()).take() {
            ta.stop();
        }
        if let Some(bs) = self.brightness_link.lock().unwrap_or_else(|e| e.into_inner()).take() {
            if let Ok(mut srv) = Arc::try_unwrap(bs) {
                srv.stop();
            }
        }
        self.battery.lock().unwrap_or_else(|e| e.into_inner()).close();
        if let Some(mut c) = self.camera.lock().unwrap_or_else(|e| e.into_inner()).take() {
            c.stop();
        }
        if let Some(mut h) = self.haptic.lock().unwrap_or_else(|e| e.into_inner()).take() {
            h.stop();
        }
        if let Some(a) = self.audio.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = a.stop(true);
        }
        if let Some(k) = self.kgsl.lock().unwrap_or_else(|e| e.into_inner()).take() {
            k.stop();
        }
        if let Some(mut net) = self.net_uplink.lock().unwrap_or_else(|e| e.into_inner()).take() {
            net.stop();
        }
        if let Some(b) = self.bright.lock().unwrap_or_else(|e| e.into_inner()).take() {
            b.shutdown();
        }
        self.panel.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_sensor_mask_only_advertises_discovered_environmental_sensors() {
        assert_eq!(environmental_sensor_mask(|kind| kind == SensorKind::Accel), 0);
        assert_eq!(environmental_sensor_mask(|kind| kind == SensorKind::Proximity), 0b010);
        assert_eq!(environmental_sensor_mask(|kind| kind != SensorKind::Proximity), 0b101);
    }
}
