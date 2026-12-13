// SPDX-License-Identifier: MIT
//! The adapters together: OneiOS's drivers on one side, ikernel's links on the other. The supervisor (run.rs) makes
//! the bridge once the panel is up and before ikernel starts: the device readers start, the scratch folder is watched
//! for the battery and torch sockets (unixlink.rs), and every link line of the children's logs (childlog.rs) connects
//! its link then, no timer. At the end the bridge stops before the children are killed.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};

use onebridges::audio::{AudioBackend, AudioHelper};
use onebridges::brightness::{self as bright, Bright};
use xh_core::{loge, logi};

use super::childlog::Event;
use super::devices::{self, Battery, Volume};
use super::panel::Panel;
use super::scanout_link::ScanoutReceiver;
use super::sensors::{Rates, Sensors};
use super::touch::Reader;
use super::unixlink::{self, Watch};

/// Where the bridge finds its helpers and ikernel's sockets.
#[derive(Clone, Debug, Default)]
pub struct Paths {
    /// `<runtime>/bin`: oneios-audio, oneios-camera
    pub bin: String,
    /// ikernel's scratch folder: battery.sock, torch.sock
    pub scratch: String,
    pub battery_socket: String,
    pub torch_socket: String,
    /// GPU host zero-copy scanout link (`@oneios-scanout`; empty to disable in tests)
    pub scanout_socket: String,
    /// Panel refresh rate in Hz (reported in scanout `READY` as `refresh_mhz`)
    pub panel_hz: u32,
}

pub struct Bridge {
    pub panel: Arc<Panel>,
    paths: Paths,
    rates: Arc<Rates>,
    bright: Arc<Mutex<Option<Bright>>>,
    input: Mutex<Option<Reader>>,
    sensors: Mutex<Option<Sensors>>,
    battery: Arc<Mutex<Battery>>,
    volume: Arc<Volume>,
    audio: Arc<Mutex<Option<AudioHelper>>>,
    scanout: Mutex<Option<ScanoutReceiver>>,
    watch_stop: Mutex<Option<OwnedFd>>,
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

impl Bridge {
    pub fn new(cpus: usize, paths: Paths) -> Arc<Bridge> {
        let rates = Arc::new(Rates::default());
        let r = rates.clone();
        let bright: Arc<Mutex<Option<Bright>>> = Arc::new(Mutex::new(None));
        let br = bright.clone();
        let panel = Panel::new(
            cpus,
            Box::new(move |s, us| Sensors::on_rate(&r, s, us)),
            Box::new(move |on, _hz| {
                if let Some(b) = br.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                    b.display(on, Some("ikernel IDPW"));
                }
            }),
        );
        Arc::new(Bridge {
            panel,
            paths,
            rates,
            bright,
            input: Mutex::new(None),
            sensors: Mutex::new(None),
            battery: Arc::new(Mutex::new(Battery::open())),
            volume: Arc::new(Volume::default()),
            audio: Arc::new(Mutex::new(None)),
            scanout: Mutex::new(None),
            watch_stop: Mutex::new(None),
        })
    }

    /// The device readers (backlight/touch IC, touch and side keys never grabbed, motion sensors), the zero-copy
    /// scanout listener (`@oneios-scanout`, bound before the GPU host starts), and the watch on the scratch folder.
    /// Before ikernel and the GPU host start, so their sockets are not missed.
    pub fn start_devices(&self) {
        if !self.paths.scanout_socket.is_empty() {
            match ScanoutReceiver::start_drm(&self.paths.scanout_socket, self.paths.panel_hz) {
                Ok(rx) => *self.scanout.lock().unwrap_or_else(|e| e.into_inner()) = Some(rx),
                Err(e) => loge!("ikernel: scanout: cannot listen on {}: {}", self.paths.scanout_socket, e),
            }
        }
        let mut bo = bright::Options::from_env();
        bo.no_als = true;
        *self.bright.lock().unwrap_or_else(|e| e.into_inner()) = Bright::open(&bo);
        let br = self.bright.clone();
        let on_power_key = Box::new(move || {
            if let Some(b) = br.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                b.key();
            }
        });
        *self.input.lock().unwrap_or_else(|e| e.into_inner()) = Reader::start(self.panel.clone(), on_power_key);
        let s = Sensors::start_with_rates(self.panel.clone(), self.rates.clone());
        *self.sensors.lock().unwrap_or_else(|e| e.into_inner()) = Some(s);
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
            Event::Panel(addr) => self.panel.connect(addr),
            Event::Audio(addr) => {
                let (helper, volume, audio) =
                    (format!("{}/oneios-audio", self.paths.bin), self.volume.clone(), self.audio.clone());
                let t = std::thread::Builder::new()
                    .name("xh-ik-audio".into())
                    .spawn(move || devices::audio_main(addr, helper, volume, audio));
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
        self.sensors.lock().unwrap_or_else(|e| e.into_inner()).take();
        self.battery.lock().unwrap_or_else(|e| e.into_inner()).close();
        if let Some(a) = self.audio.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = a.stop(true);
        }
        if let Some(b) = self.bright.lock().unwrap_or_else(|e| e.into_inner()).take() {
            b.shutdown();
        }
        self.panel.close();
    }
}
