// SPDX-License-Identifier: MIT
//! The adapters together: OneiOS's drivers on one side, ikernel's links on the other. The supervisor (run.rs) makes
//! the bridge once the panel is up, starts its device readers, gives it every link line of the children's logs
//! (childlog.rs: a link that listens is connected then, no timer), and stops it at the end before the children are
//! killed.

use std::sync::{Arc, Mutex};

use super::childlog::Event;
use super::panel::Panel;
use super::sensors::{Rates, Sensors};
use super::touch::Reader;

pub struct Bridge {
    pub panel: Arc<Panel>,
    rates: Arc<Rates>,
    input: Mutex<Option<Reader>>,
    sensors: Mutex<Option<Sensors>>,
}

impl Bridge {
    pub fn new(cpus: usize) -> Arc<Bridge> {
        let rates = Arc::new(Rates::default());
        let r = rates.clone();
        let panel = Panel::new(cpus, Box::new(move |s, us| Sensors::on_rate(&r, s, us)));
        Arc::new(Bridge { panel, rates, input: Mutex::new(None), sensors: Mutex::new(None) })
    }

    /// The device readers: touch and the side keys (never grabbed), the motion sensors.
    pub fn start_devices(&self) {
        *self.input.lock().unwrap_or_else(|e| e.into_inner()) = Reader::start(self.panel.clone());
        let s = Sensors::start_with_rates(self.panel.clone(), self.rates.clone());
        *self.sensors.lock().unwrap_or_else(|e| e.into_inner()) = Some(s);
    }

    /// A link line of a child's log.
    pub fn on_event(&self, e: Event) {
        match e {
            Event::Panel(addr) => self.panel.connect(addr),
            Event::Audio(_) | Event::GpuHost => {}
        }
    }

    /// The readers stopped and the links closed (the end, before the children are killed).
    pub fn stop(&self) {
        if let Some(mut r) = self.input.lock().unwrap_or_else(|e| e.into_inner()).take() {
            r.stop();
        }
        self.sensors.lock().unwrap_or_else(|e| e.into_inner()).take();
        self.panel.close();
    }
}
