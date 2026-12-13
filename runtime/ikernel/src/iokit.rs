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
const _: () = assert!(core::mem::size_of::<HidEventHeader>() == 28);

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

// ---- the C++'s constants and helpers ----------------------------------------------------------

use crate::mig::{Kobj, ReplySpec, Request};

const kIOReturnBadArgument: i32 = 0xe00002c2_u32 as i32;
const kIOReturnUnsupported: i32 = 0xe00002c7_u32 as i32;
const kIOReturnNotFound: i32 = 0xe00002f0_u32 as i32;
const kIOReturnNoResources: i32 = 0xe00002be_u32 as i32;
const kIOReturnIPCError: i32 = 0xe00002bf_u32 as i32;
const kIOReturnNoDevice: i32 = 0xe00002c0_u32 as i32;
const kIOReturnNoMemory: i32 = 0xe00002bd_u32 as i32;
const kIOReturnNoSpace: i32 = 0xe00002db_u32 as i32;
const kWrappedKeyMagic: u32 = 0x574b4449; // 'IDKW': AppleKeyStore wrapped keys

// The built-in panel the framebuffer service reports: CLI --panel override or the root's device (identity.h).
fn kPanelWidth() -> u32 {
    match g_panel_width.load(Ordering::Relaxed) {
        0 => crate::identity::get().panel_width,
        v => v,
    }
}
fn kPanelHeight() -> u32 {
    match g_panel_height.load(Ordering::Relaxed) {
        0 => crate::identity::get().panel_height,
        v => v,
    }
}
fn kPanelPpi() -> u32 {
    match g_panel_ppi.load(Ordering::Relaxed) {
        0 => crate::identity::get().panel_ppi,
        v => v,
    }
}

// ---- values (OSObject trees) ---------------------------------------------------------------

/// Value::T.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
enum T {
    #[default]
    kNone,
    kDict,
    kArray,
    kSet,
    kNumber,
    kString,
    kData,
    kBool,
}

#[derive(Clone, Debug)]
struct Value {
    t: T,
    num: u64,
    bits: u32,
    b: bool,
    s: Vec<u8>, // string or data bytes
    dict: Vec<(Vec<u8>, Value)>,
    arr: Vec<Value>,
}

impl Default for Value {
    fn default() -> Self {
        Value { t: T::kNone, num: 0, bits: 64, b: false, s: Vec::new(), dict: Vec::new(), arr: Vec::new() }
    }
}

impl Value {
    fn get(&self, key: &[u8]) -> Option<&Value> {
        self.dict.iter().find(|kv| kv.0 == key).map(|kv| &kv.1)
    }

    // IOKit's serializer marks a floating-point CFNumber by its size, 63 bits for a double and
    // 31 for a float, and sends its bits as they are (Flutter gives an IOSurface's width and
    // height as doubles).
    fn is_float(&self) -> bool {
        self.bits == 63 || self.bits == 31
    }

    // The number's value as a double.
    fn real(&self) -> f64 {
        if self.bits == 63 {
            return f64::from_bits(self.num);
        }
        if self.bits == 31 {
            return f32::from_bits(self.num as u32) as f64;
        }
        self.num as i64 as f64
    }

    // The number as an integer: a floating-point one truncated toward zero, and one out of range
    // (or NaN) the largest, which no size or count is.
    fn integer(&self) -> u64 {
        if !self.is_float() {
            return self.num;
        }
        let d = self.real();
        if d > -9.2e18 && d < 9.2e18 {
            d as i64 as u64
        } else {
            u64::MAX
        }
    }
}

fn equal(a: &Value, b: &Value) -> bool {
    if a.t != b.t {
        // a string matches data holding the same bytes (device tree properties are data)
        fn bytes(v: &Value) -> Option<&[u8]> {
            match v.t {
                T::kString => Some(&v.s),
                T::kData => {
                    let mut n = v.s.len();
                    while n > 0 && v.s[n - 1] == 0 {
                        n -= 1;
                    }
                    Some(&v.s[..n])
                }
                _ => None,
            }
        }
        return match (bytes(a), bytes(b)) {
            (Some(x), Some(y)) => x == y,
            _ => false,
        };
    }
    match a.t {
        T::kNumber => {
            if a.is_float() || b.is_float() {
                a.real() == b.real()
            } else {
                a.num == b.num
            }
        }
        T::kBool => a.b == b.b,
        T::kString | T::kData => a.s == b.s,
        T::kArray | T::kSet => a.arr.len() == b.arr.len() && a.arr.iter().zip(b.arr.iter()).all(|(x, y)| equal(x, y)),
        T::kDict => {
            if a.dict.len() != b.dict.len() {
                return false;
            }
            a.dict.iter().all(|kv| matches!(b.get(&kv.0), Some(o) if equal(&kv.1, o)))
        }
        _ => true,
    }
}

// OSSerializeBinary.
struct BinParser<'a> {
    p_: &'a [u8],
    pos_: usize,
    objs_: Vec<Value>,
}

impl<'a> BinParser<'a> {
    fn new(p: &'a [u8]) -> Self {
        BinParser { p_: p, pos_: 0, objs_: Vec::new() }
    }

    fn parse(&mut self, out: &mut Value) -> bool {
        if self.p_.len() < 4 || (self.p_[0] != 0xd3 && self.p_[0] != 0xd4) {
            return false;
        }
        self.pos_ = 4;
        let mut end = false;
        self.one(out, &mut end)
    }

    fn word(&mut self, w: &mut u32) -> bool {
        if self.pos_ + 4 > self.p_.len() {
            return false;
        }
        *w = u32::from_le_bytes(self.p_[self.pos_..self.pos_ + 4].try_into().unwrap());
        self.pos_ += 4;
        true
    }

    fn one(&mut self, v: &mut Value, end: &mut bool) -> bool {
        let mut key = 0u32;
        if !self.word(&mut key) {
            return false;
        }
        let type_ = key & 0x7F000000;
        let len = key & 0x00FFFFFF;
        *end = key & 0x80000000 != 0;
        let padded = ((len + 3) & !3u32) as usize;
        let my_index = self.objs_.len();
        self.objs_.push(Value::default());
        let n_ = self.p_.len();
        match type_ {
            0x01000000 | 0x02000000 | 0x03000000 => {
                v.t = if type_ == 0x01000000 {
                    T::kDict
                } else if type_ == 0x02000000 {
                    T::kArray
                } else {
                    T::kSet
                };
                let mut e = len == 0;
                while !e {
                    if v.t == T::kDict {
                        let mut k = Value::default();
                        let mut ke = false;
                        if !self.one(&mut k, &mut ke) {
                            return false;
                        }
                        let mut val = Value::default();
                        if !self.one(&mut val, &mut e) {
                            return false;
                        }
                        let mut ks = k.s;
                        if k.t == T::kString && ks.last() == Some(&0) {
                            ks.pop();
                        }
                        v.dict.push((ks, val));
                    } else {
                        let mut val = Value::default();
                        if !self.one(&mut val, &mut e) {
                            return false;
                        }
                        v.arr.push(val);
                    }
                }
            }
            0x04000000 => {
                // number: len = bits, 8 bytes follow
                if self.pos_ + 8 > n_ {
                    return false;
                }
                v.t = T::kNumber;
                v.bits = len;
                v.num = u64::from_le_bytes(self.p_[self.pos_..self.pos_ + 8].try_into().unwrap());
                self.pos_ += 8;
            }
            0x08000000 => {
                // symbol (length includes the NUL)
                if self.pos_ + padded > n_ {
                    return false;
                }
                v.t = T::kString;
                let l = if len != 0 { len as usize - 1 } else { 0 };
                v.s = self.p_[self.pos_..self.pos_ + l].to_vec();
                self.pos_ += padded;
            }
            0x09000000 | 0x0A000000 => {
                // string, data
                if self.pos_ + padded > n_ {
                    return false;
                }
                v.t = if type_ == 0x09000000 { T::kString } else { T::kData };
                v.s = self.p_[self.pos_..self.pos_ + len as usize].to_vec();
                self.pos_ += padded;
            }
            0x0B000000 => {
                v.t = T::kBool;
                v.b = len != 0;
            }
            0x0C000000 => {
                // reference to an earlier object
                if len as usize >= my_index {
                    return false;
                }
                *v = self.objs_[len as usize].clone();
                self.objs_.pop();
                return true;
            }
            _ => return false,
        }
        self.objs_[my_index] = v.clone();
        true
    }
}

fn ser(o: &mut Vec<u8>, v: &Value, last: bool) {
    fn word(o: &mut Vec<u8>, w: u32) {
        o.extend_from_slice(&w.to_le_bytes());
    }
    fn bytes(o: &mut Vec<u8>, p: &[u8]) {
        o.extend_from_slice(p);
        while o.len() & 3 != 0 {
            o.push(0);
        }
    }
    let e: u32 = if last { 0x80000000 } else { 0 };
    match v.t {
        T::kDict => {
            word(o, 0x01000000 | e | v.dict.len() as u32);
            for (i, kv) in v.dict.iter().enumerate() {
                word(o, 0x08000000 | (kv.0.len() as u32 + 1));
                let mut k = kv.0.clone();
                k.push(0);
                bytes(o, &k);
                ser(o, &kv.1, i + 1 == v.dict.len());
            }
        }
        T::kArray | T::kSet => {
            word(o, (if v.t == T::kArray { 0x02000000 } else { 0x03000000 }) | e | v.arr.len() as u32);
            for (i, x) in v.arr.iter().enumerate() {
                ser(o, x, i + 1 == v.arr.len());
            }
        }
        T::kNumber => {
            word(o, 0x04000000 | e | v.bits);
            bytes(o, &v.num.to_le_bytes());
        }
        T::kString => {
            word(o, 0x09000000 | e | v.s.len() as u32);
            bytes(o, &v.s);
        }
        T::kData => {
            word(o, 0x0A000000 | e | v.s.len() as u32);
            bytes(o, &v.s);
        }
        T::kBool => word(o, 0x0B000000 | e | v.b as u32),
        _ => word(o, 0x0A000000 | e),
    }
}

fn serialize(v: &Value) -> Vec<u8> {
    let mut o = vec![0xd3, 0, 0, 0];
    ser(&mut o, v, true);
    o
}

const kB64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// IOKit's XML (OSSerialize): no plist wrapper.
fn xml(o: &mut Vec<u8>, v: &Value) {
    fn esc(o: &mut Vec<u8>, s: &[u8]) {
        for &ch in s {
            match ch {
                b'<' => o.extend_from_slice(b"&lt;"),
                b'>' => o.extend_from_slice(b"&gt;"),
                b'&' => o.extend_from_slice(b"&amp;"),
                _ => o.push(ch),
            }
        }
    }
    match v.t {
        T::kDict => {
            o.extend_from_slice(b"<dict>");
            for kv in &v.dict {
                o.extend_from_slice(b"<key>");
                esc(o, &kv.0);
                o.extend_from_slice(b"</key>");
                xml(o, &kv.1);
            }
            o.extend_from_slice(b"</dict>");
        }
        T::kArray | T::kSet => {
            o.extend_from_slice(if v.t == T::kArray { b"<array>" } else { b"<set>" });
            for x in &v.arr {
                xml(o, x);
            }
            o.extend_from_slice(if v.t == T::kArray { b"</array>" } else { b"</set>" });
        }
        T::kNumber => {
            o.extend_from_slice(format!("<integer size=\"{}\">0x{:x}</integer>", v.bits, v.num).as_bytes());
        }
        T::kString => {
            o.extend_from_slice(b"<string>");
            esc(o, &v.s);
            o.extend_from_slice(b"</string>");
        }
        T::kBool => o.extend_from_slice(if v.b { b"<true/>" } else { b"<false/>" }),
        T::kData => {
            o.extend_from_slice(b"<data>");
            let d = &v.s;
            let n = d.len();
            let mut i = 0;
            while i < n {
                let x: u32 = (d[i] as u32) << 16
                    | if i + 1 < n { (d[i + 1] as u32) << 8 } else { 0 }
                    | if i + 2 < n { d[i + 2] as u32 } else { 0 };
                o.push(kB64[((x >> 18) & 63) as usize]);
                o.push(kB64[((x >> 12) & 63) as usize]);
                o.push(if i + 1 < n { kB64[((x >> 6) & 63) as usize] } else { b'=' });
                o.push(if i + 2 < n { kB64[(x & 63) as usize] } else { b'=' });
                i += 3;
            }
            o.extend_from_slice(b"</data>");
        }
        _ => {}
    }
}

// A small XML reader for matching dictionaries.
struct XmlParser<'a> {
    s_: &'a [u8],
    p_: usize,
}

impl<'a> XmlParser<'a> {
    fn new(s: &'a [u8]) -> Self {
        XmlParser { s_: s, p_: 0 }
    }

    fn parse(&mut self, v: &mut Value) -> bool {
        self.skip();
        self.value(v)
    }

    fn skip(&mut self) {
        while self.p_ < self.s_.len() && matches!(self.s_[self.p_], b' ' | b'\n' | b'\t' | b'\r') {
            self.p_ += 1;
        }
    }

    fn tag(&mut self, name: &mut Vec<u8>, close: &mut bool, empty: &mut bool) -> bool {
        self.skip();
        if self.p_ >= self.s_.len() || self.s_[self.p_] != b'<' {
            return false;
        }
        let Some(e) = self.s_[self.p_..].iter().position(|&c| c == b'>').map(|i| i + self.p_) else {
            return false;
        };
        let mut t = &self.s_[self.p_ + 1..e];
        self.p_ = e + 1;
        *close = t.first() == Some(&b'/');
        *empty = t.last() == Some(&b'/');
        if *close {
            t = &t[1..];
        }
        if *empty && !t.is_empty() {
            t = &t[..t.len() - 1];
        }
        let sp = t.iter().position(|&c| c == b' ' || c == b'\t');
        *name = match sp {
            Some(i) => t[..i].to_vec(),
            None => t.to_vec(),
        };
        true
    }

    fn text(&mut self) -> Vec<u8> {
        let e = self.s_[self.p_..].iter().position(|&c| c == b'<').map(|i| i + self.p_).unwrap_or(self.s_.len());
        let t = &self.s_[self.p_..e];
        self.p_ = e;
        let mut r = Vec::with_capacity(t.len());
        let mut i = 0;
        while i < t.len() {
            if t[i] == b'&' {
                if t[i..].starts_with(b"&lt;") {
                    r.push(b'<');
                    i += 4;
                    continue;
                }
                if t[i..].starts_with(b"&gt;") {
                    r.push(b'>');
                    i += 4;
                    continue;
                }
                if t[i..].starts_with(b"&amp;") {
                    r.push(b'&');
                    i += 5;
                    continue;
                }
            }
            r.push(t[i]);
            i += 1;
        }
        r
    }

    fn value(&mut self, v: &mut Value) -> bool {
        let mut name = Vec::new();
        let (mut close, mut empty) = (false, false);
        if !self.tag(&mut name, &mut close, &mut empty) || close {
            return false;
        }
        if name == b"true" || name == b"false" {
            v.t = T::kBool;
            v.b = name == b"true";
            return true;
        }
        if name == b"dict" || name == b"array" || name == b"set" {
            v.t = if name == b"dict" {
                T::kDict
            } else if name == b"array" {
                T::kArray
            } else {
                T::kSet
            };
            if empty {
                return true;
            }
            loop {
                let save = self.p_;
                let mut n2 = Vec::new();
                let (mut c2, mut e2) = (false, false);
                if !self.tag(&mut n2, &mut c2, &mut e2) {
                    return false;
                }
                if c2 {
                    return true;
                }
                if v.t == T::kDict {
                    if n2 != b"key" {
                        return false;
                    }
                    let k = self.text();
                    self.tag(&mut n2, &mut c2, &mut e2);
                    let mut val = Value::default();
                    if !self.value(&mut val) {
                        return false;
                    }
                    v.dict.push((k, val));
                } else {
                    self.p_ = save;
                    let mut val = Value::default();
                    if !self.value(&mut val) {
                        return false;
                    }
                    v.arr.push(val);
                }
            }
        }
        let t = if empty { Vec::new() } else { self.text() };
        if !empty {
            let mut n2 = Vec::new();
            let (mut c2, mut e2) = (false, false);
            self.tag(&mut n2, &mut c2, &mut e2);
        }
        if name == b"string" {
            v.t = T::kString;
            v.s = t;
            return true;
        }
        if name == b"integer" {
            v.t = T::kNumber;
            v.num = strtoull0(&t);
            return true;
        }
        if name == b"data" {
            v.t = T::kData;
            let mut acc: u32 = 0;
            let mut nbits = 0;
            for &ch in &t {
                let Some(k) = kB64.iter().position(|&c| c == ch) else { continue };
                if ch == 0 {
                    continue;
                }
                acc = acc << 6 | k as u32;
                nbits += 6;
                if nbits >= 8 {
                    nbits -= 8;
                    v.s.push(((acc >> nbits) & 0xFF) as u8);
                }
            }
            return true;
        }
        v.t = T::kString;
        v.s = t;
        true
    }
}

/// strtoull(s, nullptr, 0) on bytes.
fn strtoull0(t: &[u8]) -> u64 {
    let mut s = t.to_vec();
    s.push(0);
    // SAFETY: a NUL-terminated buffer.
    unsafe { libc::strtoull(s.as_ptr().cast(), core::ptr::null_mut(), 0) as u64 }
}

// ---- registry ---------------------------------------------------------------------------------

use core::cell::Cell;
use core::ffi::{c_char, c_int, c_uint, c_ulonglong, c_void, CStr};
use std::collections::VecDeque;
use std::sync::{Condvar, Mutex};

use crate::log::{log_on, Log};
use crate::{battery, commpage, gpu, hostlink, identity, iosurface, ipc, path, signals, vm};

#[derive(Clone, Default, Debug)]
struct Node {
    name: Vec<u8>,
    cls: Vec<u8>,
    chain: Vec<Vec<u8>>,
    id: u64,
    planes: c_int, // 1 IOService, 2 IODeviceTree
    props: Value,
    parent: c_int,
    children: Vec<c_int>,
}

/// The C++'s per-process registry globals (made at the first load, read after it).
struct Registry {
    g_nodes: Vec<Node>,
    g_dt_root: c_int,
    g_battery: c_int, // the power source (kernel/battery.h)
    g_loaded: bool,
}
static g_registry: Global<Registry> =
    Global::new(Registry { g_nodes: Vec::new(), g_dt_root: -1, g_battery: -1, g_loaded: false });

fn reg() -> &'static mut Registry {
    // SAFETY: as the C++ globals: serve() runs one request at a time under the caller's IOKit lock.
    unsafe { &mut *g_registry.get() }
}
fn g_nodes() -> &'static mut Vec<Node> {
    &mut reg().g_nodes
}

fn vstr(s: &[u8]) -> Value {
    Value { t: T::kString, s: s.to_vec(), ..Default::default() }
}
fn vflag(b: bool) -> Value {
    Value { t: T::kBool, b, ..Default::default() }
}
fn vbytes(p: &[u8]) -> Value {
    Value { t: T::kData, s: p.to_vec(), ..Default::default() }
}
fn chain(c: &[&[u8]]) -> Vec<Vec<u8>> {
    c.iter().map(|x| x.to_vec()).collect()
}
fn kvs(c: Vec<(&[u8], Value)>) -> Vec<(Vec<u8>, Value)> {
    c.into_iter().map(|(k, v)| (k.to_vec(), v)).collect()
}

fn add_node(v: &Value, parent: c_int) -> c_int {
    let idx = g_nodes().len() as c_int;
    g_nodes().push(Node::default());
    let mut n = Node::default();
    if let Some(x) = v.get(b"name") {
        n.name = x.s.clone();
    }
    if let Some(x) = v.get(b"class") {
        n.cls = x.s.clone();
    }
    if let Some(x) = v.get(b"chain") {
        for c in &x.arr {
            n.chain.push(c.s.clone());
        }
    }
    if let Some(x) = v.get(b"id") {
        n.id = x.num;
    }
    if let Some(x) = v.get(b"planes") {
        n.planes = x.num as c_int;
    }
    if let Some(x) = v.get(b"props") {
        n.props = x.clone();
    }
    n.parent = parent;
    g_nodes()[idx as usize] = n;
    if let Some(x) = v.get(b"children") {
        for c in &x.arr {
            let ci = add_node(c, idx);
            g_nodes()[idx as usize].children.push(ci);
        }
    }
    if g_nodes()[idx as usize].name == b"device-tree" && reg().g_dt_root < 0 {
        reg().g_dt_root = idx;
    }
    idx
}

fn add_virtual_services() {
    let mut platform: c_int = -1;
    let mut top: u64 = 0;
    for (i, n) in g_nodes().iter().enumerate() {
        if platform < 0 && n.cls == b"AppleARMPE" {
            platform = i as c_int;
        }
        if n.id > top {
            top = n.id;
        }
    }
    if platform < 0 {
        return;
    }
    let mut publish = |mut n: Node| {
        top += 1;
        n.id = top;
        n.planes = 1;
        n.props.t = T::kDict;
        n.parent = platform;
        let at = g_nodes().len() as c_int;
        g_nodes()[platform as usize].children.push(at);
        g_nodes().push(n);
    };

    let mut hid = Node::default();
    hid.name = b"IOHIDResource".to_vec();
    hid.cls = hid.name.clone();
    hid.chain = chain(&[b"IOHIDResource", b"IOService", b"IORegistryEntry", b"OSObject"]);
    publish(hid);

    // Metal looks up the guest driver bundle on an IOAcceleratorES service.
    if !gpu::present() {
        return;
    }
    let svc = gpu::kServiceClass.to_bytes();
    let mut n = Node::default();
    n.name = b"RgfxAccelerator".to_vec();
    n.cls = n.name.clone();
    n.chain = chain(&[
        b"RgfxAccelerator",
        b"IOGPU",
        svc,
        b"IOGraphicsAccelerator2",
        b"IOAccelerator",
        b"IOService",
        b"IORegistryEntry",
        b"OSObject",
    ]);
    n.props.dict = kvs(vec![
        (b"IOClass", vstr(b"RgfxAccelerator")),
        (b"IOProviderClass", vstr(b"IOResources")),
        (b"IOMatchCategory", vstr(svc)),
        (b"MetalPluginName", vstr(b"reims-graphics")),
        (b"MetalPluginClassName", vstr(b"RgfxMetalDevice")),
    ]);
    publish(n);
}

// The network stack's service, as XNU publishes it at boot. configd's InterfaceNamer waits
// for it before it publishes State:/Plugin/InterfaceNamer; without it, only after its
// stack timeout (300 s), and SCNetworkInterfaceCopyAll (Settings, ...) waits that long for
// the key. With the service and no IONetworkInterface to name, the key comes at once.
// Added here rather than by fwprep so that a root prepared before has it too. Attached to
// IOResources, its provider (IONetworkingFamily matches it there).
fn add_network_stack() {
    let mut resources: c_int = -1;
    let mut platform: c_int = -1;
    let mut have_stack = false;
    let mut have_iface = false;
    let mut top: u64 = 0;
    for (i, n) in g_nodes().iter().enumerate() {
        if n.cls == b"IONetworkStack" {
            have_stack = true;
        }
        if n.cls == b"IONetworkInterface" {
            have_iface = true;
        }
        if resources < 0 && n.cls == b"IOResources" {
            resources = i as c_int;
        }
        if platform < 0 && n.cls == b"AppleARMPE" {
            platform = i as c_int;
        }
        if n.id > top {
            top = n.id;
        }
    }
    if !have_stack && resources >= 0 {
        let mut n = Node::default();
        n.name = b"IONetworkStack".to_vec();
        n.cls = n.name.clone();
        n.chain = chain(&[b"IONetworkStack", b"IOService", b"IORegistryEntry", b"OSObject"]);
        top += 1;
        n.id = top;
        n.planes = 1;
        n.props.t = T::kDict;
        n.props.dict = kvs(vec![
            (b"IOClass", vstr(b"IONetworkStack")),
            (b"IOProviderClass", vstr(b"IOResources")),
            (b"IOMatchCategory", vstr(b"IONetworkStack")),
            (b"IOUserClientClass", vstr(b"IONetworkStackUserClient")),
        ]);
        n.parent = resources;
        let at = g_nodes().len() as c_int;
        g_nodes()[resources as usize].children.push(at);
        g_nodes().push(n);
    }
    if !have_iface && platform >= 0 {
        // configd's SCNetworkInterfaceCreateWithIONetworkInterfaceObject walks up two
        // IOService parents: interface (IOEthernetInterface "en0") -> controller
        // (IOEthernetController) -> bus. Keep the bus named "ethernet" rather than "wlan"
        // so launchd does not spawn wifid (which hangs clients when no Wi-Fi hardware exists).
        const kEn0Mac: [u8; 6] = [0x02, 0xd2, 0x7a, 0x00, 0x00, 0x01];
        let bus_idx = g_nodes().len() as c_int;
        let mut bus = Node::default();
        bus.name = b"idroid-net".to_vec();
        bus.cls = b"IOService".to_vec();
        bus.chain = chain(&[b"IOService", b"IORegistryEntry", b"OSObject"]);
        top += 1;
        bus.id = top;
        bus.planes = 1;
        bus.props.t = T::kDict;
        bus.props.dict = kvs(vec![(b"name", vstr(b"ethernet"))]);
        bus.parent = platform;
        g_nodes()[platform as usize].children.push(bus_idx);
        g_nodes().push(bus);

        let ctl_idx = g_nodes().len() as c_int;
        let mut ctl = Node::default();
        ctl.name = b"IOEthernetController".to_vec();
        ctl.cls = ctl.name.clone();
        ctl.chain =
            chain(&[b"IOEthernetController", b"IONetworkController", b"IOService", b"IORegistryEntry", b"OSObject"]);
        top += 1;
        ctl.id = top;
        ctl.planes = 1;
        ctl.props.t = T::kDict;
        ctl.props.dict = kvs(vec![
            (b"IOClass", vstr(b"IOEthernetController")),
            (b"IOProviderClass", vstr(b"IOService")),
            (b"IOMACAddress", vbytes(&kEn0Mac)),
            (b"IOBuiltin", vflag(true)),
        ]);
        ctl.parent = bus_idx;
        g_nodes()[bus_idx as usize].children.push(ctl_idx);
        g_nodes().push(ctl);

        let if_idx = g_nodes().len() as c_int;
        let mut iface = Node::default();
        iface.name = b"en0".to_vec();
        iface.cls = b"IOEthernetInterface".to_vec();
        iface.chain =
            chain(&[b"IOEthernetInterface", b"IONetworkInterface", b"IOService", b"IORegistryEntry", b"OSObject"]);
        top += 1;
        iface.id = top;
        iface.planes = 1;
        iface.props.t = T::kDict;
        iface.props.dict = kvs(vec![
            (b"IOClass", vstr(b"IOEthernetInterface")),
            (b"IOProviderClass", vstr(b"IOEthernetController")),
            (b"BSD Name", vstr(b"en0")),
            (b"IOInterfaceNamePrefix", vstr(b"en")),
            (b"IOInterfaceUnit", make_num(0, 64)),
            (b"IOInterfaceType", make_num(6, 64)),
            (b"IOBuiltin", vflag(true)),
            (b"IOPrimaryInterface", vflag(true)),
            (b"IOMACAddress", vbytes(&kEn0Mac)),
        ]);
        iface.parent = ctl_idx;
        g_nodes()[ctl_idx as usize].children.push(if_idx);
        g_nodes().push(iface);
    }
}

// The SMC's keys endpoint, which every device has and the firmware's daemons open without
// checking: libSMC matches "AppleSMC" and treats a failed open as an error of each call, and
// PerfPowerServices walks the keys by index (SMCGetKeyFromIndex) until the SMC answers that the
// index is out of range, so without the service it never stops. Nothing here models the SMC's
// keys: the endpoint has none (its client's selector 2). It hangs below IOResources, in the
// IOService plane: the device tree's "smc" node is in IODeviceTree's alone.
fn add_smc() {
    let mut parent: c_int = -1;
    let mut top: u64 = 0;
    for (i, n) in g_nodes().iter().enumerate() {
        if conforms(n, b"AppleSMC") {
            return;
        }
        if parent < 0 && n.cls == b"IOResources" {
            parent = i as c_int;
        }
        if n.id > top {
            top = n.id;
        }
    }
    if parent < 0 {
        return;
    }
    let mut n = Node::default();
    n.name = b"AppleSMCKeysEndpoint".to_vec();
    n.cls = n.name.clone();
    n.chain = chain(&[b"AppleSMCKeysEndpoint", b"AppleSMC", b"IOService", b"IORegistryEntry", b"OSObject"]);
    n.id = top + 1;
    n.planes = 1;
    n.props.t = T::kDict;
    n.props.dict = kvs(vec![
        (b"IOClass", vstr(b"AppleSMCKeysEndpoint")),
        (b"IOProviderClass", vstr(b"IOResources")),
        (b"IOUserClientClass", vstr(b"AppleSMCClient")),
    ]);
    n.parent = parent;
    let at = g_nodes().len() as c_int;
    g_nodes()[parent as usize].children.push(at);
    g_nodes().push(n);
}

// What the actuator's driver publishes when the actuator's firmware runs. The audio server
// starts its haptic server (com.apple.audio.hapticd) at the first match of this class and not
// before, so without the service every haptic ends at a connection nobody accepts. The
// actuator here is the audio driver's device (guest/audio), which needs no firmware: the
// service is there from the start, on a device whose device tree has haptics.
fn add_haptics() {
    let mut parent: c_int = -1;
    let mut top: u64 = 0;
    for (i, n) in g_nodes().iter().enumerate() {
        if n.cls == b"AHSFirmwareReadyNotifier" {
            return;
        }
        if parent < 0 && n.name == b"haptics-support-interface" {
            parent = i as c_int;
        }
        if n.id > top {
            top = n.id;
        }
    }
    if parent < 0 {
        return;
    }
    let cls = vstr(b"AHSFirmwareReadyNotifier");
    let mut n = Node::default();
    n.name = cls.s.clone();
    n.cls = cls.s.clone();
    n.chain = chain(&[&cls.s, b"IOService", b"IORegistryEntry", b"OSObject"]);
    n.id = top + 1;
    n.planes = 1;
    n.props.t = T::kDict;
    n.props.dict = kvs(vec![(b"IOClass", cls)]);
    n.parent = parent;
    let at = g_nodes().len() as c_int;
    g_nodes()[parent as usize].children.push(at);
    g_nodes().push(n);
}

fn make_num(n: u64, bits: u32) -> Value {
    Value { t: T::kNumber, num: n, bits, ..Default::default() }
}

fn set_prop(dict: &mut Value, key: &[u8], val: Value) {
    if dict.t != T::kDict {
        dict.t = T::kDict;
    }
    for kv in dict.dict.iter_mut() {
        if kv.0 == key {
            kv.1 = val;
            return;
        }
    }
    dict.dict.push((key.to_vec(), val));
}

fn find_mut<'a>(dict: &'a mut Value, key: &[u8]) -> Option<&'a mut Value> {
    if dict.t != T::kDict {
        return None;
    }
    dict.dict.iter_mut().find(|kv| kv.0 == key).map(|kv| &mut kv.1)
}

fn make_ios_refresh_dict(hz: u32) -> Value {
    // Matches Apple's IOMobileFramebufferLegacy::setDisplayRefreshProperties() and hosted
    // NativeLegacyDisplay.cpp (fixed 1/hz range: v0.1.44 vs v0.1.46 A/B on S24 Ultra showed
    // variable 60..120 Hz caused 100+ ms CoreAnimation frame holds).
    let interval_32_32 = (1u64 << 32) / u64::from(hz);
    let mach_ticks = commpage::kFrequency / u64::from(hz);
    let mut dict = Value { t: T::kDict, ..Default::default() };
    set_prop(&mut dict, b"displayMinRefreshInterval", make_num(interval_32_32, 64));
    set_prop(&mut dict, b"displayMinRefreshIntervalMachTime", make_num(mach_ticks, 64));
    set_prop(&mut dict, b"displayMaxRefreshInterval", make_num(interval_32_32, 64));
    set_prop(&mut dict, b"displayMaxRefreshIntervalMachTime", make_num(mach_ticks, 64));
    set_prop(&mut dict, b"displayRefreshStep", make_num(0, 64));
    set_prop(&mut dict, b"displayRefreshStepMachTime", make_num(0, 64));
    dict
}

fn sync_display_timing() {
    let refresh_hz = hostlink::g_refresh_hz.load(Ordering::Relaxed);
    let (pw, ph) = (g_panel_width.load(Ordering::Relaxed), g_panel_height.load(Ordering::Relaxed));
    if pw == 0 && ph == 0 && refresh_hz <= 0 {
        return;
    }
    let w = kPanelWidth();
    let h = kPanelHeight();
    let ppi = if kPanelPpi() != 0 { kPanelPpi() } else { 227 };
    let hz: u32 = if refresh_hz > 0 { refresh_hz as u32 } else { 0 };
    for n in g_nodes().iter_mut() {
        if n.cls != b"IOMobileFramebufferShim" {
            continue;
        }
        let has_timings =
            find_mut(&mut n.props, b"TimingElements").is_some_and(|t| t.t == T::kArray && !t.arr.is_empty());
        if !has_timings {
            // iOS disp0 has no macOS TimingElements array: QuartzCore paces its CADisplay timer from
            // IOMFBDisplayRefresh (6-key fixed-point/mach-time dictionary) when refresh > 60 Hz, and
            // reads MaxNumLayers from the IOMFBNumLayers dictionary.
            let num_layers_is_dict = find_mut(&mut n.props, b"IOMFBNumLayers").is_some_and(|v| v.t == T::kDict);
            if !num_layers_is_dict {
                let mut layers = Value { t: T::kDict, ..Default::default() };
                set_prop(&mut layers, b"MaxNumLayers", make_num(1, 32));
                set_prop(&mut layers, b"FullFrameRequired", vflag(true));
                set_prop(&mut n.props, b"IOMFBNumLayers", layers);
            }
            if hz > 60 && hz <= 240 {
                let dict = make_ios_refresh_dict(hz);
                set_prop(&mut n.props, b"IOMFBDisplayRefresh", dict);
                logf!(
                    "ikernel: display timing: IOMFBDisplayRefresh fixed %u Hz (interval %llu, mach %llu)",
                    hz as c_uint,
                    ((1u64 << 32) / u64::from(hz)) as c_ulonglong,
                    (commpage::kFrequency / u64::from(hz)) as c_ulonglong
                );
            }
            continue;
        }
        if pw != 0 && ph != 0 {
            {
                let elem = &mut find_mut(&mut n.props, b"TimingElements").unwrap().arr[0];
                if let Some(ha) = find_mut(elem, b"HorizontalAttributes") {
                    set_prop(ha, b"Active", make_num(w as u64, 32));
                    set_prop(ha, b"Total", make_num(w as u64 + 80, 32));
                }
                if let Some(va) = find_mut(elem, b"VerticalAttributes") {
                    set_prop(va, b"Active", make_num(h as u64, 32));
                    set_prop(va, b"Total", make_num(h as u64 + 60, 32));
                }
            }
            set_prop(&mut n.props, b"IOFBTransform", make_num(if w > h { 0 } else { 3 }, 32));
            if let Some(da) = find_mut(&mut n.props, b"DisplayAttributes") {
                if let Some(pa) = find_mut(da, b"ProductAttributes") {
                    let w_cm = 1u32.max((w as u64 * 254 / (ppi as u64 * 100)) as u32);
                    let h_cm = 1u32.max((h as u64 * 254 / (ppi as u64 * 100)) as u32);
                    set_prop(pa, b"MaxHorizontalImageSize", make_num(w_cm as u64, 32));
                    set_prop(pa, b"MaxVerticalImageSize", make_num(h_cm as u64, 32));
                }
            }
        }
        if hz != 0 {
            let rate16 = (hz as u64) << 16;
            {
                let elem = &mut find_mut(&mut n.props, b"TimingElements").unwrap().arr[0];
                if let Some(ha) = find_mut(elem, b"HorizontalAttributes") {
                    set_prop(ha, b"SyncRate", make_num(rate16, 32));
                    set_prop(ha, b"PreciseSyncRate", make_num(rate16, 32));
                }
                if let Some(va) = find_mut(elem, b"VerticalAttributes") {
                    set_prop(va, b"SyncRate", make_num(rate16, 32));
                    set_prop(va, b"PreciseSyncRate", make_num(rate16, 32));
                }
            }
            set_prop(&mut n.props, b"IOMFBDisplayRefresh", make_num(hz as u64, 32));
        }
    }
}

// The disk's size is the phone's storage, where the files are: statfs answers that storage's
// free space, and Settings takes the used space as the disk's size less that. The registry
// is made ahead of time, maybe on another machine, so its size (128 GB) is replaced here.
fn size_disk() {
    let mut hp = [0u8; path::kMax];
    path::resolve(c"/private/var", true, &mut hp, None, None);
    // SAFETY: statfs into a zeroed struct on a NUL-terminated path.
    let hs: libc::statfs = unsafe {
        let mut hs: libc::statfs = core::mem::zeroed();
        libc::statfs(hp.as_ptr().cast(), &mut hs);
        hs
    };
    let size = (hs.f_blocks as u64).wrapping_mul(hs.f_bsize as u64);
    for n in g_nodes().iter_mut() {
        if n.cls != b"IOMedia" {
            continue;
        }
        for kv in n.props.dict.iter_mut() {
            if kv.0 == b"Size" {
                kv.1.num = size;
            }
        }
    }
}

fn load() {
    if reg().g_loaded {
        return;
    }
    reg().g_loaded = true;
    let mut hp = [0u8; path::kMax];
    path::resolve(c"/System/Library/Caches/idroid/registry.bin", true, &mut hp, None, None);
    // SAFETY: open on a NUL-terminated path.
    let fd = unsafe { libc::open(hp.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        logf!("ikernel: no IOKit registry at %s", hp.as_ptr() as *const c_char);
        g_nodes().push(Node::default());
        let n = &mut g_nodes()[0];
        n.name = b"Root".to_vec();
        n.cls = b"IORegistryEntry".to_vec();
        n.planes = 3;
        n.parent = -1;
        return;
    }
    let mut buf = Vec::new();
    let mut tmp = vec![0u8; 65536];
    loop {
        // SAFETY: read into tmp's bytes.
        let r = unsafe { libc::read(fd, tmp.as_mut_ptr().cast(), tmp.len()) };
        if r <= 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..r as usize]);
    }
    // SAFETY: our own descriptor.
    unsafe { libc::close(fd) };
    let mut root = Value::default();
    if !BinParser::new(&buf).parse(&mut root) {
        fatal!("IOKit registry: bad file");
    }
    add_node(&root, -1);
    // MobileGestalt reads the backing scale from IODeviceTree:/chosen (fwprep/registry.go).
    if identity::display_scale() != 3 {
        for n in g_nodes().iter_mut() {
            if n.name != b"chosen" {
                continue;
            }
            for (key, v) in n.props.dict.iter_mut() {
                if key == b"display-scale" && v.t == T::kData && v.s.len() == 4 {
                    v.s[0] = identity::display_scale() as u8;
                }
            }
        }
    }
    sync_display_timing();
    size_disk();
    add_virtual_services();
    let mut i = 0;
    while i < g_nodes().len() && reg().g_battery < 0 {
        if conforms(&g_nodes()[i], b"IOPMPowerSource") {
            reg().g_battery = i as c_int;
        }
        i += 1;
    }
    add_network_stack();
    add_smc();
    add_haptics();
    ilog!(kLoad, "IOKit registry: %zu nodes", g_nodes().len());
}

// One of the battery's properties a reading changes: registry.go makes every one.
fn battery_prop<'a>(dict: &'a mut Value, key: &CStr) -> &'a mut Value {
    match dict.dict.iter_mut().find(|kv| kv.0 == key.to_bytes()) {
        Some(kv) => &mut kv.1,
        None => fatal!("IOKit registry: the battery has no %s", key.as_ptr()),
    }
}

// Overlay one reading on the caller's private copy of the registry template.
fn read_battery(props: &mut Value) {
    let mut r = battery::Report::default();
    let mut full: i64 = 0;
    if !battery::current(&mut r, &mut full) {
        return;
    }
    fn flag(props: &mut Value, key: &CStr, b: bool) {
        battery_prop(props, key).b = b;
    }
    fn set(dict: &mut Value, key: &CStr, n: i64) {
        battery_prop(dict, key).num = n as u64;
    }
    let external = r.plugged != 0;
    flag(props, c"BatteryInstalled", r.present != 0);
    flag(props, c"ExternalConnected", external);
    flag(props, c"AppleRawExternalConnected", external);
    flag(props, c"ExternalChargeCapable", external);
    flag(props, c"IsCharging", r.status == battery::kStatusCharging);
    flag(props, c"FullyCharged", r.status == battery::kStatusFull);
    flag(props, c"AtCriticalLevel", r.percent <= 1);
    set(props, c"CurrentCapacity", r.percent as i64);
    // Android tells the charge left, not the battery's capacity: the full charge is what the
    // charge left and the percent make, and that is the design capacity too (the health the
    // host does not tell is whole).
    if full != 0 {
        set(props, c"AppleRawMaxCapacity", full);
        set(props, c"NominalChargeCapacity", full);
        set(props, c"DesignCapacity", full);
    } else {
        full = battery_prop(props, c"DesignCapacity").num as i64;
    }
    let left: i64 = if r.charge >= 0 { r.charge as i64 } else { full * r.percent as i64 / 100 };
    set(props, c"AppleRawCurrentCapacity", left);
    set(props, c"Voltage", r.voltage as i64);
    set(props, c"Amperage", r.current as i64);
    set(props, c"InstantAmperage", r.current as i64);
    set(props, c"Temperature", r.temperature as i64 * 10); // 0.01 degrees Celsius
    if r.cycles >= 0 {
        set(props, c"CycleCount", r.cycles as i64);
    }
    // The gauge's own readings, which the battery's readers (powerlog's battery table among
    // them) take from BatteryData, not from the keys above.
    let data = battery_prop(props, c"BatteryData");
    for key in [c"DesignCapacity", c"NominalChargeCapacity", c"FullAvailableCapacity", c"AppleRawMaxCapacity"] {
        set(data, key, full);
    }
    set(data, c"AppleRawCurrentCapacity", left);
    set(data, c"StateOfCharge", r.percent as i64);
    set(data, c"Voltage", r.voltage as i64);
    if r.cycles >= 0 {
        set(data, c"CycleCount", r.cycles as i64);
    }
}

fn node_properties<'a>(node: c_int, snapshot: &'a mut Value) -> &'a Value {
    let props = &g_nodes()[node as usize].props;
    if node != reg().g_battery {
        return props;
    }
    *snapshot = props.clone();
    read_battery(snapshot);
    snapshot
}

fn conforms(n: &Node, cls: &[u8]) -> bool {
    n.chain.iter().any(|c| c == cls) || n.cls == cls
}

fn plane_bit(plane: &[u8]) -> c_int {
    if plane == b"IODeviceTree" {
        2
    } else {
        1
    }
}

fn children_in(i: c_int, bit: c_int) -> Vec<c_int> {
    g_nodes()[i as usize].children.iter().copied().filter(|&c| g_nodes()[c as usize].planes & bit != 0).collect()
}

fn name_matches(n: &Node, want: &[u8]) -> bool {
    if n.name == want {
        return true;
    }
    // name@unit
    if let Some(at) = want.iter().position(|&c| c == b'@') {
        if n.name == want[..at] {
            return true;
        }
    }
    if let Some(c) = n.props.get(b"compatible") {
        let s = &c.s;
        let mut p = 0;
        while p < s.len() {
            let e = s[p..].iter().position(|&c| c == 0).map(|i| i + p).unwrap_or(s.len());
            if &s[p..e] == want {
                return true;
            }
            p = e + 1;
        }
    }
    if let Some(nm) = n.props.get(b"name") {
        let mut s: &[u8] = &nm.s;
        while s.last() == Some(&0) {
            s = &s[..s.len() - 1];
        }
        if s == want {
            return true;
        }
    }
    false
}

// "IODeviceTree:/chosen", "IOService:/D27AP/AppleMobileFileIntegrity", "IODeviceTree:chosen"
fn from_path(path: &[u8]) -> c_int {
    let mut plane: &[u8] = b"IOService";
    let mut rest: Vec<u8> = path.to_vec();
    if let Some(colon) = path.iter().position(|&c| c == b':') {
        plane = &path[..colon];
        rest = path[colon + 1..].to_vec();
    }
    if plane == b"IOPower" {
        // The power plane hangs services under IOPowerConnection objects, which are not
        // published here: resolve the last component among the services.
        let last = match rest.iter().rposition(|&c| c == b'/') {
            Some(i) => &rest[i + 1..],
            None => &rest[..],
        };
        for (k, n) in g_nodes().iter().enumerate() {
            if n.planes & 1 != 0 && (n.name == last || n.cls == last) {
                return k as c_int;
            }
        }
        return -1;
    }
    let bit = plane_bit(plane);
    let mut cur = if bit == 2 { reg().g_dt_root } else { 0 };
    if cur < 0 {
        return -1;
    }
    if bit == 2 && !rest.is_empty() && rest[0] != b'/' {
        // an alias: /aliases/<name> holds the path
        rest.insert(0, b'/');
    }
    let mut p = 0;
    while p < rest.len() {
        while p < rest.len() && rest[p] == b'/' {
            p += 1;
        }
        if p >= rest.len() {
            break;
        }
        let e = rest[p..].iter().position(|&c| c == b'/').map(|i| i + p);
        let comp = &rest[p..e.unwrap_or(rest.len())];
        p = e.unwrap_or(rest.len());
        let mut found: c_int = -1;
        for c in children_in(cur, bit) {
            let n = &g_nodes()[c as usize];
            if name_matches(n, comp) || n.cls == comp {
                found = c;
                break;
            }
        }
        if found < 0 {
            return -1;
        }
        cur = found;
    }
    cur
}

fn path_of(i: c_int, plane: &[u8]) -> Vec<u8> {
    let bit = plane_bit(plane);
    let mut comps: Vec<&[u8]> = Vec::new();
    let stop = if bit == 2 { reg().g_dt_root } else { 0 };
    let mut c = i;
    while c >= 0 && c != stop {
        comps.push(&g_nodes()[c as usize].name);
        c = g_nodes()[c as usize].parent;
    }
    let mut r = plane.to_vec();
    r.push(b':');
    if comps.is_empty() {
        r.push(b'/');
        return r;
    }
    for x in comps.iter().rev() {
        r.push(b'/');
        r.extend_from_slice(x);
    }
    r
}

fn prop_match(props: &Value, want: &Value) -> bool {
    want.dict.iter().all(|kv| matches!(props.get(&kv.0), Some(have) if equal(have, &kv.1)))
}

fn matches(i: c_int, m: &Value) -> bool {
    let n = &g_nodes()[i as usize];
    // A program kept from the GPU finds no accelerator, and Metal gives it no device.
    if n.cls == b"RgfxAccelerator" && gpu::kept_from_here() {
        return false;
    }
    if let Some(v) = m.get(b"IOProviderClass") {
        if !conforms(n, &v.s) {
            return false;
        }
    }
    if let Some(v) = m.get(b"IOClass") {
        if !conforms(n, &v.s) {
            return false;
        }
    }
    if let Some(v) = m.get(b"IONameMatch") {
        let mut any = false;
        if v.t == T::kString {
            any = name_matches(n, &v.s);
        }
        for x in &v.arr {
            any = any || name_matches(n, &x.s);
        }
        if !any {
            return false;
        }
    }
    let mut snapshot = Value::default();
    let props = node_properties(i, &mut snapshot);
    if let Some(v) = m.get(b"IOPropertyMatch") {
        if v.t == T::kDict && !prop_match(props, v) {
            return false;
        }
        if v.t == T::kArray {
            let mut any = false;
            for x in &v.arr {
                any = any || prop_match(props, x);
            }
            if !any {
                return false;
            }
        }
    }
    if let Some(v) = m.get(b"IOPropertyExistsMatch") {
        if v.t == T::kString && n.props.get(&v.s).is_none() {
            return false;
        }
    }
    if let Some(v) = m.get(b"IOPathMatch") {
        if from_path(&v.s) != i {
            return false;
        }
    }
    if let Some(v) = m.get(b"IORegistryEntryID") {
        if v.num != n.id {
            return false;
        }
    }
    if let Some(v) = m.get(b"IOParentMatch") {
        if n.parent < 0 || !matches(n.parent, v) {
            return false;
        }
    }
    if let Some(v) = m.get(b"IOResourceMatch") {
        let mut res: c_int = -1;
        for (k, x) in g_nodes().iter().enumerate() {
            if x.cls == b"IOResources" {
                res = k as c_int;
            }
        }
        if res < 0 || g_nodes()[res as usize].props.get(&v.s).is_none() {
            return false;
        }
        // the resource itself is published on IOResources
    }
    // Any other key is a property the entry must have with the same value (IOBSDNameMatching
    // gives {"BSD Name": ...}, IOServiceMatching plus property keys, ...).
    const kSpecial: [&[u8]; 17] = [
        b"IOProviderClass",
        b"IOClass",
        b"IONameMatch",
        b"IOPropertyMatch",
        b"IOPropertyExistsMatch",
        b"IOPathMatch",
        b"IORegistryEntryID",
        b"IOParentMatch",
        b"IOResourceMatch",
        b"IOMatchCategory",
        b"IOProbeScore",
        b"IOKitDebug",
        b"IOUserClientClass",
        b"IOMatchedPersonality",
        b"IONameMatched",
        b"IOMatchedAtBoot",
        b"IOServiceMatchDeferred",
    ];
    for kv in &m.dict {
        if kSpecial.iter().any(|k| kv.0 == *k) {
            continue;
        }
        if kv.0 == b"IOLocationMatch" {
            return false;
        }
        let key: &[u8] = if kv.0 == b"IOBSDName" { b"BSD Name" } else { &kv.0 };
        match props.get(key) {
            Some(have) if equal(have, &kv.1) => {}
            _ => return false,
        }
    }
    true
}

fn match_all(m: &Value) -> Vec<c_int> {
    (0..g_nodes().len() as c_int).filter(|&i| matches(i, m)).collect()
}

// ---- per-process objects ----------------------------------------------------------------------

#[derive(Clone, Default)]
struct Iterator_ {
    items: Vec<c_int>,
    pos: usize,
}
#[derive(Clone)]
struct Connection {
    node: c_int,
    type_: u32,
    home_button: bool,
    report_queue: u64,
    fast_path: *mut u32, // a FastPath client's mapping: u32 size, then the latest event
}
impl Connection {
    fn new(node: c_int, type_: u32) -> Self {
        Connection { node, type_, home_button: false, report_queue: 0, fast_path: core::ptr::null_mut() }
    }
}
static g_iters: Global<Vec<Iterator_>> = Global::new(Vec::new());
static g_conns: Global<Vec<Connection>> = Global::new(Vec::new());
fn iters() -> &'static mut Vec<Iterator_> {
    // SAFETY: as the C++ global (serve's requests run one at a time).
    unsafe { &mut *g_iters.get() }
}
fn conns() -> &'static mut Vec<Connection> {
    // SAFETY: as the C++ global (serve's requests run one at a time).
    unsafe { &mut *g_conns.get() }
}

// The client of IOHIDLib's FastPath (locationd's device motion): reads the latest event
// through a mapping of its own instead of the queue.
const kHidFastPathClientType: u32 = 2;
const kFastPathBytes: u64 = 0x10000;

fn release_fast_path(c: &mut Connection) {
    if c.fast_path.is_null() {
        return;
    }
    vm::deallocate(c.fast_path as u64, kFastPathBytes);
    c.fast_path = core::ptr::null_mut();
}

fn object_port(node: c_int) -> u32 {
    if node < 0 {
        return 0;
    }
    ipc::kobject_port(Kobj::kIoObject, node as u64)
}

fn iterator_port(items: Vec<c_int>) -> u32 {
    iters().push(Iterator_ { items, pos: 0 });
    ipc::kobject_port(Kobj::kIoIterator, (iters().len() - 1) as u64)
}

// ---- request reading ----------------------------------------------------------------------

struct Reader {
    p_: *const u8,
    end_: *const u8,
}

impl Reader {
    fn new(rq: &Request) -> Self {
        // SAFETY: data and data_size describe the request's inline bytes.
        Reader { p_: rq.data, end_: unsafe { rq.data.add(rq.data_size as usize) } }
    }
    fn left(&self) -> usize {
        (self.end_ as usize).saturating_sub(self.p_ as usize)
    }
    fn u32(&mut self) -> u32 {
        // SAFETY: as the C++, the routine's fixed layout says these bytes are there.
        let v = unsafe { core::ptr::read_unaligned(self.p_ as *const u32) };
        self.p_ = self.p_.wrapping_add(4);
        v
    }
    fn u64(&mut self) -> u64 {
        // SAFETY: as u32.
        let v = unsafe { core::ptr::read_unaligned(self.p_ as *const u64) };
        self.p_ = self.p_.wrapping_add(8);
        v
    }
    fn cstr(&mut self) -> Vec<u8> {
        // c_string[*:N]: offset, count, bytes (count includes the NUL)
        self.u32();
        let n = self.u32();
        // SAFETY: as u32.
        let mut s = unsafe { core::slice::from_raw_parts(self.p_, n as usize) }.to_vec();
        self.p_ = self.p_.wrapping_add(((n + 3) & !3u32) as usize);
        while s.last() == Some(&0) {
            s.pop();
        }
        s
    }
    fn inband(&mut self) -> Vec<u8> {
        let n = self.u32();
        // SAFETY: as u32.
        let s = unsafe { core::slice::from_raw_parts(self.p_, n as usize) }.to_vec();
        self.p_ = self.p_.wrapping_add(((n + 3) & !3u32) as usize);
        s
    }
    fn scalars(&mut self) -> Vec<u64> {
        let n = self.u32();
        let mut v = vec![0u64; n as usize];
        if n != 0 {
            // SAFETY: as u32.
            unsafe { core::ptr::copy_nonoverlapping(self.p_, v.as_mut_ptr() as *mut u8, n as usize * 8) };
        }
        self.p_ = self.p_.wrapping_add(n as usize * 8);
        v
    }

    fn interest(&mut self, type_: &mut Vec<u8>, refs: &mut [u64; 8], wide: bool) -> bool {
        if self.left() < 8 {
            return false;
        }
        let offset = self.u32();
        let size = self.u32();
        let padded = (size as u64 + 3) & !3u64;
        // SAFETY: p_[size - 1] is checked inside the bounds first.
        if offset != 0
            || size == 0
            || padded + 4 > self.left() as u64
            || unsafe { *self.p_.add(size as usize - 1) } != 0
        {
            return false;
        }
        // SAFETY: inside the bounds checked above.
        *type_ = unsafe { core::slice::from_raw_parts(self.p_, size as usize - 1) }.to_vec();
        self.p_ = self.p_.wrapping_add(padded as usize);
        let count = self.u32();
        let width: usize = if wide { 8 } else { 4 };
        if count as usize > refs.len() || self.left() < count as usize * width {
            return false;
        }
        for r in refs.iter_mut().take(count as usize) {
            *r = if wide { self.u64() } else { self.u32() as u64 };
        }
        true
    }
}

fn parse_matching(s: &[u8], m: &mut Value) -> bool {
    if !s.is_empty() && (s[0] == 0xd3 || s[0] == 0xd4) {
        return BinParser::new(s).parse(m);
    }
    XmlParser::new(s).parse(m)
}

fn describe(m: &Value) -> Vec<u8> {
    let mut x = Vec::new();
    xml(&mut x, m);
    if x.len() > 300 {
        x.truncate(300);
        x.extend_from_slice(b"...");
    }
    x
}

// Property bytes as io_registry_entry_get_property_bytes returns them.
fn prop_bytes(v: &Value, out: &mut Vec<u8>) -> bool {
    match v.t {
        T::kData => {
            *out = v.s.clone();
            true
        }
        T::kString => {
            *out = v.s.clone();
            out.push(0);
            true
        }
        T::kNumber => {
            *out = v.num.to_le_bytes()[..if v.bits <= 32 { 4 } else { 8 }].to_vec();
            true
        }
        // OSBoolean's bytes: "Yes" or "No" with the NUL, as XNU makes them.
        T::kBool => {
            *out = if v.b { b"Yes\0".to_vec() } else { b"No\0".to_vec() };
            true
        }
        _ => false,
    }
}

// OOL replies keep their bytes alive until the reply is copied (synchronously).
static g_ool: Global<Vec<u8>> = Global::new(Vec::new());

fn ool_reply(out: &mut ReplySpec, bytes: &[u8]) {
    // SAFETY: as the C++ global: the reply is copied before the next request of this thread's.
    let o = unsafe { &mut *g_ool.get() };
    *o = bytes.to_vec();
    out.has_ool = true;
    out.ool = o.as_ptr() as *const c_void;
    out.ool_len = o.len() as u32;
}

// The display. A swap makes a surface the front buffer: the framebuffer holds it (it
// stays mapped) until another takes its place, and the panel link reads it when it has
// something to send, as a panel scans out the buffer it is given: not once per swap
// (backboardd swaps sixty times a second, mostly the same picture).
struct FrontBuffer {
    id: u32,
    picture: hostlink::Picture,
}
// its fields under the lock
static g_front: Mutex<FrontBuffer> = Mutex::new(FrontBuffer {
    id: 0,
    picture: hostlink::Picture { pixels: core::ptr::null(), width: 0, height: 0, bytes_per_row: 0, rgba16f: false },
});
// SAFETY: the picture's pointer is to a surface mapping the framebuffer holds; the C++ shares it the same way.
unsafe impl Send for FrontBuffer {}

fn front() -> std::sync::MutexGuard<'static, FrontBuffer> {
    g_front.lock().unwrap_or_else(|e| e.into_inner())
}

thread_local! {
    // The surface a thread of the link reads: held for the read, so its pages stay.
    static t_front_read: Cell<u32> = const { Cell::new(0) };
}

// The link's read of the front buffer. It holds the surface, not the front buffer's lock:
// making the pixels current may wait for the GPU, whose work on the surface may wait for a
// swap to be shown, and showing one takes the lock. (So a swap may come meanwhile, and what
// is read is then a later picture of that surface: one that was or will be on the screen.)
fn front_lock(out: &mut hostlink::Picture) -> bool {
    let id;
    {
        let f = front();
        id = f.id;
        let mut lay = iosurface::Props::default();
        let mut base: *mut c_void = core::ptr::null_mut();
        if id == 0 || !iosurface::hold(id, &mut lay, &mut base) {
            return false;
        }
        *out = f.picture;
    }
    t_front_read.with(|t| t.set(id));
    // (Where the GPU works on the surface in place, its pixels are made current first.)
    iosurface::cpu_reads(id);
    true
}
fn front_unlock() {
    let id = t_front_read.with(|t| t.replace(0));
    if id != 0 {
        iosurface::unhold(id);
    }
}

// Whether the last swap went to the screen as the GPU's own picture (the host's display link),
// so the panel link has nothing to read of it.
static g_front_on_host: AtomicBool = AtomicBool::new(false);

struct SwapSurface {
    id: u32,
    layout: iosurface::Props,
    base: usize,
}

impl SwapSurface {
    fn hold(id: u32) -> Option<Self> {
        let mut layout = iosurface::Props::default();
        let mut base = core::ptr::null_mut();
        (id != 0 && iosurface::hold(id, &mut layout, &mut base)).then(|| Self { id, layout, base: base as usize })
    }
}

impl Drop for SwapSurface {
    fn drop(&mut self) {
        if self.id != 0 {
            iosurface::unhold(self.id);
        }
    }
}

fn cpu_picture(surface: &SwapSurface) -> Option<hostlink::Picture> {
    let lay = &surface.layout;
    let bpp = match (lay.pixel_format, lay.bytes_per_element) {
        (0x42475241, 4) => 4, // BGRA
        (0x52476841, 8) => 8, // RGhA
        _ => return None,
    };
    let (w, h) = (lay.width, lay.height);
    if !(1..=8192).contains(&w)
        || !(1..=8192).contains(&h)
        || lay.plane_count != 0
        || lay.element_width != 1
        || lay.element_height != 1
        || lay.bytes_per_row < w * bpp
    {
        return None;
    }
    let bytes = (h - 1).checked_mul(lay.bytes_per_row)?.checked_add(w * bpp)?;
    (bytes <= lay.alloc_size).then_some(hostlink::Picture {
        pixels: surface.base as *const u8,
        width: w as u32,
        height: h as u32,
        bytes_per_row: lay.bytes_per_row,
        rgba16f: bpp == 8,
    })
}

#[derive(Clone, Copy, Default)]
struct SwapResult {
    gpu_attempted: bool,
    on_host: bool,
    copied: bool,
    has_cpu_front: bool,
}

fn present(swap: &mut Swap, by_host: bool) -> SwapResult {
    let Some(surface) = swap.surface.as_mut() else { return SwapResult::default() };
    let mut result = SwapResult { gpu_attempted: by_host, ..Default::default() };
    if by_host {
        let hz = hostlink::g_refresh_hz.load(Ordering::Relaxed);
        let period_ns = 1_000_000_000u64.checked_div(hz.max(0) as u64).unwrap_or(0);
        result.on_host = gpu::present_surface(surface.id, Some(&mut result.copied), swap.queued_ns, period_ns);
    }
    if result.on_host && !result.copied {
        // Reims showed this surface without a copy notice. Keep the swap's hold instead
        // of exposing the surface to the CPU reader while the GPU may still be reading it.
        g_front_on_host.store(true, Ordering::SeqCst);
        return result;
    }
    if let Some(picture) = cpu_picture(surface) {
        let mut f = front();
        if f.id != surface.id {
            let old = f.id;
            f.id = std::mem::take(&mut surface.id); // transfer the queued swap's hold to the CPU front
            f.picture = picture;
            drop(f);
            if old != 0 {
                iosurface::unhold(old);
            }
        } else {
            drop(f);
        }
        hostlink::set_scanout(front_lock, front_unlock);
        result.has_cpu_front = true;
        if !result.on_host {
            hostlink::changed(false);
        }
    }
    if result.on_host || result.has_cpu_front {
        g_front_on_host.store(result.on_host, Ordering::SeqCst);
    }
    result
}

// A swap names, for each layer, a shared event to wait on and one to signal: the GPU's work
// on the layer's surface gives the first its value once the picture is in it, and the
// display gives the second its value once the surface is off the glass, which is what the
// compositor's next frame into that surface waits for (QuartzCore's CA::shared_event_submit
// and IOMobileFramebuffer.framework's kern_SwapSetEventWait and kern_SwapSetEventSignal;
// measured: its third frame waits for the first surface's event to reach the value its
// first swap named). A phone's framebuffer driver does both in the kernel. Here a thread of
// the process that swaps does, in the swaps' order, so SwapEnd returns at once as the
// driver's does; the events are the GPU's (kernel/gpu.h), a port of theirs a kernel object.
#[derive(Clone, Copy, Default)]
struct SwapEvent {
    name: u64, // the event's port's
    value: u64,
}
#[derive(Default)]
struct Swap {
    id: u32,
    surface: Option<SwapSurface>,
    waits: Vec<SwapEvent>,
    signals: Vec<SwapEvent>,
    unresolved_waits: u32,
    unresolved_signals: u32,
    queued_ns: u64, // when SwapEnd gave it, CLOCK_MONOTONIC: the host times the frame from it
    blank: bool,    // no swap: the panel is turned off, and shows no surface
}
impl Swap {
    fn read(record: &[u8], mut resolve: impl FnMut(u32) -> u64) -> (Self, [u32; 4]) {
        let word = |off| u32::from_le_bytes(record[off..off + 4].try_into().unwrap());
        let mut swap = Self { id: word(0x98), ..Default::default() };
        let layers = std::array::from_fn(|i| word(0x9c + 4 * i));
        if record.len() >= 0x2d0 {
            for slot in 0..5 {
                for (port_at, value_at, events, unresolved) in [
                    (0x2a8, 0x50, &mut swap.waits, &mut swap.unresolved_waits),
                    (0x2bc, 0x78, &mut swap.signals, &mut swap.unresolved_signals),
                ] {
                    let port = word(port_at + 4 * slot);
                    if port != 0 {
                        let name = resolve(port);
                        if name == 0 {
                            *unresolved += 1;
                        } else {
                            let off = value_at + 8 * slot;
                            let value = u64::from_le_bytes(record[off..off + 8].try_into().unwrap());
                            events.push(SwapEvent { name, value });
                        }
                    }
                }
            }
        }
        (swap, layers)
    }

    fn ready_to_wait(&self) -> bool {
        self.unresolved_waits == 0
    }

    fn needs_worker(&self, gpu_available: bool) -> bool {
        !self.waits.is_empty() || !self.signals.is_empty() || (gpu_available && self.surface.is_some())
    }
}

#[derive(Default)]
struct SwapNote {
    parsed: u64,
    last_ns: u64,
    attempts: u64,
    ok: u64,
    failed: u64,
    idfb: u64,
}

// Each swap is counted at dispatch. Outcomes are counted when the worker finishes or the swap is skipped.
static g_swap_parsed: AtomicU64 = AtomicU64::new(0);

fn swap_note(swap: &Swap, surface_id: u32, layout: iosurface::Props, result: SwapResult) {
    let mut hold = swaps_lock();
    let n = &mut hold.note;
    n.attempts += u64::from(result.gpu_attempted);
    n.ok += u64::from(result.on_host);
    n.failed += u64::from(result.gpu_attempted && !result.on_host);
    n.idfb += u64::from(result.has_cpu_front && !result.on_host);
    let parsed = g_swap_parsed.load(Ordering::Relaxed);
    if n.parsed != 0 && swap.queued_ns.saturating_sub(n.last_ns) < 1_000_000_000 {
        return;
    }
    n.last_ns = swap.queued_ns;
    n.parsed = parsed;
    let fourcc = layout.pixel_format.to_be_bytes().map(|c| if c.is_ascii_graphic() { c } else { b'.' });
    logf!(
        "framebuffer: swaps parsed %llu, swap %u surface %u fourcc %.4s (0x%08x) plane_count %u, waits %u+%u unresolved, signals %u+%u unresolved, GPU presents %llu attempted %llu ok %llu failed, IDFB %llu publications",
        parsed as c_ulonglong,
        swap.id,
        surface_id,
        fourcc.as_ptr() as *const c_char,
        layout.pixel_format,
        layout.plane_count,
        swap.waits.len() as c_uint,
        swap.unresolved_waits,
        swap.signals.len() as c_uint,
        swap.unresolved_signals,
        n.attempts as c_ulonglong,
        n.ok as c_ulonglong,
        n.failed as c_ulonglong,
        n.idfb as c_ulonglong
    );
}

fn show_swap(swap: &mut Swap, by_host: bool, ready: bool) -> SwapResult {
    let (id, layout) = swap.surface.as_ref().map(|s| (s.id, s.layout)).unwrap_or_default();
    let result = if ready { present(swap, by_host) } else { SwapResult::default() };
    swap_note(swap, id, layout, result);
    result
}

// How long a swap waits for its acquire event before skipping the picture.
const kSwapWaitMs: u32 = 1000;

struct Swaps {
    g_swaps: VecDeque<Swap>,
    note: SwapNote,
    g_swaps_pid: c_int, // the process whose thread shows them
}
/// g_swaps_lock (with what it guards) and g_swaps_changed, which a fork's child constructs again.
static g_swaps_lock: Global<Mutex<Swaps>> = Global::new(Mutex::new(Swaps {
    g_swaps: VecDeque::new(),
    note: SwapNote { parsed: 0, last_ns: 0, attempts: 0, ok: 0, failed: 0, idfb: 0 },
    g_swaps_pid: 0,
}));
static g_swaps_changed: Global<Condvar> = Global::new(Condvar::new());

fn swaps_lock() -> std::sync::MutexGuard<'static, Swaps> {
    // SAFETY: replaced only in reset_after_fork, in a child with one thread.
    unsafe { &*g_swaps_lock.get() }.lock().unwrap_or_else(|e| e.into_inner())
}
fn swaps_changed() -> &'static Condvar {
    // SAFETY: as swaps_lock.
    unsafe { &*g_swaps_changed.get() }
}

fn getpid() -> c_int {
    // SAFETY: no precondition.
    unsafe { libc::getpid() }
}

fn frames_now_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: a valid timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1000000000u64 + ts.tv_nsec as u64
}
fn frames_now_ms() -> u64 {
    frames_now_ns() / 1000000
}

struct FramesNote {
    since: u64,
    shown: u64,
    queued: u64,
    waited: u64,
    longest: u64,
    last_queued: u64,
    last_shown: u64,
    // Each swap of the second as "a+b": the milliseconds from the swap before's SwapEnd to its
    // own, and from its own SwapEnd until it was shown; '<' before one given before the swap
    // before it was shown (the compositor a frame ahead of the display).
    each: [u8; 900],
    each_len: usize,
}
static g_frames_note: Global<FramesNote> = Global::new(FramesNote {
    since: 0,
    shown: 0,
    queued: 0,
    waited: 0,
    longest: 0,
    last_queued: 0,
    last_shown: 0,
    each: [0; 900],
    each_len: 0,
});

// --log frames: once a second while swaps come, how many were shown, and how long they stood
// behind the swaps before them and then waited for their pictures (mean and longest).
fn frames_note(taken_ms: u64, queued_ms: u64) {
    // SAFETY: the C++'s function statics: only the thread that shows the swaps calls this.
    let s = unsafe { &mut *g_frames_note.get() };
    let now = frames_now_ms();
    if s.since == 0 {
        s.since = now;
    }
    s.shown += 1;
    s.queued = s.queued.wrapping_add(taken_ms.wrapping_sub(queued_ms));
    s.waited += now - taken_ms;
    if now - taken_ms > s.longest {
        s.longest = now - taken_ms;
    }
    if s.each_len < 880 {
        let cap = s.each.len() - s.each_len;
        // SAFETY: snprintf into the rest of `each`.
        let n = unsafe {
            libc::snprintf(
                s.each.as_mut_ptr().add(s.each_len).cast(),
                cap,
                c" %s%llu+%llu".as_ptr(),
                if queued_ms < s.last_shown { c"<".as_ptr() } else { c"".as_ptr() },
                (if s.last_queued != 0 { queued_ms.wrapping_sub(s.last_queued) } else { 0 }) as c_ulonglong,
                now.wrapping_sub(queued_ms) as c_ulonglong,
            )
        };
        s.each_len += (n.max(0) as usize).min(cap - 1);
    }
    s.last_queued = queued_ms;
    s.last_shown = now;
    if now - s.since < 1000 {
        return;
    }
    logf!(
        "frames: %llu swaps in %llu ms; behind others %llu ms, for the picture %llu ms each (longest %llu);%s",
        s.shown as c_ulonglong,
        (now - s.since) as c_ulonglong,
        (s.queued / s.shown) as c_ulonglong,
        (s.waited / s.shown) as c_ulonglong,
        s.longest as c_ulonglong,
        s.each.as_ptr() as *const c_char
    );
    s.each_len = 0;
    s.each[0] = 0;
    s.since = now;
    s.shown = 0;
    s.queued = 0;
    s.waited = 0;
    s.longest = 0;
}

extern "C" fn show_swaps(_: *mut c_void) -> *mut c_void {
    let mut shown: Vec<SwapEvent> = Vec::new(); // the signals of the swap on the glass
    let mut settle = false;
    let mut shown_surface = None; // the GPU can keep the source when it gives no copy notice
    loop {
        let mut swap;
        {
            let mut hold = swaps_lock();
            while hold.g_swaps.is_empty() {
                if !settle {
                    hold = swaps_changed().wait(hold).unwrap_or_else(|e| e.into_inner());
                } else {
                    let (h, r) = swaps_changed()
                        .wait_timeout(hold, std::time::Duration::from_millis(100))
                        .unwrap_or_else(|e| e.into_inner());
                    hold = h;
                    if r.timed_out() {
                        // The last swap's picture is whole by now, where its event came before its copy.
                        // (And one the GPU's host shows itself is read once it stands still, by a client
                        // of the panel link that takes those: a tool's screenshot.)
                        settle = false;
                        drop(hold);
                        hostlink::changed(g_front_on_host.load(Ordering::SeqCst));
                        hold = swaps_lock();
                    }
                }
            }
            swap = hold.g_swaps.pop_front().unwrap();
        }
        if swap.blank {
            // The GPU's host shows the surface no longer, so the compositor may let go of it.
            if (shown_surface.is_some() || g_front_on_host.load(Ordering::SeqCst))
                && gpu::present_surface(0, None, 0, 0)
            {
                g_front_on_host.store(false, Ordering::SeqCst);
                shown_surface = None;
                for e in shown.drain(..) {
                    gpu::event_signal(e.name, e.value);
                }
            }
            settle = false;
            continue;
        }
        let taken_ms = frames_now_ms();
        let ready = swap.waits.iter().all(|e| gpu::event_wait(e.name, e.value, kSwapWaitMs));
        let result = show_swap(&mut swap, gpu::present(), ready);
        if !ready {
            continue;
        }
        if !result.on_host && !result.has_cpu_front {
            // A skipped layer or a refused GPU-only surface did not replace the front.
            for e in &swap.signals {
                gpu::event_signal(e.name, e.value);
            }
            continue;
        }
        if log_on(Log::kFrames) {
            frames_note(taken_ms, swap.queued_ns / 1000000);
        }
        if !result.on_host && shown_surface.is_some() && !gpu::present_surface(0, None, 0, 0) {
            continue; // Keep the previous GPU source and its retire events until blank or replacement.
        }
        shown_surface = if result.on_host && !result.copied { swap.surface.take() } else { None };
        // The surfaces of the swap before are off the glass.
        for e in &shown {
            gpu::event_signal(e.name, e.value);
        }
        shown = swap.signals;
        // And this swap's own, where the screen shows a copy of it the host's display made: a
        // phone's panel scans the surface out until the next swap, this one does not. The
        // compositor has two surfaces, and draws its next frame into the one the swap before
        // showed; freed only as this swap is shown, that frame could not start on the GPU until
        // this one's picture was whole, and the GPU stood idle between frames. Freed here, the
        // next frame is on the GPU's queue behind this one's.
        if result.copied {
            for e in &shown {
                gpu::event_signal(e.name, e.value);
            }
            shown.clear();
        }
        settle = result.has_cpu_front;
    }
}

// The panel is turned off: after the swaps given so far, it shows no surface.
fn swaps_blank() {
    let mut hold = swaps_lock();
    if hold.g_swaps_pid != getpid() {
        return; // no swap of this process went to the GPU's host
    }
    hold.g_swaps.push_back(Swap { blank: true, ..Default::default() });
    swaps_changed().notify_one();
}

// The event a port of the caller's names in a swap's state: 0 where it is none of the GPU's.
fn swap_event_name(port: u32) -> u64 {
    let mut data: u64 = 0;
    if port == 0 || ipc::kobject_of(port, Some(&mut data)) != Kobj::kIoConnect || data & gpu::kEventPortTag == 0 {
        return 0;
    }
    data & !gpu::kEventPortTag
}

fn swap_end(mut swap: Swap) {
    swap.queued_ns = frames_now_ns();
    g_swap_parsed.fetch_add(1, Ordering::Relaxed);
    if !swap.ready_to_wait() {
        show_swap(&mut swap, false, false);
        return;
    }
    let mut hold = swaps_lock();
    if hold.g_swaps_pid != getpid() {
        if !swap.needs_worker(gpu::present()) {
            drop(hold);
            show_swap(&mut swap, false, true);
            return;
        }
        hold.g_swaps.clear();
        let mut thread: libc::pthread_t = 0;
        if crate::signals::create_host_thread(&mut thread, core::ptr::null(), show_swaps, core::ptr::null_mut()) != 0 {
            logf!("ikernel: no thread for the display's swaps (errno %d)", crate::sys::errno());
            drop(hold);
            let ready = swap.waits.is_empty();
            show_swap(&mut swap, false, ready);
            return;
        }
        // SAFETY: a thread just made.
        unsafe { libc::pthread_detach(thread) };
        hold.g_swaps_pid = getpid();
    }
    hold.g_swaps.push_back(swap);
    swaps_changed().notify_all();
}

/// In a fork's child: the display's swaps are shown by a thread of the parent's.
pub fn reset_after_fork() {
    g_swap_parsed.store(0, Ordering::Relaxed);
    // Held, perhaps, by a thread that is not here; the swaps in it are the parent's to show.
    // SAFETY: the child has one thread. The old lock and condition are forgotten, not dropped, as the C++ does.
    unsafe {
        core::ptr::write(
            g_swaps_lock.get(),
            Mutex::new(Swaps { g_swaps: VecDeque::new(), note: SwapNote::default(), g_swaps_pid: 0 }),
        );
        core::ptr::write(g_swaps_changed.get(), Condvar::new());
    }
}

// ---- input: the touch sensor and the buttons -------------------------------------------------
//
// IOHIDEventServices, as IOHIDFamily's event drivers are to user space: the client
// (IOHIDEventServicePlugin in the HID event system, backboardd) opens a user client of
// type 'esuc', maps the service's event queue (an IODataQueue) and gives a port that is
// sent a message when the queue goes from empty to not. Each queue entry is one
// IOHIDEvent with its children as IOHIDEventCreateWithBytes reads it from a queue: per
// event a header (u64 timestamp, u64 sender, u32 options, u32 attribute length, u32
// event count) and its data, a child after its parent (tests/guest/hidparse.c checks the
// layout against the firmware). What happens to the sensor and the buttons comes from
// the host over the panel link.

const kHidEventServiceClientType: u32 = 0x65737563; // 'esuc'
const kHidQueueBytes: u32 = 0x10000; // the whole mapping
                                     // IODataQueueMemory: u32 queueSize, u32 head, u32 tail, entries (u32 size, data). After
                                     // the queue an IODataQueueAppendix (u32 version, mach_msg_header_t) the client ignores.
const kHidQueueSize: u32 = kHidQueueBytes - 12 - 28;
const kUsagePageGenericDesktop: u32 = 0x01;
const kUsagePageKeyboard: u32 = 0x07;
const kUsagePageConsumer: u32 = 0x0C;
const kUsagePageDigitizer: u32 = 0x0D;
const kUsagePointer: u32 = 0x02;
const kUsageKeyboard: u32 = 0x06;
const kUsageConsumerControl: u32 = 0x01;
const kUsageTouchScreen: u32 = 0x04;
// The motion sensors, as the DeviceTree describes them (device-usage-page and device-usage
// of accel, gyro and compass under the AOP): Apple's vendor page. Device motion and which
// way up the phone is held, which the AOP works out itself, as locationd looks them up:
// Apple's motion page, and the sensor page's device orientation.
const kUsagePageAppleVendor: u32 = 0xFF00;
const kUsagePageAppleVendorMotion: u32 = 0xFF0C;
const kUsagePageSensor: u32 = 0x20;
const kUsageAccel: u32 = 0x03;
const kUsageGyro: u32 = 0x09;
const kUsageCompass: u32 = 0x0A;
const kUsageDeviceMotion: u32 = 0x05;
const kUsageDeviceOrientation: u32 = 0x8A;
// The ring/silent switch: a key of the telephony page (Ringer) on a telephony device, down
// when the switch is at ring. backboardd reads its position at start with copyEvent and
// takes a phone that gives none for one at silent.
const kUsagePageTelephony: u32 = 0x0B;
const kUsageTelephonyPhone: u32 = 0x01;
const kUsageRinger: u32 = 0x2E;

struct HidService {
    node: c_int,
    usage_page: u32,  // PrimaryUsagePage: which of the host's events it reports
    usage: u32,       // PrimaryUsage
    queue: *mut u32,  // mapped in the guest (this process is its only client)
    notify_port: u32, // the client's receive right, by name
    input_time: u64,  // the mach time of its latest event: its queue's times do not go back
}

#[derive(Clone, Copy, Default)]
struct FingerState {
    down: bool,
    from_edge: bool,
    source: c_int,
    x: f32,
    y: f32,
}

#[derive(Clone, Copy, Default)]
struct TrackpadState {
    down: [bool; 2],
    moved: bool,
    two_finger: bool,
    dragging: bool,
    source: c_int,
    start_x: f32,
    start_y: f32,
    last_x: [f32; 2],
    last_y: [f32; 2],
    last_tap_ns: u64,
}

#[derive(Clone, Copy, Default)]
struct TouchesNote {
    since: u64,
    moves: u64,
    last: [u64; 2],
    close: [u64; 2],
    longest: [u64; 2],
}

struct HidState {
    hid: Vec<HidService>, // the services with a client
    ringer_on: bool,      // the switch's position: at ring until the host says otherwise
    fingers: [FingerState; 5],
    trackpad: TrackpadState,
    touches: TouchesNote,
    motion_sequence: u32,
    device_motion_floor: u64,
    device_motion_node: Option<c_int>,
    button_reader: libc::pid_t,
}

// SAFETY: HidService::queue points into guest memory owned by this process; guarded by g_hid_lock.
unsafe impl Send for HidState {}

static g_hid_lock: Mutex<HidState> = Mutex::new(HidState {
    hid: Vec::new(),
    ringer_on: true,
    fingers: [FingerState { down: false, from_edge: false, source: 0, x: 0.0, y: 0.0 }; 5],
    trackpad: TrackpadState {
        down: [false; 2],
        moved: false,
        two_finger: false,
        dragging: false,
        source: 0,
        start_x: 0.0,
        start_y: 0.0,
        last_x: [0.0; 2],
        last_y: [0.0; 2],
        last_tap_ns: 0,
    },
    touches: TouchesNote { since: 0, moves: 0, last: [0; 2], close: [0; 2], longest: [0; 2] },
    motion_sequence: 0,
    device_motion_floor: 0,
    device_motion_node: None,
    button_reader: 0,
});

fn hid_lock() -> std::sync::MutexGuard<'static, HidState> {
    g_hid_lock.lock().unwrap_or_else(|e| e.into_inner())
}

// The service of a node (made on first use), or of a usage page. Lock held.
fn hid_service_idx(st: &mut HidState, node: c_int) -> usize {
    if let Some(idx) = st.hid.iter().position(|h| h.node == node) {
        return idx;
    }
    let mut h =
        HidService { node, usage_page: 0, usage: 0, queue: core::ptr::null_mut(), notify_port: 0, input_time: 0 };
    if let Some(v) = g_nodes()[node as usize].props.get(b"PrimaryUsagePage") {
        h.usage_page = v.num as u32;
    }
    if let Some(v) = g_nodes()[node as usize].props.get(b"PrimaryUsage") {
        h.usage = v.num as u32;
    }
    st.hid.push(h);
    st.hid.len() - 1
}

fn hid_service_for_idx(st: &HidState, page: u32, usage: u32) -> Option<usize> {
    st.hid.iter().position(|h| h.usage_page == page && h.usage == usage)
}

fn now_ns() -> u64 {
    frames_now_ns()
}

// The mach time of a moment of the host's monotonic clock, for an input event that says
// when it happened (0, or a time that cannot be one: now). Never before floor, the one
// given last to the same queue, which it becomes: a queue's times do not go back, while
// each sensor's are its own. Lock held.
fn mach_time_of(floor: &mut u64, host_ns: u64) -> u64 {
    let mut at = commpage::absolute_time();
    if host_ns != 0 {
        let now = now_ns();
        let rate = commpage::kFrequency;
        // An app that was held up hands on what it has late: a quarter of a second is believed.
        if host_ns <= now && now - host_ns < 250_000_000 {
            at = at.wrapping_sub((now - host_ns).wrapping_mul(rate) / 1_000_000_000);
        }
    }
    if at < *floor {
        at = *floor;
    }
    *floor = at;
    at
}

// --log frames: once a second while a finger moves, how its samples were spaced as they
// arrived and as the times they carry say (the link's 'IDTM'): how many came within a
// millisecond of the one before, and the longest gap. Lock held.
fn touches_note(s: &mut TouchesNote, arrived: u64, stamped: u64) {
    let rate = commpage::kFrequency;
    let at = [arrived, stamped];
    if s.moves != 0 && arrived.wrapping_sub(s.last[0]) > rate / 4 {
        s.moves = 0; // another touch: its first sample has no gap
    }
    if s.moves == 0 {
        s.since = arrived;
        s.close = [0; 2];
        s.longest = [0; 2];
    }
    for k in 0..2 {
        let gap = if s.moves != 0 { at[k].wrapping_sub(s.last[k]).wrapping_mul(1_000_000) / rate } else { 0 }; // microseconds
        if s.moves != 0 && gap < 1000 {
            s.close[k] += 1;
        }
        if gap > s.longest[k] {
            s.longest[k] = gap;
        }
        s.last[k] = at[k];
    }
    s.moves += 1;
    if arrived.wrapping_sub(s.since) < rate {
        return;
    }
    logf!(
        "touches: %llu moves in %llu ms; as they arrived %llu within 1 ms of the one before, longest gap %.1f ms; by their times %llu, %.1f ms",
        s.moves as c_ulonglong,
        (arrived.wrapping_sub(s.since).wrapping_mul(1000) / rate) as c_ulonglong,
        s.close[0] as c_ulonglong,
        s.longest[0] as f64 / 1000.0,
        s.close[1] as c_ulonglong,
        s.longest[1] as f64 / 1000.0
    );
    s.moves = 0;
}

fn as_bytes<T>(v: &T) -> &[u8] {
    // SAFETY: plain C structs whose bytes are all initialized.
    unsafe { core::slice::from_raw_parts((v as *const T).cast::<u8>(), core::mem::size_of::<T>()) }
}

// IOSharedDataQueue::enqueue. Lock held. Nothing before the client has given its port: the
// reader is only told when the queue goes from empty to not, so an event queued before then
// would leave every later one unread.
fn hid_enqueue(d: &HidService, data: &[u8]) {
    if d.queue.is_null() || d.notify_port == 0 {
        return;
    }
    let size = data.len() as u32;
    let entry = size + 4;
    // SAFETY: d.queue is a kHidQueueBytes-byte guest mapping laid out as IODataQueueMemory.
    let (head_slot, tail_slot, entries) = unsafe {
        (&*(d.queue.add(1) as *const AtomicU32), &*(d.queue.add(2) as *const AtomicU32), d.queue.add(3) as *mut u8)
    };
    let head = head_slot.load(Ordering::Acquire);
    let tail = tail_slot.load(Ordering::Acquire);
    let new_tail;
    if tail >= head {
        if tail + entry <= kHidQueueSize {
            // SAFETY: tail + entry <= kHidQueueSize fits within entries.
            unsafe {
                core::ptr::copy_nonoverlapping(size.to_le_bytes().as_ptr(), entries.add(tail as usize), 4);
                core::ptr::copy_nonoverlapping(data.as_ptr(), entries.add(tail as usize + 4), size as usize);
            }
            new_tail = tail + entry;
        } else if head > entry {
            // wraps: the size at the old tail tells the reader so
            // SAFETY: entry < head <= kHidQueueSize; old tail checked for 4-byte room.
            unsafe {
                core::ptr::copy_nonoverlapping(size.to_le_bytes().as_ptr(), entries, 4);
                if kHidQueueSize - tail >= 4 {
                    core::ptr::copy_nonoverlapping(size.to_le_bytes().as_ptr(), entries.add(tail as usize), 4);
                }
                core::ptr::copy_nonoverlapping(data.as_ptr(), entries.add(4), size as usize);
            }
            new_tail = entry;
        } else {
            return; // full: the event is lost
        }
    } else if head - tail > entry {
        // SAFETY: tail + entry < head <= kHidQueueSize.
        unsafe {
            core::ptr::copy_nonoverlapping(size.to_le_bytes().as_ptr(), entries.add(tail as usize), 4);
            core::ptr::copy_nonoverlapping(data.as_ptr(), entries.add(tail as usize + 4), size as usize);
        }
        new_tail = tail + entry;
    } else {
        return;
    }
    tail_slot.store(new_tail, Ordering::Release);
    if tail == head_slot.load(Ordering::Acquire) {
        // Data available: an empty message to the notification port.
        let msg: [u32; 6] = [20 /* MAKE_SEND */, 24, d.notify_port, 0, 0, 0];
        ipc::kernel_send(d.notify_port, 20, as_bytes(&msg), 0);
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HidDigitizerEventData {
    // IOHIDDigitizerEventData, 160 bytes
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    x: f64,
    y: f64,
    z: f64, // 0..1 across the surface
    transducer_index: u32,
    transducer_type: u32,
    identity: u32,
    event_mask: u32,
    child_event_mask: u32,
    button_mask: u32,
    tip_pressure: f64,
    barrel_pressure: f64,
    twist: f64,
    orientation_type: u32,
    pad: u32,
    quality: f64,
    density: f64,
    irregularity: f64,
    major_radius: f64,
    minor_radius: f64,
    accuracy: f64,
    generation: u32,
    will_update_mask: u32,
    did_update_mask: u32,
    pad2: u32,
}
const _: () = assert!(core::mem::size_of::<HidDigitizerEventData>() == 160);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HidKeyboardEventData {
    // IOHIDKeyboardEventData, 32 bytes
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    usage_page: u16,
    usage: u16,
    down: u32,
    flags: u32,
    press_count: u32,
}
const _: () = assert!(core::mem::size_of::<HidKeyboardEventData>() == 32);

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct HidKeyboardEvent {
    h: HidEventHeader,
    e: HidKeyboardEventData,
}
const _: () = assert!(core::mem::size_of::<HidKeyboardEvent>() == 60);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HidPointerEventData {
    // IOHIDPointerEventData, 48 bytes
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    x: f64,
    y: f64,
    z: f64,
    button_mask: u32,
    pad: u32,
}
const _: () = assert!(core::mem::size_of::<HidPointerEventData>() == 48);

const kHidOptAbsolute: u32 = 1;

// A touch becomes what a digitizer driver reports: a hand event (the collection) with one
// finger event per contact.
fn touch_from_host(st: &mut HidState, hid_idx: usize, finger: u32, phase: u32, x: f32, y: f32, time_ns: u64) {
    if finger >= 5 || phase > 3 {
        return;
    }
    let f = &mut st.fingers[finger as usize];
    if (phase == 0) == f.down {
        return; // a second down, or a move or up with no contact
    }
    f.x = x.clamp(0.0, 1.0);
    f.y = y.clamp(0.0, 1.0);
    f.down = phase < 2;
    const kRange: u32 = 1;
    const kTouch: u32 = 2;
    const kPosition: u32 = 4;
    const kCancel: u32 = 1 << 7;
    const kFromEdgeTip: u32 = 1 << 11; // kIOHIDDigitizerEvent*
    const kOptRange: u32 = 1 << 16;
    const kOptTouch: u32 = 1 << 17;
    const kOptDisplayIntegrated: u32 = 1 << 19;
    const kDigitizer: u32 = 11;
    const kHand: u32 = 3;
    const kFinger: u32 = 2;
    let mut change = if phase == 1 { kPosition } else { kRange | kTouch };
    // A contact that begins at the rim of the sensor is a finger coming in over the edge
    // of the glass; the sensor says so, and edge swipes (Home, Control Center, back) are
    // only recognized for touches that began that way. 2 mm of the panel count as the rim.
    let rim_x = 2.0f32 / 25.4f32 * kPanelPpi() as f32 / kPanelWidth() as f32;
    let rim_y = 2.0f32 / 25.4f32 * kPanelPpi() as f32 / kPanelHeight() as f32;
    // The sensor keeps saying so for every report of that contact, to its lift: UIKit's edge pan
    // recognizers read the flag from each sample, and one that needs some travel before it
    // begins (the Home gesture from the bottom edge) fails on moves without it.
    if phase == 0 {
        f.from_edge = f.x < rim_x || f.x > 1.0 - rim_x || f.y < rim_y || f.y > 1.0 - rim_y;
    }
    if phase == 3 {
        change |= kCancel;
    }
    if f.from_edge {
        change |= kFromEdgeTip;
    }
    let fx = f.x;
    let fy = f.y;
    let any = st.fingers.iter().any(|g| g.down);

    #[repr(C, packed)]
    #[derive(Clone, Copy, Default)]
    struct Element {
        h: HidEventHeader,
        e: HidDigitizerEventData,
    }
    let mut q = [Element::default(); 6];
    let arrived = commpage::absolute_time();
    let d = &mut st.hid[hid_idx];
    let ts = mach_time_of(&mut d.input_time, time_ns);
    let sender = g_nodes()[d.node as usize].id;
    if phase == 1 && log_on(Log::kFrames) {
        touches_note(&mut st.touches, arrived, ts);
    }
    let head = HidEventHeader {
        timestamp: ts,
        sender,
        options: kHidOptAbsolute | if any { kOptRange | kOptTouch } else { 0 },
        attribute_length: 0,
        event_count: 0,
    };
    let mut hand = HidDigitizerEventData {
        size: core::mem::size_of::<HidDigitizerEventData>() as u32,
        type_: kDigitizer,
        options: head.options | kOptDisplayIntegrated,
        x: fx as f64,
        y: fy as f64,
        transducer_type: kHand,
        event_mask: change & !kFromEdgeTip,
        ..Default::default()
    };
    let mut n: usize = 1;
    for k in 0..5u32 {
        let g = st.fingers[k as usize];
        let changed = k == finger;
        if !g.down && !changed {
            continue;
        }
        let e = HidDigitizerEventData {
            size: core::mem::size_of::<HidDigitizerEventData>() as u32,
            type_: kDigitizer,
            options: kHidOptAbsolute | if g.down { kOptRange | kOptTouch } else { 0 },
            depth: 1,
            x: g.x as f64,
            y: g.y as f64,
            transducer_index: k + 1,
            transducer_type: kFinger,
            identity: k + 2,
            event_mask: if changed { change } else { 0 },
            orientation_type: 2, // quality: the values the firmware gives a finger event
            quality: 1.0,
            density: 1.0,
            irregularity: 1.0,
            major_radius: 5.0,
            minor_radius: 5.0,
            ..Default::default()
        };
        hand.child_event_mask |= e.event_mask;
        let mut ch = head;
        ch.options = e.options;
        q[n] = Element { h: ch, e };
        n += 1;
    }
    q[0] = Element { h: head, e: hand };
    for elem in q.iter_mut().take(n) {
        elem.h.event_count = n as u32;
    }
    let byte_len = n * core::mem::size_of::<Element>();
    // SAFETY: q[0..n] is fully initialized packed plain data.
    let bytes = unsafe { core::slice::from_raw_parts(q.as_ptr().cast::<u8>(), byte_len) };
    hid_enqueue(&st.hid[hid_idx], bytes);
}

// A button is a key of the consumer page (0x30 power: the side button, 0xE9 and 0xEA
// volume), down or up.
fn enqueue_key(d: &mut HidService, usage_page: u32, usage: u32, down: bool, timestamp: u64) {
    let ts = if timestamp != 0 { timestamp } else { mach_time_of(&mut d.input_time, 0) };
    let q = HidKeyboardEvent {
        h: HidEventHeader {
            timestamp: ts,
            sender: g_nodes()[d.node as usize].id,
            options: kHidOptAbsolute,
            attribute_length: 0,
            event_count: 1,
        },
        e: HidKeyboardEventData {
            size: core::mem::size_of::<HidKeyboardEventData>() as u32,
            type_: 3, // keyboard
            options: kHidOptAbsolute,
            usage_page: usage_page as u16,
            usage: usage as u16,
            down: down as u32,
            press_count: 1,
            ..Default::default()
        },
    };
    hid_enqueue(d, as_bytes(&q));
}

// A wheel's turn is a scroll event along y (a watch's Digital Crown: UIKit makes its wheel
// event of one). The event's data is an axis event's: the three axes as 16.16 fixed point,
// as IOHIDEventCreateScrollEvent of this firmware stores them.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HidScrollEventData {
    // IOHIDScrollEventData, 28 bytes
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    x: i32,
    y: i32,
    z: i32,
}
const _: () = assert!(core::mem::size_of::<HidScrollEventData>() == 28);

fn wheel_from_host(d: &mut HidService, turn: f32) {
    if !(turn > -4096.0 && turn < 4096.0) {
        return;
    }
    #[repr(C, packed)]
    struct ScrollEntry {
        h: HidEventHeader,
        e: HidScrollEventData,
    }
    let q = ScrollEntry {
        h: HidEventHeader {
            timestamp: mach_time_of(&mut d.input_time, 0),
            sender: g_nodes()[d.node as usize].id,
            options: 0,
            attribute_length: 0,
            event_count: 1,
        },
        e: HidScrollEventData {
            size: core::mem::size_of::<HidScrollEventData>() as u32,
            type_: 6, // scroll
            y: (turn * 65536.0) as i32,
            ..Default::default()
        },
    };
    hid_enqueue(d, as_bytes(&q));
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HidMotionEventData {
    // IOHIDMotionEventData, 40 bytes (tests/guest/hidmotion.c)
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    x: i32,
    y: i32,
    z: i32, // 16.16
    motion_type: u32,
    motion_subtype: u32,
    sequence: u32,
}
const _: () = assert!(core::mem::size_of::<HidMotionEventData>() == 40);

// A sample of a motion sensor: type 13 accelerometer (g), 20 gyro (degrees a second: CoreMotion
// gives its clients radians), 21 compass (µT); x, y, z on the device's axes as iOS has them.
fn motion_from_host(d: &mut HidService, sequence: &mut u32, type_: u32, x: f64, y: f64, z: f64, time_ns: u64) {
    #[repr(C, packed)]
    struct MotionEntry {
        h: HidEventHeader,
        e: HidMotionEventData,
    }
    let fixed = |v: f64| (v * 65536.0) as i32;
    *sequence = sequence.wrapping_add(1);
    let q = MotionEntry {
        h: HidEventHeader {
            timestamp: mach_time_of(&mut d.input_time, time_ns),
            sender: g_nodes()[d.node as usize].id,
            options: 0,
            attribute_length: 0,
            event_count: 1,
        },
        e: HidMotionEventData {
            size: core::mem::size_of::<HidMotionEventData>() as u32,
            type_,
            x: fixed(x),
            y: fixed(y),
            z: fixed(z),
            sequence: *sequence,
            ..Default::default()
        },
    };
    hid_enqueue(d, as_bytes(&q));
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HidOrientationEventData {
    // IOHIDOrientationEventData, 36 bytes (tests/guest/hidmotion.c)
    size: u32,
    type_: u32,
    options: u32,
    depth: u8,
    reserved: [u8; 3],
    usage: u32,
    unused: [u32; 3], // orientation_type 1: the device orientation, as a usage
    orientation_type: u32,
}
const _: () = assert!(core::mem::size_of::<HidOrientationEventData>() == 36);

// Which way up the phone is held, as UIDeviceOrientation numbers it (1 portrait .. 6 face
// down): locationd takes usage 100 + it. The AOP's time of the sample comes in a child, a
// vendor-defined event (Apple's page 0xFF15, usage 2, a u64): locationd skips an orientation
// whose time is not after the last one's. Each event of a queue entry has its own header.
fn orientation_from_host(d: &mut HidService, orientation: u32, time_ns: u64) {
    if !(1..=6).contains(&orientation) {
        return;
    }
    #[repr(C, packed)]
    struct OrientEntry {
        h: HidEventHeader,
        e: HidOrientationEventData,
        child_h: HidEventHeader,
        size: u32,
        type_: u32,
        options: u32,
        depth: u8,
        reserved: [u8; 3],
        usage_page: u16,
        usage: u16,
        version: u32,
        length: u32,
        time: u64,
    }
    const _: () = assert!(core::mem::size_of::<OrientEntry>() == 128);
    let ts = mach_time_of(&mut d.input_time, time_ns);
    let h = HidEventHeader {
        timestamp: ts,
        sender: g_nodes()[d.node as usize].id,
        options: 0,
        attribute_length: 0,
        event_count: 2,
    };
    let mut child_h = h;
    child_h.event_count = 1;
    let q = OrientEntry {
        h,
        e: HidOrientationEventData {
            size: core::mem::size_of::<HidOrientationEventData>() as u32,
            type_: 10, // kIOHIDEventTypeOrientation
            usage: 100 + orientation,
            orientation_type: 1,
            ..Default::default()
        },
        child_h,
        size: (core::mem::size_of::<OrientEntry>() - core::mem::offset_of!(OrientEntry, size)) as u32,
        type_: 1, // kIOHIDEventTypeVendorDefined
        options: 0,
        depth: 1,
        reserved: [0; 3],
        usage_page: 0xFF15,
        usage: 2,
        version: 0,
        length: core::mem::size_of::<u64>() as u32,
        time: ts,
    };
    hid_enqueue(d, as_bytes(&q));
}

fn device_motion_from_host(st: &mut HidState, node: c_int, m: &[f32; 10], time_ns: u64) {
    let ts = mach_time_of(&mut st.device_motion_floor, time_ns);
    let mut report = DeviceMotionReport { version: 3, status_high: 1, ..Default::default() };
    report.attitude.copy_from_slice(&m[0..4]);
    report.rotation_rate.copy_from_slice(&m[4..7]);
    report.user_acceleration.copy_from_slice(&m[7..10]);
    let e = HidDeviceMotionEvent {
        h: HidEventHeader {
            timestamp: ts,
            sender: g_nodes()[node as usize].id,
            options: 1,
            attribute_length: 0,
            event_count: 1,
        },
        size: (core::mem::size_of::<HidDeviceMotionEvent>() - core::mem::size_of::<HidEventHeader>()) as u32,
        type_: 1, // kIOHIDEventTypeVendorDefined
        options: 1,
        depth: 0,
        reserved: [0; 3],
        usage_page: kUsagePageAppleVendorMotion as u16,
        usage: kUsageDeviceMotion as u16,
        version: 0,
        length: core::mem::size_of::<DeviceMotionReport>() as u32,
        report,
    };
    // SAFETY: g_latest_motion is allocated in shared memory by init() before the first fork.
    unsafe {
        let lm = *g_latest_motion.get();
        let _hold = shm::Hold::new(&(*lm).lock);
        (*lm).time_ns = if time_ns != 0 { time_ns } else { now_ns() };
        (*lm).event = e;
    }
    for h in &st.hid {
        if h.node == node {
            hid_enqueue(h, as_bytes(&e));
        }
    }
}

// The host's motion sensors: their services' usages and the events they report.
#[derive(Clone, Copy)]
struct MotionSensor {
    sensor: hostlink::Sensor,
    page: u32,
    usage: u32,
    event_type: u32,
}
const kMotionSensors: [MotionSensor; 5] = [
    MotionSensor { sensor: hostlink::kAccelerometer, page: kUsagePageAppleVendor, usage: kUsageAccel, event_type: 13 },
    MotionSensor { sensor: hostlink::kGyro, page: kUsagePageAppleVendor, usage: kUsageGyro, event_type: 20 },
    MotionSensor { sensor: hostlink::kMagnetometer, page: kUsagePageAppleVendor, usage: kUsageCompass, event_type: 21 },
    MotionSensor {
        sensor: hostlink::kDeviceMotion,
        page: kUsagePageAppleVendorMotion,
        usage: kUsageDeviceMotion,
        event_type: 1,
    },
    MotionSensor {
        sensor: hostlink::kOrientation,
        page: kUsagePageSensor,
        usage: kUsageDeviceOrientation,
        event_type: 10,
    },
];

fn motion_sensor_of_usage(page: u32, usage: u32) -> Option<&'static MotionSensor> {
    kMotionSensors.iter().find(|m| m.page == page && m.usage == usage)
}

// The registry's HID service of a usage pair, or -1.
fn hid_node_of(page: u32, usage: u32) -> c_int {
    for (n, nd) in g_nodes().iter().enumerate() {
        let p = nd.props.get(b"PrimaryUsagePage");
        let u = nd.props.get(b"PrimaryUsage");
        if matches!((p, u), (Some(p), Some(u)) if p.num == page as u64 && u.num == usage as u64)
            && conforms(nd, b"IOHIDEventService")
        {
            return n as c_int;
        }
    }
    -1
}

fn motion_sensor_of_node(node: c_int) -> Option<&'static MotionSensor> {
    let props = &g_nodes()[node as usize].props;
    let page = props.get(b"PrimaryUsagePage")?;
    let usage = props.get(b"PrimaryUsage")?;
    motion_sensor_of_usage(page.num as u32, usage.num as u32)
}

// Properties the HID event system sets on a service (io_registry_entry_set_properties or
// io_connect_set_properties: one OOL descriptor, serialized properties). On a motion sensor
// its ReportInterval, in microseconds, is how often its clients want samples, together (the
// most often any of them does), and 0 when none wants any: the host's sensor is turned on
// and off by it.
fn motion_properties(node: c_int, rq: &Request) {
    if (rq.bits & 0x80000000) == 0 || rq.size < 24 + 4 + 16 {
        return;
    }
    // SAFETY: rq.size >= 44 guarantees body has at least 20 bytes.
    let (count, desc_type, addr, size) = unsafe {
        let count = core::ptr::read_unaligned(rq.body as *const u32);
        let desc_type = *rq.body.add(4 + 11);
        let addr = core::ptr::read_unaligned(rq.body.add(4) as *const u64);
        let size = core::ptr::read_unaligned(rq.body.add(4 + 12) as *const u32);
        (count, desc_type, addr, size)
    };
    if count == 0 || desc_type != 1
    /* MACH_MSG_OOL_DESCRIPTOR */
    {
        return;
    }
    if !vm::range_in_guest(addr, size as u64) {
        return;
    }
    // SAFETY: range_in_guest checked [addr, addr + size) is inside guest memory.
    let raw = unsafe { core::slice::from_raw_parts(addr as *const u8, size as usize) };
    let mut v = Value::default();
    if !parse_matching(raw, &mut v) {
        return;
    }
    let Some(interval) = v.get(b"ReportInterval") else { return };
    if interval.t != T::kNumber {
        return;
    }
    let Some(m) = motion_sensor_of_node(node) else { return };
    let us = interval.integer();
    ilog!(kMissing, "motion sensor %d: every %llu us", m.sensor as c_int, us as c_ulonglong);
    hostlink::sensor_interval(m.sensor, us as u32);
}

fn pointer_from_host(d: &mut HidService, dx: f64, dy: f64, button_mask: u32, time_ns: u64) {
    #[repr(C, packed)]
    struct PointerEntry {
        h: HidEventHeader,
        e: HidPointerEventData,
    }
    let q = PointerEntry {
        h: HidEventHeader {
            timestamp: mach_time_of(&mut d.input_time, time_ns),
            sender: g_nodes()[d.node as usize].id,
            options: 0, // relative
            attribute_length: 0,
            event_count: 1,
        },
        e: HidPointerEventData {
            size: core::mem::size_of::<HidPointerEventData>() as u32,
            type_: 17, // kIOHIDEventTypePointer
            options: 0,
            x: dx,
            y: dy,
            z: 0.0,
            button_mask,
            ..Default::default()
        },
    };
    hid_enqueue(d, as_bytes(&q));
}

fn input_from_host(in_: &hostlink::Input) {
    let mut st = hid_lock();
    if in_.kind == hostlink::input::kTouch || in_.kind == hostlink::input::kDisconnected {
        if let Some(d_idx) = hid_service_for_idx(&st, kUsagePageDigitizer, kUsageTouchScreen) {
            if in_.kind == hostlink::input::kDisconnected {
                for i in 0..5u32 {
                    let f = st.fingers[i as usize];
                    if f.down && f.source == in_.source {
                        touch_from_host(&mut st, d_idx, i, 3, f.x, f.y, 0);
                    }
                }
                return;
            }
            if in_.a >= 5 {
                return;
            }
            let f = st.fingers[in_.a as usize];
            if in_.b == 0 {
                // A new panel may already be taking input while the old connection is closing.
                if f.down {
                    touch_from_host(&mut st, d_idx, in_.a, 3, f.x, f.y, in_.time_ns);
                }
                st.fingers[in_.a as usize].source = in_.source;
            } else if f.source != in_.source {
                return;
            }
            touch_from_host(&mut st, d_idx, in_.a, in_.b, in_.x, in_.y, in_.time_ns);
        } else if let Some(p_idx) = hid_service_for_idx(&st, kUsagePageGenericDesktop, kUsagePointer) {
            // Desktop pointer mode (no touchscreen digitizer): relative trackpad with tap-to-click,
            // tap-and-drag, two-finger right-click, and two-finger scroll.
            if in_.kind == hostlink::input::kDisconnected {
                if (st.trackpad.down[0] || st.trackpad.down[1]) && st.trackpad.source == in_.source {
                    if st.trackpad.dragging {
                        pointer_from_host(&mut st.hid[p_idx], 0.0, 0.0, 0, in_.time_ns);
                    }
                    st.trackpad.down = [false; 2];
                    st.trackpad.dragging = false;
                }
                return;
            }
            if in_.a > 1 {
                return;
            }
            let fi = in_.a as usize;
            let cx = in_.x.clamp(0.0, 1.0);
            let cy = in_.y.clamp(0.0, 1.0);
            let rotate_delta = |raw_dx: f64, raw_dy: f64| -> (f64, f64) {
                match g_touch_rotate.load(Ordering::Relaxed) {
                    90 => (-raw_dy, raw_dx),
                    180 => (-raw_dx, -raw_dy),
                    270 => (raw_dy, -raw_dx),
                    _ => (raw_dx, raw_dy),
                }
            };
            if in_.b == 0 {
                // finger down
                if !st.trackpad.down[0] && !st.trackpad.down[1] {
                    let now =
                        if in_.time_ns != 0 { in_.time_ns } else { mach_time_of(&mut st.hid[p_idx].input_time, 0) };
                    let last_tap = st.trackpad.last_tap_ns;
                    let drag = fi == 0 && last_tap != 0 && now > last_tap && now - last_tap < 300_000_000;
                    st.trackpad.source = in_.source;
                    st.trackpad.moved = false;
                    st.trackpad.two_finger = false;
                    st.trackpad.dragging = drag;
                    st.trackpad.start_x = cx;
                    st.trackpad.start_y = cy;
                    if drag {
                        pointer_from_host(&mut st.hid[p_idx], 0.0, 0.0, 1, in_.time_ns);
                    }
                } else if st.trackpad.source != in_.source {
                    return;
                } else {
                    if st.trackpad.dragging {
                        pointer_from_host(&mut st.hid[p_idx], 0.0, 0.0, 0, in_.time_ns);
                        st.trackpad.dragging = false;
                    }
                    st.trackpad.two_finger = true;
                }
                st.trackpad.down[fi] = true;
                st.trackpad.last_x[fi] = cx;
                st.trackpad.last_y[fi] = cy;
            } else if !st.trackpad.down[fi] || st.trackpad.source != in_.source {
                return;
            } else if in_.b == 1 {
                // finger move
                let pw = kPanelWidth() as f64;
                let ph = kPanelHeight() as f64;
                let raw_dx = (cx - st.trackpad.last_x[fi]) as f64 * pw;
                let raw_dy = (cy - st.trackpad.last_y[fi]) as f64 * ph;
                st.trackpad.last_x[fi] = cx;
                st.trackpad.last_y[fi] = cy;
                let (dx, dy) = rotate_delta(raw_dx, raw_dy);
                if fi == 0 {
                    let tx = (cx - st.trackpad.start_x) as f64 * pw;
                    let ty = (cy - st.trackpad.start_y) as f64 * ph;
                    if tx * tx + ty * ty > 64.0 {
                        st.trackpad.moved = true;
                    }
                }
                if st.trackpad.two_finger {
                    if fi == 0 && dy.abs() > 0.5 {
                        st.trackpad.moved = true;
                        wheel_from_host(&mut st.hid[p_idx], (dy * 0.12) as f32);
                    }
                } else if fi == 0 && (dx != 0.0 || dy != 0.0) {
                    let btn = u32::from(st.trackpad.dragging);
                    pointer_from_host(&mut st.hid[p_idx], dx * 0.85, dy * 0.85, btn, in_.time_ns);
                }
            } else {
                // finger up / cancel
                st.trackpad.down[fi] = false;
                if !st.trackpad.down[0] && !st.trackpad.down[1] {
                    let tap = in_.b == 2 && !st.trackpad.moved;
                    if st.trackpad.dragging {
                        pointer_from_host(&mut st.hid[p_idx], 0.0, 0.0, 0, in_.time_ns);
                        st.trackpad.dragging = false;
                        st.trackpad.last_tap_ns = 0;
                    } else if tap {
                        let btn = if st.trackpad.two_finger { 2 } else { 1 };
                        pointer_from_host(&mut st.hid[p_idx], 0.0, 0.0, btn, in_.time_ns);
                        pointer_from_host(&mut st.hid[p_idx], 0.0, 0.0, 0, in_.time_ns);
                        st.trackpad.last_tap_ns = if st.trackpad.two_finger {
                            0
                        } else if in_.time_ns != 0 {
                            in_.time_ns
                        } else {
                            mach_time_of(&mut st.hid[p_idx].input_time, 0)
                        };
                    } else {
                        st.trackpad.last_tap_ns = 0;
                    }
                    st.trackpad.two_finger = false;
                }
            }
        }
    } else if in_.kind == hostlink::input::kKey && in_.a == (kUsagePageTelephony << 16 | kUsageRinger) {
        st.ringer_on = in_.b != 0;
        let on = st.ringer_on;
        if let Some(d_idx) = hid_service_for_idx(&st, kUsagePageTelephony, kUsageTelephonyPhone) {
            enqueue_key(&mut st.hid[d_idx], kUsagePageTelephony, kUsageRinger, on, 0);
        }
    } else if in_.kind == hostlink::input::kKey {
        let page = in_.a >> 16;
        let usage = in_.a & 0xffff;
        let mut d_idx = if page == kUsagePageKeyboard {
            hid_service_for_idx(&st, kUsagePageGenericDesktop, kUsageKeyboard)
        } else {
            None
        };
        if d_idx.is_none() {
            d_idx = hid_service_for_idx(&st, kUsagePageConsumer, kUsageConsumerControl);
        }
        if let Some(idx) = d_idx {
            enqueue_key(&mut st.hid[idx], page, usage, in_.b != 0, 0);
        }
    } else if in_.kind == hostlink::input::kWheel {
        let mut d_idx = hid_service_for_idx(&st, kUsagePageConsumer, kUsageConsumerControl);
        if d_idx.is_none() {
            d_idx = hid_service_for_idx(&st, kUsagePageGenericDesktop, kUsagePointer);
        }
        if let Some(idx) = d_idx {
            wheel_from_host(&mut st.hid[idx], in_.y);
        }
    } else if in_.kind == hostlink::input::kSensor {
        for m in &kMotionSensors {
            if m.sensor != in_.a as c_int {
                continue;
            }
            let Some(d_idx) = hid_service_for_idx(&st, m.page, m.usage) else { return };
            if m.sensor == hostlink::kOrientation {
                orientation_from_host(&mut st.hid[d_idx], in_.x as u32, in_.time_ns);
                return;
            }
            let k = if m.sensor == hostlink::kGyro { 180.0 / core::f64::consts::PI } else { 1.0 };
            let HidState { hid, motion_sequence, .. } = &mut *st;
            motion_from_host(
                &mut hid[d_idx],
                motion_sequence,
                m.event_type,
                in_.x as f64 * k,
                in_.y as f64 * k,
                in_.z as f64 * k,
                in_.time_ns,
            );
        }
    } else if in_.kind == hostlink::input::kDeviceMotion {
        let node =
            *st.device_motion_node.get_or_insert_with(|| hid_node_of(kUsagePageAppleVendorMotion, kUsageDeviceMotion));
        if node >= 0 {
            device_motion_from_host(&mut st, node, &in_.motion, in_.time_ns);
        }
    }
}

fn submit_button(report: ButtonReport) -> i32 {
    // SAFETY: g_buttons is allocated in shared memory by init_input() before the first fork.
    unsafe {
        let b = *g_buttons.get();
        let _hold = shm::Hold::new(&(*b).lock);
        let cap = (*b).pending.len() as u32;
        if (*b).count == cap {
            return kIOReturnNoSpace;
        }
        let idx = (((*b).head + (*b).count) % cap) as usize;
        (*b).pending[idx] = report;
        (*b).count += 1;
        shm::wake_all(&(*b).changed);
    }
    0
}

extern "C" fn deliver_buttons(_: *mut c_void) -> *mut c_void {
    loop {
        let mut report = ButtonReport::default();
        let seen;
        let have;
        // SAFETY: g_buttons is allocated in shared memory by init_input() before the first fork.
        unsafe {
            let b = *g_buttons.get();
            seen = (*b).changed.load(Ordering::SeqCst);
            {
                let _hold = shm::Hold::new(&(*b).lock);
                have = (*b).count != 0;
                if have {
                    report = (*b).pending[(*b).head as usize];
                    (*b).head = ((*b).head + 1) % (*b).pending.len() as u32;
                    (*b).count -= 1;
                }
            }
            if !have {
                shm::wait(&(*b).changed, seen, -1, None);
                continue;
            }
        }
        let mut st = hid_lock();
        if let Some(idx) = hid_service_for_idx(&st, kUsagePageConsumer, kUsageConsumerControl) {
            enqueue_key(&mut st.hid[idx], kUsagePageConsumer, 0x40, report.down, report.timestamp);
        }
    }
}

fn button_method(cn: &mut Connection, selector: u32, scalars: &[u64], input: &[u8]) -> i32 {
    match selector {
        0 => {
            // Create: consumer control, one Menu bit followed by seven padding bits.
            const DESCRIPTOR: [u8; 25] = [
                0x05, 0x0c, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x40, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81,
                0x02, 0x75, 0x07, 0x95, 0x01, 0x81, 0x01, 0xc0,
            ];
            let mut props = Value::default();
            if !parse_matching(input, &mut props) {
                return kIOReturnBadArgument;
            }
            let Some(d) = props.get(b"ReportDescriptor") else { return kIOReturnUnsupported };
            if d.t != T::kData || d.s.as_slice() != DESCRIPTOR {
                return kIOReturnUnsupported;
            }
            cn.home_button = true;
            0
        }
        1 => {
            cn.home_button = false;
            0 // Terminate
        }
        2 => {
            // HandleReport
            if !cn.home_button {
                return kIOReturnNoDevice;
            }
            if input.len() != 1 || scalars.len() != 1 {
                return kIOReturnBadArgument;
            }
            submit_button(ButtonReport { timestamp: scalars[0], down: (input[0] & 1) != 0 })
        }
        4 => {
            if cn.home_button {
                0
            } else {
                kIOReturnNoDevice // RegisterService
            }
        }
        _ => kIOReturnUnsupported,
    }
}

// User clients: services that accept io_connect_method without doing anything need a
// class name here; the rest answer kIOReturnUnsupported.
// Accepting clients answer success with zeroed outputs of the sizes asked for.
fn accepting(cls: &[u8]) -> bool {
    matches!(
        cls,
        b"AppleMobileFileIntegrity"
            | b"IOKitDiagnostics"
            | b"AppleSEPManager"
            | b"AppleKeyStore"
            | b"IOPMrootDomain"
            | b"IOMobileFramebufferShim"
            | b"IOHIDSystem"
    )
}

// The layout properties of an IOSurface creation dictionary.
fn num_of(d: &Value, key: &[u8]) -> u64 {
    match d.get(key) {
        Some(v) if v.t == T::kNumber => v.integer(),
        _ => 0,
    }
}

fn surface_props(ser: &[u8], p: &mut iosurface::Props) -> bool {
    let mut d = Value::default();
    if !parse_matching(ser, &mut d) || d.t != T::kDict {
        return false;
    }
    *p = iosurface::Props::default();
    p.width = num_of(&d, b"IOSurfaceWidth");
    p.height = num_of(&d, b"IOSurfaceHeight");
    p.bytes_per_row = num_of(&d, b"IOSurfaceBytesPerRow");
    p.alloc_size = num_of(&d, b"IOSurfaceAllocSize");
    p.pixel_format = num_of(&d, b"IOSurfacePixelFormat") as u32;
    p.cache_mode = num_of(&d, b"IOSurfaceCacheMode") as u32;
    p.bytes_per_element = num_of(&d, b"IOSurfaceBytesPerElement") as u16;
    p.element_width = num_of(&d, b"IOSurfaceElementWidth") as u8;
    p.element_height = num_of(&d, b"IOSurfaceElementHeight") as u8;
    if let Some(planes) = d.get(b"IOSurfacePlaneInfo") {
        if planes.t == T::kArray {
            for pl in &planes.arr {
                if p.plane_count >= 4 || pl.t != T::kDict {
                    break;
                }
                let o = &mut p.planes[p.plane_count as usize];
                p.plane_count += 1;
                o.width = num_of(pl, b"IOSurfacePlaneWidth");
                o.height = num_of(pl, b"IOSurfacePlaneHeight");
                o.offset = num_of(pl, b"IOSurfacePlaneOffset");
                o.bytes_per_row = num_of(pl, b"IOSurfacePlaneBytesPerRow");
                o.size = num_of(pl, b"IOSurfacePlaneSize");
                o.bytes_per_element = num_of(pl, b"IOSurfacePlaneBytesPerElement") as u16;
                o.element_width = num_of(pl, b"IOSurfacePlaneElementWidth") as u8;
                o.element_height = num_of(pl, b"IOSurfacePlaneElementHeight") as u8;
            }
        }
    }
    true
}

fn nul_terminated(s: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(s.len() + 1);
    v.extend_from_slice(s);
    v.push(0);
    v
}

fn reply_cstr(out: &mut ReplySpec, s: &[u8]) {
    let v = nul_terminated(s);
    out.cstr(&v);
}

fn hash_bytes(s: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in s {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// devfs: is `name` ("disk0s1", or "rdisk0s1" for the raw device) the node of a disk in
/// the registry (an IOMedia with that BSD name)? Gives its device number.
pub fn disk_node(name: &CStr, raw: &mut bool, rdev: &mut u32) -> bool {
    let mut s = name.to_bytes();
    *raw = s.first() == Some(&b'r');
    if *raw {
        s = &s[1..];
    }
    if !s.starts_with(b"disk") {
        return false;
    }
    load();
    for n in g_nodes().iter() {
        // The media object: the node with the device number (drivers above it repeat the name).
        let (Some(bsd), Some(major), Some(minor)) =
            (n.props.get(b"BSD Name"), n.props.get(b"BSD Major"), n.props.get(b"BSD Minor"))
        else {
            continue;
        };
        if bsd.s != s {
            continue;
        }
        *rdev = ((major.num << 24) | minor.num) as u32;
        return true;
    }
    false
}

/// iokit_user_client_trap(connect, index, p1..p6): a[0] is the connection's name.
pub fn user_client_trap(a: &[u64]) -> u64 {
    load();
    let mut data: u64 = 0;
    if a.len() < 2
        || ipc::kobject_of(a[0] as u32, Some(&mut data)) != Kobj::kIoConnect
        || data as usize >= conns().len()
    {
        return kIOReturnBadArgument as u32 as u64;
    }
    let cls = &g_nodes()[conns()[data as usize].node as usize].cls;
    if cls == b"IOSurfaceRoot" {
        return iosurface::trap(a[1] as u32, &a[2..]);
    }
    let cls_c = nul_terminated(cls);
    ilog!(kMissing, "IOConnectTrap %s index %llu", cls_c.as_ptr() as *const c_char, a[1] as c_ulonglong);
    kIOReturnUnsupported as u32 as u64
}

static g_hid_sys_mem: AtomicU64 = AtomicU64::new(0);
static g_swap_id: AtomicU32 = AtomicU32::new(0);

/// Answers an IOKit MIG request (ids 2800..2899) sent to the main port or to an IOKit
/// object. Returns false if the routine is not one handled here.
pub fn serve(kind: Kobj, rq: &Request, out: &mut ReplySpec) -> bool {
    load();
    let mut rd = Reader::new(rq);
    let mut node: c_int = if kind == Kobj::kIoObject { rq.kobj_data as c_int } else { -1 };
    if node >= g_nodes().len() as c_int {
        node = -1;
    }
    let need_node = |out: &mut ReplySpec| -> bool {
        if node < 0 {
            out.ret = kIOReturnBadArgument;
            return false;
        }
        true
    };
    match rq.id {
        2877 => {
            // io_server_version
            out.u64(0x0000000013480000);
            true
        }
        2800 => {
            // io_object_get_class
            if kind == Kobj::kIoIterator {
                out.cstr(b"IOUserIterator\0");
                return true;
            }
            if kind == Kobj::kIoConnect {
                out.cstr(b"IOUserClient\0");
                return true;
            }
            if !need_node(out) {
                return true;
            }
            reply_cstr(out, &g_nodes()[node as usize].cls);
            true
        }
        2801 => {
            // io_object_conforms_to
            let cls = rd.cstr();
            out.u32(u32::from(node >= 0 && conforms(&g_nodes()[node as usize], &cls)));
            true
        }
        2860 => {
            // io_object_get_superclass(main, obj_name)
            let cls = rd.cstr();
            let mut sup: Vec<u8> = Vec::new();
            for nd in g_nodes().iter() {
                for k in 0..nd.chain.len().saturating_sub(1) {
                    if nd.chain[k] == cls {
                        sup = nd.chain[k + 1].clone();
                        break;
                    }
                }
            }
            if sup.is_empty() {
                out.ret = kIOReturnNotFound;
                return true;
            }
            reply_cstr(out, &sup);
            true
        }
        2802 => {
            // io_iterator_next
            let mut item: c_int = -1;
            if kind == Kobj::kIoIterator && (rq.kobj_data as usize) < iters().len() {
                let it = &mut iters()[rq.kobj_data as usize];
                if it.pos < it.items.len() {
                    item = it.items[it.pos];
                    it.pos += 1;
                }
            }
            out.ports.push(object_port(item));
            true
        }
        2803 => {
            // io_iterator_reset
            if kind == Kobj::kIoIterator && (rq.kobj_data as usize) < iters().len() {
                iters()[rq.kobj_data as usize].pos = 0;
            }
            true
        }
        2834 => {
            // io_iterator_is_valid
            out.u32(1);
            true
        }
        2844 | 2882 => {
            // io_service_match_property_table(_bin): does this entry match?
            if !need_node(out) {
                return true;
            }
            let ms = if rq.id == 2844 { rd.cstr() } else { rd.inband() };
            let mut m = Value::default();
            if !parse_matching(&ms, &mut m) {
                out.ret = kIOReturnBadArgument;
                return true;
            }
            out.u32(u32::from(matches(node, &m)));
            true
        }
        2873 | 2804 | 2880 | 2881 => {
            // get_matching_service(s): XML c_string (2873/2804) or binary inband (2880/2881)
            let ms = if rq.id == 2873 || rq.id == 2804 { rd.cstr() } else { rd.inband() };
            let mut m = Value::default();
            if !parse_matching(&ms, &mut m) {
                out.ret = kIOReturnBadArgument;
                return true;
            }
            let found = match_all(&m);
            if log_on(Log::kMissing) {
                let desc = nul_terminated(&describe(&m));
                logf!("IOKit match %s -> %zu", desc.as_ptr() as *const c_char, found.len());
            }
            if rq.id == 2873 || rq.id == 2880 {
                out.ports.push(object_port(found.first().copied().unwrap_or(-1)));
            } else {
                out.ports.push(iterator_port(found));
            }
            true
        }
        2883 | 2884 | 2849 | 2868 => {
            // io_service_add_notification(_bin, _64): current matches
            let type_ = rd.cstr();
            let ms = if rq.id == 2849 || rq.id == 2868 { rd.cstr() } else { rd.inband() };
            let mut m = Value::default();
            let mut found = Vec::new();
            if parse_matching(&ms, &mut m)
                && matches!(
                    type_.as_slice(),
                    b"IOServiceFirstPublish" | b"IOServicePublish" | b"IOServiceFirstMatch" | b"IOServiceMatched"
                )
            {
                found = match_all(&m);
            }
            if log_on(Log::kMissing) {
                let tc = nul_terminated(&type_);
                let desc = nul_terminated(&describe(&m));
                logf!(
                    "IOKit notification %s %s -> %zu",
                    tc.as_ptr() as *const c_char,
                    desc.as_ptr() as *const c_char,
                    found.len()
                );
            }
            out.ports.push(iterator_port(found));
            true
        }
        2850 | 2869 => {
            // io_service_add_interest_notification(_64)(type, wake_port, reference)
            // The notification object. Of the services here only the battery changes: its
            // clients hear of every new reading. A null object reads as a failure
            // (IORegisterForSystemPower's callers give up).
            let mut type_ = Vec::new();
            let mut refs = [0u64; 8];
            if rq.nports != 1 || !rd.interest(&mut type_, &mut refs, rq.id == 2869) {
                out.ret = kIOReturnBadArgument;
                return true;
            }
            if node >= 0 && node == reg().g_battery && type_ == b"IOGeneralInterest" {
                let mut rep = battery::Report::default();
                let mut fc: i64 = 0;
                if battery::current(&mut rep, &mut fc) {
                    let notifier = battery::add_interest(rq.ports[0], &refs, node as u64);
                    if notifier == 0 {
                        out.ret = kIOReturnBadArgument;
                        return true;
                    }
                    out.ports.push(0); // IPC transfers the kernel-owned right into this descriptor.
                    out.reply_notifier = notifier;
                    return true;
                }
            }
            out.ports.push(iterator_port(Vec::new()));
            true
        }
        2809 => {
            // io_registry_entry_from_path
            let p = rd.cstr();
            let i = from_path(&p);
            if log_on(Log::kMissing) {
                let pc = nul_terminated(&p);
                logf!("IOKit path %s -> %d", pc.as_ptr() as *const c_char, i);
            }
            out.ports.push(object_port(i));
            true
        }
        2827 => {
            // io_registry_get_root_entry
            out.ports.push(object_port(0));
            true
        }
        2887 => {
            // io_device_tree_entry_exists_with_name
            let nm = rd.cstr();
            let any = g_nodes().iter().any(|nd| (nd.planes & 2) != 0 && nd.name == nm);
            out.u32(u32::from(any));
            true
        }
        2810 | 2843 => {
            // get_name(_in_plane)
            if !need_node(out) {
                return true;
            }
            reply_cstr(out, &g_nodes()[node as usize].name);
            true
        }
        2854 => {
            // io_registry_entry_get_location_in_plane(plane): position among siblings
            if !need_node(out) {
                return true;
            }
            let plane = rd.cstr();
            let parent = g_nodes()[node as usize].parent;
            if parent < 0 {
                out.ret = kIOReturnNotFound;
                return true;
            }
            let sib = children_in(parent, plane_bit(&plane));
            let k = sib.iter().position(|&x| x == node).unwrap_or(sib.len());
            let loc = format!("{}\0", k + 1);
            out.cstr(loc.as_bytes());
            true
        }
        2826 => {
            // io_registry_entry_get_path(plane)
            if !need_node(out) {
                return true;
            }
            let plane = rd.cstr();
            let p = path_of(node, &plane);
            reply_cstr(out, &p);
            true
        }
        2829 => {
            // io_registry_entry_in_plane
            let plane = rd.cstr();
            out.u32(u32::from(node >= 0 && (g_nodes()[node as usize].planes & plane_bit(&plane)) != 0));
            true
        }
        2871 => {
            // io_registry_entry_get_registry_entry_id
            out.u64(if node >= 0 { g_nodes()[node as usize].id } else { 0 });
            true
        }
        2813 | 2814 | 2833 | 2806 => {
            // child / parent iterator (plane), create_iterator(plane, options), registry_create_iterator
            let plane = rd.cstr();
            let bit = plane_bit(&plane);
            let mut items = Vec::new();
            if rq.id == 2813 && node >= 0 {
                items = children_in(node, bit);
            }
            if rq.id == 2814 && node >= 0 && g_nodes()[node as usize].parent >= 0 {
                items.push(g_nodes()[node as usize].parent);
            }
            if rq.id == 2833 || rq.id == 2806 {
                let options = rd.u32();
                let start = if rq.id == 2806 {
                    if bit == 2 {
                        reg().g_dt_root
                    } else {
                        0
                    }
                } else {
                    node
                };
                if start >= 0 {
                    let mut stack: VecDeque<c_int> = children_in(start, bit).into();
                    while let Some(c) = stack.pop_front() {
                        items.push(c);
                        if (options & 1) != 0 {
                            for k in children_in(c, bit) {
                                stack.push_back(k);
                            }
                        }
                    }
                }
            }
            out.ports.push(iterator_port(items));
            true
        }
        2812 => {
            // io_registry_entry_get_property_bytes(name, dataCnt)
            if !need_node(out) {
                return true;
            }
            let nm = rd.cstr();
            let cap = rd.u32();
            let mut snapshot = Value::default();
            let Some(v) = node_properties(node, &mut snapshot).get(&nm) else {
                out.ret = kIOReturnNoResources;
                return true;
            };
            let mut bytes = Vec::new();
            if !prop_bytes(v, &mut bytes) {
                out.ret = kIOReturnBadArgument;
                return true;
            }
            // Too small a buffer gets nothing, as XNU copies nothing into it and says so.
            if bytes.len() > cap as usize {
                out.ret = kIOReturnIPCError;
                return true;
            }
            out.inband(&bytes);
            true
        }
        2805 | 2879 | 2889 | 2855 => {
            // get_property (XML, by name), get_property_bin(plane, name, options),
            // get_property_bin_buf(plane, name, options, buf, bufsize), get_property_recursively
            if !need_node(out) {
                return true;
            }
            let nm;
            let mut options: u32 = 0;
            if rq.id == 2805 {
                nm = rd.cstr();
            } else {
                let _plane = rd.cstr();
                nm = rd.cstr();
                options = rd.u32();
            }
            let mut v: Option<Value> = None;
            let mut c = node;
            while c >= 0 && v.is_none() {
                let mut snapshot = Value::default();
                if let Some(found) = node_properties(c, &mut snapshot).get(&nm) {
                    v = Some(found.clone());
                }
                c = if (options & 2) != 0 { g_nodes()[c as usize].parent } else { -1 };
            }
            // Once a process for each: the compositor asks its display for two of them (underrun,
            // IdleState) every few frames.
            if log_on(Log::kMissing)
                && (log_on(Log::kTrap) || !said_before(hash_bytes(&nm).wrapping_mul(31).wrapping_add(node as u64)))
            {
                let nm_c = nul_terminated(&nm);
                let node_c = nul_terminated(&g_nodes()[node as usize].name);
                let state = if v.is_some() { c"found" } else { c"not found" };
                logf!(
                    "IOKit property %s of %s: %s",
                    nm_c.as_ptr() as *const c_char,
                    node_c.as_ptr() as *const c_char,
                    state.as_ptr()
                );
            }
            let Some(val) = v else {
                out.ret = kIOReturnNotFound;
                return true;
            };
            let bytes = if rq.id == 2805 || rq.id == 2855 {
                let mut x = Vec::new();
                xml(&mut x, &val);
                x.push(0);
                x
            } else {
                serialize(&val)
            };
            if rq.id == 2889 {
                let buf = rd.u64();
                let bufsize = rd.u64();
                if buf != 0 && bufsize >= bytes.len() as u64 {
                    // SAFETY: caller-supplied guest output buffer of bufsize bytes.
                    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, bytes.len()) };
                    ool_reply(out, &[]);
                    out.u64(bytes.len() as u64);
                    out.u32(0);
                    return true;
                }
                ool_reply(out, &bytes);
                out.u64(0);
                out.u32(bytes.len() as u32);
                return true;
            }
            ool_reply(out, &bytes);
            out.u32(bytes.len() as u32);
            true
        }
        2811 | 2878 | 2888 => {
            // get_properties (XML), _bin, _bin_buf(buf, bufsize)
            if !need_node(out) {
                return true;
            }
            let mut all = g_nodes()[node as usize].props.clone();
            if node == reg().g_battery {
                read_battery(&mut all);
            }
            if all.t != T::kDict {
                all.t = T::kDict;
            }
            let bytes = if rq.id == 2811 {
                let mut x = Vec::new();
                xml(&mut x, &all);
                x.push(0);
                x
            } else {
                serialize(&all)
            };
            if rq.id == 2888 {
                let buf = rd.u64();
                let bufsize = rd.u64();
                if buf != 0 && bufsize >= bytes.len() as u64 {
                    // SAFETY: caller-supplied guest output buffer of bufsize bytes.
                    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, bytes.len()) };
                    ool_reply(out, &[]);
                    out.u64(bytes.len() as u64);
                    out.u32(0);
                    return true;
                }
                ool_reply(out, &bytes);
                out.u64(0);
                out.u32(bytes.len() as u32);
                return true;
            }
            ool_reply(out, &bytes);
            out.u32(bytes.len() as u32);
            true
        }
        2863 => {
            // io_connect_map_memory_into_task(memory_type, task, address, size, flags)
            if kind != Kobj::kIoConnect || (rq.kobj_data as usize) >= conns().len() {
                out.ret = kIOReturnUnsupported;
                return true;
            }
            let cidx = rq.kobj_data as usize;
            let c_node = conns()[cidx].node;
            let c_type = conns()[cidx].type_;
            let mtype = rd.u32();
            if c_type == kHidFastPathClientType {
                if mtype != 0 {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
                if conns()[cidx].fast_path.is_null() {
                    let mut addr: u64 = 0;
                    if vm::map_anon(
                        &mut addr,
                        kFastPathBytes,
                        0,
                        1, /* ANYWHERE */
                        libc::PROT_READ | libc::PROT_WRITE,
                    ) != 0
                    {
                        out.ret = kIOReturnNoMemory;
                        return true;
                    }
                    conns()[cidx].fast_path = addr as *mut u32;
                }
                out.u64(conns()[cidx].fast_path as u64);
                out.u64(kFastPathBytes);
                return true;
            }
            if conforms(&g_nodes()[c_node as usize], b"IOHIDSystem") {
                // Shared EvGlobals memory page for WindowServer's IOHIDCreateSharedMemory.
                const kHidSysBytes: u64 = 64 * 1024;
                let mut mem = g_hid_sys_mem.load(Ordering::Relaxed);
                if mem == 0 {
                    if vm::map_anon(
                        &mut mem,
                        kHidSysBytes,
                        0,
                        1, /* ANYWHERE */
                        libc::PROT_READ | libc::PROT_WRITE,
                    ) != 0
                    {
                        out.ret = kIOReturnNoMemory;
                        return true;
                    }
                    g_hid_sys_mem.store(mem, Ordering::Relaxed);
                }
                out.u64(mem);
                out.u64(kHidSysBytes);
                return true;
            }
            if mtype != 0 {
                out.ret = kIOReturnUnsupported;
                return true;
            }
            if conns()[cidx].home_button {
                // An input-only user device never receives get/set-report requests.
                if conns()[cidx].report_queue == 0 {
                    let mut addr: u64 = 0;
                    if vm::map_anon(&mut addr, kHidQueueBytes as u64, 0, 1, libc::PROT_READ | libc::PROT_WRITE) != 0 {
                        out.ret = kIOReturnNoMemory;
                        return true;
                    }
                    // SAFETY: fresh writable mapping of kHidQueueBytes bytes.
                    unsafe { *(addr as *mut u32) = kHidQueueSize };
                    conns()[cidx].report_queue = addr;
                }
                out.u64(conns()[cidx].report_queue);
                out.u64(kHidQueueBytes as u64);
                return true;
            }
            if !conforms(&g_nodes()[c_node as usize], b"IOHIDEventService") {
                out.ret = kIOReturnUnsupported;
                return true;
            }
            // The event queue.
            let mut st = hid_lock();
            let h_idx = hid_service_idx(&mut st, c_node);
            if st.hid[h_idx].queue.is_null() {
                let mut addr: u64 = 0;
                if vm::map_anon(
                    &mut addr,
                    kHidQueueBytes as u64,
                    0,
                    1, /* ANYWHERE */
                    libc::PROT_READ | libc::PROT_WRITE,
                ) != 0
                {
                    out.ret = kIOReturnNoMemory;
                    return true;
                }
                let q = addr as *mut u32;
                // SAFETY: fresh writable mapping of kHidQueueBytes bytes.
                unsafe { *q = kHidQueueSize };
                st.hid[h_idx].queue = q;
            }
            out.u64(st.hid[h_idx].queue as u64);
            out.u64(kHidQueueBytes as u64);
            true
        }
        2864 => {
            // io_connect_unmap_memory_from_task: the queue stays (one client, one mapping)
            if kind == Kobj::kIoConnect && (rq.kobj_data as usize) < conns().len() {
                release_fast_path(&mut conns()[rq.kobj_data as usize]);
            }
            true
        }
        2818 | 2867 => {
            // io_connect_set_notification_port(_64)(type, port, reference)
            if kind == Kobj::kIoConnect && (rq.kobj_data as usize) < conns().len() {
                let c_node = conns()[rq.kobj_data as usize].node;
                if conforms(&g_nodes()[c_node as usize], b"IOHIDEventService") {
                    let mut st = hid_lock();
                    let h_idx = hid_service_idx(&mut st, c_node);
                    st.hid[h_idx].notify_port = if rq.nports != 0 { rq.ports[0] } else { 0 };
                }
            }
            true
        }
        2828 | 2821 | 2816 | 2832 | 2890 | 2851 => {
            // set_properties, connect_set_properties,
            // service_close, wait_quiet(_with_options), acknowledge_notification
            if rq.id == 2816 && kind == Kobj::kIoConnect && (rq.kobj_data as usize) < conns().len() {
                let cidx = rq.kobj_data as usize;
                let c_node = conns()[cidx].node;
                if g_nodes()[c_node as usize].cls == b"IOHIDResource" {
                    let cn = &mut conns()[cidx];
                    if cn.report_queue != 0 {
                        vm::deallocate(cn.report_queue, kHidQueueBytes as u64);
                    }
                    cn.report_queue = 0;
                    cn.home_button = false;
                }
                if conforms(&g_nodes()[c_node as usize], gpu::kServiceClass.to_bytes()) {
                    gpu::close(conns()[cidx].type_);
                }
                release_fast_path(&mut conns()[cidx]);
            }
            if rq.id == 2828 || rq.id == 2821 {
                let n = if rq.id == 2828 {
                    node
                } else if kind == Kobj::kIoConnect && (rq.kobj_data as usize) < conns().len() {
                    conns()[rq.kobj_data as usize].node
                } else {
                    -1
                };
                if n >= 0 && conforms(&g_nodes()[n as usize], b"IOHIDEventService") {
                    motion_properties(n, rq);
                }
                out.u32(0); // result
            }
            true
        }
        2831 => {
            // io_service_get_busy_state
            out.u32(0);
            true
        }
        2856 => {
            // io_service_get_state: state, busy_state, accumulated_busy_time
            out.u64(0);
            out.u32(0);
            out.u64(0);
            true
        }
        2862 => {
            // io_service_open_extended(owningTask, connect_type, ndr, properties)
            if !need_node(out) {
                return true;
            }
            let type_ = rd.u32();
            if log_on(Log::kMissing) {
                let cls_c = nul_terminated(&g_nodes()[node as usize].cls);
                logf!("IOServiceOpen %s type %u", cls_c.as_ptr() as *const c_char, type_ as c_uint);
            }
            let is_gpu = conforms(&g_nodes()[node as usize], gpu::kServiceClass.to_bytes());
            if is_gpu && type_ == gpu::kEventClient {
                // A shared event's port: no connection of this process's, an object every process
                // that is handed it reads the same.
                let name = gpu::event_port_open();
                if name == 0 {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
                out.ports.push(ipc::kobject_port(Kobj::kIoConnect, gpu::kEventPortTag | name));
                out.u32(0); // result
                return true;
            }
            if is_gpu {
                let r = gpu::open(type_);
                if r != 0 {
                    out.ret = r;
                    return true;
                }
            }
            conns().push(Connection::new(node, type_));
            if conforms(&g_nodes()[node as usize], b"IOHIDEventService") && type_ == kHidFastPathClientType {
                let m = motion_sensor_of_node(node);
                if !matches!(m, Some(m) if m.sensor == hostlink::kDeviceMotion) {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
            } else if conforms(&g_nodes()[node as usize], b"IOHIDEventService") {
                if type_ != kHidEventServiceClientType {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
                let mut st = hid_lock();
                let h_idx = hid_service_idx(&mut st, node);
                let pid = getpid();
                if st.hid[h_idx].usage_page == kUsagePageConsumer && st.button_reader != pid {
                    let mut reader: libc::pthread_t = 0;
                    if signals::create_host_thread(
                        &mut reader,
                        core::ptr::null(),
                        deliver_buttons,
                        core::ptr::null_mut(),
                    ) == 0
                    {
                        // SAFETY: a thread just made.
                        unsafe { libc::pthread_detach(reader) };
                        st.button_reader = pid;
                    }
                }
                hostlink::set_input_sink(input_from_host);
                hostlink::start();
            }
            out.ports.push(ipc::kobject_port(Kobj::kIoConnect, (conns().len() - 1) as u64));
            out.u32(0); // result
            true
        }
        2820 => {
            // io_connect_add_client(connect_to)
            // The GPU bundle asks its own connection whether a port it was handed is a shared
            // event's port of the accelerator's, before it calls on it.
            let mut data: u64 = 0;
            let ours = kind == Kobj::kIoConnect
                && (rq.kobj_data as usize) < conns().len()
                && conns()[rq.kobj_data as usize].type_ == gpu::kBundleClient
                && conforms(&g_nodes()[conns()[rq.kobj_data as usize].node as usize], gpu::kServiceClass.to_bytes());
            if !ours
                || rq.nports == 0
                || ipc::kobject_of(rq.ports[0], Some(&mut data)) != Kobj::kIoConnect
                || (data & gpu::kEventPortTag) == 0
            {
                out.ret = kIOReturnBadArgument;
            }
            true
        }
        2817 => {
            // io_connect_get_service
            if kind == Kobj::kIoConnect && (rq.kobj_data as usize) < conns().len() {
                out.ports.push(object_port(conns()[rq.kobj_data as usize].node));
            } else {
                out.ret = kIOReturnBadArgument;
            }
            true
        }
        2865 | 2866 => {
            // io_connect_method, io_connect_async_method
            // The GPU bundle's calls are every frame's: in the log only with the traps.
            let event_port = kind == Kobj::kIoConnect && (rq.kobj_data & gpu::kEventPortTag) != 0;
            let gpu_call = (event_port
                || (kind == Kobj::kIoConnect
                    && (rq.kobj_data as usize) < conns().len()
                    && conns()[rq.kobj_data as usize].type_ == gpu::kBundleClient
                    && conforms(
                        &g_nodes()[conns()[rq.kobj_data as usize].node as usize],
                        gpu::kServiceClass.to_bytes(),
                    )))
                && !log_on(Log::kTrap);
            if kind != Kobj::kIoConnect || (!event_port && (rq.kobj_data as usize) >= conns().len()) {
                out.ret = kIOReturnBadArgument;
                return true;
            }
            let async_ = rq.id == 2866;
            if async_ {
                // (wake_port, reference[*:8], ...): the completion would go to wake_port with
                // the reference; nothing here completes later, so both are dropped.
                let nref = rd.u32();
                for _ in 0..nref.min(8) {
                    rd.u64();
                }
            }
            let selector = rd.u32();
            let scalars = rd.scalars();
            let mut inband = rd.inband();
            let ool_in = rd.u64();
            let ool_in_size = rd.u64();
            if ool_in != 0 && ool_in_size != 0 && ool_in_size <= (64u64 << 20) {
                // SAFETY: caller-provided OOL input buffer in guest address space.
                inband = unsafe { core::slice::from_raw_parts(ool_in as *const u8, ool_in_size as usize) }.to_vec();
            }
            let mut inband_out = rd.u32();
            let mut scalar_out = rd.u32();
            // A struct output of more than 4096 bytes is written at ool_output, in the caller.
            let ool_addr = rd.u64();
            let ool_out = rd.u64();
            let mut ool_written: u64 = 0;
            if event_port {
                if scalar_out > 16 {
                    scalar_out = 16;
                }
                let mut oscal = vec![0u64; scalar_out as usize];
                let r = gpu::event_method(rq.kobj_data & !gpu::kEventPortTag, selector, &scalars, &mut oscal);
                if r != 0 {
                    ilog!(
                        kMissing,
                        "GPU event port %llu method %u -> %#x",
                        (rq.kobj_data & !gpu::kEventPortTag) as c_ulonglong,
                        selector as c_uint,
                        r as c_int
                    );
                    out.ret = r;
                    return true;
                }
                out.inband(&[]);
                out.u32(scalar_out);
                for &v in oscal.iter().take(scalar_out as usize) {
                    out.u64(v);
                }
                out.u64(0); // ool_output_size
                return true;
            }
            let cidx = rq.kobj_data as usize;
            let cn = conns()[cidx].clone();
            let cls = g_nodes()[cn.node as usize].cls.clone();
            // So are the display's calls of a swap and a method of IOSurface's that is not here,
            // which the compositor calls four times a frame: seven calls a frame, a hundred and
            // fifty megabytes of log an hour at 120 frames a second.
            let frame_call = !log_on(Log::kTrap)
                && ((cls == b"IOMobileFramebufferShim" && (4..=6).contains(&selector))
                    || (cls == b"IOSurfaceRoot" && selector == 58));
            if log_on(Log::kMissing) && !gpu_call && !frame_call {
                let mut hex = [0u8; 400];
                let n = rq.size.saturating_sub(24).min(120) as usize;
                for k in 0..n {
                    // SAFETY: 3*k + 4 <= 364 < 400; rq.body has rq.size - 24 bytes.
                    unsafe {
                        libc::snprintf(
                            hex.as_mut_ptr().add(3 * k).cast(),
                            4,
                            c"%02x ".as_ptr(),
                            *rq.body.add(k) as c_uint,
                        );
                    }
                }
                logf!("  io_connect_method body(%u): %s", rq.size as c_uint, hex.as_ptr() as *const c_char);
                let cls_c = nul_terminated(&cls);
                logf!(
                    "IOConnectCall %s type %u selector %u (in %zu/%zu, out %u/%u/%llu)",
                    cls_c.as_ptr() as *const c_char,
                    cn.type_ as c_uint,
                    selector as c_uint,
                    scalars.len(),
                    inband.len(),
                    scalar_out as c_uint,
                    inband_out as c_uint,
                    ool_out as c_ulonglong
                );
            }
            if inband_out > 4096 {
                inband_out = 4096;
            }
            if scalar_out > 16 {
                scalar_out = 16;
            }
            let mut obytes = vec![0u8; inband_out as usize];
            let mut oscal = vec![0u64; scalar_out as usize];
            if cls == b"IOHIDResource" {
                out.ret = if async_ {
                    kIOReturnUnsupported
                } else {
                    button_method(&mut conns()[cidx], selector, &scalars, &inband)
                };
                if out.ret != 0 {
                    return true;
                }
            } else if cls == b"AppleAPFSContainer" && selector == 9 && inband.len() >= 4 && inband_out >= 2 {
                // volume role (APFS_VOL_ROLE_*, u16) by 0-based volume index, in the volumes' order
                let idx = u32::from_le_bytes(inband[0..4].try_into().unwrap());
                const kRoles: [u16; 7] = [0x1, 0x40, 0x10, 0x8, 0xC0, 0x100, 0x140];
                if idx >= 7 {
                    out.ret = kIOReturnNotFound;
                    return true;
                }
                obytes[0..2].copy_from_slice(&kRoles[idx as usize].to_le_bytes());
            } else if cn.type_ == kHidFastPathClientType {
                // 0 opens, 1 closes, 2 copies the latest event into the mapping (u32 size, the
                // event), none when the host's device motion is not on (a quarter of a second old).
                if selector > 2 {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
                if selector == 2 && !cn.fast_path.is_null() {
                    // SAFETY: g_latest_motion is allocated in shared memory; cn.fast_path is kFastPathBytes bytes.
                    unsafe {
                        let lm = *g_latest_motion.get();
                        let _hold = shm::Hold::new(&(*lm).lock);
                        let now = now_ns();
                        let size_slot = &*(cn.fast_path as *const AtomicU32);
                        if (*lm).time_ns != 0 && now.wrapping_sub((*lm).time_ns) < 250_000_000 {
                            let ev_size = core::mem::size_of::<HidDeviceMotionEvent>();
                            core::ptr::copy_nonoverlapping(
                                (&(*lm).event as *const HidDeviceMotionEvent).cast::<u8>(),
                                cn.fast_path.add(1).cast::<u8>(),
                                ev_size,
                            );
                            size_slot.store(ev_size as u32, Ordering::Release);
                        } else {
                            size_slot.store(0, Ordering::Release);
                        }
                    }
                }
            } else if conforms(&g_nodes()[cn.node as usize], gpu::kServiceClass.to_bytes()) {
                let mut so = Vec::new();
                let out_max = if ool_addr != 0 && ool_out != 0 { ool_out } else { inband_out as u64 };
                let r = gpu::method(cn.type_, selector, &scalars, &inband, out_max, &mut oscal, &mut so);
                if r != 0 {
                    ilog!(
                        kMissing,
                        "GPU client %#x method %u -> %#x",
                        cn.type_ as c_uint,
                        selector as c_uint,
                        r as c_int
                    );
                    out.ret = r;
                    return true;
                }
                if ool_addr != 0 && ool_out != 0 {
                    if (so.len() as u64) > ool_out || !vm::range_in_guest(ool_addr, so.len() as u64) {
                        out.ret = kIOReturnBadArgument;
                        return true;
                    }
                    // SAFETY: range_in_guest checked [ool_addr, ool_addr + so.len()).
                    unsafe { core::ptr::copy_nonoverlapping(so.as_ptr(), ool_addr as *mut u8, so.len()) };
                    ool_written = so.len() as u64;
                    inband_out = 0;
                } else {
                    inband_out = so.len() as u32;
                    obytes = so;
                }
            } else if cls == b"IOSurfaceRoot" && async_ {
                // Notification registrations (surface events for this client): accepted, never fired.
                ilog!(kMissing, "IOSurface async method %u: accepted", selector as c_uint);
            } else if cls == b"IOSurfaceRoot" {
                let mut props = iosurface::Props::default();
                let have = selector == 0 && surface_props(&inband, &mut props);
                if selector == 0 && !have {
                    out.ret = kIOReturnBadArgument;
                    return true;
                }
                let mut so = Vec::new();
                let r = iosurface::method(
                    selector,
                    &scalars,
                    &inband,
                    if have { Some(&props) } else { None },
                    &mut oscal,
                    &mut so,
                );
                if r != 0 {
                    if !frame_call {
                        ilog!(kMissing, "IOSurface method %u -> %#x", selector as c_uint, r as c_int);
                    }
                    out.ret = r;
                    return true;
                }
                if so.len() > inband_out as usize {
                    so.truncate(inband_out as usize);
                }
                if !so.is_empty() || matches!(selector, 0 | 4 | 13 | 34) {
                    inband_out = so.len() as u32;
                    obytes = so;
                }
            } else if cls == b"IOMobileFramebufferShim" {
                // The panel geometry (CLI --panel override or identity::get()). Everything else answers
                // success with zeros.
                if selector == 8 && scalar_out >= 2 {
                    // GetDisplaySize
                    oscal[0] = kPanelWidth() as u64;
                    oscal[1] = kPanelHeight() as u64;
                } else if selector == 28 && scalar_out >= 1 {
                    // GetDotPitch
                    oscal[0] = kPanelPpi() as u64;
                } else if selector == 29 && inband_out >= 8 {
                    // GetDisplayArea: mm, two floats
                    let mm0 = kPanelWidth() as f32 * 25.4f32 / kPanelPpi() as f32;
                    let mm1 = kPanelHeight() as f32 * 25.4f32 / kPanelPpi() as f32;
                    obytes[0..4].copy_from_slice(&mm0.to_le_bytes());
                    obytes[4..8].copy_from_slice(&mm1.to_le_bytes());
                } else if selector == 12 && !scalars.is_empty() {
                    // RequestPowerChange(on)
                    let on = scalars[0] != 0;
                    // SAFETY: g_panel_on is allocated in shared memory by init_panel_power().
                    unsafe { &**g_panel_on.get() }.store(on, Ordering::Release);
                    hostlink::power(on);
                    if !on {
                        swaps_blank();
                    }
                } else if selector == 18 && scalar_out >= 1 {
                    // IsMainDisplay: the virtual framebuffer drives the sole built-in panel.
                    oscal[0] = 1;
                } else if selector == 25 && scalar_out >= 1 {
                    // GetPowerState
                    // SAFETY: g_panel_on is allocated in shared memory by init_panel_power().
                    oscal[0] = u64::from(unsafe { &**g_panel_on.get() }.load(Ordering::Acquire));
                } else if selector == 4 && scalar_out >= 1 {
                    // SwapBegin -> swap id
                    oscal[0] = g_swap_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1) as u64;
                } else if selector == 5 && inband.len() >= 0xac {
                    // SwapEnd(swap state)
                    if log_on(Log::kMissing) {
                        // The whole state, as non-zero 32-bit words (to learn its layout).
                        let mut line = [0u8; 1024];
                        let mut n = 0usize;
                        let mut o = 0usize;
                        while o + 4 <= inband.len() && n < 980 {
                            let v = u32::from_le_bytes(inband[o..o + 4].try_into().unwrap());
                            if v != 0 {
                                let cap = line.len() - n;
                                // SAFETY: snprintf into the remaining capacity of line.
                                let w = unsafe {
                                    libc::snprintf(
                                        line.as_mut_ptr().add(n).cast(),
                                        cap,
                                        c"%zx:%x ".as_ptr(),
                                        o,
                                        v as c_uint,
                                    )
                                };
                                n += (w.max(0) as usize).min(cap - 1);
                            }
                            o += 4;
                        }
                        logf!("  SwapEnd state: %s", line.as_ptr() as *const c_char);
                    }
                    // The 24B156 SwapEnd record names a swap, four layers, and five event slots.
                    let (mut swap, layers) = Swap::read(&inband, swap_event_name);
                    for (layer, id) in layers.into_iter().enumerate() {
                        let Some(surface) = SwapSurface::hold(id) else { continue };
                        // Cursor-only swaps must not replace the primary scanout surface.
                        if layer != 0
                            && (surface.layout.width < u64::from(g_panel_width.load(Ordering::Relaxed) / 2)
                                || surface.layout.height < u64::from(g_panel_height.load(Ordering::Relaxed) / 2))
                        {
                            continue;
                        }
                        swap.surface = Some(surface);
                        break;
                    }
                    swap_end(swap);
                }
            } else if conforms(&g_nodes()[cn.node as usize], b"AppleSMC") {
                // AppleSMCClient: 0 open, 1 close, 2 a command in libSMC's parameter block (0xa8
                // bytes: the command at 0x2a, its index at 0x2c, the SMC's result at 0x28). An SMC
                // without keys: listing them by index ends at once (kSMCKeyIndexRangeError), and
                // every other command names a key it does not have (kSMCKeyNotFound).
                const kBlock: usize = 0xa8;
                const kResult: usize = 0x28;
                const kCommand: usize = 0x2a;
                const kGetKeyFromIndex: u8 = 8;
                const kKeyNotFound: u8 = 0x84;
                const kKeyIndexRangeError: u8 = 0xb8;
                if selector > 2 {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
                if selector == 2 {
                    if inband.len() < kBlock || (inband_out as usize) < kBlock {
                        out.ret = kIOReturnBadArgument;
                        return true;
                    }
                    inband_out = kBlock as u32; // the reply is the block, whatever room the caller gave
                    obytes[..kBlock].copy_from_slice(&inband[..kBlock]);
                    let command = inband[kCommand];
                    obytes[kResult] = if command == kGetKeyFromIndex { kKeyIndexRangeError } else { kKeyNotFound };
                }
            } else if cls == b"AppleKeyStore" && selector == 7 && scalar_out >= 1 {
                // aks_get_lock_state(handle) -> keybag state bits: locked 1, no passcode set 2,
                // has been unlocked since boot 4. A phone without a passcode: its keybag is open
                // from boot on (what waits for "first unlock" goes ahead).
                oscal[0] = 2 | 4;
            } else if cls == b"AppleKeyStore" && selector == 10 && !inband.is_empty() && inband.len() <= 64 {
                // aks_wrap_key(key, class, handle) -> wrapped key, class. On the phone the keybag's
                // class keys live in the SEP and wrap with AES; there is no SEP here, and nothing
                // that keeps a secret from whoever holds the files: a wrapped key is the key in an
                // envelope (magic, class, then the key: 8 bytes longer, as AES key wrap makes it)
                // that only unwraps as the class it was wrapped for.
                let cls_id = if scalars.len() > 1 { scalars[1] as u32 } else { 0 };
                if (inband_out as usize) < 8 + inband.len() {
                    out.ret = kIOReturnNoSpace;
                    return true;
                }
                inband_out = (8 + inband.len()) as u32;
                obytes.resize(inband_out as usize, 0);
                obytes[0..4].copy_from_slice(&kWrappedKeyMagic.to_le_bytes());
                obytes[4..8].copy_from_slice(&cls_id.to_le_bytes());
                obytes[8..8 + inband.len()].copy_from_slice(&inband);
                if scalar_out >= 1 {
                    oscal[0] = cls_id as u64;
                }
            } else if cls == b"AppleKeyStore" && selector == 11 {
                // aks_unwrap_key(wrapped, class, handle) -> key
                let mut env = [0u32; 2];
                if inband.len() >= 8 {
                    env[0] = u32::from_le_bytes(inband[0..4].try_into().unwrap());
                    env[1] = u32::from_le_bytes(inband[4..8].try_into().unwrap());
                }
                let cls_wanted = if scalars.len() > 1 { scalars[1] as u32 } else { 0 };
                if inband.len() <= 8
                    || env[0] != kWrappedKeyMagic
                    || env[1] != cls_wanted
                    || (inband_out as usize) < inband.len() - 8
                {
                    out.ret = kIOReturnBadArgument; // not a key wrapped here, or for another class
                    return true;
                }
                inband_out = (inband.len() - 8) as u32;
                obytes = inband[8..].to_vec();
            } else if cls == b"IOPMrootDomain" && selector == 17 && scalar_out >= 1 {
                // kPMRequestIdleSleepRevert -> bool (1 = awake / revert succeeded).
                // powerd calls this in IOPMAssertionDeclareSystemActivityWithProperties;
                // returning 0 makes powerd report systemState=1 (sleeping), causing
                // SWSystemActivityAssertion (BKBootUIPresenter, BacklightServices) to
                // hang waiting for the next wake instead of activating immediately.
                oscal[0] = 1;
            } else if conforms(&g_nodes()[cn.node as usize], b"IOHIDEventService") {
                // IOHIDEventServiceUserClient: 0 open(options), 1 close, 2 copyEvent(type, options;
                // the matching event) -> the event. Only the telephony device answers copyEvent,
                // with the ring/silent switch's position; nothing takes element values.
                if selector == 2 {
                    let props = &g_nodes()[cn.node as usize].props;
                    let page = props.get(b"PrimaryUsagePage");
                    let usage = props.get(b"PrimaryUsage");
                    let mut match_ev = HidKeyboardEventData::default();
                    if inband.len() >= core::mem::size_of::<HidKeyboardEvent>() {
                        // SAFETY: inband holds at least sizeof(HidEventHeader) + sizeof(HidKeyboardEventData) bytes.
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                inband.as_ptr().add(core::mem::size_of::<HidEventHeader>()),
                                (&mut match_ev as *mut HidKeyboardEventData).cast::<u8>(),
                                core::mem::size_of::<HidKeyboardEventData>(),
                            );
                        }
                    }
                    if !matches!(page, Some(p) if p.num == kUsagePageTelephony as u64)
                        || !matches!(usage, Some(u) if u.num == kUsageTelephonyPhone as u64)
                        || scalars.is_empty()
                        || scalars[0] != 3
                        || match_ev.usage_page as u32 != kUsagePageTelephony
                        || match_ev.usage as u32 != kUsageRinger
                    {
                        out.ret = kIOReturnUnsupported;
                        return true;
                    }
                    let down = hid_lock().ringer_on;
                    let q = HidKeyboardEvent {
                        h: HidEventHeader {
                            timestamp: commpage::absolute_time(),
                            sender: g_nodes()[cn.node as usize].id,
                            options: kHidOptAbsolute,
                            attribute_length: 0,
                            event_count: 1,
                        },
                        e: HidKeyboardEventData {
                            size: core::mem::size_of::<HidKeyboardEventData>() as u32,
                            type_: 3, // keyboard
                            options: kHidOptAbsolute,
                            usage_page: kUsagePageTelephony as u16,
                            usage: kUsageRinger as u16,
                            down: down as u32,
                            ..Default::default()
                        },
                    };
                    let qsize = core::mem::size_of::<HidKeyboardEvent>();
                    if ool_addr != 0 && ool_out != 0 {
                        if ool_out < qsize as u64 || !vm::range_in_guest(ool_addr, qsize as u64) {
                            out.ret = kIOReturnBadArgument;
                            return true;
                        }
                        // SAFETY: range_in_guest checked [ool_addr, ool_addr + qsize).
                        unsafe { core::ptr::copy_nonoverlapping(as_bytes(&q).as_ptr(), ool_addr as *mut u8, qsize) };
                        ool_written = qsize as u64;
                        inband_out = 0;
                    } else {
                        if (inband_out as usize) < qsize {
                            out.ret = kIOReturnBadArgument;
                            return true;
                        }
                        inband_out = qsize as u32;
                        obytes[..qsize].copy_from_slice(as_bytes(&q));
                    }
                } else if selector > 1 {
                    out.ret = kIOReturnUnsupported;
                    return true;
                }
            } else if !accepting(&cls) {
                out.ret = kIOReturnUnsupported;
                return true;
            }
            out.inband(&obytes[..inband_out as usize]);
            out.u32(scalar_out);
            for &v in oscal.iter().take(scalar_out as usize) {
                out.u64(v);
            }
            out.u64(ool_written); // ool_output_size
            true
        }
        _ => {
            ilog!(kMissing, "IOKit routine %u on kobject %d", rq.id as c_uint, kind.0 as c_int);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framebuffer_reads_24b156_swap_state() {
        let mut record = [0u8; 0x6e0];
        record[0x98..0x9c].copy_from_slice(&9u32.to_le_bytes());
        record[0x9c..0xa0].copy_from_slice(&77u32.to_le_bytes());
        record[0xa8..0xac].copy_from_slice(&88u32.to_le_bytes());
        record[0x70..0x78].copy_from_slice(&123u64.to_le_bytes());
        record[0x78..0x80].copy_from_slice(&456u64.to_le_bytes());
        record[0x2b8..0x2bc].copy_from_slice(&41u32.to_le_bytes());
        record[0x2bc..0x2c0].copy_from_slice(&42u32.to_le_bytes());
        let (swap, layers) = Swap::read(&record, |port| u64::from(port) + 1000);
        assert_eq!(swap.id, 9);
        assert_eq!(layers, [77, 0, 0, 88]);
        assert_eq!((swap.waits[0].name, swap.waits[0].value), (1041, 123));
        assert_eq!((swap.signals[0].name, swap.signals[0].value), (1042, 456));
    }

    #[test]
    fn framebuffer_eventless_and_unresolved_acquire_are_distinct() {
        let mut record = [0u8; 0x6e0];
        let (mut swap, _) = Swap::read(&record, |_| 0);
        // id 0 keeps this synthetic fixture's Drop from touching real IOSurface state.
        swap.surface = Some(SwapSurface { id: 0, layout: iosurface::Props::default(), base: 0 });
        assert!(swap.ready_to_wait());
        assert!(swap.needs_worker(true));
        assert!(!swap.needs_worker(false));
        record[0x2a8..0x2ac].copy_from_slice(&41u32.to_le_bytes());
        let (blocked, _) = Swap::read(&record, |_| 0);
        assert!(blocked.waits.is_empty());
        assert_eq!(blocked.unresolved_waits, 1);
        assert!(!blocked.ready_to_wait());
        record[0x2bc..0x2c0].copy_from_slice(&42u32.to_le_bytes());
        let (signal_only, _) = Swap::read(&record, |port| if port == 41 { 141 } else { 0 });
        assert!(signal_only.ready_to_wait());
        assert_eq!(signal_only.unresolved_signals, 1);
    }

    #[test]
    fn framebuffer_planar_surface_can_use_gpu_only() {
        let layout = iosurface::Props {
            width: 1440,
            height: 3120,
            pixel_format: u32::from_be_bytes(*b"b3a8"),
            plane_count: 2,
            bytes_per_element: 4,
            element_width: 1,
            element_height: 1,
            bytes_per_row: 5888,
            alloc_size: 5888 * 3120,
            ..Default::default()
        };
        let mut surface = SwapSurface { id: 0, layout, base: 0 };
        assert!(cpu_picture(&surface).is_none());
        surface.layout.pixel_format = u32::from_be_bytes(*b"BGRA");
        assert!(cpu_picture(&surface).is_none());
        surface.layout.plane_count = 0;
        assert!(cpu_picture(&surface).is_some());
        surface.layout = layout;
        let swap = Swap { surface: Some(surface), ..Default::default() };
        assert!(swap.ready_to_wait() && swap.needs_worker(true));
    }

    #[test]
    fn binary_and_xml_roundtrip() {
        let mut d = Value { t: T::kDict, ..Default::default() };
        set_prop(&mut d, b"IOProviderClass", vstr(b"IOMobileFramebufferShim"));
        set_prop(&mut d, b"Width", make_num(1170, 32));
        set_prop(&mut d, b"Enabled", vflag(true));
        set_prop(&mut d, b"Blob", vbytes(&[1, 2, 3, 4]));

        let bin = serialize(&d);
        let mut parsed = Value::default();
        assert!(BinParser::new(&bin).parse(&mut parsed));
        assert!(equal(&d, &parsed));

        let mut x = Vec::new();
        xml(&mut x, &d);
        let mut parsed_xml = Value::default();
        assert!(XmlParser::new(&x).parse(&mut parsed_xml));
        assert!(equal(&d, &parsed_xml));
    }

    #[test]
    fn float_number_and_surface_props() {
        let mut d = Value { t: T::kDict, ..Default::default() };
        set_prop(
            &mut d,
            b"IOSurfaceWidth",
            Value { t: T::kNumber, num: 1170.0_f64.to_bits(), bits: 63, ..Default::default() },
        );
        set_prop(
            &mut d,
            b"IOSurfaceHeight",
            Value { t: T::kNumber, num: 2532.0_f32.to_bits() as u64, bits: 31, ..Default::default() },
        );
        set_prop(&mut d, b"IOSurfaceBytesPerElement", make_num(4, 32));
        let bin = serialize(&d);
        let mut props = iosurface::Props::default();
        assert!(surface_props(&bin, &mut props));
        assert_eq!(props.width, 1170);
        assert_eq!(props.height, 2532);
        assert_eq!(props.bytes_per_element, 4);
    }

    #[test]
    fn prop_bytes_formats() {
        let mut out = Vec::new();
        assert!(prop_bytes(&vstr(b"abc"), &mut out));
        assert_eq!(out, b"abc\0");
        assert!(prop_bytes(&vflag(true), &mut out));
        assert_eq!(out, b"Yes\0");
        assert!(prop_bytes(&vflag(false), &mut out));
        assert_eq!(out, b"No\0");
        assert!(prop_bytes(&make_num(0x12345678, 32), &mut out));
        assert_eq!(out, 0x12345678u32.to_le_bytes());
    }

    #[test]
    fn equal_string_and_nul_padded_data() {
        assert!(equal(&vstr(b"D27AP"), &vbytes(b"D27AP\0\0")));
        assert!(!equal(&vstr(b"D27AP"), &vbytes(b"D28AP\0")));
    }

    #[test]
    fn reader_interest_narrow_and_wide() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0u32.to_le_bytes()); // offset
        buf.extend_from_slice(&18u32.to_le_bytes()); // size including NUL
        buf.extend_from_slice(b"IOGeneralInterest\0\0\0"); // 20 bytes padded
        buf.extend_from_slice(&2u32.to_le_bytes()); // count
        buf.extend_from_slice(&0x1122334455667788u64.to_le_bytes());
        buf.extend_from_slice(&0x99aabbccddeeff00u64.to_le_bytes());
        let rq = Request { data: buf.as_ptr(), data_size: buf.len() as u32, ..Default::default() };
        let mut rd = Reader::new(&rq);
        let mut ty = Vec::new();
        let mut refs = [0u64; 8];
        assert!(rd.interest(&mut ty, &mut refs, true));
        assert_eq!(ty, b"IOGeneralInterest");
        assert_eq!(refs[0], 0x1122334455667788);
        assert_eq!(refs[1], 0x99aabbccddeeff00);
    }

    #[test]
    fn button_method_lifecycle() {
        let mut cn = Connection::new(0, 0);
        assert_eq!(button_method(&mut cn, 4, &[], &[]), kIOReturnNoDevice);
        let mut props = Value { t: T::kDict, ..Default::default() };
        const DESC: [u8; 25] = [
            0x05, 0x0c, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x40, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
            0x75, 0x07, 0x95, 0x01, 0x81, 0x01, 0xc0,
        ];
        set_prop(&mut props, b"ReportDescriptor", vbytes(&DESC));
        let ser = serialize(&props);
        assert_eq!(button_method(&mut cn, 0, &[], &ser), 0);
        assert!(cn.home_button);
        assert_eq!(button_method(&mut cn, 4, &[], &[]), 0);
        assert_eq!(button_method(&mut cn, 2, &[], &[]), kIOReturnBadArgument);
        assert_eq!(button_method(&mut cn, 1, &[], &[]), 0);
        assert!(!cn.home_button);
    }

    #[test]
    fn serve_version_and_user_clients() {
        reg().g_loaded = true;
        // Build a synthetic registry + connections for deterministic host testing.
        let base = g_nodes().len() as c_int;
        let mut aks = Node::default();
        aks.name = b"AppleKeyStore".to_vec();
        aks.cls = b"AppleKeyStore".to_vec();
        aks.chain = chain(&[b"AppleKeyStore", b"IOService"]);
        g_nodes().push(aks);

        let mut smc = Node::default();
        smc.name = b"AppleSMCKeysEndpoint".to_vec();
        smc.cls = b"AppleSMCKeysEndpoint".to_vec();
        smc.chain = chain(&[b"AppleSMCKeysEndpoint", b"AppleSMC", b"IOService"]);
        g_nodes().push(smc);

        let mut media = Node::default();
        media.name = b"disk0s1".to_vec();
        media.cls = b"IOMedia".to_vec();
        media.props.t = T::kDict;
        set_prop(&mut media.props, b"BSD Name", vstr(b"disk0s1"));
        set_prop(&mut media.props, b"BSD Major", make_num(1, 32));
        set_prop(&mut media.props, b"BSD Minor", make_num(3, 32));
        g_nodes().push(media);

        // disk_node check
        let mut raw = false;
        let mut rdev = 0u32;
        assert!(disk_node(c"rdisk0s1", &mut raw, &mut rdev));
        assert!(raw);
        assert_eq!(rdev, (1u32 << 24) | 3);
        assert!(disk_node(c"disk0s1", &mut raw, &mut rdev));
        assert!(!raw);
        assert_eq!(rdev, (1u32 << 24) | 3);
        assert!(!disk_node(c"null", &mut raw, &mut rdev));

        // 2877 io_server_version
        let rq = Request { id: 2877, ..Default::default() };
        let mut out = ReplySpec::default();
        assert!(serve(Kobj::kIoMain, &rq, &mut out));
        assert_eq!(out.ret, 0);
        assert_eq!(out.payload, 0x0000000013480000u64.to_ne_bytes());

        // Helper to build an io_connect_method (2865) request body.
        let build_method_req = |selector: u32, scalars: &[u64], inband: &[u8], inband_out: u32, scalar_out: u32| {
            let mut b = Vec::new();
            b.extend_from_slice(&selector.to_le_bytes());
            b.extend_from_slice(&(scalars.len() as u32).to_le_bytes());
            for &s in scalars {
                b.extend_from_slice(&s.to_le_bytes());
            }
            b.extend_from_slice(&(inband.len() as u32).to_le_bytes());
            b.extend_from_slice(inband);
            while b.len() & 3 != 0 {
                b.push(0);
            }
            b.extend_from_slice(&0u64.to_le_bytes()); // ool_in
            b.extend_from_slice(&0u64.to_le_bytes()); // ool_in_size
            b.extend_from_slice(&inband_out.to_le_bytes());
            b.extend_from_slice(&scalar_out.to_le_bytes());
            b.extend_from_slice(&0u64.to_le_bytes()); // ool_addr
            b.extend_from_slice(&0u64.to_le_bytes()); // ool_out
            b
        };

        // AppleKeyStore wrap (10) & unwrap (11)
        let aks_conn = conns().len() as u64;
        conns().push(Connection::new(base, 0));
        let key = b"0123456789abcdef";
        let body = build_method_req(10, &[0, 4], key, 64, 1);
        let rq = Request {
            id: 2865,
            kobj_data: aks_conn,
            data: body.as_ptr(),
            data_size: body.len() as u32,
            ..Default::default()
        };
        let mut out = ReplySpec::default();
        assert!(serve(Kobj::kIoConnect, &rq, &mut out));
        assert_eq!(out.ret, 0);
        let wrapped_len = u32::from_ne_bytes(out.payload[0..4].try_into().unwrap()) as usize;
        assert_eq!(wrapped_len, 8 + key.len());
        let wrapped = out.payload[4..4 + wrapped_len].to_vec();

        // Unwrap with matching class succeeds
        let body2 = build_method_req(11, &[0, 4], &wrapped, 64, 0);
        let rq2 = Request {
            id: 2865,
            kobj_data: aks_conn,
            data: body2.as_ptr(),
            data_size: body2.len() as u32,
            ..Default::default()
        };
        let mut out2 = ReplySpec::default();
        assert!(serve(Kobj::kIoConnect, &rq2, &mut out2));
        assert_eq!(out2.ret, 0);
        let unwrapped_len = u32::from_ne_bytes(out2.payload[0..4].try_into().unwrap()) as usize;
        assert_eq!(&out2.payload[4..4 + unwrapped_len], key);

        // Unwrap with wrong class fails
        let body3 = build_method_req(11, &[0, 5], &wrapped, 64, 0);
        let rq3 = Request {
            id: 2865,
            kobj_data: aks_conn,
            data: body3.as_ptr(),
            data_size: body3.len() as u32,
            ..Default::default()
        };
        let mut out3 = ReplySpec::default();
        assert!(serve(Kobj::kIoConnect, &rq3, &mut out3));
        assert_eq!(out3.ret, kIOReturnBadArgument);

        // AppleSMC selector 2 (kGetKeyFromIndex -> 0xb8, other -> 0x84)
        let smc_conn = conns().len() as u64;
        conns().push(Connection::new(base + 1, 0));
        let mut smc_in = vec![0u8; 0xa8];
        smc_in[0x2a] = 8; // kGetKeyFromIndex
        let smc_body = build_method_req(2, &[], &smc_in, 0xa8, 0);
        let rq4 = Request {
            id: 2865,
            kobj_data: smc_conn,
            data: smc_body.as_ptr(),
            data_size: smc_body.len() as u32,
            ..Default::default()
        };
        let mut out4 = ReplySpec::default();
        assert!(serve(Kobj::kIoConnect, &rq4, &mut out4));
        assert_eq!(out4.ret, 0);
        assert_eq!(out4.payload[4 + 0x28], 0xb8);
    }

    #[test]
    fn ios_display_refresh_dict_matches_120hz_fixed() {
        let d = make_ios_refresh_dict(120);
        assert_eq!(d.t, T::kDict);
        assert_eq!(d.get(b"displayMinRefreshInterval").map(|v| (v.num, v.bits)), Some(((1u64 << 32) / 120, 64)));
        assert_eq!(d.get(b"displayMinRefreshIntervalMachTime").map(|v| (v.num, v.bits)), Some((200_000, 64)));
        assert_eq!(d.get(b"displayMaxRefreshInterval").map(|v| (v.num, v.bits)), Some(((1u64 << 32) / 120, 64)));
        assert_eq!(d.get(b"displayMaxRefreshIntervalMachTime").map(|v| (v.num, v.bits)), Some((200_000, 64)));
        assert_eq!(d.get(b"displayRefreshStep").map(|v| (v.num, v.bits)), Some((0, 64)));
        assert_eq!(d.get(b"displayRefreshStepMachTime").map(|v| (v.num, v.bits)), Some((0, 64)));
    }
}
