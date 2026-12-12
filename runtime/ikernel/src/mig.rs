// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/mig.h, kernel/mig.cpp (G3). Kernel-object MIG services: messages sent to the task, host and thread ports are
//! requests to the kernel. P1 answers them synchronously inside mach_msg (the reply is
//! written into the caller's receive buffer).

use core::ffi::c_void;

use crate::trap::Ctx;

/// enum class Kobj : uint8_t. A newtype, not a Rust enum: the byte is read back from shared memory.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Kobj(pub u8);

impl Kobj {
    pub const kNone: Kobj = Kobj(0);
    pub const kTask: Kobj = Kobj(1);
    pub const kHost: Kobj = Kobj(2);
    pub const kHostPriv: Kobj = Kobj(3);
    pub const kThread: Kobj = Kobj(4);
    pub const kClock: Kobj = Kobj(5);
    pub const kSemaphore: Kobj = Kobj(6);
    pub const kIoMain: Kobj = Kobj(7);
    pub const kMemEntry: Kobj = Kobj(8);
    pub const kIoObject: Kobj = Kobj(9);
    pub const kIoIterator: Kobj = Kobj(10);
    pub const kIoConnect: Kobj = Kobj(11);
    pub const kFileport: Kobj = Kobj(12);
    pub const kIoSurface: Kobj = Kobj(13);
    pub const kVoucher: Kobj = Kobj(14);
    pub const kWorkInterval: Kobj = Kobj(15);
    pub const kIoInterest: Kobj = Kobj(16);
    pub const kEventlink: Kobj = Kobj(17);
    pub const kTaskIdentityToken: Kobj = Kobj(18);
    pub const kAuditSession: Kobj = Kobj(19);
}

/// Identifies a port name as a kernel object of this process (0: not one).
pub fn kobject(name: u32) -> Kobj {
    todo_port!("mig.cpp: kobject", name)
}

#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub bits: u32,
    pub size: u32,
    pub remote: u32,
    pub local: u32,
    pub voucher: u32,
    pub id: u32,
    pub body: *const u8, // after the 24-byte header
    // Filled by parse(): inline data after the descriptors and the NDR record, and the
    // port names carried by port descriptors (in order).
    pub kobj_data: u64, // the destination kernel object's data (task index, ...)
    pub data: *const u8,
    pub data_size: u32,
    pub nports: u32,
    pub ports: [u32; 8],
}

impl Default for Request {
    fn default() -> Self {
        Self {
            bits: 0,
            size: 0,
            remote: 0,
            local: 0,
            voucher: 0,
            id: 0,
            body: core::ptr::null(),
            kobj_data: 0,
            data: core::ptr::null(),
            data_size: 0,
            nports: 0,
            ports: [0; 8],
        }
    }
}

/// Locates the inline data and the port descriptors of a request.
pub fn parse(rq: &mut Request) -> bool {
    todo_port!("mig.cpp: parse", rq)
}

/// A reply other modules describe: simple (ret + payload) when ret != 0 or there are no
/// descriptors; otherwise complex (port descriptors, then an OOL descriptor, then NDR +
/// payload when the payload is not empty).
#[derive(Debug)]
pub struct ReplySpec {
    pub ret: i32,
    pub ports: Vec<u32>,       // names in the caller's space
    pub port_disposition: u32, // MOVE_SEND
    pub reply_notifier: u64,   // initial notifier right for the reply's first port descriptor
    pub ool: *const c_void,
    pub ool_len: u32,
    pub has_ool: bool,
    pub payload: Vec<u8>,
}

impl Default for ReplySpec {
    fn default() -> Self {
        Self {
            ret: 0,
            ports: Vec::new(),
            port_disposition: 17,
            reply_notifier: 0,
            ool: core::ptr::null(),
            ool_len: 0,
            has_ool: false,
            payload: Vec::new(),
        }
    }
}

impl ReplySpec {
    pub fn u32(&mut self, v: u32) {
        self.append(&v.to_ne_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.append(&v.to_ne_bytes());
    }
    pub fn append(&mut self, p: &[u8]) {
        self.payload.extend_from_slice(p);
    }
    pub fn pad(&mut self) {
        while self.payload.len() & 3 != 0 {
            self.payload.push(0);
        }
    }
    /// MIG c_string[*:N] / array[*:N] of char outputs: s is the n bytes sent.
    pub fn cstr(&mut self, s: &[u8]) {
        self.u32(0);
        self.u32(s.len() as u32);
        self.append(s);
        self.pad();
    }
    pub fn inband(&mut self, p: &[u8]) {
        self.u32(p.len() as u32);
        self.append(p);
        self.pad();
    }
}

/// Builds the reply for a kernel-object request into out (capacity cap). Returns
/// the MACH_MSG return code for the receive side (0 on success) and the reply size.
pub fn serve(
    c: &mut Ctx,
    kind: Kobj,
    rq: &Request,
    out: *mut u8,
    cap: u32,
    out_size: &mut u32,
    reply_notifier: &mut u64,
) -> u64 {
    todo_port!("mig.cpp: serve", c, kind, rq, out, cap, out_size, reply_notifier)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_spec_payload() {
        let mut r = ReplySpec::default();
        assert_eq!(r.port_disposition, 17);
        r.cstr(b"abcde");
        assert_eq!(r.payload, [0, 0, 0, 0, 5, 0, 0, 0, b'a', b'b', b'c', b'd', b'e', 0, 0, 0]);
        r.payload.clear();
        r.inband(&[1, 2]);
        r.u64(0x0102030405060708);
        assert_eq!(r.payload, [2, 0, 0, 0, 1, 2, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1]);
    }
}
