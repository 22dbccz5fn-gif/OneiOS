// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/trap.h, kernel/trap.cpp (G7). Trap dispatch: every guest `svc #0x80` arrives here (SIGSYS from seccomp, or
//! the fast svc entry).
//!
//! x16 selects the call, as XNU's handle_svc does:
//!   0x80000000      platform call (x3 = code: 2 set cthread, 3 get cthread)
//!   negative        Mach trap -x16; result (kern_return_t) in x0
//!   0               indirect BSD syscall, number in x0, arguments from x1
//!   positive        BSD syscall; on error PSTATE.C is set and x0 = errno
//!
//! namespace idroid::trap spans many .cpp files; each function lives in the module of the file that defines it and is
//! re-exported here, so `trap::copy_in` works as in C++.

use core::ffi::{c_int, CStr};

use crate::signals::ThreadHost;
use crate::sys::ucontext_t;

pub use crate::bsd::{bsd, reset_sync_after_fork};
pub use crate::bsd_fs::{volume_dev, volume_dev_fd};
pub use crate::bsd_lock::do_fcntl_lock;
pub use crate::bsd_misc::audit_auid_of;
pub use crate::bsd_sysctl::{copy_in, copy_out};
pub use crate::codesign::entitlement;
pub use crate::mach::mach;

pub struct Ctx {
    pub uc: *mut ucontext_t,
    pub th: *mut ThreadHost,
}

impl Ctx {
    /// The guest's x0..x30 (uc_mcontext.regs).
    pub fn x(&self) -> *mut u64 {
        // SAFETY: uc is the live signal or fast-svc frame for the whole call.
        unsafe { (*self.uc).uc_mcontext.regs.as_mut_ptr() }
    }
}

/// A BSD result: err == 0 -> v0 (and v1 for the calls that return two values).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Sys {
    pub err: c_int,
    pub v0: u64,
    pub v1: u64,
}

impl Sys {
    /// Sys::ok(v) (C++'s v1 default 0).
    pub const fn ok(v: u64) -> Sys {
        Sys { err: 0, v0: v, v1: 0 }
    }
    /// Sys::ok(v, v1).
    pub const fn ok2(v: u64, v1: u64) -> Sys {
        Sys { err: 0, v0: v, v1 }
    }
    pub const fn fail(e: c_int) -> Sys {
        Sys { err: e, v0: 0, v1: 0 }
    }
}

pub fn dispatch(uc: *mut ucontext_t) {
    todo_port!("trap.cpp: dispatch", uc)
}

pub fn guest_crashed(sig: c_int) -> ! {
    todo_port!("trap.cpp: guest_crashed", sig)
}

pub fn bsd_name(num: c_int) -> &'static CStr {
    todo_port!("trap.cpp: bsd_name", num)
}

pub fn mach_name(num: c_int) -> &'static CStr {
    todo_port!("trap.cpp: mach_name", num)
}
