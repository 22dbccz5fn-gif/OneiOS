// SPDX-License-Identifier: GPL-3.0-or-later

//! ikernel: runs one iOS program from the firmware root with this process as its kernel.
//! Rust port of iDroid's kernel/ (tiann/iDroid 2340844). See PORTING.md. One module per kernel/ file.
//!
//! In progress: main.cpp is not ported yet (docs/port-handoff/base.md); nor are the contract modules iokit,
//! iosurface, gpu, gpu_link, display_link, battery, torch, identity, commpage, isa_compat.

// The contract stage: most functions are not called until their callers are ported; C++ names are kept.
#![allow(dead_code, non_upper_case_globals, non_camel_case_types, non_snake_case)]
#![allow(clippy::missing_safety_doc)]
#![cfg_attr(not(test), no_main)]

/// A contract function's body until its group ports it: uses the arguments, then todo!.
macro_rules! todo_port {
    ($what:literal $(, $arg:expr)* $(,)?) => {{
        $(let _ = &$arg;)*
        todo!(concat!("port kernel/", $what))
    }};
}

#[macro_use]
mod log;
mod battery;
mod bsd;
mod bsd_fd;
mod bsd_fs;
mod bsd_if;
mod bsd_lock;
mod bsd_misc;
mod bsd_net;
mod bsd_proc;
mod bsd_sysctl;
mod codesign;
mod commpage;
mod darwin;
mod gen;
mod global;
mod gpu;
mod hostlink;
mod identity;
mod iokit;
mod iosurface;
mod ipc;
mod isa_compat;
mod kevent;
mod loader;
mod lock;
mod mach;
mod macho;
mod memobj;
mod mig;
mod path;
mod proc;
mod shm;
mod signals;
mod sys;
mod threads;
mod torch;
mod trap;
mod vm;

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn main(argc: core::ffi::c_int, argv: *mut *mut core::ffi::c_char) -> core::ffi::c_int {
    todo_port!("main.cpp: main", argc, argv)
}
