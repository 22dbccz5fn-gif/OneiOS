// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/threads.h, kernel/threads.cpp (G5). Guest threads: pthreads (bsdthread_create/terminate) and the workqueue
//! (workq_kernreturn), each a host thread running guest code natively.

use crate::global::Global;
use crate::trap::{Ctx, Sys};

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct GuestRegs {
    pub x: [u64; 8],
    pub sp: u64,
    pub pc: u64,
    pub x18: u64,
}

/// Values from bsdthread_register.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Registration {
    pub thread_start: u64,
    pub wqthread: u64,
    pub pthread_size: u64,
    pub tsd_offset: u32,
    pub mach_thread_self_offset: u32, // the kernel stores the thread port in this TSD slot
}
pub static g_reg: Global<Registration> = Global::new(Registration {
    thread_start: 0,
    wqthread: 0,
    pthread_size: 0,
    tsd_offset: 0,
    mach_thread_self_offset: 0,
});

/// Starts a host thread that enters guest code with these registers.
pub fn spawn(r: &GuestRegs, thread_port: u32) {
    todo_port!("threads.cpp: spawn", r, thread_port)
}

pub fn bsdthread_create(c: &mut Ctx, a: &[u64]) -> Sys {
    todo_port!("threads.cpp: bsdthread_create", c, a)
}
pub fn bsdthread_terminate(c: &mut Ctx, a: &[u64]) -> Sys {
    todo_port!("threads.cpp: bsdthread_terminate", c, a)
}
pub fn workq_kernreturn(c: &mut Ctx, a: &[u64]) -> Sys {
    todo_port!("threads.cpp: workq_kernreturn", c, a)
}

/// In a new process (fork) or after exec: forget the workqueue and workers of
/// the old image (their host threads are gone).
pub fn reset_after_fork() {
    todo_port!("threads.cpp: reset_after_fork")
}
/// exec: other guest threads of the process end.
pub fn kill_others() {
    todo_port!("threads.cpp: kill_others")
}

/// The workqueue kqueue has deliverable events: make sure a worker will collect them.
pub fn kevent_request(manager: bool) {
    todo_port!("threads.cpp: kevent_request", manager)
}
/// A workloop has events or a thread request: make sure a thread will serve it.
pub fn workloop_request(id: u64, qos: i32) {
    todo_port!("threads.cpp: workloop_request", id, qos)
}
