// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/kevent.h, kernel/kevent.cpp (G5). kqueue/kevent: knotes for mach ports and port sets, timers, user events
//! and file descriptors (through a host epoll), on plain kqueues and on the process's workqueue
//! kqueue, whose events are delivered to workqueue threads (WQ_FLAG_THREAD_KEVENT).

use core::ffi::c_int;

use crate::trap::{Ctx, Sys};

pub fn kqueue_create() -> Sys {
    todo_port!("kevent.cpp: kqueue_create")
}
pub fn socket_connecting(fd: c_int) {
    todo_port!("kevent.cpp: socket_connecting", fd)
}
pub fn fd_closed(fd: c_int) {
    todo_port!("kevent.cpp: fd_closed", fd)
}
/// The host file behind fd was replaced (dup3) while its knotes stay: registers the new one.
pub fn fd_replaced(fd: c_int) {
    todo_port!("kevent.cpp: fd_replaced", fd)
}
/// kqueue_workloop_ctl.
pub fn workloop_ctl(a: &[u64]) -> Sys {
    todo_port!("kevent.cpp: workloop_ctl", a)
}
/// In a new process: no knotes, kqueues or helper threads.
pub fn reset_after_fork() {
    todo_port!("kevent.cpp: reset_after_fork")
}
/// which: 363/369/374.
pub fn kevent(c: &mut Ctx, which: c_int, a: &[u64]) -> Sys {
    todo_port!("kevent.cpp: kevent", c, which, a)
}

/// Workqueue side: called when a worker starts or returns with KEVENT. Applies `changes`
/// (kevent_qos_s[nchanges]) to the workqueue kqueue, then collects up to 16 ready events
/// into list (kevent_qos_s[16]); message data goes downwards from data_top. Returns the
/// count and the remaining data bytes in *data_left.
/// `manager`: collect only the knotes registered for the event manager (their qos has
/// _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG), else only the others.
pub fn workq_collect(
    changes: u64,
    nchanges: c_int,
    list: u64,
    data_buf: u64,
    data_size: u64,
    data_left: &mut u64,
    manager: bool,
) -> c_int {
    todo_port!("kevent.cpp: workq_collect", changes, nchanges, list, data_buf, data_size, data_left, manager)
}

/// Workloops: a thread serves the workloop `id`. Applies `changes` (from
/// THREAD_WORKLOOP_RETURN when `returning`), then collects its events into list (the id
/// goes in the 8 bytes before it). 0 events: the workloop needs no thread now.
#[allow(clippy::too_many_arguments)]
pub fn workloop_collect(
    id: u64,
    changes: u64,
    nchanges: c_int,
    list: u64,
    data_buf: u64,
    data_size: u64,
    data_left: &mut u64,
    returning: bool,
    thread: u32,
) -> c_int {
    todo_port!(
        "kevent.cpp: workloop_collect",
        id,
        changes,
        nchanges,
        list,
        data_buf,
        data_size,
        data_left,
        returning,
        thread
    )
}

/// Applies changes to the workqueue kqueue only.
pub fn workq_apply(changes: u64, nchanges: c_int) {
    todo_port!("kevent.cpp: workq_apply", changes, nchanges)
}

/// Whether the workqueue kqueue has deliverable events (a worker should be requested).
pub fn workq_pending(manager: bool) -> bool {
    todo_port!("kevent.cpp: workq_pending", manager)
}

/// Logs this process's last delivered events and recent changes (for crash reports).
pub fn dump_recent() {
    todo_port!("kevent.cpp: dump_recent")
}
