// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/ipc.h, kernel/ipc.cpp (G3). Mach IPC: ports, port sets, rights in the task's name space, messages and their
//! queues, mk_timer ports. One task for now (P1); everything is reachable through ids
//! rather than pointers so the tables can move to memory shared between processes (P2).
//!
//! C++ default arguments are explicit here: task_port_name(task, -1), kernel_send(..., 0), kobject_of(name, None),
//! peek(name, size, None).

use core::ffi::{c_int, c_void};

use crate::mig::Kobj;
use crate::trap::Ctx;

// Fixed names of this task's kernel-object ports (as XNU hands them out at exec).
pub const kTaskName: u32 = 0x103;
pub const kHostName: u32 = 0x203;
pub const kHostPrivName: u32 = 0x303;
pub const kClockName: u32 = 0x403;

pub const kMaxTasks: c_int = 512;

/// Creates the shared IPC tables (in the shared arena) and the first task.
pub fn init(pid: i32) {
    todo_port!("ipc.cpp: init", pid)
}
pub fn current_task() -> c_int {
    todo_port!("ipc.cpp: current_task")
}

// Processes: a new task for a spawned child (inherits the parent's special ports), the
// switch to it in the new process, and its teardown when the process ends.
/// The guest pid of task t (-1: none).
pub fn pid_of_task(t: c_int) -> i32 {
    todo_port!("ipc.cpp: pid_of_task", t)
}
pub fn task_create_for_spawn(pid: i32, parent_task: c_int) -> c_int {
    todo_port!("ipc.cpp: task_create_for_spawn", pid, parent_task)
}
pub fn become_task(task: c_int) {
    todo_port!("ipc.cpp: become_task", task)
}
/// A late reaper must not destroy another process that reused the slot.
pub fn task_destroy(task: c_int, pid: i32) {
    todo_port!("ipc.cpp: task_destroy", task, pid)
}
/// A send right to task t's task port, inserted into this task's space; with a pid (not -1), only
/// while task t is that process's (0 when it is not).
pub fn task_port_name(task: c_int, pid: i32) -> u32 {
    todo_port!("ipc.cpp: task_port_name", task, pid)
}
/// Task special ports (TASK_BOOTSTRAP_PORT 4, ...): get inserts a send right into this
/// task's space; set takes a name from this task's space.
pub fn special_port_get(task: c_int, which: c_int, name: &mut u32) -> c_int {
    todo_port!("ipc.cpp: special_port_get", task, which, name)
}
pub fn special_port_set(task: c_int, which: c_int, name: u32) -> c_int {
    todo_port!("ipc.cpp: special_port_set", task, which, name)
}
/// Host special ports (HOST_PORT 1, HOST_PRIV_PORT 2, others set by launchd).
pub fn host_special_get(which: c_int, name: &mut u32) -> c_int {
    todo_port!("ipc.cpp: host_special_get", which, name)
}
pub fn host_special_set(which: c_int, name: u32) -> c_int {
    todo_port!("ipc.cpp: host_special_set", which, name)
}
/// Registered ports (mach_ports_register/lookup, posix_spawn PSPA_REGISTERED_PORTS).
pub fn registered_get(task: c_int, which: c_int, name: &mut u32) -> c_int {
    todo_port!("ipc.cpp: registered_get", task, which, name)
}
pub fn registered_set(task: c_int, which: c_int, name: u32) -> c_int {
    todo_port!("ipc.cpp: registered_set", task, which, name)
}

pub fn semaphore_create(value: i32) -> u32 {
    todo_port!("ipc.cpp: semaphore_create", value)
}
pub fn semaphore_destroy(name: u32) -> u64 {
    todo_port!("ipc.cpp: semaphore_destroy", name)
}
pub fn semaphore_signal(name: u32, all: bool) -> u64 {
    todo_port!("ipc.cpp: semaphore_signal", name, all)
}
/// timeout_ns < 0: forever. Returns KERN_SUCCESS or KERN_OPERATION_TIMED_OUT.
pub fn semaphore_wait(name: u32, timeout_ns: i64) -> u64 {
    todo_port!("ipc.cpp: semaphore_wait", name, timeout_ns)
}

/// Mach eventlinks: a pair of ends, a send right to each in the caller's space.
pub fn eventlink_create(names: &mut [u32; 2]) {
    todo_port!("ipc.cpp: eventlink_create", names)
}
/// Ends the eventlink: both ends stay ports, and their waits and signals return KERN_TERMINATED.
/// Consumes the send right `name` holds, as mach_eventlink_destroy does.
pub fn eventlink_destroy(name: u32) -> u64 {
    todo_port!("ipc.cpp: eventlink_destroy", name)
}
/// How a thread is associated with an end: none (disassociates), the one thread, or
/// whichever thread waits (MELA_OPTION_ASSOCIATE_ON_WAIT). KERN_TERMINATED once it ended.
pub const kEventlinkNoThread: u8 = 0;
pub const kEventlinkThread: u8 = 1;
pub const kEventlinkOnWait: u8 = 2;
pub fn eventlink_associate(name: u32, mode: u8) -> u64 {
    todo_port!("ipc.cpp: eventlink_associate", name, mode)
}
/// Counts one on the other end and wakes its waiter.
pub fn eventlink_signal(name: u32) -> u64 {
    todo_port!("ipc.cpp: eventlink_signal", name)
}
/// Waits until this end's count is past *count (after signaling the other end, with
/// `signal`), and sets *count to it (timed out: to the count it had when the wait began).
/// timeout_ns < 0: forever; 0: not at all. Returns a kern_return_t: 0, KERN_INVALID_ARGUMENT
/// (no thread associated), KERN_OPERATION_TIMED_OUT or KERN_TERMINATED.
pub fn eventlink_wait(name: u32, count: &mut u64, signal: bool, timeout_ns: i64) -> u64 {
    todo_port!("ipc.cpp: eventlink_wait", name, count, signal, timeout_ns)
}

/// A new kernel-object port (thread, semaphore, ...) with a send right in the task's
/// space; returns its name.
pub fn kobject_port(kind: Kobj, data: u64) -> u32 {
    todo_port!("ipc.cpp: kobject_port", kind, data)
}
/// Ends the kernel object of this task that `name` stands for (a thread, a semaphore).
pub fn kobject_destroy(name: u32) {
    todo_port!("ipc.cpp: kobject_destroy", name)
}
/// The kernel object behind a name (kNone if it is not one).
pub fn kobject_of(name: u32, data: Option<&mut u64>) -> Kobj {
    todo_port!("ipc.cpp: kobject_of", name, data)
}

// mach_msg return codes.
pub const MACH_MSG_SUCCESS: u32 = 0;
pub const MACH_SEND_INVALID_DATA: u32 = 0x10000002;
pub const MACH_SEND_INVALID_DEST: u32 = 0x10000003;
pub const MACH_SEND_TIMED_OUT: u32 = 0x10000004;
pub const MACH_SEND_INVALID_RIGHT: u32 = 0x1000000a;
pub const MACH_SEND_INVALID_HEADER: u32 = 0x10000010;
pub const MACH_RCV_INVALID_NAME: u32 = 0x10004002;
pub const MACH_RCV_TIMED_OUT: u32 = 0x10004003;
pub const MACH_RCV_TOO_LARGE: u32 = 0x10004004;
pub const MACH_RCV_INTERRUPTED: u32 = 0x10004005;
pub const MACH_RCV_PORT_DIED: u32 = 0x10004009;

// Port rights (mach_port_type_t bits).
pub const TYPE_SEND: u32 = 1 << 16;
pub const TYPE_RECEIVE: u32 = 1 << 17;
pub const TYPE_SEND_ONCE: u32 = 1 << 18;
pub const TYPE_PORT_SET: u32 = 1 << 19;
pub const TYPE_DEAD_NAME: u32 = 1 << 20;

// --- name space -------------------------------------------------------------------
/// MACH_PORT_RIGHT_RECEIVE 1, PORT_SET 3, DEAD_NAME 4.
pub fn port_allocate(right: u32) -> u32 {
    todo_port!("ipc.cpp: port_allocate", right)
}
pub fn port_construct(options_ptr: u64, context: u64) -> u32 {
    todo_port!("ipc.cpp: port_construct", options_ptr, context)
}
pub fn port_destruct(name: u32, srdelta: i32, guard: u64) -> c_int {
    todo_port!("ipc.cpp: port_destruct", name, srdelta, guard)
}
pub fn port_deallocate(name: u32) -> c_int {
    todo_port!("ipc.cpp: port_deallocate", name)
}
pub fn port_mod_refs(name: u32, right: u32, delta: i32) -> c_int {
    todo_port!("ipc.cpp: port_mod_refs", name, right, delta)
}
pub fn port_get_refs(task: c_int, name: u32, right: u32, refs: &mut u32) -> c_int {
    todo_port!("ipc.cpp: port_get_refs", task, name, right, refs)
}
pub fn port_insert_right(name: u32, poly: u32, disposition: u32) -> c_int {
    todo_port!("ipc.cpp: port_insert_right", name, poly, disposition)
}
/// after = 0: remove from its set.
pub fn port_move_member(member: u32, after: u32) -> c_int {
    todo_port!("ipc.cpp: port_move_member", member, after)
}
pub fn port_insert_member(name: u32, pset: u32) -> c_int {
    todo_port!("ipc.cpp: port_insert_member", name, pset)
}
pub fn port_extract_member(name: u32, pset: u32) -> c_int {
    todo_port!("ipc.cpp: port_extract_member", name, pset)
}
pub fn port_type(name: u32, type_: &mut u32) -> c_int {
    todo_port!("ipc.cpp: port_type", name, type_)
}
pub fn port_request_notification(
    name: u32,
    msgid: i32,
    sync: u32,
    notify: u32,
    disposition: u32,
    previous: &mut u32,
) -> c_int {
    todo_port!("ipc.cpp: port_request_notification", name, msgid, sync, notify, disposition, previous)
}
pub fn port_get_attributes(name: u32, flavor: i32, info: u64, count_ptr: u64) -> c_int {
    todo_port!("ipc.cpp: port_get_attributes", name, flavor, info, count_ptr)
}
pub fn port_set_attributes(name: u32, flavor: i32, info: &[i32]) -> c_int {
    todo_port!("ipc.cpp: port_set_attributes", name, flavor, info)
}
pub fn port_get_context(name: u32, context: &mut u64) -> c_int {
    todo_port!("ipc.cpp: port_get_context", name, context)
}
pub fn port_set_context(name: u32, context: u64) -> c_int {
    todo_port!("ipc.cpp: port_set_context", name, context)
}
pub fn port_is_receive(name: u32) -> bool {
    todo_port!("ipc.cpp: port_is_receive", name)
}

// --- messages ----------------------------------------------------------------------
/// mach_msg2 in scalar form: the header comes in registers, the rest from `buf`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct MsgArgs {
    pub options: u64, // mach_msg_option64_t
    pub bits: u32,
    pub send_size: u32,
    pub remote: u32,
    pub local: u32,
    pub voucher: u32,
    pub id: u32,
    pub buf: u64, // user message buffer (send data and receive area)
    pub rcv_size: u32,
    pub rcv_name: u32,
    pub timeout_ms: u64,
}
pub fn mach_msg(c: &mut Ctx, m: &MsgArgs) -> u64 {
    todo_port!("ipc.cpp: mach_msg", c, m)
}

/// Sends a message the kernel built (a MIG reply, a notification, a timer expiry) to
/// `dest_name` in the task's space with `dest_disposition` (MOVE_SEND_ONCE, ...). `msg` is a
/// complete message with header; port descriptors carry names in the task's space.
pub fn kernel_send(dest_name: u32, dest_disposition: u32, msg: &[u8], reply_notifier: u64) -> u64 {
    todo_port!("ipc.cpp: kernel_send", dest_name, dest_disposition, msg, reply_notifier)
}

/// Create the initial notifier right in the kernel. kernel_send transfers it with
/// the registration reply. The watcher holds a weak key.
pub fn io_interest_create(wake_port: u32, service_node: u64) -> u64 {
    todo_port!("ipc.cpp: io_interest_create", wake_port, service_node)
}
pub fn io_interest_cancel(key: u64) {
    todo_port!("ipc.cpp: io_interest_cancel", key)
}
pub fn io_interest_notify(key: u64, msg_id: u32, body: *const c_void, size: u32) -> bool {
    todo_port!("ipc.cpp: io_interest_notify", key, msg_id, body, size)
}

/// Receive readiness for kevent: does the port or port set have a message, and its size.
pub fn peek(name: u32, size: &mut u32, member_name: Option<&mut u32>) -> bool {
    todo_port!("ipc.cpp: peek", name, size, member_name)
}
/// Receives into buf (kevent's MACH_RCV_MSG); returns a mach_msg return code.
pub fn receive_into(name: u32, options: u64, buf: u64, size: u32, out_size: &mut u32) -> u64 {
    todo_port!("ipc.cpp: receive_into", name, options, buf, size, out_size)
}

/// kevent hooks: a knote is told when its port or set gets a message.
pub type ReadyHook = fn(cookie: u64);
pub fn set_ready_hook(name: u32, hook: ReadyHook, cookie: u64) {
    todo_port!("ipc.cpp: set_ready_hook", name, hook, cookie)
}
pub fn clear_ready_hook(name: u32) {
    todo_port!("ipc.cpp: clear_ready_hook", name)
}

// --- mk_timer ----------------------------------------------------------------------
pub fn mk_timer_create() -> u32 {
    todo_port!("ipc.cpp: mk_timer_create")
}
pub fn mk_timer_destroy(name: u32) -> c_int {
    todo_port!("ipc.cpp: mk_timer_destroy", name)
}
pub fn mk_timer_arm(name: u32, deadline_abs: u64) -> c_int {
    todo_port!("ipc.cpp: mk_timer_arm", name, deadline_abs)
}
pub fn mk_timer_cancel(name: u32, result_time: &mut u64) -> c_int {
    todo_port!("ipc.cpp: mk_timer_cancel", name, result_time)
}
