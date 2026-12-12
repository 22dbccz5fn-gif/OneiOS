// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/proc.h, kernel/proc.cpp (G4). Guest processes: one host process each. The process table lives in the shared
//! arena; guest pids are this kernel's own (launchd is 1), mapped to host pids.

use core::ffi::{c_char, c_int, c_void, CStr};
use core::ptr::null;
use core::sync::atomic::{AtomicI32, AtomicPtr, AtomicU32};

use crate::global::Global;
use crate::trap::{Ctx, Sys};

/// Sets up the process table with the first process (pid 1, task 0).
pub fn init_first(pid: i32) {
    todo_port!("proc.cpp: init_first", pid)
}
pub fn self_pid() -> i32 {
    todo_port!("proc.cpp: self_pid")
}

/// A kernel object shared by every process, created in the first one (names are fixed in
/// proc.cpp: "personas").
pub fn shared_slot(name: &CStr, size: usize) -> *mut c_void {
    todo_port!("proc.cpp: shared_slot", name, size)
}

/// EVFILT_PROC: a shared word bumped (and futex-woken) on every exec, fork and exit, and a
/// process's counters. False if there is no such process.
pub fn events_word() -> &'static AtomicU32 {
    todo_port!("proc.cpp: events_word")
}
pub fn event_state(pid: i32, execs: &mut u32, forks: &mut u32, exited: &mut bool, status: &mut i32) -> bool {
    todo_port!("proc.cpp: event_state", pid, execs, forks, exited, status)
}

/// Replaces this process's guest image with `path` and enters it (dyld). The strings are
/// copied before the old image goes. Used by the first process, posix_spawn's child and
/// execve. argv and envp are null-terminated arrays of C strings.
pub fn exec_image(path: &CStr, argv: *const *const c_char, envp: *const *const c_char) -> ! {
    todo_port!("proc.cpp: exec_image", path, argv, envp)
}

/// The guest process is ending (exit or a fatal signal): release its kernel objects.
pub fn on_exit(status: c_int) {
    todo_port!("proc.cpp: on_exit", status)
}

pub fn posix_spawn(c: &mut Ctx, a: &[u64]) -> Sys {
    todo_port!("proc.cpp: posix_spawn", c, a)
}
pub fn execve(c: &mut Ctx, a: &[u64]) -> Sys {
    todo_port!("proc.cpp: execve", c, a)
}
pub fn fork() -> Sys {
    todo_port!("proc.cpp: fork")
}
pub fn wait4(c: &mut Ctx, a: &[u64]) -> Sys {
    todo_port!("proc.cpp: wait4", c, a)
}
pub fn kill(c: &mut Ctx, a: &[u64]) -> Sys {
    todo_port!("proc.cpp: kill", c, a)
}
pub fn getppid() -> Sys {
    todo_port!("proc.cpp: getppid")
}
/// The guest path of a process's executable (false: no such process). out.len() is the C++ cap.
pub fn path_of(pid: i32, out: &mut [u8]) -> bool {
    todo_port!("proc.cpp: path_of", pid, out)
}
pub fn ppid_of(pid: i32) -> i32 {
    todo_port!("proc.cpp: ppid_of", pid)
}
/// Default process group for launchd (pid 1).
pub const kProcessGroup: i32 = 1;
pub fn setsid() -> Sys {
    todo_port!("proc.cpp: setsid")
}
pub fn getsid(pid: i32) -> Sys {
    todo_port!("proc.cpp: getsid", pid)
}
pub fn setpgid(pid: i32, pgid: i32) -> Sys {
    todo_port!("proc.cpp: setpgid", pid, pgid)
}
pub fn getpgid(pid: i32) -> Sys {
    todo_port!("proc.cpp: getpgid", pid)
}
pub fn pgid_of(pid: i32) -> i32 {
    todo_port!("proc.cpp: pgid_of", pid)
}
pub fn host_pgid_of_guest(guest_pgid: i32) -> i32 {
    todo_port!("proc.cpp: host_pgid_of_guest", guest_pgid)
}
pub fn guest_pgid_of_host(host_pgid: i32) -> i32 {
    todo_port!("proc.cpp: guest_pgid_of_host", host_pgid)
}
/// The task index of a live process (-1: none or exited).
pub fn task_of_pid(pid: i32) -> c_int {
    todo_port!("proc.cpp: task_of_pid", pid)
}
/// -1: no such process.
pub fn host_pid_of(pid: i32) -> i32 {
    todo_port!("proc.cpp: host_pid_of", pid)
}
/// -1: not a guest process.
pub fn guest_pid_of(host_pid: i32) -> i32 {
    todo_port!("proc.cpp: guest_pid_of", host_pid)
}
/// The guest's memorystatus level under host memory pressure (see proc.cpp: shed_under_pressure).
pub fn memorystatus_level() -> i32 {
    todo_port!("proc.cpp: memorystatus_level")
}
/// Finds children of this process that died without saying so (see proc.cpp). Returns
/// whether it has children that run.
pub fn poll_children() -> bool {
    todo_port!("proc.cpp: poll_children")
}
/// The host pids of the guest processes that run (up to out.len()). Returns how many.
pub fn host_pids(out: &mut [i32]) -> c_int {
    todo_port!("proc.cpp: host_pids", out)
}

/// This process's credentials (XNU keeps them per process, across fork and exec).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Cred {
    pub ruid: u32,
    pub euid: u32,
    pub svuid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub svgid: u32,
}
/// The calling thread's: the process's, unless the thread has assumed another identity
/// (settid, pthread_setugid_np), which then is what it acts as. (C++ returns Cred&.)
pub fn cred() -> *mut Cred {
    todo_port!("proc.cpp: cred")
}
pub const kAuthIdNone: u32 = u32::MAX - 100; // Darwin KAUTH_UID_NONE / KAUTH_GID_NONE
/// settid: the calling thread takes uid/gid as its identity, or goes back to the
/// process's when uid is kAuthIdNone. Returns 0 or a Darwin errno.
pub fn assume_identity(uid: u32, gid: u32) -> c_int {
    todo_port!("proc.cpp: assume_identity", uid, gid)
}
/// Whether the calling thread acts as an identity it assumed (settid), not as its process.
pub fn assumed_identity() -> bool {
    todo_port!("proc.cpp: assumed_identity")
}
/// --guest-env KEY=VALUE: added to the environment of every program spawned or exec'd
/// (debugging: OS_ACTIVITY_DT_MODE=1 sends os_log to stderr, which the trap log shows).
pub static g_guest_env: Global<[*const c_char; 16]> = Global::new([null(); 16]);
pub static g_nguest_env: AtomicI32 = AtomicI32::new(0);
/// --refresh HZ, as the variable Core Animation reads its display's beat from (null: none):
/// added to the environment of every program.
pub static g_panel_env: AtomicPtr<c_char> = AtomicPtr::new(core::ptr::null_mut());
/// The persona a process runs in (kNoPersona: none, or no such process): the one it was
/// spawned into, or its parent's. A process no spawn put into one is in none on the phone's
/// root, as this kernel has always answered there, and in the system persona on any other
/// (the watch's): its containermanagerd refuses a client that is in no persona. The one answer
/// for every caller, persona(2) and the task's bank voucher alike.
pub const kNoPersona: u32 = 0xffffffff;
pub const kSystemPersona: u32 = 99; // PERSONA_SYSTEM_UID
pub fn persona_of_pid(pid: i32) -> u32 {
    todo_port!("proc.cpp: persona_of_pid", pid)
}
/// The audit session id (au_asid_t) of this process or another (default 100000).
pub fn asid() -> i32 {
    todo_port!("proc.cpp: asid")
}
pub fn set_asid(id: i32) {
    todo_port!("proc.cpp: set_asid", id)
}
pub fn asid_of_pid(pid: i32) -> i32 {
    todo_port!("proc.cpp: asid_of_pid", pid)
}
/// Whether a sandbox profile has been applied to a process (at spawn, or by itself).
pub fn set_sandboxed() {
    todo_port!("proc.cpp: set_sandboxed")
}
pub fn sandboxed(pid: i32) -> bool {
    todo_port!("proc.cpp: sandboxed", pid)
}
/// The sandbox data container path of a process (empty if uncontainerized).
pub fn set_container(pid: i32, path: &CStr) {
    todo_port!("proc.cpp: set_container", pid, path)
}
/// out.len() is the C++ cap.
pub fn container_of_pid(pid: i32, out: &mut [u8]) -> bool {
    todo_port!("proc.cpp: container_of_pid", pid, out)
}
/// Another process's credentials (false: no such process).
pub fn cred_of_pid(pid: i32, out: &mut Cred) -> bool {
    todo_port!("proc.cpp: cred_of_pid", pid, out)
}
/// What sysctl's KERN_PROC_PID reports of a process, read at once (false: no such process).
/// An exited one stays in the table until its parent reaps it.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Info {
    pub comm: [u8; 17], // the executable's name (p_comm)
    pub ppid: i32,
    pub cred: Cred,
    pub exited: bool,
}
pub fn info_of_pid(pid: i32, out: &mut Info) -> bool {
    todo_port!("proc.cpp: info_of_pid", pid, out)
}
pub fn suspend_resume(pid: i32, suspend: bool) -> Sys {
    todo_port!("proc.cpp: suspend_resume", pid, suspend)
}
/// task_suspend/task_resume on a task port (MIG), by task index.
pub fn task_suspend_resume(task: c_int, suspend: bool) -> c_int {
    todo_port!("proc.cpp: task_suspend_resume", task, suspend)
}

pub fn darwin_signal_to_linux(sig: c_int) -> c_int {
    todo_port!("proc.cpp: darwin_signal_to_linux", sig)
}
pub fn linux_signal_to_darwin(sig: c_int) -> c_int {
    todo_port!("proc.cpp: linux_signal_to_darwin", sig)
}
