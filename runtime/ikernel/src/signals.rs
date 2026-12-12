// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/signals.h, kernel/signals.cpp (G7). The guest thread's host block, the signal handlers, the seccomp filter,
//! the probes, and the C entry points entry.S calls (`idroid_thread_host_for_enter`, `idroid_fast_svc_dispatch`,
//! `idroid_signal_dispatch`). See PORTING.md "The trap path" before writing any of them.

use core::ffi::{c_int, c_void};
use core::mem::{offset_of, size_of};
use core::sync::atomic::AtomicU32;

use crate::sys::{mcontext_t, ucontext_t};

/// At the base of every guest thread's 256 KiB-aligned alternate signal stack.
/// [base, base + kAltStackOffset) sits below sigaltstack so signals can never overwrite
/// the fast-svc scratch/context area even during the stack switch back to guest code.
#[repr(C)]
pub struct ThreadHost {
    pub magic: u64,               // +0
    pub host_x18: u64,            // +8
    pub tsd: u64,                 // +16: guest thread pointer (TPIDRRO_EL0 as the guest sees it)
    pub thread_port: u32,         // +24
    pub reply_port: u32,          // +28
    pub guest_tid: u64,           // +32
    pub host_tid: i32,            // +40
    pub in_handler: i32,          // +44
    pub host_tpidr: u64,          // +48: bionic's TLS (entry.S)
    pub in_call: *mut ucontext_t, // +56: the guest's registers while the thread is in a system call, else null
    pub tmp_x15: u64,             // +64: fast-svc scratch for guest x15 (entry.S / trampoline)
    pub tmp_x16: u64,             // +72: fast-svc scratch for guest x16 (entry.S / trampoline)
    pub fast_q: [u64; 64],        // +80: saved guest q0..q31 (512 bytes), 16-byte aligned
    pub fast_uc: ucontext_t,      // +592: guest register frame for userspace fast svc
    // Mach thread_suspend from another thread of the process (thread_suspend_port): the
    // suspends outstanding, and whether the thread stands still for them, with the guest
    // registers it stands with. Futex words.
    pub suspend_count: i32,
    pub stopped: i32,
    pub stopped_uc: *mut ucontext_t,
    pub call_state: i32, // 1 in a system call, 2 once a suspender took the call's registers
}

impl ThreadHost {
    pub const kMagic: u64 = 0x524f4944; // "DIOR"
    pub const kStackSize: u64 = 0x40000;
    pub const kAltStackOffset: u64 = 0x2000;
}

// entry.S's offsets (TH_*, MC_*).
const _: () = assert!(offset_of!(ThreadHost, magic) == 0);
const _: () = assert!(offset_of!(ThreadHost, host_x18) == 8);
const _: () = assert!(offset_of!(ThreadHost, host_tpidr) == 48);
const _: () = assert!(offset_of!(ThreadHost, tmp_x15) == 64);
const _: () = assert!(offset_of!(ThreadHost, tmp_x16) == 72);
const _: () = assert!(offset_of!(ThreadHost, fast_q) == 80);
const _: () = assert!(offset_of!(ThreadHost, fast_uc) == 592);
const _: () = assert!(offset_of!(ucontext_t, uc_mcontext) == 176);
const _: () = assert!(offset_of!(mcontext_t, regs) == 8);
const _: () = assert!(offset_of!(mcontext_t, sp) == 256);
const _: () = assert!(offset_of!(mcontext_t, pc) == 264);
const _: () = assert!(offset_of!(mcontext_t, pstate) == 272);
const _: () = assert!(size_of::<ThreadHost>() as u64 <= ThreadHost::kAltStackOffset);

/// Sets up the calling host thread to run guest code: alternate stack with its
/// ThreadHost, pointer-authentication keys off. Returns the block.
pub fn thread_prepare() -> *mut ThreadHost {
    todo_port!("signals.cpp: thread_prepare")
}
/// The calling thread is about to end (pthread_exit follows): its block may be reused once
/// it is gone.
pub fn thread_retire() {
    todo_port!("signals.cpp: thread_retire")
}
/// In a forked child.
pub fn threads_retired_reset() {
    todo_port!("signals.cpp: threads_retired_reset")
}
/// Valid inside the signal handler (null on a thread that runs no guest code).
pub fn current_thread() -> *mut ThreadHost {
    todo_port!("signals.cpp: current_thread")
}

/// kill -PWR PID from outside: every thread of the process logs where its guest code is
/// (the program counter and the frames' return addresses; in a system call, the call's).
/// For a system that has stopped doing something: what each thread waits in.
pub const kDumpSignal: c_int = 30; // SIGPWR, which no guest signal maps to

/// Mach thread_suspend, thread_resume and thread_get_state on a thread of this process named
/// by its thread port (in this process's space), as a garbage collector stops the world with
/// them (Boehm GC's darwin_stop_world, in Unity's IL2CPP). KERN_* results. A thread suspended
/// in guest code stands still in kSuspendSignal's handler; one in a system call stands with the
/// call's guest registers and stops where the call returns to guest code, so it never stops
/// inside the kernel holding a lock.
pub const kSuspendSignal: c_int = 63; // a real-time signal no guest signal maps to
pub fn thread_suspend_port(port: u32) -> c_int {
    todo_port!("signals.cpp: thread_suspend_port", port)
}
pub fn thread_resume_port(port: u32) -> c_int {
    todo_port!("signals.cpp: thread_resume_port", port)
}
/// ARM_THREAD_STATE64 (flavor 6, 68 words) or ARM_THREAD_STATE (1, unified: 70 words) into
/// `out` (room for `*count` words); `*count` becomes the words written.
pub fn thread_get_state_port(port: u32, flavor: u32, out: *mut u32, count: &mut u32) -> c_int {
    todo_port!("signals.cpp: thread_get_state_port", port, flavor, out, count)
}
/// Where a system call returns to guest code: stops there while the thread is suspended.
pub fn stop_if_suspended(th: *mut ThreadHost, uc: *mut ucontext_t) {
    todo_port!("signals.cpp: stop_if_suspended", th, uc)
}

/// pthread_create for every thread of the kernel's: it starts with kDumpSignal blocked (a
/// thread that will run guest code takes it in thread_prepare). Never std::thread (PORTING.md).
pub fn create_host_thread(
    t: *mut libc::pthread_t,
    attr: *const libc::pthread_attr_t,
    main: extern "C" fn(*mut c_void) -> *mut c_void,
    arg: *mut c_void,
) -> c_int {
    todo_port!("signals.cpp: create_host_thread", t, attr, main, arg)
}

/// Installs the signal handlers (process-wide) and the seccomp filter that traps every
/// `svc` issued from the guest range (inherited by new threads and forks).
pub fn install_signal_handlers() {
    todo_port!("signals.cpp: install_signal_handlers")
}
/// Logs the return addresses of the guest frames from the frame record at fp outwards.
pub fn log_guest_frames(fp: u64) {
    todo_port!("signals.cpp: log_guest_frames", fp)
}
/// Logs the reasons the process's libraries left for the crash reporter (their __crash_info).
pub fn log_crash_messages() {
    todo_port!("signals.cpp: log_crash_messages")
}
/// --probe ADDR[:HITS[:REG:OFF[:OFF2]]] (hex address and offsets): log the registers when guest code reaches ADDR (in
/// the programs --only names, or all). probes_arm() plants them once the image is mapped.
/// (C++ defaults: reg -1, off 0, off2 INT64_MIN.)
pub fn probe_add(addr: u64, hits: c_int, reg: c_int, off: i64, off2: i64) {
    todo_port!("signals.cpp: probe_add", addr, hits, reg, off, off2)
}
pub fn probes_arm() {
    todo_port!("signals.cpp: probes_arm")
}
pub fn poke_add(addr: u64, insn: u32) {
    todo_port!("signals.cpp: poke_add", addr, insn)
}
pub fn probes_enable(on: bool) {
    todo_port!("signals.cpp: probes_enable", on)
}
/// --probe-after N: arm at the program's Nth trap.
pub static g_probe_after: AtomicU32 = AtomicU32::new(2000);
/// Every trap: arms the probes at the program's 2000th.
pub fn probe_tick() {
    todo_port!("signals.cpp: probe_tick")
}
pub fn install_seccomp() {
    todo_port!("signals.cpp: install_seccomp")
}

// ---- entry.S <-> Rust ----------------------------------------------------------------------------------------------

/// Called by entry.S's idroid_enter_guest_regs before it sets TPIDR_EL0: the calling thread's block.
/// Always prefer host TLS (set in thread_prepare): calling current_thread() from a
/// regular bionic pthread stack could probe its guard page at (sp & ~(256KiB - 1)).
#[no_mangle]
pub extern "C" fn idroid_thread_host_for_enter() -> *mut ThreadHost {
    todo_port!("signals.cpp: idroid_thread_host_for_enter")
}

/// Called by entry.S's idroid_fast_svc_entry on the ThreadHost's stack, with bionic's TPIDR_EL0 and x18 back.
#[no_mangle]
pub extern "C" fn idroid_fast_svc_dispatch(th: *mut ThreadHost, uc: *mut ucontext_t) {
    todo_port!("signals.cpp: idroid_fast_svc_dispatch", th, uc)
}

/// Called by entry.S's idroid_signal_entry (SA_SIGINFO|SA_ONSTACK handler) with the host's TPIDR_EL0 and x18.
#[no_mangle]
pub extern "C" fn idroid_signal_dispatch(sig: c_int, si: *mut libc::siginfo_t, ctx: *mut c_void) {
    todo_port!("signals.cpp: idroid_signal_dispatch", sig, si, ctx)
}

// Exported by entry.S (aarch64 only).
#[cfg(target_arch = "aarch64")]
extern "C" {
    /// regs: x0..x7, sp, pc, x18
    pub fn idroid_enter_guest_regs(regs: *const u64) -> !;
    /// Userspace fast-svc entry jumped to from rewritten svc #0x80 trampolines (entry.S).
    pub fn idroid_fast_svc_entry();
    /// The signal handler sigaction installs (entry.S): switches TPIDR_EL0 and x18, calls idroid_signal_dispatch.
    pub fn idroid_signal_entry(sig: c_int, si: *mut libc::siginfo_t, ctx: *mut c_void);
    /// Fault-contained 32-bit atomic compare-exchange on aligned guest memory (entry.S).
    /// Returns 1 on swap, 0 on mismatch (*expected updated), -1 on SIGSEGV/SIGBUS.
    pub fn idroid_guest_cas32(addr: *mut u32, expected: *mut u32, desired: u32) -> c_int;
    pub static idroid_guest_cas32_fault_lo: [u8; 0];
    pub static idroid_guest_cas32_fault_hi: [u8; 0];
    pub static idroid_guest_cas32_recover: [u8; 0];
}

// entry.S is kernel/entry.S verbatim, assembled by build.rs with the NDK clang and linked as libidroid_entry.a.
