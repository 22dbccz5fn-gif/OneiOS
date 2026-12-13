// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/threads.h, kernel/threads.cpp (G5). Guest threads: pthreads (bsdthread_create/terminate) and the workqueue
//! (workq_kernreturn), each a host thread running guest code natively.
//!
//! OneiOS addition (owner decision 2026-12-12), not in threads.cpp: [`realtime_request`] and [`realtime_demote`], the
//! bounded realtime band for the threads iOS itself marks realtime (see the section at the end).

use core::ffi::{c_int, c_long, c_void};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use crate::darwin;
use crate::global::Global;
use crate::ipc;
use crate::kevent;
use crate::lock::{futex_call, Hold, Lock};
use crate::mig;
use crate::signals::{
    create_host_thread, current_thread, guest_signals_set_mask, thread_prepare, thread_retire, threads_retired_reset,
};
use crate::sys::{FUTEX_WAIT_PRIVATE, FUTEX_WAKE_PRIVATE};
use crate::trap::{Ctx, Sys};
use crate::vm;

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

fn reg() -> Registration {
    // SAFETY: set by bsdthread_register before any thread is created (the C++ global's rule).
    unsafe { *g_reg.get() }
}

fn futex(addr: &AtomicI32, op: c_int, val: c_int) -> c_long {
    futex_call(addr.as_ptr().cast(), op, val, ptr::null())
}

/// XNU writes the thread's port into its TSD slot along with the TSD base.
///
/// # Safety
/// `x18` is the guest TSD base of a live pthread_t.
unsafe fn set_port_slot(x18: u64, port: u32) {
    // SAFETY: the caller's.
    unsafe { ((x18 + reg().mach_thread_self_offset as u64) as *mut u32).write_unaligned(port) }
}

struct Start {
    regs: GuestRegs,
    port: u32,
    kevent_flags: u32, // workqueue start: registers are built on the new thread
    worker: *mut Worker,
    sigmask: u32, // creator's Darwin signal mask (0 for workqueue threads)
}

extern "C" fn host_thread_main(arg: *mut c_void) -> *mut c_void {
    // SAFETY: arg is the Box<Start> spawn/start_worker leaked for this thread.
    let mut s = unsafe { *Box::from_raw(arg.cast::<Start>()) };
    let th = thread_prepare();
    guest_signals_set_mask(th, s.sigmask);
    // SAFETY: thread_prepare returns this thread's live block.
    unsafe {
        (*th).thread_port = s.port;
        ilog!(kTrap, "  thread port %#x is host tid %d", s.port, (*th).host_tid);
    }
    if !s.worker.is_null() {
        // A new workqueue thread: build its upcall here, where waiting is allowed.
        while !wq_start_regs(s.worker, s.kevent_flags, &mut s.regs) {
            park_until_request(s.worker);
            s.kevent_flags = 0;
        }
    }
    // SAFETY: th is this thread's block; x18 is the new thread's TSD base.
    unsafe {
        (*th).tsd = s.regs.x18;
        set_port_slot(s.regs.x18, s.port);
    }
    enter_guest(&s.regs)
}

#[cfg(target_arch = "aarch64")]
fn enter_guest(r: &GuestRegs) -> ! {
    // SAFETY: entry.S's entry with x0..x7, sp, pc, x18 laid out as GuestRegs.
    unsafe { crate::signals::idroid_enter_guest_regs(r.x.as_ptr()) }
}

#[cfg(not(target_arch = "aarch64"))]
fn enter_guest(r: &GuestRegs) -> ! {
    let _ = r;
    panic!("guest code runs on aarch64 only")
}

// ---- workqueue ------------------------------------------------------------------

const kWqStackSize: u64 = 512 * 1024;
const kPthreadTOffset: u64 = 12 * 1024;

#[derive(Clone, Copy, Default)]
struct Request {
    upcall_flags: u32, // priority and overcommit bits; KEVENT for event delivery
    wl_id: u64,        // WORKLOOP: the workloop to serve
}
const kFlagWorkloop: u32 = 0x00400000; // WQ_FLAG_THREAD_WORKLOOP
const kFlagKevent: u32 = 0x00080000;
const kFlagManager: u32 = 0x00100000; // WQ_FLAG_THREAD_EVENT_MANAGER
const kKeventListLen: u64 = 16;
const kKevSize: u64 = 72;
const kKeventDataSize: u64 = 32 * 1024;
static g_kevent_requested: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)]; // [0] normal, [1] manager
static g_manager_busy: AtomicBool = AtomicBool::new(false); // one event manager thread at a time

struct Worker {
    stack_base: u64, // guard page at stack_base
    port: u32,
    wake: AtomicI32,
    req: Request,
    next_idle: *mut Worker,
    serving_wl: u64,
    constrained: bool, // counted in g_constrained while it runs its request
}

/// A Global so reset_after_fork can construct it again (`new (&g_wq_lock) Lock()`).
static g_wq_lock: Global<Lock> = Global::new(Lock::new());
fn wq_lock() -> &'static Lock {
    // SAFETY: only replaced in a forked child, where no other thread runs.
    unsafe { &*g_wq_lock.get() }
}

/// What g_wq_lock guards.
struct Wq {
    idle: *mut Worker,
    workers: [*mut Worker; kMaxWorkers],
    nworkers: c_int,
    constrained: c_int,
    pending: [Request; kMaxPending],
    npending: c_int,
}
const kMaxWorkers: usize = 4096;

// XNU's admission: constrained requests (neither overcommit nor event delivery) run on
// at most wq_max_constrained_threads (WORKQUEUE_MAXTHREADS / 8) threads, blocked ones
// included; the rest wait until one of those threads returns. Without the bound a work
// item that keeps re-queueing itself while others block starts a thread each time.
const kMaxConstrained: c_int = 64;
const kMaxThreads: c_int = 512; // WORKQUEUE_MAXTHREADS
const kMaxPending: usize = 1024;

static g_wq: Global<Wq> = Global::new(Wq {
    idle: ptr::null_mut(),
    workers: [ptr::null_mut(); kMaxWorkers],
    nworkers: 0,
    constrained: 0,
    pending: [Request { upcall_flags: 0, wl_id: 0 }; kMaxPending],
    npending: 0,
});

/// # Safety
/// g_wq_lock is held (or the process is single-threaded).
unsafe fn wq() -> &'static mut Wq {
    // SAFETY: the caller's.
    unsafe { &mut *g_wq.get() }
}

fn is_constrained(rq: &Request) -> bool {
    (rq.upcall_flags & (0x00010000 /*OVERCOMMIT*/ | kFlagKevent | kFlagWorkloop | kFlagManager)) == 0
}

fn upcall_from_priority(pp: u64) -> u32 {
    let qos_bits = ((pp >> 8) & 0x3fff) as u32;
    let qos = if qos_bits != 0 { qos_bits.trailing_zeros() + 1 } else { 4 }; // default
    let mut f = 0x00040000 /*NEWSPI*/ | 0x00004000 /*PRIO_QOS*/ | (qos & 0xfff);
    if pp & 0x80000000 != 0 {
        f |= 0x00010000; // OVERCOMMIT
    }
    // The cooperative pool (Swift concurrency): the worker must come up marked as such,
    // or libdispatch drains the ordinary root queue of that QoS and the tasks never run.
    if pp & 0x08000000 != 0 {
        f |= 0x01000000; // _PTHREAD_PRIORITY_COOPERATIVE_FLAG -> WQ_FLAG_THREAD_COOPERATIVE
    }
    f
}

// Registers for entering _pthread_wqthread on a worker's stack. For a KEVENT upcall the
// events go below the pthread_t, their message data below them (xnu's layout), and
// `changes` (from THREAD_KEVENT_RETURN) are applied first. Returns false when a KEVENT
// upcall finds nothing to deliver.
fn wq_regs(w: *mut Worker, flags: u32, reuse: bool, out: &mut GuestRegs, changes: u64, nchanges: c_int) -> bool {
    // SAFETY: w is a live worker (never freed), touched by its own thread here.
    let w = unsafe { &mut *w };
    let g = reg();
    let self_ = w.stack_base + kWqStackSize + vm::kPage + kPthreadTOffset;
    let mut r = GuestRegs { pc: g.wqthread, ..Default::default() };
    r.x[0] = self_;
    r.x[1] = w.port as u64;
    r.x[2] = w.stack_base + vm::kPage; // stack bottom (above the guard)
    r.x[3] = 0;
    r.x[5] = 0;
    r.sp = self_ & !15u64;
    if flags & kFlagWorkloop != 0 {
        let list = self_ - kKeventListLen * kKevSize;
        let data = list - kKeventDataSize - 16;
        let mut left = 0u64;
        let id = if w.serving_wl != 0 { w.serving_wl } else { w.req.wl_id };
        let n = kevent::workloop_collect(
            id,
            changes,
            nchanges,
            list,
            data,
            kKeventDataSize,
            &mut left,
            reuse && w.serving_wl == id,
            w.port,
        );
        if n <= 0 {
            w.serving_wl = 0;
            return false;
        }
        w.serving_wl = id;
        r.x[3] = list;
        r.x[5] = n as u64;
        r.sp = (data + left) & !15u64;
    } else if flags & kFlagKevent != 0 {
        let manager = flags & kFlagManager != 0;
        let list = self_ - kKeventListLen * kKevSize;
        let data = list - kKeventDataSize;
        let mut left = 0u64;
        let n;
        if manager {
            // The event manager is exclusive: the thread that holds it (serving_wl == ~0)
            // keeps it until a collection finds nothing; others deliver nothing.
            if w.serving_wl != !0u64
                && g_manager_busy.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err()
            {
                // The busy manager rescans when it finishes; this request is spent (left set,
                // it would swallow every later manager request).
                g_kevent_requested[1].store(false, Ordering::SeqCst);
                return false;
            }
            w.serving_wl = !0u64; // marks the manager thread
            g_kevent_requested[1].store(false, Ordering::SeqCst);
            n = kevent::workq_collect(changes, nchanges, list, data, kKeventDataSize, &mut left, true);
            if n <= 0 {
                w.serving_wl = 0;
                g_manager_busy.store(false, Ordering::SeqCst);
                if kevent::workq_pending(true) {
                    kevent_request(true);
                }
                return false;
            }
        } else {
            g_kevent_requested[0].store(false, Ordering::SeqCst);
            n = kevent::workq_collect(changes, nchanges, list, data, kKeventDataSize, &mut left, false);
            if kevent::workq_pending(false) {
                kevent_request(false);
            }
            if n <= 0 {
                return false;
            }
        }
        r.x[3] = list;
        r.x[5] = n as u64;
        r.sp = (data + left) & !15u64;
    } else if nchanges != 0 {
        kevent::workq_apply(changes, nchanges);
    }
    r.x[4] = (flags | 0x00200000 /*TSD_BASE_SET*/ | if reuse { 0x00020000 /*REUSE*/ } else { 0 }) as u64;
    r.x18 = self_ + g.tsd_offset as u64;
    *out = r;
    true
}

/// Called with g_wq_lock held.
unsafe fn new_worker() -> *mut Worker {
    // SAFETY: the caller holds g_wq_lock.
    let q = unsafe { wq() };
    let size = kWqStackSize + vm::kPage + kPthreadTOffset + reg().pthread_size;
    let mut base = 0x170000000u64;
    if q.nworkers as usize >= kMaxWorkers {
        return ptr::null_mut();
    }
    if vm::map_anon(&mut base, size, 0, 1 /*ANYWHERE*/, 3) != 0 {
        return ptr::null_mut();
    }
    vm::protect(base, vm::kPage, 0); // guard
    let w = Box::into_raw(Box::new(Worker {
        stack_base: base,
        port: ipc::kobject_port(mig::Kobj::kThread, 0),
        wake: AtomicI32::new(0),
        req: Request::default(),
        next_idle: ptr::null_mut(),
        serving_wl: 0,
        constrained: false,
    }));
    q.workers[q.nworkers as usize] = w;
    q.nworkers += 1;
    w
}

fn detached_attr(f: impl FnOnce(*const libc::pthread_attr_t) -> c_int) -> c_int {
    // SAFETY: a pthread_attr_t initialised, used and destroyed here.
    unsafe {
        let mut attr: libc::pthread_attr_t = core::mem::zeroed();
        libc::pthread_attr_init(&mut attr);
        libc::pthread_attr_setdetachstate(&mut attr, libc::PTHREAD_CREATE_DETACHED);
        libc::pthread_attr_setstacksize(&mut attr, 64 * 1024);
        let e = f(&attr);
        libc::pthread_attr_destroy(&mut attr);
        e
    }
}

// Called with g_wq_lock held: hands the request to an idle worker or starts one.
unsafe fn start_worker(rq: &Request) {
    // SAFETY: the caller holds g_wq_lock.
    let q = unsafe { wq() };
    let constrained = is_constrained(rq);
    if constrained && q.constrained >= kMaxConstrained {
        if (q.npending as usize) < kMaxPending {
            q.pending[q.npending as usize] = *rq;
            q.npending += 1;
        } else {
            logf!("ikernel: workqueue: constrained request dropped (queue full)");
        }
        return;
    }
    if q.idle.is_null() && q.nworkers - if q.idle.is_null() { 0 } else { 1 } >= kMaxThreads {
        if (q.npending as usize) < kMaxPending {
            q.pending[q.npending as usize] = *rq;
            q.npending += 1;
        }
        return;
    }
    if constrained {
        q.constrained += 1;
    }
    if !q.idle.is_null() {
        let w = q.idle;
        // SAFETY: an idle worker parked in park_until_request; its fields are ours under the lock.
        unsafe {
            q.idle = (*w).next_idle;
            (*w).constrained = constrained;
            (*w).req = *rq;
            (*w).wake.store(1, Ordering::Release);
            futex(&(*w).wake, FUTEX_WAKE_PRIVATE, 1);
        }
        return;
    }
    // SAFETY: under g_wq_lock.
    let w = unsafe { new_worker() };
    if w.is_null() {
        if constrained {
            q.constrained -= 1;
        }
        logf!("ikernel: workqueue: no worker available");
        return;
    }
    // SAFETY: w is new and not running yet.
    let port = unsafe {
        (*w).constrained = constrained;
        (*w).req = *rq;
        (*w).port
    };
    let s = Box::into_raw(Box::new(Start {
        regs: GuestRegs::default(),
        port,
        kevent_flags: rq.upcall_flags,
        worker: w,
        sigmask: 0,
    }));
    let e = detached_attr(|attr| {
        let mut t: libc::pthread_t = 0;
        create_host_thread(&mut t, attr, host_thread_main, s.cast())
    });
    if e != 0 {
        logf!("ikernel: workqueue: thread failed");
    }
    ilog!(kTrap, "  workq: new worker port %#x flags %#x", port, rq.upcall_flags);
}

fn worker_of(port: u32) -> *mut Worker {
    let _h = Hold::new(wq_lock());
    // SAFETY: under g_wq_lock.
    let q = unsafe { wq() };
    for &w in &q.workers[..q.nworkers as usize] {
        // SAFETY: workers are never freed.
        if unsafe { (*w).port } == port {
            return w;
        }
    }
    ptr::null_mut()
}

// Blocks until start_worker hands this worker a request (w->req).
fn park_until_request(w: *mut Worker) {
    {
        let _h = Hold::new(wq_lock());
        // SAFETY: under g_wq_lock; w is this thread's worker.
        let (q, w) = unsafe { (wq(), &mut *w) };
        if w.constrained {
            q.constrained -= 1;
            w.constrained = false;
        }
        // A waiting request this thread may run: take it instead of parking.
        for i in 0..q.npending as usize {
            let c = is_constrained(&q.pending[i]);
            if c && q.constrained >= kMaxConstrained {
                continue;
            }
            w.req = q.pending[i];
            q.pending.copy_within(i + 1..q.npending as usize, i);
            q.npending -= 1;
            if c {
                q.constrained += 1;
            }
            w.constrained = c;
            return;
        }
        w.wake.store(0, Ordering::SeqCst);
        w.next_idle = q.idle;
        q.idle = w;
    }
    // SAFETY: workers are never freed; wake is atomic.
    let wake = unsafe { &(*w).wake };
    while wake.load(Ordering::Acquire) == 0 {
        futex(wake, FUTEX_WAIT_PRIVATE, 0);
    }
}

fn wq_start_regs(w: *mut Worker, mut flags: u32, r: &mut GuestRegs) -> bool {
    if flags == 0 {
        // SAFETY: w is this thread's worker.
        flags = unsafe { (*w).req.upcall_flags };
    }
    wq_regs(w, flags, false, r, 0, 0)
}

fn restart(c: &mut Ctx, r: &GuestRegs) {
    // SAFETY: c.uc and c.th are the live frame and block of this call.
    unsafe {
        let m = &mut (*c.uc).uc_mcontext;
        m.regs = [0; 31];
        m.regs[..8].copy_from_slice(&r.x);
        m.regs[18] = r.x18;
        m.sp = r.sp;
        m.pc = r.pc;
        (*c.th).tsd = r.x18;
        set_port_slot(r.x18, (*c.th).thread_port);
    }
}

// WQOPS_THREAD_RETURN / THREAD_KEVENT_RETURN: apply returned changes, deliver more
// events at once if there are some, else park until a request arrives and restart
// _pthread_wqthread with REUSE by rewriting the saved context.
fn park_worker(c: &mut Ctx, changes: u64, nchanges: c_int, kevent_thread: bool, workloop: bool) {
    // SAFETY: c.th is this thread's block.
    let port = unsafe { (*c.th).thread_port };
    let w = worker_of(port);
    if w.is_null() {
        fatal!("workqueue: unknown worker %#x", port);
    }
    let mut r = GuestRegs::default();
    // SAFETY: w is this thread's worker (only it reads req outside the lock while running).
    let flags = |w: *mut Worker| unsafe { (*w).req.upcall_flags };
    if workloop {
        // Same workloop again if it still has work (its changes applied first).
        if wq_regs(w, flags(w) | kFlagWorkloop | kFlagKevent, true, &mut r, changes, nchanges) {
            restart(c, &r);
            return;
        }
        // SAFETY: as above.
        unsafe { (*w).serving_wl = 0 };
        loop {
            park_until_request(w);
            if wq_regs(w, flags(w), true, &mut r, 0, 0) {
                break;
            }
        }
        restart(c, &r);
        return;
    }
    if kevent_thread && wq_regs(w, flags(w) | kFlagKevent, true, &mut r, changes, nchanges) {
        // more events of the same kind: deliver at once
        restart(c, &r);
        return;
    }
    if !kevent_thread && nchanges != 0 {
        let mut ignored = GuestRegs::default();
        wq_regs(w, 0, true, &mut ignored, changes, nchanges);
    }
    loop {
        park_until_request(w);
        if wq_regs(w, flags(w), true, &mut r, 0, 0) {
            break;
        }
    }
    restart(c, &r);
}

/// A workloop has events or a thread request: make sure a thread will serve it.
pub fn workloop_request(id: u64, qos: i32) {
    // Called with the kevent lock held; one request per idle workloop (it is marked as
    // being served when a thread collects it).
    let mut q = 4u32;
    let qos_bits = ((qos as u32) >> 8) & 0x3fff;
    if qos_bits != 0 {
        q = qos_bits.trailing_zeros() + 1;
    }
    ilog!(kTrap, "  workq: workloop %#llx request qos %u", id as libc::c_ulonglong, q);
    let _h = Hold::new(wq_lock());
    let rq = Request { upcall_flags: 0x00040000 | 0x00004000 | q | kFlagKevent | kFlagWorkloop, wl_id: id };
    // SAFETY: under g_wq_lock.
    unsafe { start_worker(&rq) };
}

/// In a new process (fork) or after exec: forget the workqueue and workers of
/// the old image (their host threads are gone).
pub fn reset_after_fork() {
    // SAFETY: a forked child or a fresh image runs one thread: nothing holds or reads the lock.
    unsafe {
        ptr::write(g_wq_lock.get(), Lock::new());
        let q = wq();
        q.idle = ptr::null_mut();
        q.nworkers = 0;
        q.constrained = 0;
        q.npending = 0;
    }
    g_kevent_requested[0].store(false, Ordering::SeqCst);
    g_kevent_requested[1].store(false, Ordering::SeqCst);
    threads_retired_reset();
}

/// exec: other guest threads of the process end.
pub fn kill_others() {
    ilog!(kMissing, "execve: other threads of the old image are not stopped");
}

/// The workqueue kqueue has deliverable events: make sure a worker will collect them.
pub fn kevent_request(manager: bool) {
    if manager && g_manager_busy.load(Ordering::SeqCst) {
        return; // the busy manager collects on return
    }
    if g_kevent_requested[manager as usize].compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        return;
    }
    ilog!(kTrap, "  workq: kevent request%s", if manager { c" (manager)" } else { c"" }.as_ptr());
    let _h = Hold::new(wq_lock());
    // The manager thread carries no QoS; a kevent thread runs at default QoS (4).
    let rq = Request {
        upcall_flags: if manager {
            0x00040000 | kFlagKevent | kFlagManager
        } else {
            0x00040000 | 0x00004000 | 4 | kFlagKevent
        },
        wl_id: 0,
    };
    // SAFETY: under g_wq_lock.
    unsafe { start_worker(&rq) };
}

/// Starts a host thread that enters guest code with these registers.
pub fn spawn(r: &GuestRegs, thread_port: u32) {
    let cur = current_thread();
    let sigmask = if !cur.is_null() {
        // SAFETY: cur is the calling thread's live ThreadHost block.
        unsafe { (*cur).guest_sigmask }
    } else {
        0
    };
    let s = Box::into_raw(Box::new(Start {
        regs: *r,
        port: thread_port,
        kevent_flags: 0,
        worker: ptr::null_mut(),
        sigmask,
    }));
    detached_attr(|attr| {
        let mut t: libc::pthread_t = 0;
        create_host_thread(&mut t, attr, host_thread_main, s.cast())
    });
}

/// bsdthread_create(func, func_arg, stack, pthread, flags)
pub fn bsdthread_create(c: &mut Ctx, a: &[u64]) -> Sys {
    let _ = c;
    let mut flags = a[4] as u32;
    if flags & 0x01000000 == 0 {
        return Sys::fail(darwin::EINVAL_); // PTHREAD_START_CUSTOM
    }
    flags &= !0x20000000u32; // SUSPENDED
    flags |= 0x10000000; // TSD_BASE_SET
    let port = ipc::kobject_port(mig::Kobj::kThread, 0);
    let mut r = GuestRegs { pc: reg().thread_start, ..Default::default() };
    r.x[0] = a[3]; // pthread_t
    r.x[1] = port as u64;
    r.x[2] = a[0]; // func
    r.x[3] = a[1]; // arg
    r.x[4] = a[2]; // stack
    r.x[5] = flags as u64;
    r.sp = a[2];
    r.x18 = a[3] + reg().tsd_offset as u64;
    // The port is in the new thread's TSD before the call returns: pthread_join reads it
    // to tell a running thread from an exited one.
    // SAFETY: a[3] is the guest's pthread_t, mapped by libpthread before the call.
    unsafe { set_port_slot(r.x18, port) };
    spawn(&r, port);
    // SAFETY: as above.
    let sig = unsafe { (a[3] as *const u64).read_unaligned() };
    ilog!(
        kTrap,
        "  bsdthread_create: port %#x pthread %#llx sig %#llx flags %#x",
        port,
        a[3] as libc::c_ulonglong,
        sig as libc::c_ulonglong,
        flags
    );
    Sys::ok(a[3])
}

/// bsdthread_terminate(stackaddr, size, kthport, sem)
pub fn bsdthread_terminate(c: &mut Ctx, a: &[u64]) -> Sys {
    let _ = c;
    if a[0] != 0 && a[1] != 0 {
        vm::deallocate(a[0], a[1]);
    }
    if a[3] != 0 {
        ipc::semaphore_signal(a[3] as u32, false);
    }
    // The thread is gone: so is its port, and the right libpthread kept for it (a[2]) is
    // released, as XNU does here.
    if a[2] != 0 {
        ipc::kobject_destroy(a[2] as u32);
        ipc::port_deallocate(a[2] as u32);
    }
    // SAFETY: plain system calls.
    unsafe {
        if libc::gettid() == libc::getpid() {
            // The main thread (dispatch_main): a host leader that exits turns the process into
            // a zombie in /proc while its threads run on. Park it instead.
            loop {
                libc::pause();
            }
        }
        thread_retire();
        libc::pthread_exit(ptr::null_mut())
    }
}

/// workq_kernreturn(options, item, affinity, prio)
pub fn workq_kernreturn(c: &mut Ctx, a: &[u64]) -> Sys {
    let op = a[0] as u32;
    let x01 = |c: &Ctx| {
        // SAFETY: the live frame of this call.
        unsafe { Sys::ok2(*c.x(), *c.x().add(1)) } // keeps the new x0/x1
    };
    match op {
        0x020 | 0x030 => {
            // WQOPS_QUEUE_REQTHREADS(n = a[2], priority = a[3])
            let n = a[2] as c_int;
            let rq = Request { upcall_flags: upcall_from_priority(a[3]), wl_id: 0 };
            let _h = Hold::new(wq_lock());
            for _ in 0..n {
                // SAFETY: under g_wq_lock.
                unsafe { start_worker(&rq) };
            }
            Sys::ok(0)
        }
        0x004 => {
            // WQOPS_THREAD_RETURN: park; never returns to the caller
            park_worker(c, 0, 0, false, false);
            x01(c)
        }
        0x100 => {
            // WQOPS_THREAD_WORKLOOP_RETURN(eventlist, nevents)
            park_worker(c, a[1], a[2] as c_int, false, true);
            x01(c)
        }
        0x040 => {
            // WQOPS_THREAD_KEVENT_RETURN(eventlist, nevents)
            park_worker(c, a[1], a[2] as c_int, true, false);
            x01(c)
        }
        // QUEUE_NEWSPISUPP, SET_EVENT_MANAGER_PRIORITY, SETUP_DISPATCH
        0x010 | 0x080 | 0x400 => Sys::ok(0),
        0x200 => Sys::ok(0), // SHOULD_NARROW
        _ => {
            ilog!(kMissing, "workq_kernreturn op %#x", op);
            Sys::fail(darwin::ENOTSUP_)
        }
    }
}

// ---- realtime (OneiOS, owner decision 2026-12-12) ------------------------------------------------------------------
//
// Not in threads.cpp: iDroid keeps every thread timeshare (mig.cpp's thread_policy_set is a hint). In OneiOS, threads iOS
// itself marks realtime get SCHED_FIFO within 1..40: Mach THREAD_TIME_CONSTRAINT_POLICY (CoreAudio IO, Core Animation's
// render and display-link threads) and the realtime form of QoS USER_INTERACTIVE (HID event threads). xnuhost bounds
// it (runtime/xnuhost/src/ikernel_host/realtime.rs, the same mapping): RLIMIT_RTPRIO 40 (0 with ikernel-realtime=0),
// RLIMIT_RTTIME (SIGXCPU at the soft limit: realtime_demote), no CAP_SYS_NICE, kernel RT throttling kept on. A request
// the limits refuse just leaves the thread CFS. Callers: mig.rs (thread_policy_set, G3), bsd.rs (bsdthread_ctl QoS
// override, G1), signals.rs (SIGXCPU, G7).

pub const kRealtimeBandMin: c_int = 1;
pub const kRealtimeBandMax: c_int = 40;

/// What a thread of iOS asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RealtimeRequest {
    /// THREAD_TIME_CONSTRAINT_POLICY (flavor 2) or _WITH_PRIORITY (10), in nanoseconds.
    TimeConstraint { period_ns: u64, computation_ns: u64, constraint_ns: u64 },
    /// QoS USER_INTERACTIVE with the realtime flag.
    UserInteractiveRealtime,
    /// Anything else: timeshare.
    Other,
}

/// The SCHED_FIFO priority for a request, None for CFS: 40 for a constraint of at most 5 ms (audio IO), 30 for any
/// other time constraint (render server, display link), 20 for realtime USER_INTERACTIVE; a malformed constraint (no
/// computation, or more computation than constraint) stays CFS.
pub fn realtime_priority(r: RealtimeRequest) -> Option<c_int> {
    let p = match r {
        RealtimeRequest::TimeConstraint { period_ns: _, computation_ns, constraint_ns } => {
            if computation_ns == 0 || constraint_ns == 0 || computation_ns > constraint_ns {
                return None;
            }
            if constraint_ns <= 5_000_000 {
                40
            } else {
                30
            }
        }
        RealtimeRequest::UserInteractiveRealtime => 20,
        RealtimeRequest::Other => return None,
    };
    Some(p.clamp(kRealtimeBandMin, kRealtimeBandMax))
}

static g_realtime_refused: AtomicBool = AtomicBool::new(false);

/// Applies a request to host thread `host_tid` (0: the calling thread). SCHED_RESET_ON_FORK so a forked child starts
/// timeshare. Returns whether the thread is realtime now; a refusal (limits, ikernel-realtime=0) is logged once and the
/// thread is (or stays) timeshare.
pub fn realtime_request(host_tid: c_int, r: RealtimeRequest) -> bool {
    const SCHED_RESET_ON_FORK: c_int = 0x40000000;
    let (policy, prio) = match realtime_priority(r) {
        Some(p) => (libc::SCHED_FIFO, p),
        None => (crate::sys::SCHED_OTHER, 0),
    };
    let param = libc::sched_param { sched_priority: prio };
    // SAFETY: plain system call (the raw one: bionic's sched_setscheduler takes a pid, the kernel's takes any tid).
    let rc = unsafe { libc::syscall(libc::SYS_sched_setscheduler, host_tid, policy | SCHED_RESET_ON_FORK, &param) };
    if rc != 0 {
        let e = crate::sys::errno();
        if policy == libc::SCHED_FIFO && !g_realtime_refused.swap(true, Ordering::Relaxed) {
            logf!("ikernel: realtime: fifo %d refused for tid %d: errno %d (staying timeshare)", prio, host_tid, e);
        }
        return false;
    }
    ilog!(kTrap, "  realtime: tid %d %s %d", host_tid, if prio != 0 { c"fifo" } else { c"other" }.as_ptr(), prio);
    policy == libc::SCHED_FIFO
}

/// SIGXCPU (RLIMIT_RTTIME's soft limit): the calling thread ran realtime too long without blocking; it goes back to
/// timeshare for good.
pub fn realtime_demote() {
    // SAFETY: gettid has no precondition.
    let tid = unsafe { libc::gettid() };
    logf!("ikernel: realtime: tid %d over RLIMIT_RTTIME, back to timeshare", tid);
    realtime_request(0, RealtimeRequest::Other);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upcall_flags_from_priority() {
        // QoS class bit 3 (USER_INITIATED, 1 << (8 + 3)) -> qos 4; overcommit; cooperative.
        assert_eq!(upcall_from_priority(0x800), 0x00040000 | 0x00004000 | 4);
        assert_eq!(upcall_from_priority(0), 0x00040000 | 0x00004000 | 4);
        assert_eq!(upcall_from_priority(0x100 | 0x80000000), 0x00040000 | 0x00004000 | 1 | 0x00010000);
        assert_eq!(upcall_from_priority(0x2000 | 0x08000000), 0x00040000 | 0x00004000 | 6 | 0x01000000);
    }

    #[test]
    fn constrained_requests() {
        assert!(is_constrained(&Request { upcall_flags: 0x00044004, wl_id: 0 }));
        assert!(!is_constrained(&Request { upcall_flags: 0x00010000, wl_id: 0 }));
        assert!(!is_constrained(&Request { upcall_flags: kFlagKevent, wl_id: 0 }));
        assert!(!is_constrained(&Request { upcall_flags: kFlagWorkloop, wl_id: 0 }));
    }

    #[test]
    fn realtime_band() {
        let tc = |c, k| RealtimeRequest::TimeConstraint { period_ns: 0, computation_ns: c, constraint_ns: k };
        assert_eq!(realtime_priority(tc(1_000_000, 2_900_000)), Some(40));
        assert_eq!(realtime_priority(tc(4_000_000, 8_333_333)), Some(30));
        assert_eq!(realtime_priority(tc(0, 8_333_333)), None);
        assert_eq!(realtime_priority(tc(9_000_000, 8_333_333)), None);
        assert_eq!(realtime_priority(RealtimeRequest::UserInteractiveRealtime), Some(20));
        assert_eq!(realtime_priority(RealtimeRequest::Other), None);
    }
}
