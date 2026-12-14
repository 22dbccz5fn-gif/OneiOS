// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/ipc.h, kernel/ipc.cpp (G3). Mach IPC: ports, port sets, rights in the task's name space, messages and their
//! queues, mk_timer ports. One task for now (P1); everything is reachable through ids
//! rather than pointers so the tables can move to memory shared between processes (P2).
//!
//! C++ default arguments are explicit here: task_port_name(task, -1), kernel_send(..., 0), kobject_of(name, None),
//! peek(name, size, None).

use core::cell::{Cell, UnsafeCell};
use core::ffi::{c_char, c_int, c_long, c_void};
use core::mem::{offset_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};

use crate::global::Global;
use crate::log::{log_on, Log};
use crate::mig::Kobj;
use crate::signals::create_host_thread;
use crate::trap::Ctx;
use crate::{commpage, gpu, iosurface, lock, memobj, mig, proc, shm, sys, trap, vm};

// Fixed names of this task's kernel-object ports (as XNU hands them out at exec).
pub const kTaskName: u32 = 0x103;
pub const kHostName: u32 = 0x203;
pub const kHostPrivName: u32 = 0x303;
pub const kClockName: u32 = 0x403;

pub const kMaxTasks: c_int = 512;

/// How a thread is associated with an end: none (disassociates), the one thread, or
/// whichever thread waits (MELA_OPTION_ASSOCIATE_ON_WAIT). KERN_TERMINATED once it ended.
pub const kEventlinkNoThread: u8 = 0;
pub const kEventlinkThread: u8 = 1;
pub const kEventlinkOnWait: u8 = 2;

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
pub const MACH_RCV_PORT_CHANGED: u32 = 0x10004006;
pub const MACH_RCV_PORT_DIED: u32 = 0x10004009;

// Port rights (mach_port_type_t bits).
pub const TYPE_SEND: u32 = 1 << 16;
pub const TYPE_RECEIVE: u32 = 1 << 17;
pub const TYPE_SEND_ONCE: u32 = 1 << 18;
pub const TYPE_PORT_SET: u32 = 1 << 19;
pub const TYPE_DEAD_NAME: u32 = 1 << 20;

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

/// kevent hooks: a knote is told when its port or set gets a message.
pub type ReadyHook = fn(cookie: u64);

// ---- shared tables ---------------------------------------------------------------------

/// enum class Kind : uint8_t. Newtype (not Rust enum) because Port lives in zeroed shared memory.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
struct Kind(u8);

impl Kind {
    const kNormal: Kind = Kind(0);
    const kSet: Kind = Kind(1);
    const kTimer: Kind = Kind(2);
    const kKobj: Kind = Kind(3);
}

// right types carried by messages (as the receiver sees them)
const R_NONE: u8 = 0;
const R_RECEIVE: u8 = 16;
const R_SEND: u8 = 17;
const R_SEND_ONCE: u8 = 18;

const kDead: u32 = u32::MAX;

#[repr(C)]
struct Desc {
    type_: u8, // 0 port, 1 OOL, 2 OOL ports, 3 OOL volatile, 4 guarded port
    right: u8,
    copy: u8,
    dealloc: u8,
    port: u32, // port id (0: null, kDead: dead)
    count: u32,
    size: u64,
    data: *mut u8,   // OOL bytes (shared arena)
    ports: *mut u32, // OOL ports (shared arena)
    rights: *mut u8,
    guard_ctx: u64,
    guard_flags: u16,
}

#[repr(C)]
struct Msg {
    next: *mut Msg,
    bits: u32,
    id: u32,
    dest_right: u32,
    reply_port: u32,
    reply_right: u8,
    io_notifier: u64,         // the weak notifier reference carried by an IOKit callback
    starts_io_interest: bool, // the first descriptor owns the registration right
    owns_dest_send: bool,     // copyin acquired a destination send right, unlike synthetic timer and IOKit messages
    ndesc: u32,
    descs: *mut Desc,
    body: *mut u8,
    body_len: u32,
    sender_pid: i32,
    sender_uid: u32,
    sender_gid: u32, // effective, at send time
    sender_ruid: u32,
    sender_rgid: u32, // real, at send time
    sender_auid: i32, // audit user id at send time
    sender_asid: i32, // audit session id at send time
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NotifyRef {
    port: u32,
    gen: u32,
}

impl NotifyRef {
    fn is_set(self) -> bool {
        self.port != 0
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SoDnRef {
    task: u32,
    idx: u32,
}

const kInlineRefTasks: usize = 8;

#[repr(C)]
struct Port {
    // Preserved atomically across port slot reuse: a thread waking from shm::wait(&seq)
    // may still touch seq/waiters after this slot is recycled; gen distinguishes slot reuse.
    seq: AtomicU32,     // bumped on every arrival (shared futex)
    waiters: AtomicU32, // receivers and semaphore waiters on &seq
    gen: u32,           // bumped on every alloc_port(); distinguishes recycled slots
    used: bool,
    alive: bool,
    kind: Kind,
    kobj: Kobj,
    kobj_data: u64,
    interest_service: u32,      // retained provider port for kIoInterest
    interest_active: bool,      // the registration reply has been received
    interest_pending: *mut Msg, // callbacks held until registration reply copyout
    interest_tail: *mut Msg,
    interest_queued: bool, // a callback waits unread at the wake port: it says it all
    recv_task: i32,        // task holding the receive right (-1: none, in transit or kernel)
    receiver_epoch: u32,   // changes even if the right returns to the same task and name
    head: *mut Msg,
    tail: *mut Msg,
    count: u32,
    seqno: u32,
    // Port sets. A port can be a member of several (CFRunLoop puts its wake-up port into
    // the set of every mode): `sets` lists them, and a set lists its `members`. Both lists
    // live in the shared arena and grow as needed.
    sets: *mut u32,
    nsets: u32,
    cap_sets: u32,
    members: *mut u32,
    nmembers: u32,
    cap_members: u32,
    // Send-once names (not in rev(t)[id]) that have an armed dn_notify on this port.
    so_dn: *mut SoDnRef,
    nso_dn: u32,
    cap_so_dn: u32,
    srights: i32,
    mscount: u32,
    ns_notify: NotifyRef,
    context: u64,
    hook_task: i32, // task whose kevent watches this port (-1: none)
    hook_cookie: u64,
    hook_posted: bool, // it is in that task's ring, not yet taken out by the watcher
    deadline: u64,
    armed: bool,
    // An eventlink's end (kobj_data: its count): the other end; how a thread is associated
    // with this one (kEventlink*: ipc.h), and the association's generation, which each
    // disassociation moves on; and whether a wait is pending on it.
    el_peer: u32,
    el_peer_gen: u32,
    el_assoc: u8,
    el_assoc_gen: u32,
    el_waiting: bool,
    pd_notify: NotifyRef, // MACH_NOTIFY_PORT_DESTROYED: where the receive right goes when it would die
    owner_task: i32,      // kernel objects that are a task's (its threads, its semaphores): that
    // task; they end with it. -1: none
    owner_prev: u32,
    owner_next: u32, // intrusive list on owner_task's owned_head
    // Tasks currently holding a rev(t)[id] entry for this port. Most ports have 1-2 holders,
    // so kill_port() touches only those instead of scanning all task_hi rev tables.
    ref_tasks: [i16; kInlineRefTasks],
    nref_tasks: u8,
    ref_overflow: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Entry {
    used: bool,
    recv: bool,
    pset: bool,
    port: u32,
    port_gen: u32,
    send_urefs: u32,
    sonce: u32,
    dead_urefs: u32,
    dn_notify: NotifyRef,
    was_port: u32, // a dead name: the port it named (diagnostics)
}

const kMaxPorts: usize = 1 << 16;
const kMaxNames: usize = 1 << 16;
const kRing: usize = 1024;

#[repr(C)]
struct Task {
    used: bool,
    pid: i32,
    task_port: u32,       // port id of its task port
    special: [u32; 16],   // special ports (port ids, a send right each)
    registered: [u32; 3], // mach_ports_register / PSPA_REGISTERED_PORTS
    name_next: u32,
    name_hi: u32,       // one past highest name index ever allocated in this task
    events: AtomicU32,  // kevent notifications for this task (shared futex)
    waiters: AtomicU32, // watch_main threads currently sleeping on &events
    ring: [u32; kRing], // ports whose watcher must be told (by port id), each once
    ring_head: u32,
    ring_tail: u32,
    ring_overflow: bool, // one did not fit: the watcher looks at every port it watches
    owned: u32,          // ports with owner_task == this task
    owned_head: u32,     // head of intrusive doubly-linked list of owned ports
    ever_used: bool,     // slot has been allocated at least once
}

// Only modem registrations need a session-wide fanout. Keep the callback data
// in the same arena as the notifier, never in a registering process's heap.
struct ModemInterest {
    key: u64,
    service: crate::baseband::ServiceKind,
    refs: [u64; 8],
    next: *mut ModemInterest,
}

#[repr(C)]
struct Ipc {
    lock: shm::Lock,
    modem_interests: *mut ModemInterest,
    port_hi: u32,        // one past highest port id ever allocated (1..kMaxPorts)
    port_free_head: u32, // FIFO ring head of recycled port ids
    port_free_tail: u32, // FIFO ring tail of recycled port ids
    task_hi: u32,        // one past highest task slot ever allocated
    host_port: u32,
    host_priv_port: u32,
    clock_port: u32,
    host_special: [u32; 64], // host special ports set by launchd (port ids, a send right each)
    port_free_q: [u32; kMaxPorts], // O(1) FIFO reuse maximizes reuse distance (avoids send-once/queued ABA)
    ports: [Port; kMaxPorts],
    tasks: [Task; kMaxTasks as usize],
}

static g: Global<*mut Ipc> = Global::new(ptr::null_mut()); // shared
static g_names_all: Global<*mut Entry> = Global::new(ptr::null_mut()); // [kMaxTasks][kMaxNames], shared
static g_rev_all: Global<*mut u32> = Global::new(ptr::null_mut()); // [kMaxTasks][kMaxPorts]: port id -> name index
static g_task: AtomicI32 = AtomicI32::new(-1); // this process's task

#[inline]
fn ipc_g() -> *mut Ipc {
    // SAFETY: g is initialized once in init() before any IPC call and inherited across fork.
    unsafe { *g.get() }
}

#[inline]
fn port_ptr(id: u32) -> *mut Port {
    // SAFETY: id < kMaxPorts; addr_of_mut! avoids creating &mut Ipc.
    unsafe { ptr::addr_of_mut!((*ipc_g()).ports).cast::<Port>().add(id as usize) }
}

#[inline]
fn port_id(p: *const Port) -> u32 {
    // SAFETY: p points into g->ports.
    unsafe {
        let base = ptr::addr_of!((*ipc_g()).ports).cast::<Port>();
        p.offset_from(base) as u32
    }
}

#[inline]
fn task_ptr(t: c_int) -> *mut Task {
    // SAFETY: 0 <= t < kMaxTasks; addr_of_mut! avoids creating &mut Ipc.
    unsafe { ptr::addr_of_mut!((*ipc_g()).tasks).cast::<Task>().add(t as usize) }
}

#[inline]
fn cur_task() -> c_int {
    g_task.load(Ordering::Relaxed)
}

// Collects futex words to wake AFTER g->lock is released so SYS_futex(FUTEX_WAKE) never
// runs inside the global critical section and woken threads don't convoy onto g->lock.
// Duplicate task/port wakeups within a locked batch are coalesced while preserving broadcast
// semantics (`WakeItem::ALL`) and accumulating single-waiter wake counts (`count`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WakeItem {
    addr: *const AtomicU32,
    /// `WakeItem::ALL` for broadcast (`FUTEX_WAKE` all), otherwise number of single-waiter wakes.
    count: u32,
}

impl WakeItem {
    const ALL: u32 = u32::MAX;

    const fn empty() -> Self {
        Self { addr: ptr::null(), count: 0 }
    }

    const fn new(addr: *const AtomicU32, all: bool) -> Self {
        Self { addr, count: if all { Self::ALL } else { 1 } }
    }

    fn merge(&mut self, all: bool) {
        if all || self.count == Self::ALL {
            self.count = Self::ALL;
        } else {
            self.count = self.count.saturating_add(1).min(c_int::MAX as u32);
        }
    }
}

const kWakeMax: usize = 32;

struct WakeBatch {
    items: [WakeItem; kWakeMax],
    n: usize,
    extra: Vec<WakeItem>,
}

impl WakeBatch {
    const fn new() -> Self {
        Self { items: [WakeItem::empty(); kWakeMax], n: 0, extra: Vec::new() }
    }

    fn push(&mut self, w: *const AtomicU32, all: bool) {
        for i in 0..self.n {
            if self.items[i].addr == w {
                self.items[i].merge(all);
                return;
            }
        }
        for item in &mut self.extra {
            if item.addr == w {
                item.merge(all);
                return;
            }
        }
        if self.n < kWakeMax {
            self.items[self.n] = WakeItem::new(w, all);
            self.n += 1;
        } else {
            self.extra.push(WakeItem::new(w, all));
        }
    }

    fn take_into(&mut self, dst: &mut WakeBatch) {
        if self.n > 0 {
            dst.n = self.n;
            dst.items[..self.n].copy_from_slice(&self.items[..self.n]);
            self.n = 0;
        }
        if !self.extra.is_empty() {
            core::mem::swap(&mut dst.extra, &mut self.extra);
        }
    }

    fn flush_with(&mut self, mut wake_fn: impl FnMut(*const AtomicU32, u32)) {
        for i in 0..self.n {
            wake_fn(self.items[i].addr, self.items[i].count);
        }
        for item in &self.extra {
            wake_fn(item.addr, item.count);
        }
        self.n = 0;
        self.extra.clear();
    }

    fn flush(&mut self) {
        self.flush_with(|addr, count| {
            // SAFETY: addr points to a live AtomicU32 in the shared arena.
            let atom = unsafe { &*addr };
            if count == WakeItem::ALL {
                shm::futex_wake_all(atom);
            } else if count == 1 {
                shm::futex_wake_one(atom);
            } else {
                lock::futex_call(atom.as_ptr().cast(), libc::FUTEX_WAKE, count as c_int, ptr::null());
            }
        });
    }
}

// Collects IOSurface ids whose last send right vanished so iosurface::port_gone (which may
// invoke blocking GPU RPCs or fallocate) runs after g->lock is released.
const kGoneSurfacesInline: usize = 16;

struct GoneSurfaces {
    ids: [u32; kGoneSurfacesInline],
    n: usize,
    extra: Vec<u32>,
}

impl GoneSurfaces {
    const fn new() -> Self {
        Self { ids: [0; kGoneSurfacesInline], n: 0, extra: Vec::new() }
    }

    fn push(&mut self, id: u32) {
        if self.n < kGoneSurfacesInline {
            self.ids[self.n] = id;
            self.n += 1;
        } else {
            self.extra.push(id);
        }
    }

    fn flush(&mut self) {
        for i in 0..self.n {
            iosurface::port_gone(self.ids[i]);
        }
        for &id in &self.extra {
            iosurface::port_gone(id);
        }
        self.n = 0;
        self.extra.clear();
    }
}

thread_local! {
    static G_WAKES: UnsafeCell<WakeBatch> = const { UnsafeCell::new(WakeBatch::new()) };
    static G_GONE_SURFACES: UnsafeCell<GoneSurfaces> = const { UnsafeCell::new(GoneSurfaces::new()) };
    static G_IN_HOLD: Cell<bool> = const { Cell::new(false) };
}

fn wake_enqueue(w: *const AtomicU32, all: bool) {
    let in_hold = G_IN_HOLD.with(Cell::get);
    if in_hold {
        G_WAKES.with(|c| {
            // SAFETY: thread-local, accessed only by this thread while G_IN_HOLD is true.
            unsafe { (*c.get()).push(w, all) };
        });
    } else {
        // SAFETY: w points to a live AtomicU32 in the shared arena.
        let atom = unsafe { &*w };
        if all {
            shm::futex_wake_all(atom);
        } else {
            shm::futex_wake_one(atom);
        }
    }
}

fn gone_surface_enqueue(sid: u32) {
    let in_hold = G_IN_HOLD.with(Cell::get);
    if in_hold {
        G_GONE_SURFACES.with(|c| {
            // SAFETY: thread-local, accessed only by this thread while G_IN_HOLD is true.
            unsafe { (*c.get()).push(sid) };
        });
    } else {
        iosurface::port_gone(sid);
    }
}

struct IpcHold;

impl IpcHold {
    fn new() -> Self {
        // SAFETY: g is initialized by init(); lock() synchronizes access to g.
        unsafe { (*ptr::addr_of!((*ipc_g()).lock)).lock() };
        G_IN_HOLD.with(|b| b.set(true));
        Self
    }
}

impl Drop for IpcHold {
    fn drop(&mut self) {
        G_IN_HOLD.with(|b| b.set(false));
        let mut batch = WakeBatch::new();
        G_WAKES.with(|c| {
            // SAFETY: thread-local, G_IN_HOLD is now false.
            unsafe { (*c.get()).take_into(&mut batch) };
        });
        let mut surfaces = GoneSurfaces::new();
        G_GONE_SURFACES.with(|c| {
            // SAFETY: thread-local, G_IN_HOLD is now false.
            unsafe {
                let src = &mut *c.get();
                if src.n > 0 || !src.extra.is_empty() {
                    surfaces.n = src.n;
                    surfaces.ids[..src.n].copy_from_slice(&src.ids[..src.n]);
                    src.n = 0;
                    core::mem::swap(&mut surfaces.extra, &mut src.extra);
                }
            }
        });
        // SAFETY: paired with lock() in new().
        unsafe { (*ptr::addr_of!((*ipc_g()).lock)).unlock() };
        batch.flush();
        surfaces.flush();
    }
}

fn names(t: c_int) -> *mut Entry {
    // SAFETY: g_names_all holds kMaxTasks * kMaxNames entries.
    unsafe { (*g_names_all.get()).add((t as usize) * kMaxNames) }
}

fn rev(t: c_int) -> *mut u32 {
    // SAFETY: g_rev_all holds kMaxTasks * kMaxPorts entries.
    unsafe { (*g_rev_all.get()).add((t as usize) * kMaxPorts) }
}

fn note_rev_task(p: *mut Port, t: c_int) {
    // SAFETY: caller holds g->lock and p is a valid port slot.
    unsafe {
        if (*p).ref_overflow {
            return;
        }
        let n = (*p).nref_tasks as usize;
        for i in 0..n {
            if (*p).ref_tasks[i] == t as i16 {
                return;
            }
        }
        if n < kInlineRefTasks {
            (*p).ref_tasks[n] = t as i16;
            (*p).nref_tasks = (n + 1) as u8;
        } else {
            (*p).ref_overflow = true;
        }
    }
}

fn remove_rev_task(p: *mut Port, t: c_int) {
    // SAFETY: caller holds g->lock and p is a valid port slot.
    unsafe {
        if (*p).ref_overflow {
            return;
        }
        let n = (*p).nref_tasks as usize;
        for i in 0..n {
            if (*p).ref_tasks[i] == t as i16 {
                let last = n - 1;
                (*p).nref_tasks = last as u8;
                (*p).ref_tasks[i] = (*p).ref_tasks[last];
                return;
            }
        }
    }
}

fn set_rev(t: c_int, id: u32, idx: u32) {
    // SAFETY: caller holds g->lock; t < kMaxTasks, id < kMaxPorts.
    unsafe {
        *rev(t).add(id as usize) = idx;
    }
    note_rev_task(port_ptr(id), t);
}

fn clear_rev(t: c_int, id: u32, expected_idx: u32) {
    if id != 0 && id != kDead {
        // SAFETY: caller holds g->lock; id < kMaxPorts.
        let r = unsafe { rev(t).add(id as usize) };
        if unsafe { *r } == expected_idx {
            unsafe { *r = 0 };
            let p = port_ptr(id);
            if unsafe { (*p).used } {
                remove_rev_task(p, t);
            }
        }
    }
}

#[inline]
fn name_of(index: u32) -> u32 {
    (index << 8) | 3
}

#[inline]
fn index_of(name: u32) -> u32 {
    name >> 8
}

fn entry_in(t: c_int, name: u32) -> *mut Entry {
    if name == 0 || name == kDead || (name & 0xFF) != 3 {
        return ptr::null_mut();
    }
    let i = index_of(name) as usize;
    if i < kMaxNames {
        // SAFETY: caller holds g->lock; i < kMaxNames.
        let e = unsafe { names(t).add(i) };
        if unsafe { (*e).used } {
            return e;
        }
    }
    ptr::null_mut()
}

fn entry(name: u32) -> *mut Entry {
    entry_in(cur_task(), name)
}

fn free_port(id: u32) {
    let p = port_ptr(id);
    // SAFETY: caller holds g->lock.
    unsafe {
        if !(*p).used {
            return;
        }
        (*p).used = false;
        let ig = ipc_g();
        let tail = (*ig).port_free_tail as usize;
        *ptr::addr_of_mut!((*ig).port_free_q).cast::<u32>().add(tail) = id;
        (*ig).port_free_tail = ((tail + 1) & (kMaxPorts - 1)) as u32;
    }
}

fn alloc_port(kind: Kind) -> u32 {
    let ig = ipc_g();
    // SAFETY: caller holds g->lock.
    let id = unsafe {
        if ((*ig).port_hi as usize) < kMaxPorts {
            let v = (*ig).port_hi;
            (*ig).port_hi += 1;
            v
        } else if (*ig).port_free_head != (*ig).port_free_tail {
            let head = (*ig).port_free_head as usize;
            let v = *ptr::addr_of!((*ig).port_free_q).cast::<u32>().add(head);
            (*ig).port_free_head = ((head + 1) & (kMaxPorts - 1)) as u32;
            v
        } else {
            0
        }
    };
    if id != 0 {
        let p = port_ptr(id);
        // SAFETY: caller holds g->lock; reset all non-atomic fields while leaving seq, waiters, and gen intact.
        unsafe {
            let off = offset_of!(Port, used);
            ptr::write_bytes(p.cast::<u8>().add(off), 0, size_of::<Port>() - off);
            (*p).gen = (*p).gen.wrapping_add(1);
            if (*p).gen == 0 {
                (*p).gen = 1;
            }
            (*ptr::addr_of!((*p).seq)).fetch_add(1, Ordering::Release);
            (*p).used = true;
            (*p).alive = true;
            (*p).kind = kind;
            (*p).recv_task = -1;
            (*p).hook_task = -1;
            (*p).owner_task = -1;
        }
        return id;
    }
    // Who holds the table: ports by kind and kernel-object type, and those nobody can name.
    let mut by = [[0u32; 16]; 4];
    let mut orphans = 0u32;
    for pid in 1..kMaxPorts as u32 {
        let p = port_ptr(pid);
        // SAFETY: caller holds g->lock.
        unsafe {
            if !(*p).used {
                continue;
            }
            by[((*p).kind.0 as usize) & 3][((*p).kobj.0 as usize) & 15] += 1;
            if (*p).srights == 0 && (*p).recv_task < 0 {
                orphans += 1;
            }
        }
    }
    for (k, row) in by.iter().enumerate() {
        for (o, &cnt) in row.iter().enumerate() {
            if cnt != 0 {
                logf!("ikernel: ports kind %d kobj %d: %u", k as c_int, o as c_int, cnt);
            }
        }
    }
    logf!("ikernel: ports without a receiver or send rights: %u", orphans);
    fatal!("ipc: out of ports");
}

fn port_key(id: u32) -> u64 {
    // SAFETY: caller holds g->lock; id < kMaxPorts.
    let gen = unsafe { (*port_ptr(id)).gen };
    ((gen as u64) << 32) | (id as u64)
}

fn port_for_key(key: u64) -> u32 {
    let id = key as u32;
    if id == 0 || (id as usize) >= kMaxPorts {
        return 0;
    }
    let p = port_ptr(id);
    // SAFETY: caller holds g->lock.
    if unsafe { !(*p).used || !(*p).alive } || port_key(id) != key {
        return 0;
    }
    id
}

fn alloc_name_in(t: c_int, want: u32) -> u32 {
    let tbl = names(t);
    let tk = task_ptr(t);
    if want != 0 {
        let idx = index_of(want);
        // SAFETY: caller holds g->lock; want is a valid fixed name (< kMaxNames).
        unsafe {
            let e = tbl.add(idx as usize);
            *e = Entry::default();
            (*e).used = true;
            if idx + 1 > (*tk).name_hi {
                (*tk).name_hi = idx + 1;
            }
        }
        return want;
    }
    for _ in 0..kMaxNames {
        // SAFETY: caller holds g->lock.
        let i = unsafe {
            let v = (*tk).name_next;
            (*tk).name_next += 1;
            if (*tk).name_next as usize >= kMaxNames {
                (*tk).name_next = 0x10;
            }
            v
        };
        if i < 0x10 {
            continue;
        }
        // SAFETY: caller holds g->lock; i < kMaxNames.
        unsafe {
            let e = tbl.add(i as usize);
            if !(*e).used {
                *e = Entry::default();
                (*e).used = true;
                if i + 1 > (*tk).name_hi {
                    (*tk).name_hi = i + 1;
                }
                return name_of(i);
            }
        }
    }
    fatal!("ipc: out of names");
}

fn owner_link(t: c_int, id: u32) {
    let tk = task_ptr(t);
    let p = port_ptr(id);
    // SAFETY: caller holds g->lock.
    unsafe {
        (*p).owner_task = t;
        (*p).owner_prev = 0;
        (*p).owner_next = (*tk).owned_head;
        if (*tk).owned_head != 0 {
            (*port_ptr((*tk).owned_head)).owner_prev = id;
        }
        (*tk).owned_head = id;
        (*tk).owned += 1;
    }
}

fn owner_unlink(id: u32) {
    let p = port_ptr(id);
    // SAFETY: caller holds g->lock.
    unsafe {
        let t = (*p).owner_task;
        if t < 0 {
            return;
        }
        let tk = task_ptr(t);
        if (*p).owner_prev != 0 {
            (*port_ptr((*p).owner_prev)).owner_next = (*p).owner_next;
        } else if (*tk).owned_head == id {
            (*tk).owned_head = (*p).owner_next;
        }
        if (*p).owner_next != 0 {
            (*port_ptr((*p).owner_next)).owner_prev = (*p).owner_prev;
        }
        (*p).owner_prev = 0;
        (*p).owner_next = 0;
        (*p).owner_task = -1;
        if (*tk).owned != 0 {
            (*tk).owned -= 1;
        }
    }
}

fn alloc_name(want: u32) -> u32 {
    alloc_name_in(cur_task(), want)
}

fn port_alive(id: u32, gen: u32) -> bool {
    if id == 0 || id == kDead {
        return false;
    }
    let p = port_ptr(id);
    // SAFETY: caller holds g->lock.
    unsafe { (*p).used && (*p).alive && (*p).gen == gen }
}

fn make_notify_ref(id: u32) -> NotifyRef {
    if id == 0 || id == kDead {
        return NotifyRef::default();
    }
    let p = port_ptr(id);
    // SAFETY: caller holds g->lock.
    unsafe {
        if !(*p).used || !(*p).alive {
            return NotifyRef::default();
        }
        NotifyRef { port: id, gen: (*p).gen }
    }
}

fn notify_alive(r: NotifyRef) -> bool {
    port_alive(r.port, r.gen)
}

fn so_dn_add(p: *mut Port, t: c_int, idx: u32) {
    let task = t as u32;
    // SAFETY: caller holds g->lock; so_dn lives in the shared arena.
    unsafe {
        for i in 0..(*p).nso_dn as usize {
            let cur = *(*p).so_dn.add(i);
            if cur.task == task && cur.idx == idx {
                return;
            }
        }
        if (*p).nso_dn == (*p).cap_so_dn {
            let grown_cap = if (*p).cap_so_dn != 0 { (*p).cap_so_dn * 2 } else { 4 };
            let grown = shm::make::<SoDnRef>(grown_cap as usize);
            if (*p).nso_dn != 0 {
                ptr::copy_nonoverlapping((*p).so_dn, grown, (*p).nso_dn as usize);
            }
            if !(*p).so_dn.is_null() {
                shm::free((*p).so_dn.cast());
            }
            (*p).so_dn = grown;
            (*p).cap_so_dn = grown_cap;
        }
        let n = (*p).nso_dn as usize;
        *(*p).so_dn.add(n) = SoDnRef { task, idx };
        (*p).nso_dn += 1;
    }
}

fn so_dn_remove(p: *mut Port, t: c_int, idx: u32) {
    let task = t as u32;
    // SAFETY: caller holds g->lock.
    unsafe {
        for i in 0..(*p).nso_dn as usize {
            let cur = *(*p).so_dn.add(i);
            if cur.task == task && cur.idx == idx {
                (*p).nso_dn -= 1;
                *(*p).so_dn.add(i) = *(*p).so_dn.add((*p).nso_dn as usize);
                return;
            }
        }
    }
}

fn detach_dn_notify(t: c_int, idx: u32, e: *mut Entry) {
    // SAFETY: caller holds g->lock.
    unsafe {
        if !(*e).dn_notify.is_set() {
            return;
        }
        let ep = (*e).port;
        if ep != 0 && ep != kDead && *rev(t).add(ep as usize) != idx && port_alive(ep, (*e).port_gen) {
            so_dn_remove(port_ptr(ep), t, idx);
        }
        (*e).dn_notify = NotifyRef::default();
    }
}

fn free_name_in(t: c_int, name: u32) {
    let e = entry_in(t, name);
    if e.is_null() {
        return;
    }
    let idx = index_of(name);
    // SAFETY: caller holds g->lock.
    let (dn, ep) = unsafe { ((*e).dn_notify, (*e).port) };
    detach_dn_notify(t, idx, e);
    clear_rev(t, ep, idx);
    // SAFETY: caller holds g->lock.
    unsafe { *e = Entry::default() };
    if dn.is_set() {
        notify(dn, 65 /*MACH_NOTIFY_PORT_DELETED*/, name);
    }
}

fn free_name(name: u32) {
    free_name_in(cur_task(), name);
}

fn post_hook(p: *mut Port, id: u32) {
    // SAFETY: caller holds g->lock.
    let hook_task = unsafe { (*p).hook_task };
    if hook_task < 0 {
        return;
    }
    let t = task_ptr(hook_task);
    // A port is in the ring once however many messages arrive before the watcher runs (a
    // busy system keeps it waiting), and what does not fit is not forgotten: a message
    // whose arrival nobody hears of stays in its port for good.
    // SAFETY: caller holds g->lock.
    unsafe {
        let was_posted = (*p).hook_posted;
        if !was_posted {
            let next = ((*t).ring_tail as usize + 1) % kRing;
            if next != (*t).ring_head as usize {
                (*t).ring[(*t).ring_tail as usize] = id;
                (*t).ring_tail = next as u32;
                (*p).hook_posted = true;
            } else {
                (*t).ring_overflow = true;
            }
        }
        let events = ptr::addr_of!((*t).events);
        (*events).fetch_add(1, Ordering::Release);
        // When `was_posted` is already true, `id` is already queued in `(*t).ring` (`ring_head != ring_tail`)
        // and the earlier transition already woke/signaled the task watcher; skip redundant futex wakes while
        // preserving `events` sequence increments. Multiple distinct ports targeting the same task coalesce in
        // `WakeBatch` before `g->lock` is released.
        if !was_posted && (*ptr::addr_of!((*t).waiters)).load(Ordering::Relaxed) > 0 {
            wake_enqueue(events, true);
        }
    }
}

fn wake(id: u32, all: bool) {
    let p = port_ptr(id);
    // SAFETY: caller holds g->lock.
    unsafe {
        let seq = ptr::addr_of!((*p).seq);
        (*seq).fetch_add(1, Ordering::Release);
        if (*ptr::addr_of!((*p).waiters)).load(Ordering::Relaxed) > 0 {
            wake_enqueue(seq, all);
        }
    }
    post_hook(p, id);
}

// Lists of port ids in the shared arena (a port's sets, a set's members).
unsafe fn list_add(list: *mut *mut u32, n: *mut u32, cap: *mut u32, v: u32) {
    // SAFETY: caller holds g->lock and passes valid field pointers inside a Port.
    unsafe {
        if *n == *cap {
            let grown_cap = if *cap != 0 { *cap * 2 } else { 4 };
            let grown = shm::make::<u32>(grown_cap as usize);
            if *n != 0 {
                ptr::copy_nonoverlapping(*list, grown, *n as usize);
            }
            if !(*list).is_null() {
                shm::free((*list).cast());
            }
            *list = grown;
            *cap = grown_cap;
        }
        *(*list).add(*n as usize) = v;
        *n += 1;
    }
}

unsafe fn list_remove(list: *mut u32, n: *mut u32, v: u32) -> bool {
    // SAFETY: caller holds g->lock; list has at least *n elements when *n > 0.
    unsafe {
        let len = *n as usize;
        for i in 0..len {
            if *list.add(i) == v {
                *n -= 1;
                *list.add(i) = *list.add(*n as usize);
                return true;
            }
        }
        false
    }
}

unsafe fn list_free(list: *mut *mut u32, n: *mut u32, cap: *mut u32) {
    // SAFETY: caller holds g->lock.
    unsafe {
        if !(*list).is_null() {
            shm::free((*list).cast());
        }
        *list = ptr::null_mut();
        *n = 0;
        *cap = 0;
    }
}

fn in_set(p: *const Port, set_id: u32) -> bool {
    // SAFETY: caller holds g->lock.
    unsafe {
        for i in 0..(*p).nsets as usize {
            if *(*p).sets.add(i) == set_id {
                return true;
            }
        }
        false
    }
}

// Port `id` leaves every set it is a member of.
fn leave_sets(id: u32) {
    let p = port_ptr(id);
    // SAFETY: caller holds g->lock.
    unsafe {
        for i in 0..(*p).nsets as usize {
            let s = port_ptr(*(*p).sets.add(i));
            list_remove((*s).members, ptr::addr_of_mut!((*s).nmembers), id);
        }
        list_free(ptr::addr_of_mut!((*p).sets), ptr::addr_of_mut!((*p).nsets), ptr::addr_of_mut!((*p).cap_sets));
    }
}

// Like ipc_port_clear_receiver, detach the old receiver under the IPC lock. Launchd
// may keep a send name when a service checks in. Requests stay on the port, but its
// old sets, watcher and blocked receivers must no longer be able to take them.
fn detach_receiver(id: u32) {
    leave_sets(id);
    let p = port_ptr(id);
    // SAFETY: caller holds g->lock and owns the live receive right.
    unsafe {
        (*p).recv_task = -1;
        (*p).receiver_epoch = (*p).receiver_epoch.wrapping_add(1);
        (*p).hook_task = -1;
        (*p).hook_cookie = 0;
        (*p).hook_posted = false;
        (*p).mscount = 0;
        (*p).seqno = 0;
        (*p).context = 0;
    }
    wake(id, true);
}

// A port set ends: its members are members of it no longer, its slot is free.
fn destroy_set(set_id: u32, wake_self: bool) {
    let s = port_ptr(set_id);
    // SAFETY: caller holds g->lock.
    unsafe {
        if !(*s).used {
            return;
        }
        for i in 0..(*s).nmembers as usize {
            let m = port_ptr(*(*s).members.add(i));
            list_remove((*m).sets, ptr::addr_of_mut!((*m).nsets), set_id);
        }
        list_free(
            ptr::addr_of_mut!((*s).members),
            ptr::addr_of_mut!((*s).nmembers),
            ptr::addr_of_mut!((*s).cap_members),
        );
        (*s).alive = false;
        (*s).recv_task = -1;
        (*s).hook_task = -1;
        if wake_self {
            wake(set_id, true);
        } else {
            (*ptr::addr_of!((*s).seq)).fetch_add(1, Ordering::Release);
        }
    }
    free_port(set_id);
}

// A notification from the kernel: header + NDR + one u32 (mscount / name).
fn notify(r: NotifyRef, msgid: u32, value: u32) {
    if !notify_alive(r) {
        return;
    }
    let m = shm::make::<Msg>(1);
    const kNdr: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];
    // SAFETY: m and body are freshly allocated in the shared arena.
    unsafe {
        (*m).id = msgid;
        (*m).dest_right = R_SEND_ONCE as u32;
        (*m).body_len = 12;
        (*m).body = shm::alloc(12).cast::<u8>();
        ptr::copy_nonoverlapping(kNdr.as_ptr(), (*m).body, 8);
        ptr::copy_nonoverlapping(value.to_ne_bytes().as_ptr(), (*m).body.add(8), 4);
    }
    enqueue(r.port, m);
}

// The callbacks of a released notifier (key) still queued at its wake port: they go with
// it, and other registrations' messages on the same port stay.
fn drop_io_callbacks(wake_id: u32, key: u64) {
    if wake_id == 0 {
        return;
    }
    let p = port_ptr(wake_id);
    // SAFETY: caller holds g->lock.
    unsafe {
        let mut prev: *mut Msg = ptr::null_mut();
        let mut m = (*p).head;
        while !m.is_null() {
            let next = (*m).next;
            if (*m).io_notifier == key {
                if !prev.is_null() {
                    (*prev).next = next;
                } else {
                    (*p).head = next;
                }
                if (*p).tail == m {
                    (*p).tail = prev;
                }
                (*p).count -= 1;
                destroy_msg(m);
            } else {
                prev = m;
            }
            m = next;
        }
    }
}

// Kernel objects that exist only as the handle a task holds (the kernel keeps no id of
// its own to them): the port goes with its last send right.
fn handle_object(k: Kobj) -> bool {
    k == Kobj::kIoObject
        || k == Kobj::kIoIterator
        || k == Kobj::kIoConnect
        || k == Kobj::kIoInterest
        || k == Kobj::kIoMain
        || k == Kobj::kMemEntry
        || k == Kobj::kIoSurface
        || k == Kobj::kVoucher
        || k == Kobj::kEventlink
        || k == Kobj::kTaskIdentityToken
}

// The other end of eventlink end `p`, while it is alive.
fn eventlink_peer(p: *const Port) -> *mut Port {
    // SAFETY: caller holds g->lock.
    unsafe {
        let peer_id = (*p).el_peer;
        if peer_id == 0 {
            return ptr::null_mut();
        }
        let q = port_ptr(peer_id);
        if (*q).used
            && (*q).alive
            && (*q).gen == (*p).el_peer_gen
            && (*q).kind == Kind::kKobj
            && (*q).kobj == Kobj::kEventlink
        {
            q
        } else {
            ptr::null_mut()
        }
    }
}

// Ends the eventlink `p` is an end of, as XNU's ipc_eventlink_destroy does: both ends stay
// ports (their names good until their own rights go), but no longer link, and their waiters
// return KERN_TERMINATED, as every later wait and signal does.
fn eventlink_end(p: *mut Port) {
    let q = eventlink_peer(p);
    if !q.is_null() {
        // SAFETY: caller holds g->lock.
        unsafe { (*q).el_peer = 0 };
        wake(port_id(q), true);
    }
    // SAFETY: caller holds g->lock.
    unsafe { (*p).el_peer = 0 };
    wake(port_id(p), true);
}

fn drop_send(id: u32) {
    if id == 0 || id == kDead {
        return;
    }
    let p = port_ptr(id);
    // SAFETY: caller holds g->lock.
    unsafe {
        (*p).srights -= 1;
        if (*p).srights <= 0 {
            (*p).srights = 0;
            if (*p).ns_notify.is_set() {
                let n = (*p).ns_notify;
                (*p).ns_notify = NotifyRef::default();
                notify(n, 70 /*MACH_NOTIFY_NO_SENDERS*/, (*p).mscount);
            }
            if (*p).used && (*p).kind == Kind::kKobj && handle_object((*p).kobj) {
                if (*p).kobj == Kobj::kMemEntry && (*p).alive {
                    memobj::port_gone((*p).kobj_data);
                }
                if (*p).kobj == Kobj::kIoSurface && (*p).alive {
                    let sid = (*p).kobj_data as u32;
                    gone_surface_enqueue(sid);
                }
                // A shared event's port of the GPU's: its name goes with it.
                if (*p).kobj == Kobj::kIoConnect && (*p).alive && ((*p).kobj_data & gpu::kEventPortTag) != 0 {
                    gpu::event_port_gone((*p).kobj_data & !gpu::kEventPortTag);
                }
                if (*p).kobj == Kobj::kIoInterest && (*p).alive {
                    remove_modem_interest(port_key(id));
                    drain_interest_pending(p, 0);
                    let wake_id = port_for_key((*p).kobj_data);
                    drop_io_callbacks(wake_id, port_key(id));
                    drop_send(wake_id);
                    drop_send((*p).interest_service);
                }
                // An end nobody holds ends the eventlink: the other end's waiter returns, terminated.
                if (*p).kobj == Kobj::kEventlink && (*p).alive {
                    eventlink_end(p);
                }
                kill_port(id, true);
            }
        }
    }
}

// A send-once right destroyed unused: its port gets MACH_NOTIFY_SEND_ONCE (a bare
// header), which ends a sync wait for a reply that will never come.
fn notify_send_once(id: u32) {
    if id == 0 || id == kDead {
        return;
    }
    let p = port_ptr(id);
    // SAFETY: caller holds g->lock.
    if unsafe { !(*p).used || !(*p).alive } {
        return;
    }
    let m = shm::make::<Msg>(1);
    // SAFETY: m is freshly allocated in the shared arena.
    unsafe {
        (*m).id = 71;
        (*m).dest_right = R_SEND_ONCE as u32;
        (*m).body_len = 0;
        (*m).body = ptr::null_mut();
    }
    enqueue(id, m);
}

fn release_right(id: u32, right: u8) {
    if id == 0 || id == kDead {
        return;
    }
    if right == R_SEND {
        drop_send(id);
    } else if right == R_RECEIVE {
        kill_port(id, true);
    } else if right == R_SEND_ONCE {
        notify_send_once(id);
    }
}

fn destroy_msg(m: *mut Msg) {
    if m.is_null() {
        return;
    }
    // SAFETY: caller holds g->lock and owns m.
    unsafe {
        if (*m).io_notifier != 0 {
            // An unread callback gone: the next change sends another.
            let id = port_for_key((*m).io_notifier);
            if id != 0 {
                (*port_ptr(id)).interest_queued = false;
            }
        }
        release_right((*m).reply_port, (*m).reply_right);
        for i in 0..(*m).ndesc as usize {
            let d = (*m).descs.add(i);
            if (*d).type_ == 0 || (*d).type_ == 4 {
                release_right((*d).port, (*d).right);
            }
            shm::free((*d).data.cast());
            if !(*d).ports.is_null() {
                for k in 0..(*d).count as usize {
                    release_right(*(*d).ports.add(k), *(*d).rights.add(k));
                }
                shm::free((*d).ports.cast());
                shm::free((*d).rights.cast());
            }
        }
        shm::free((*m).descs.cast());
        shm::free((*m).body.cast());
        shm::free(m.cast());
    }
}

fn enqueue(id: u32, m: *mut Msg) {
    let p = port_ptr(id);
    // SAFETY: caller holds g->lock.
    if unsafe { !(*p).alive } {
        destroy_msg(m);
        return;
    }
    let (m_id, p_recv_task, p_hook_task, p_nsets, p_count, m_body, m_body_len, m_ndesc, m_descs, m_sender_pid, p_kind) = unsafe {
        (
            (*m).id,
            (*p).recv_task,
            (*p).hook_task,
            (*p).nsets,
            (*p).count,
            (*m).body,
            (*m).body_len,
            (*m).ndesc,
            (*m).descs,
            (*m).sender_pid,
            (*p).kind,
        )
    };
    ilog!(
        kTrap,
        "  enqueue id %u -> port %u (recv task %d, hook task %d, in %u sets, queued %u)",
        m_id,
        id,
        p_recv_task,
        p_hook_task,
        p_nsets,
        p_count
    );
    if log_on(Log::kTrap) && !m_body.is_null() && m_body_len != 0 {
        // Readable strings in the message (XPC keys and values, service names).
        let mut out = [0u8; 4200];
        let mut n: c_int = 0;
        let mut run: u32 = 0;
        // SAFETY: getenv on a static C string.
        let kStop: c_int = if unsafe { !libc::getenv(c"IDROID_LONG_STRINGS".as_ptr()).is_null() } { 4100 } else { 180 };
        for i in 0..m_body_len {
            if n >= kStop {
                break;
            }
            // SAFETY: i < m_body_len.
            let ch = unsafe { *m_body.add(i as usize) };
            let pr = (0x20..0x7f).contains(&ch);
            if pr {
                run += 1;
            }
            if !pr || i + 1 == m_body_len {
                let end = if pr { i + 1 } else { i };
                if run >= 5 {
                    let len = if run < 60 { run } else { 60 };
                    // SAFETY: out + n has room >= 100 bytes; m_body + end - run has len bytes.
                    unsafe {
                        n += libc::snprintf(
                            out.as_mut_ptr().add(n as usize).cast::<c_char>(),
                            out.len() - n as usize,
                            c"%s%.*s".as_ptr(),
                            if n != 0 { c"|".as_ptr() } else { c"".as_ptr() },
                            len as c_int,
                            m_body.add((end - run) as usize).cast::<c_char>(),
                        );
                    }
                    // An XPC dictionary key followed by an integer value (int64 0x3000, uint64
                    // 0x4000): show the value, error codes travel this way.
                    let v = (end + 4) & !3u32;
                    let mut type_: u32 = 0;
                    if v + 12 <= m_body_len {
                        // SAFETY: v + 12 <= m_body_len.
                        type_ = unsafe { ptr::read_unaligned(m_body.add(v as usize).cast::<u32>()) };
                    }
                    if (type_ == 0x3000 || type_ == 0x4000) && n < kStop {
                        // SAFETY: v + 12 <= m_body_len.
                        let val = unsafe { ptr::read_unaligned(m_body.add((v + 4) as usize).cast::<i64>()) };
                        // SAFETY: out + n has room.
                        unsafe {
                            n += libc::snprintf(
                                out.as_mut_ptr().add(n as usize).cast::<c_char>(),
                                out.len() - n as usize,
                                c"=%lld".as_ptr(),
                                val as libc::c_longlong,
                            );
                        }
                    }
                }
                run = 0;
            }
        }
        if n != 0 {
            logf!("    strings: %s", out.as_ptr().cast::<c_char>());
        }
    }
    if log_on(Log::kLoad) {
        for i in 0..m_ndesc as usize {
            // SAFETY: i < m_ndesc.
            let (dt, dr, dp) = unsafe {
                let d = m_descs.add(i);
                ((*d).type_, (*d).right, (*d).port)
            };
            if (dt == 0 || dt == 4) && dr == R_RECEIVE {
                logf!(
                    "ipc: msg id %#x from pid %d carries receive right of port %u to port %u (recv task %d, kind %d)",
                    m_id,
                    m_sender_pid,
                    dp,
                    id,
                    p_recv_task,
                    p_kind.0 as c_int
                );
            }
        }
    }
    // SAFETY: caller holds g->lock.
    let new_count = unsafe {
        (*m).next = ptr::null_mut();
        if !(*p).tail.is_null() {
            (*(*p).tail).next = m;
        } else {
            (*p).head = m;
        }
        (*p).tail = m;
        (*p).count += 1;
        (*p).count
    };
    if (new_count == 64 || new_count == 512) && log_on(Log::kMissing) {
        // SAFETY: caller holds g->lock.
        let rp = unsafe {
            if p_recv_task >= 0 && (*task_ptr(p_recv_task)).used {
                (*task_ptr(p_recv_task)).pid
            } else {
                -1
            }
        };
        logf!(
            "ikernel: port %u backlog %u (receiver pid %d task %d, hook task %d, in %u sets, last id %#x)",
            id,
            new_count,
            rp,
            p_recv_task,
            p_hook_task,
            p_nsets,
            m_id
        );
    }
    wake(id, true);
    // SAFETY: caller holds g->lock.
    let nsets = unsafe { (*p).nsets as usize };
    for i in 0..nsets {
        let sid = unsafe { *(*p).sets.add(i) };
        wake(sid, true);
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn frame_pointer() -> u64 {
    let fp: u64;
    // SAFETY: reads the current frame pointer register x29.
    unsafe { core::arch::asm!("mov {}, x29", out(reg) fp, options(nomem, nostack)) };
    fp
}

#[cfg(not(target_arch = "aarch64"))]
#[inline(always)]
fn frame_pointer() -> u64 {
    0
}

// The receive right is gone: queued messages are destroyed, names holding send rights
// in every task become dead names (with dead-name notifications where requested).
fn kill_port(id: u32, wake_self: bool) {
    let p = port_ptr(id);
    // SAFETY: caller holds g->lock.
    if unsafe { !(*p).used || !(*p).alive } {
        return;
    }
    if unsafe { (*p).owner_task >= 0 } {
        owner_unlink(id);
    }
    let (srights, has_pd, recv_task) = unsafe { ((*p).srights, (*p).pd_notify.is_set(), (*p).recv_task) };
    if log_on(Log::kMissing) && srights > 1 && !has_pd && recv_task >= 0 {
        let rpid = unsafe { (*task_ptr(recv_task)).pid };
        logf!("ikernel: port %u dies with %d send rights (receiver pid %d)", id, srights, rpid);
        if srights > 20 {
            // Who destroys a widely used port: the host call chain (llvm-addr2line on ikernel).
            let mut fp = frame_pointer();
            for i in 0..8 {
                if fp == 0 {
                    break;
                }
                // SAFETY: walking the current thread's host stack frame chain.
                let f: [u64; 2] = unsafe { ptr::read_unaligned(fp as *const [u64; 2]) };
                logf!("  kill_port caller %d %#llx", i as c_int, f[1] as libc::c_ulonglong);
                if f[0] <= fp {
                    break;
                }
                fp = f[0];
            }
        }
    }
    if has_pd {
        // Port-destroyed request: the port lives on, its receive right travels to the notify
        // port in a MACH_NOTIFY_PORT_DESTROYED message (XPC recovers its connection this way).
        // SAFETY: caller holds g->lock.
        let n = unsafe {
            let v = (*p).pd_notify;
            (*p).pd_notify = NotifyRef::default();
            v
        };
        if n.port != id && notify_alive(n) {
            detach_receiver(id);
            let m = shm::make::<Msg>(1);
            // SAFETY: m and descs are freshly allocated in the shared arena.
            unsafe {
                (*m).id = 69;
                (*m).bits = 0x80000000u32;
                (*m).dest_right = R_SEND_ONCE as u32;
                (*m).ndesc = 1;
                (*m).descs = shm::make::<Desc>(1);
                (*(*m).descs).type_ = 0;
                (*(*m).descs).right = R_RECEIVE;
                (*(*m).descs).port = id;
                (*m).body_len = 0;
                (*m).body = ptr::null_mut();
            }
            enqueue(n.port, m);
            return;
        }
    }
    // SAFETY: caller holds g->lock.
    let p_gen = unsafe {
        (*p).alive = false;
        (*p).recv_task = -1;
        while !(*p).head.is_null() {
            let m = (*p).head;
            (*p).head = (*m).next;
            destroy_msg(m);
        }
        (*p).tail = ptr::null_mut();
        (*p).count = 0;
        (*p).gen
    };
    leave_sets(id);

    let kill_entry = |t: u32, idx: u32, clear_reverse: bool| {
        // SAFETY: caller holds g->lock.
        unsafe {
            if !(*task_ptr(t as c_int)).used {
                return;
            }
            let e = names(t as c_int).add(idx as usize);
            if !(*e).used || (*e).port != id || (*e).port_gen != p_gen || (*e).recv {
                return;
            }
            let refs = (*e).send_urefs + (*e).sonce;
            if refs == 0 {
                return;
            }
            (*e).dead_urefs = refs;
            (*e).send_urefs = 0;
            (*e).sonce = 0;
            (*e).was_port = id;
            (*e).port = kDead;
            (*e).port_gen = 0;
            if clear_reverse {
                *rev(t as c_int).add(id as usize) = 0;
            }
            if (*e).dn_notify.is_set() {
                let dn = (*e).dn_notify;
                (*e).dn_notify = NotifyRef::default();
                // The notification holds a reference of its own on the dead name: its receiver
                // deallocates the name once for it. The reference is there even when the port the
                // notification would go to died first (tests/abi/deadname.c).
                (*e).dead_urefs += 1;
                if notify_alive(dn) {
                    notify(dn, 72 /*MACH_NOTIFY_DEAD_NAME*/, name_of(idx));
                }
            }
        }
    };
    let kill_in_task = |t: u32| {
        // SAFETY: caller holds g->lock.
        unsafe {
            if !(*task_ptr(t as c_int)).used {
                return;
            }
            let idx = *rev(t as c_int).add(id as usize);
            if idx == 0 {
                return;
            }
            kill_entry(t, idx, true);
        }
    };
    // SAFETY: caller holds g->lock.
    if unsafe { (*p).ref_overflow } {
        let task_hi = unsafe { (*ipc_g()).task_hi };
        for t in 0..task_hi {
            kill_in_task(t);
        }
    } else {
        let mut snap = [0i16; kInlineRefTasks];
        let n = unsafe {
            let n = (*p).nref_tasks as usize;
            for i in 0..n {
                snap[i] = (*p).ref_tasks[i];
            }
            n
        };
        for &t in &snap[..n] {
            kill_in_task(t as u32);
        }
    }
    // SAFETY: caller holds g->lock.
    let (so_dn_list, so_dn_n) = unsafe {
        let list = (*p).so_dn;
        let n = (*p).nso_dn;
        (*p).so_dn = ptr::null_mut();
        (*p).nso_dn = 0;
        (*p).cap_so_dn = 0;
        (list, n)
    };
    if !so_dn_list.is_null() {
        for i in 0..so_dn_n as usize {
            // SAFETY: i < so_dn_n.
            let item = unsafe { *so_dn_list.add(i) };
            kill_entry(item.task, item.idx, false);
        }
        shm::free(so_dn_list.cast());
    }
    if wake_self {
        wake(id, true);
    } else {
        // SAFETY: caller holds g->lock.
        unsafe { (*ptr::addr_of!((*p).seq)).fetch_add(1, Ordering::Release) };
    }
    free_port(id);
}

// This process's timer ports, by id: the timer thread looks at these and not at the whole
// port table, which it would walk with the lock held at every arming (a run loop arms
// its timer at every turn; the table is megabytes). Under g->lock. A port that ended, or
// that is another's by now, leaves the list when the thread next meets it. Past the
// array's end the thread walks the table as before.
const kTimerList: usize = 256;
static g_timers: Global<[u32; kTimerList]> = Global::new([0; kTimerList]);
static g_ntimers: Global<u32> = Global::new(0);
static g_timers_all: Global<bool> = Global::new(false);

// Inserts a right to port `id` into task t; returns the name.
fn insert_in(t: c_int, id: u32, right: u8) -> u32 {
    if id == 0 {
        return 0;
    }
    if id == kDead || unsafe { !(*port_ptr(id)).alive } {
        return kDead;
    }
    let p = port_ptr(id);
    if right == R_SEND_ONCE {
        let n = alloc_name_in(t, 0);
        let e = entry_in(t, n);
        // SAFETY: caller holds g->lock.
        unsafe {
            (*e).port = id;
            (*e).port_gen = (*p).gen;
            (*e).sonce = 1;
        }
        return n;
    }
    // SAFETY: caller holds g->lock.
    let idx = unsafe { *rev(t).add(id as usize) };
    let mut n = if idx != 0 { name_of(idx) } else { 0 };
    let existing = if n != 0 { entry_in(t, n) } else { ptr::null_mut() };
    if existing.is_null() || unsafe { (*existing).port != id } {
        n = alloc_name_in(t, 0);
        let ne = entry_in(t, n);
        // SAFETY: caller holds g->lock.
        unsafe {
            (*ne).port = id;
            (*ne).port_gen = (*p).gen;
        }
        set_rev(t, id, index_of(n));
    }
    let e = entry_in(t, n);
    if right == R_SEND {
        // SAFETY: caller holds g->lock.
        unsafe { (*e).send_urefs += 1 };
    } else if right == R_RECEIVE {
        // SAFETY: caller holds g->lock.
        let (t_pid, p_count) = unsafe {
            (*e).recv = true;
            (*p).recv_task = t;
            if (*p).kind == Kind::kTimer && t == cur_task() {
                let nt = *g_ntimers.get() as usize;
                if nt < kTimerList {
                    (*g_timers.get())[nt] = id;
                    *g_ntimers.get() = (nt + 1) as u32;
                } else {
                    *g_timers_all.get() = true;
                }
            }
            ((*task_ptr(t)).pid, (*p).count)
        };
        ilog!(
            kLoad,
            "ipc: receive right of port %u arrives in task %d (pid %d) as %#x (queued %u)",
            id,
            t,
            t_pid,
            n,
            p_count
        );
    }
    n
}

fn insert(id: u32, right: u8) -> u32 {
    insert_in(cur_task(), id, right)
}

fn insert_notify_prev(prev: NotifyRef) -> u32 {
    if !prev.is_set() {
        return 0;
    }
    if !notify_alive(prev) {
        return kDead;
    }
    insert(prev.port, R_SEND_ONCE)
}

fn result_type(disposition: u32) -> u8 {
    match disposition {
        16 => R_RECEIVE,
        18 | 21 => R_SEND_ONCE,
        _ => R_SEND,
    }
}

// Takes a right out of this task's space for a message.
fn copyin(name: u32, disposition: u32, id_out: &mut u32, right_out: &mut u8) -> bool {
    *id_out = 0;
    *right_out = R_NONE;
    if name == 0 {
        return true;
    }
    if name == kDead {
        *id_out = kDead;
        return true;
    }
    let e = entry(name);
    if e.is_null() {
        return false;
    }
    // SAFETY: caller holds g->lock.
    if unsafe { (*e).dead_urefs != 0 } {
        *id_out = kDead;
        if disposition == 17 || disposition == 18 {
            let zero = unsafe {
                (*e).dead_urefs -= 1;
                (*e).dead_urefs == 0
            };
            if zero {
                free_name(name);
            }
        }
        return true;
    }
    let id = unsafe { (*e).port };
    let p = port_ptr(id);
    match disposition {
        16 => {
            // MOVE_RECEIVE
            if unsafe { !(*e).recv } {
                return false;
            }
            let rt = unsafe {
                (*e).recv = false;
                (*p).recv_task
            };
            ilog!(kLoad, "ipc: receive right of port %u leaves task %d (name %#x)", id, rt, name);
            detach_receiver(id);
            if unsafe { (*e).send_urefs == 0 && (*e).sonce == 0 } {
                free_name(name);
            }
            *right_out = R_RECEIVE;
        }
        17 => {
            // MOVE_SEND
            if unsafe { (*e).send_urefs == 0 } {
                return false;
            }
            let free = unsafe {
                (*e).send_urefs -= 1;
                (*e).send_urefs == 0 && !(*e).recv && (*e).sonce == 0
            };
            if free {
                free_name(name);
            }
            *right_out = R_SEND;
        }
        18 => {
            // MOVE_SEND_ONCE
            if unsafe { (*e).sonce == 0 } {
                return false;
            }
            if unsafe { !(*e).recv && (*e).send_urefs == 0 && !port_alive(id, (*e).port_gen) } {
                let zero = unsafe {
                    (*e).sonce -= 1;
                    (*e).sonce == 0
                };
                if zero {
                    free_name(name);
                }
                *id_out = kDead;
                return true;
            }
            let free = unsafe {
                (*e).sonce -= 1;
                (*e).sonce == 0 && !(*e).recv && (*e).send_urefs == 0
            };
            if free {
                free_name(name);
            }
            *right_out = R_SEND_ONCE;
        }
        19 => {
            // COPY_SEND
            if unsafe { (*e).send_urefs == 0 && (*p).kind != Kind::kKobj } {
                return false;
            }
            unsafe { (*p).srights += 1 };
            *right_out = R_SEND;
        }
        20 => {
            // MAKE_SEND
            if unsafe { !(*e).recv && (*p).kind != Kind::kKobj } {
                return false;
            }
            unsafe {
                (*p).srights += 1;
                (*p).mscount += 1;
            }
            *right_out = R_SEND;
        }
        21 => {
            // MAKE_SEND_ONCE
            if unsafe { !(*e).recv && (*p).kind != Kind::kKobj } {
                return false;
            }
            *right_out = R_SEND_ONCE;
        }
        _ => return false,
    }
    *id_out = id;
    true
}

fn trailer_size(options: u64) -> u32 {
    const kSizes: [u32; 8] = [8, 12, 20, 52, 60, 68, 68, 68];
    kSizes[((options >> 24) & 7) as usize]
}

fn desc_size(type_: u8) -> u32 {
    if type_ == 0 {
        12
    } else {
        16
    }
}

fn msg_size(m: *const Msg) -> u32 {
    // SAFETY: caller holds g->lock or owns m.
    unsafe {
        let mut s = 24 + (*m).body_len;
        if ((*m).bits & 0x80000000u32) != 0 {
            s += 4;
            for i in 0..(*m).ndesc as usize {
                s += desc_size((*(*m).descs.add(i)).type_);
            }
        }
        s
    }
}

// OOL ranges to deallocate in the sender's address space after g->lock is released.
#[derive(Clone, Copy, Default)]
struct DeallocRange {
    addr: u64,
    size: u64,
}

const kDeallocInline: usize = 16;

struct DeallocList {
    items: [DeallocRange; kDeallocInline],
    n: usize,
    extra: Vec<DeallocRange>,
}

impl DeallocList {
    fn new() -> Self {
        Self { items: [DeallocRange::default(); kDeallocInline], n: 0, extra: Vec::new() }
    }

    fn add(&mut self, addr: u64, size: u64) {
        if self.n < kDeallocInline {
            self.items[self.n] = DeallocRange { addr, size };
            self.n += 1;
        } else {
            self.extra.push(DeallocRange { addr, size });
        }
    }

    fn run(&mut self) {
        for i in 0..self.n {
            vm::deallocate(self.items[i].addr, self.items[i].size);
        }
        for r in &self.extra {
            vm::deallocate(r.addr, r.size);
        }
        self.n = 0;
        self.extra.clear();
    }
}

fn copyin_msg(
    buf: *const u8,
    size: u32,
    bits: u32,
    local: u32,
    id: u32,
    out: &mut *mut Msg,
    mut deallocs: Option<&mut DeallocList>,
) -> u64 {
    let m = shm::make::<Msg>(1);
    // SAFETY: caller holds g->lock; m is freshly allocated; buf holds `size` bytes from guest or kernel.
    unsafe {
        (*m).bits = bits & 0x80000000u32;
        (*m).id = id;
        (*m).sender_pid = (*task_ptr(cur_task())).pid;
        let cr = *proc::cred();
        (*m).sender_uid = cr.euid;
        (*m).sender_gid = cr.egid;
        (*m).sender_ruid = cr.ruid;
        (*m).sender_rgid = cr.rgid;
        (*m).sender_asid = proc::asid();
        (*m).sender_auid = trap::audit_auid_of((*m).sender_asid);

        let local_disp = (bits >> 8) & 0x1F;
        if local != 0 {
            let mut rp = 0u32;
            let mut rr = R_NONE;
            if !copyin(local, local_disp, &mut rp, &mut rr) {
                shm::free(m.cast());
                return MACH_SEND_INVALID_RIGHT as u64;
            }
            (*m).reply_port = rp;
            (*m).reply_right = if rr == R_NONE { result_type(local_disp) } else { rr };
        }

        let mut off: usize = 24;
        let end: usize = size as usize;
        if (bits & 0x80000000u32) != 0 {
            let count = ptr::read_unaligned(buf.add(off).cast::<u32>());
            off += 4;
            if count > 1024 {
                destroy_msg(m);
                return MACH_SEND_INVALID_DATA as u64;
            }
            (*m).descs = shm::make::<Desc>(if count != 0 { count as usize } else { 1 });
            for i in 0..count {
                let d = (*m).descs.add(i as usize);
                let p = buf.add(off);
                (*d).type_ = *p.add(11);
                if (*d).type_ == 0 {
                    let name = ptr::read_unaligned(p.cast::<u32>());
                    let disp = *p.add(10) as u32;
                    let mut dp = 0u32;
                    let mut dr = R_NONE;
                    if !copyin(name, disp, &mut dp, &mut dr) {
                        (*m).ndesc = i;
                        destroy_msg(m);
                        return MACH_SEND_INVALID_RIGHT as u64;
                    }
                    (*d).port = dp;
                    (*d).right = if dr == R_NONE { result_type(disp) } else { dr };
                    off += 12;
                } else if (*d).type_ == 4 {
                    (*d).guard_ctx = ptr::read_unaligned(p.cast::<u64>());
                    (*d).guard_flags = ptr::read_unaligned(p.add(8).cast::<u16>());
                    let name = ptr::read_unaligned(p.add(12).cast::<u32>());
                    let disp = *p.add(10) as u32;
                    let mut dp = 0u32;
                    let mut dr = R_NONE;
                    let _ = copyin(name, disp, &mut dp, &mut dr);
                    (*d).port = dp;
                    (*d).right = if dr == R_NONE { result_type(disp) } else { dr };
                    off += 16;
                } else if (*d).type_ == 1 || (*d).type_ == 3 {
                    let addr = ptr::read_unaligned(p.cast::<u64>());
                    let sz = ptr::read_unaligned(p.add(12).cast::<u32>());
                    (*d).dealloc = *p.add(8);
                    (*d).copy = *p.add(9);
                    (*d).size = sz as u64;
                    if sz != 0 {
                        (*d).data = shm::alloc(sz as usize).cast::<u8>();
                        ptr::copy_nonoverlapping(addr as *const u8, (*d).data, sz as usize);
                        if (*d).dealloc != 0 {
                            if let Some(ref mut dl) = deallocs {
                                dl.add(addr, sz as u64);
                            } else {
                                vm::deallocate(addr, sz as u64);
                            }
                        }
                    }
                    off += 16;
                } else if (*d).type_ == 2 {
                    let addr = ptr::read_unaligned(p.cast::<u64>());
                    let cnt = ptr::read_unaligned(p.add(12).cast::<u32>());
                    let disp = *p.add(10) as u32;
                    (*d).dealloc = *p.add(8);
                    (*d).count = cnt;
                    (*d).ports = shm::make::<u32>(if cnt != 0 { cnt as usize } else { 1 });
                    (*d).rights = shm::make::<u8>(if cnt != 0 { cnt as usize } else { 1 });
                    let nm = addr as *const u32;
                    for k in 0..cnt as usize {
                        let mut dp = 0u32;
                        let mut dr = R_NONE;
                        let _ = copyin(ptr::read_unaligned(nm.add(k)), disp, &mut dp, &mut dr);
                        *(*d).ports.add(k) = dp;
                        *(*d).rights.add(k) = if dr == R_NONE { result_type(disp) } else { dr };
                    }
                    if (*d).dealloc != 0 && cnt != 0 {
                        let bytes = (cnt as u64) * 4;
                        if let Some(ref mut dl) = deallocs {
                            dl.add(addr, bytes);
                        } else {
                            vm::deallocate(addr, bytes);
                        }
                    }
                    off += 16;
                } else {
                    (*m).ndesc = i;
                    destroy_msg(m);
                    return MACH_SEND_INVALID_DATA as u64;
                }
                (*m).ndesc = i + 1;
            }
        }
        if off > end {
            destroy_msg(m);
            return MACH_SEND_INVALID_DATA as u64;
        }
        (*m).body_len = (end - off) as u32;
        if (*m).body_len != 0 {
            (*m).body = shm::alloc((*m).body_len as usize).cast::<u8>();
            ptr::copy_nonoverlapping(buf.add(off), (*m).body, (*m).body_len as usize);
        }
        *out = m;
    }
    MACH_MSG_SUCCESS as u64
}

// Frees message arena buffers once all carried port rights have been transferred out
// (runs outside g->lock so shm::free / madvise(MADV_REMOVE) never stall global IPC).
fn free_msg_storage(m: *mut Msg) {
    if m.is_null() {
        return;
    }
    // SAFETY: caller exclusively owns m (already removed from port queue and rights moved out).
    unsafe {
        for i in 0..(*m).ndesc as usize {
            let d = (*m).descs.add(i);
            if !(*d).data.is_null() {
                shm::free((*d).data.cast());
            }
            if !(*d).ports.is_null() {
                shm::free((*d).ports.cast());
                shm::free((*d).rights.cast());
            }
        }
        if !(*m).descs.is_null() {
            shm::free((*m).descs.cast());
        }
        if !(*m).body.is_null() {
            shm::free((*m).body.cast());
        }
        shm::free(m.cast());
    }
}

#[derive(Clone, Copy, Default)]
struct CopyoutMeta {
    size: u32,
    reply_name: u32,
    local_name: u32,
    seqno: u32,
    context: u64,
    io_interest: u64, // the notifier this registration reply hands over (activate_io_interest)
}

// The registration reply of a notifier is in its client's buffer: the callbacks may go out,
// the change held until then first. Earlier, a thread listening on the wake port could get
// a callback while the registering thread had no notifier yet.
fn activate_io_interest(key: u64) {
    let id = port_for_key(key);
    if id == 0 {
        return;
    }
    let notifier = port_ptr(id);
    // SAFETY: caller holds g->lock.
    unsafe {
        (*notifier).interest_active = true;
        drain_interest_pending(notifier, port_for_key((*notifier).kobj_data));
    }
}

// Caller holds the IPC lock. A dead wake port or cancelled registration discards the entire FIFO.
unsafe fn drain_interest_pending(notifier: *mut Port, wake_id: u32) {
    unsafe {
        let mut m = (*notifier).interest_pending;
        (*notifier).interest_pending = ptr::null_mut();
        (*notifier).interest_tail = ptr::null_mut();
        while !m.is_null() {
            let next = (*m).next;
            (*m).next = ptr::null_mut();
            if wake_id != 0 {
                (*notifier).interest_queued = true;
                enqueue(wake_id, m);
            } else {
                destroy_msg(m);
            }
            m = next;
        }
    }
}

#[cfg(test)]
pub fn test_register_interest(key: u64) -> u32 {
    let _h = IpcHold::new();
    let name = insert(port_for_key(key), R_SEND);
    activate_io_interest(key);
    name
}

// Phase 1 of copyout (under g->lock): transfer carried port rights into this task's space
// and snapshot port metadata. Repurposes d.port / d.ports[k] to hold receiver names.
fn prepare_copyout_msg(m: *mut Msg, dest_id: u32) -> CopyoutMeta {
    let mut meta = CopyoutMeta { size: msg_size(m), ..CopyoutMeta::default() };
    // SAFETY: caller holds g->lock and owns m.
    unsafe {
        if (*m).io_notifier != 0 {
            // Queued messages must not keep a released registration alive. IOKit checks
            // for an outstanding user reference before invoking the callback.
            let id = port_for_key((*m).io_notifier);
            if id != 0 {
                let np = port_ptr(id);
                (*np).srights += 1;
                (*np).interest_queued = false; // read: the next change sends another
            }
            (*m).reply_port = if id != 0 { id } else { kDead };
            (*m).reply_right = R_SEND;
        }
        meta.reply_name = insert((*m).reply_port, (*m).reply_right);
        (*m).reply_port = 0;
        let dp = port_ptr(dest_id);
        let idx = *rev(cur_task()).add(dest_id as usize);
        meta.local_name = if idx != 0 { name_of(idx) } else { 0 };
        meta.seqno = (*dp).seqno;
        (*dp).seqno += 1;
        meta.context = (*dp).context;
        if ((*m).bits & 0x80000000u32) != 0 {
            for i in 0..(*m).ndesc as usize {
                let d = (*m).descs.add(i);
                if (*d).type_ == 0 || (*d).type_ == 4 {
                    let id = (*d).port;
                    if (*m).starts_io_interest {
                        meta.io_interest = port_key(id);
                    }
                    (*d).port = insert(id, (*d).right);
                } else if (*d).type_ == 2 {
                    for k in 0..(*d).count as usize {
                        *(*d).ports.add(k) = insert(*(*d).ports.add(k), *(*d).rights.add(k));
                    }
                }
            }
        }
    }
    meta
}

// Phase 2 of copyout (outside g->lock): write header/descriptors/body/trailer into guest
// buffer, map/copy OOL buffers, and free arena storage.
fn finish_copyout_msg(m: *mut Msg, meta: &CopyoutMeta, out: *mut u8, options: u64) {
    // SAFETY: caller owns m; out points to a guest buffer of at least meta.size + trailer_size(options) bytes.
    let (m_id, m_body, m_body_len) = unsafe {
        let bits = (*m).bits | ((*m).dest_right << 8) | if meta.reply_name != 0 { (*m).reply_right as u32 } else { 0 };
        let h: [u32; 6] = [bits, meta.size, meta.reply_name, meta.local_name, 0, (*m).id];
        ptr::copy_nonoverlapping(h.as_ptr().cast::<u8>(), out, 24);
        let mut p = out.add(24);
        if ((*m).bits & 0x80000000u32) != 0 {
            ptr::copy_nonoverlapping((*m).ndesc.to_ne_bytes().as_ptr(), p, 4);
            p = p.add(4);
            for i in 0..(*m).ndesc as usize {
                let d = (*m).descs.add(i);
                let mut raw = [0u8; 16];
                if (*d).type_ == 0 || (*d).type_ == 4 {
                    let name = (*d).port;
                    if (*d).type_ == 0 {
                        raw[..4].copy_from_slice(&name.to_ne_bytes());
                        raw[10] = (*d).right;
                    } else {
                        raw[..8].copy_from_slice(&(*d).guard_ctx.to_ne_bytes());
                        raw[8..10].copy_from_slice(&(*d).guard_flags.to_ne_bytes());
                        raw[10] = (*d).right;
                        raw[11] = 4;
                        raw[12..16].copy_from_slice(&name.to_ne_bytes());
                    }
                } else if (*d).type_ == 1 || (*d).type_ == 3 {
                    let mut addr: u64 = 0;
                    if (*d).size != 0 {
                        vm::map_anon(&mut addr, (*d).size, 0, 1, 3);
                        ptr::copy_nonoverlapping((*d).data, addr as *mut u8, (*d).size as usize);
                    }
                    let sz = (*d).size as u32;
                    raw[..8].copy_from_slice(&addr.to_ne_bytes());
                    raw[8] = u8::from((*d).copy == 1); // deallocate: a virtual copy belongs to the receiver
                    raw[9] = (*d).copy;
                    raw[11] = (*d).type_;
                    raw[12..16].copy_from_slice(&sz.to_ne_bytes());
                } else if (*d).type_ == 2 {
                    let mut addr: u64 = 0;
                    if (*d).count != 0 {
                        vm::map_anon(&mut addr, (*d).count as u64 * 4, 0, 1, 3);
                        ptr::copy_nonoverlapping((*d).ports.cast::<u8>(), addr as *mut u8, (*d).count as usize * 4);
                    }
                    raw[..8].copy_from_slice(&addr.to_ne_bytes());
                    raw[10] = if (*d).count != 0 { *(*d).rights } else { R_SEND };
                    raw[11] = 2;
                    raw[12..16].copy_from_slice(&(*d).count.to_ne_bytes());
                }
                let dsz = desc_size((*d).type_) as usize;
                ptr::copy_nonoverlapping(raw.as_ptr(), p, dsz);
                p = p.add(dsz);
            }
        }
        if (*m).body_len != 0 {
            ptr::copy_nonoverlapping((*m).body, p, (*m).body_len as usize);
        }
        let mut tr = [0u8; 68];
        let tsize = trailer_size(options);
        tr[4..8].copy_from_slice(&tsize.to_ne_bytes());
        tr[8..12].copy_from_slice(&meta.seqno.to_ne_bytes());
        let euid = (*m).sender_uid as i32;
        let egid = (*m).sender_gid as i32;
        let ruid = (*m).sender_ruid as i32;
        let rgid = (*m).sender_rgid as i32;
        let asid = if (*m).sender_asid != 0 { (*m).sender_asid } else { 100000 };
        let audit: [i32; 8] = [(*m).sender_auid, euid, egid, ruid, rgid, (*m).sender_pid, asid, 1];
        ptr::copy_nonoverlapping(audit.as_ptr().cast::<u8>(), tr.as_mut_ptr().add(20), 32);
        tr[52..60].copy_from_slice(&meta.context.to_ne_bytes());
        ptr::copy_nonoverlapping(tr.as_ptr(), out.add(meta.size as usize), tsize as usize);
        ((*m).id, (*m).body, (*m).body_len)
    };
    if log_on(Log::kTrap) {
        let mut hex = [0u8; 3 * 96 + 1];
        let nshow = if meta.size < 96 { meta.size } else { 96 } as usize;
        for i in 0..nshow {
            // SAFETY: out has meta.size bytes; hex has 3*96+1 bytes.
            unsafe {
                libc::snprintf(
                    hex.as_mut_ptr().add(3 * i).cast::<c_char>(),
                    4,
                    c"%02x ".as_ptr(),
                    *out.add(i) as c_int,
                );
            }
        }
        logf!("  rcv id %u size %u: %s", m_id, meta.size, hex.as_ptr().cast::<c_char>());
        // XPC errors: the keys with their values (type word + value) in hex.
        if !m_body.is_null() && m_body_len > 16 {
            let mut i = 0u32;
            while i + 15 + 24 < m_body_len {
                // SAFETY: i + 5 < m_body_len.
                let is_err = unsafe { libc::memcmp(m_body.add(i as usize).cast(), b"Error".as_ptr().cast(), 5) == 0 };
                if !is_err {
                    i += 1;
                    continue;
                }
                let mut h = [0u8; 200];
                let mut k: usize = 0;
                // SAFETY: i + 40 <= m_body_len since i + 39 < m_body_len.
                let q = unsafe { m_body.add(i as usize) };
                let mut j = 0u32;
                while j < 40 {
                    let b = unsafe { *q.add(j as usize) };
                    if !(0x20..0x7f).contains(&b) {
                        break;
                    }
                    h[k] = b;
                    k += 1;
                    j += 1;
                }
                h[k] = b' ';
                k += 1;
                j = (j + 4) & !3u32;
                let mut z = 0u32;
                while z < 16 && i + j + z < m_body_len {
                    // SAFETY: h has 200 bytes; k <= 41 + 32 = 73 < 200.
                    unsafe {
                        k += libc::snprintf(
                            h.as_mut_ptr().add(k).cast::<c_char>(),
                            h.len() - k,
                            c"%02x".as_ptr(),
                            *q.add((j + z) as usize) as c_int,
                        ) as usize;
                    }
                    z += 1;
                }
                h[k] = 0;
                logf!("    xpc %s", h.as_ptr().cast::<c_char>());
                i += 6; // i += 5 plus loop increment
            }
        }
    }
    free_msg_storage(m);
}

fn ready_port(name: u32, bad: &mut bool) -> u32 {
    *bad = false;
    let e = entry(name);
    if e.is_null() {
        *bad = true;
        return 0;
    }
    // SAFETY: caller holds g->lock.
    unsafe {
        if (*e).pset {
            let s = port_ptr((*e).port);
            for i in 0..(*s).nmembers as usize {
                let mid = *(*s).members.add(i);
                if !(*port_ptr(mid)).head.is_null() {
                    return mid;
                }
            }
            return 0;
        }
        if !(*e).recv {
            *bad = true;
            return 0;
        }
        if !(*port_ptr((*e).port)).head.is_null() {
            (*e).port
        } else {
            0
        }
    }
}

// Consume the destination right when a request leaves the queue, including a
// receive that discards an oversized request. MACH_RCV_LARGE keeps both queued.
fn dequeue(id: u32) -> *mut Msg {
    let p = port_ptr(id);
    // SAFETY: caller holds g->lock and has checked the queue is nonempty.
    unsafe {
        let m = (*p).head;
        (*p).head = (*m).next;
        if (*p).head.is_null() {
            (*p).tail = ptr::null_mut();
        }
        (*p).count -= 1;
        if (*m).owns_dest_send {
            drop_send(id);
        }
        m
    }
}

fn receive(name: u32, options: u64, buf: *mut u8, cap: u32, timeout_ms: i64, out_size: &mut u32) -> u64 {
    let mut waited_on: Option<(*mut Port, u32, u32)> = None;
    let mut deadline = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    if timeout_ms > 0 {
        // SAFETY: clock_gettime into local timespec.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut deadline) };
        deadline.tv_sec += (timeout_ms / 1000) as libc::time_t;
        deadline.tv_nsec += ((timeout_ms % 1000) * 1_000_000) as c_long;
        if deadline.tv_nsec >= 1_000_000_000 {
            deadline.tv_sec += 1;
            deadline.tv_nsec -= 1_000_000_000;
        }
    }
    loop {
        let mut seq = 0u32;
        let mut waitp_ptr: *mut Port = ptr::null_mut();
        let mut got: *mut Msg = ptr::null_mut();
        let mut meta = CopyoutMeta::default();
        {
            let _h = IpcHold::new();
            if let Some((p, gen, epoch)) = waited_on {
                // SAFETY: the permanent slot is protected by g->lock. Check before
                // resolving the name again, even if it already has a request.
                unsafe {
                    if !(*p).alive || (*p).gen != gen {
                        return MACH_RCV_PORT_DIED as u64;
                    }
                    if (*p).receiver_epoch != epoch {
                        return MACH_RCV_PORT_CHANGED as u64;
                    }
                }
            }
            let mut bad = false;
            let id = ready_port(name, &mut bad);
            if bad {
                return MACH_RCV_INVALID_NAME as u64;
            }
            let e = entry(name);
            // SAFETY: hold g->lock; e is non-null since !bad.
            let waitp = port_ptr(unsafe { (*e).port });
            if id != 0 {
                let p = port_ptr(id);
                // SAFETY: hold g->lock; id came from ready_port so head is non-null.
                unsafe {
                    let m = (*p).head;
                    let need = msg_size(m) + trailer_size(options);
                    if need > cap {
                        if (options & 0x4/*MACH_RCV_LARGE*/) != 0 {
                            // The message stays queued. The header gets the size to come back with
                            // (trailer included) and, with MACH_RCV_LARGE_IDENTITY, the name of the
                            // port it waits on: a receiver on a port set retries on that port.
                            if cap >= 8 {
                                ptr::copy_nonoverlapping(need.to_ne_bytes().as_ptr(), buf.add(4), 4);
                            }
                            if (options & 0x8) != 0 && cap >= 16 {
                                let idx = *rev(cur_task()).add(id as usize);
                                let on = if idx != 0 { name_of(idx) } else { 0 };
                                ptr::copy_nonoverlapping(on.to_ne_bytes().as_ptr(), buf.add(12), 4);
                            }
                            *out_size = need;
                            return MACH_RCV_TOO_LARGE as u64;
                        }
                        destroy_msg(dequeue(id));
                        return MACH_RCV_TOO_LARGE as u64;
                    }
                    let m = dequeue(id);
                    meta = prepare_copyout_msg(m, id);
                    *out_size = meta.size;
                    got = m;
                }
            } else {
                // SAFETY: hold g->lock.
                unsafe {
                    if !(*waitp).alive && !(*e).pset {
                        return MACH_RCV_PORT_DIED as u64;
                    }
                    if timeout_ms == 0 {
                        return MACH_RCV_TIMED_OUT as u64;
                    }
                    waitp_ptr = waitp;
                    waited_on = Some((waitp, (*waitp).gen, (*waitp).receiver_epoch));
                    seq = (*ptr::addr_of!((*waitp).seq)).load(Ordering::Relaxed);
                    (*ptr::addr_of!((*waitp).waiters)).fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        if !got.is_null() {
            finish_copyout_msg(got, &meta, buf, options);
            if meta.io_interest != 0 {
                let _h = IpcHold::new();
                activate_io_interest(meta.io_interest);
            }
            return MACH_MSG_SUCCESS as u64;
        }
        let mut left: i64 = -1;
        if timeout_ms > 0 {
            let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            // SAFETY: clock_gettime into local timespec.
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
            left = (deadline.tv_sec - now.tv_sec) as i64 * 1_000_000_000 + (deadline.tv_nsec - now.tv_nsec) as i64;
            if left <= 0 {
                // SAFETY: waitp_ptr points into the permanent g->ports array.
                unsafe { (*ptr::addr_of!((*waitp_ptr).waiters)).fetch_sub(1, Ordering::Relaxed) };
                return MACH_RCV_TIMED_OUT as u64;
            }
        }
        // SAFETY: waitp_ptr points into the permanent g->ports array; seq and waiters are preserved across reuse.
        unsafe {
            shm::wait(&*ptr::addr_of!((*waitp_ptr).seq), seq, left, None);
            (*ptr::addr_of!((*waitp_ptr).waiters)).fetch_sub(1, Ordering::Relaxed);
        }
    }
}

// ---- per-process helper threads ---------------------------------------------------------
// Started lazily in each process (threads do not survive fork).

fn futex_private_wait(w: &AtomicU32, v: u32, ts: *const libc::timespec) {
    lock::futex_call(w.as_ptr().cast(), sys::FUTEX_WAIT_PRIVATE, v as c_int, ts);
}

fn futex_private_wake(w: &AtomicU32) {
    lock::futex_call(w.as_ptr().cast(), sys::FUTEX_WAKE_PRIVATE, 1, ptr::null());
}

static g_timer_started: AtomicBool = AtomicBool::new(false);
static g_timer_seq: AtomicU32 = AtomicU32::new(0);

// Whether port `id` is still a timer of this task; fires it, or lowers `next` to its
// deadline, if it is armed.
fn timer_look(id: u32, now: u64, next: &mut u64) -> bool {
    let p = port_ptr(id);
    // SAFETY: caller holds g->lock.
    unsafe {
        if !(*p).used || (*p).kind != Kind::kTimer || (*p).recv_task != cur_task() {
            return false;
        }
        if !(*p).armed {
            return true;
        }
        if (*p).deadline <= now {
            (*p).armed = false;
            let m = shm::make::<Msg>(1);
            (*m).body_len = 24; // mk_timer_expire_msg_t: header + 3 x uint64
            (*m).body = shm::alloc(24).cast::<u8>();
            (*m).dest_right = R_SEND as u32;
            enqueue(id, m);
        } else if (*p).deadline < *next {
            *next = (*p).deadline;
        }
        true
    }
}

static g_watch_started: AtomicBool = AtomicBool::new(false);
static g_hook: AtomicUsize = AtomicUsize::new(0);

fn load_hook() -> Option<ReadyHook> {
    let f = g_hook.load(Ordering::Relaxed);
    if f == 0 {
        None
    } else {
        // SAFETY: stored from a ReadyHook function pointer in set_ready_hook.
        Some(unsafe { core::mem::transmute::<usize, ReadyHook>(f) })
    }
}

extern "C" fn timer_main(_: *mut c_void) -> *mut c_void {
    loop {
        let seq = g_timer_seq.load(Ordering::SeqCst);
        let mut next = u64::MAX;
        {
            let _h = IpcHold::new();
            let now = commpage::absolute_time();
            // SAFETY: hold g->lock.
            if unsafe { *g_timers_all.get() } {
                let port_hi = unsafe { (*ipc_g()).port_hi };
                for id in 1..port_hi {
                    timer_look(id, now, &mut next);
                }
            } else {
                let mut kept = 0usize;
                let nt = unsafe { *g_ntimers.get() as usize };
                for k in 0..nt {
                    let tid = unsafe { (*g_timers.get())[k] };
                    if timer_look(tid, now, &mut next) {
                        unsafe { (*g_timers.get())[kept] = tid };
                        kept += 1;
                    }
                }
                unsafe { *g_ntimers.get() = kept as u32 };
            }
        }
        let ts;
        let tp: *const libc::timespec = if next != u64::MAX {
            let now = commpage::absolute_time();
            let ns = if next > now { (next - now) * commpage::kTimebaseNumer / commpage::kTimebaseDenom } else { 0 };
            ts = libc::timespec {
                tv_sec: (ns / 1_000_000_000) as libc::time_t,
                tv_nsec: (ns % 1_000_000_000) as c_long,
            };
            &ts
        } else {
            ptr::null()
        };
        futex_private_wait(&g_timer_seq, seq, tp);
    }
}

fn kick_timer() {
    if !g_timer_started.swap(true, Ordering::AcqRel) {
        let mut t: libc::pthread_t = 0;
        create_host_thread(&mut t, ptr::null(), timer_main, ptr::null_mut());
    }
    g_timer_seq.fetch_add(1, Ordering::SeqCst);
    futex_private_wake(&g_timer_seq);
}

// Delivers this task's port notifications to kevent (in this process).
extern "C" fn watch_main(_: *mut c_void) -> *mut c_void {
    let my_task = cur_task();
    let t = task_ptr(my_task);
    loop {
        let mut batch = [0u64; 32];
        let mut nbatch = 0usize;
        let mut overflow: Vec<u64> = Vec::new();
        let mut seq = 0u32;
        let mut sleep_now = false;
        {
            let _h = IpcHold::new();
            // SAFETY: hold g->lock.
            unsafe {
                if (*t).ring_overflow {
                    (*t).ring_overflow = false;
                    let port_hi = (*ipc_g()).port_hi;
                    for id in 1..port_hi {
                        let p = port_ptr(id);
                        if (*p).used && (*p).hook_task == my_task && (!(*p).head.is_null() || (*p).kind == Kind::kSet) {
                            overflow.push((*p).hook_cookie);
                        }
                    }
                }
                while nbatch < 32 && (*t).ring_head != (*t).ring_tail {
                    let id = (*t).ring[(*t).ring_head as usize];
                    (*t).ring_head = (((*t).ring_head as usize) + 1) as u32 % kRing as u32;
                    let p = port_ptr(id);
                    if (*p).used && (*p).hook_task == my_task {
                        (*p).hook_posted = false;
                        batch[nbatch] = (*p).hook_cookie;
                        nbatch += 1;
                    }
                }
                if overflow.is_empty() && nbatch == 0 && (*t).ring_head == (*t).ring_tail && !(*t).ring_overflow {
                    seq = (*ptr::addr_of!((*t).events)).load(Ordering::Relaxed);
                    (*ptr::addr_of!((*t).waiters)).fetch_add(1, Ordering::Relaxed);
                    sleep_now = true;
                }
            }
        }
        for c in overflow {
            if let Some(hook) = load_hook() {
                hook(c);
            }
        }
        for &c in &batch[..nbatch] {
            if let Some(hook) = load_hook() {
                hook(c);
            }
        }
        if sleep_now {
            // SAFETY: t points into the permanent g->tasks array.
            unsafe {
                shm::wait(&*ptr::addr_of!((*t).events), seq, -1, None);
                (*ptr::addr_of!((*t).waiters)).fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

fn start_watch() {
    if g_watch_started.swap(true, Ordering::AcqRel) {
        return;
    }
    let mut th: libc::pthread_t = 0;
    create_host_thread(&mut th, ptr::null(), watch_main, ptr::null_mut());
}

fn new_task(pid: i32) -> c_int {
    let ig = ipc_g();
    for t in 0..kMaxTasks {
        let tk = task_ptr(t);
        // SAFETY: caller holds g->lock.
        unsafe {
            if (*tk).used {
                continue;
            }
            // Fresh slots come zero-initialized from memfd; reused slots were cleared by
            // task_destroy(), so only reclaim memfd pages if the prior task grew very large.
            if (*tk).ever_used && (*tk).name_hi > 4096 {
                shm::zero(names(t).cast(), size_of::<Entry>() * (*tk).name_hi as usize);
            }
            ptr::write_bytes(tk.cast::<u8>(), 0, size_of::<Task>());
            (*tk).used = true;
            (*tk).ever_used = true;
            (*tk).pid = pid;
            (*tk).name_next = 0x10;
            (*tk).name_hi = 0x10;
            if (t as u32) + 1 > (*ig).task_hi {
                (*ig).task_hi = (t as u32) + 1;
            }
            // Fixed names: task, host, host_priv, clock.
            (*tk).task_port = alloc_port(Kind::kKobj);
            let tp = port_ptr((*tk).task_port);
            (*tp).kobj = Kobj::kTask;
            (*tp).kobj_data = t as u64;
            let fixed = [
                (kTaskName, (*tk).task_port),
                (kHostName, (*ig).host_port),
                (kHostPrivName, (*ig).host_priv_port),
                (kClockName, (*ig).clock_port),
            ];
            for (name, id) in fixed {
                alloc_name_in(t, name);
                let e = entry_in(t, name);
                let fp = port_ptr(id);
                (*e).port = id;
                (*e).port_gen = (*fp).gen;
                (*e).send_urefs = 1;
                set_rev(t, id, index_of(name));
                (*fp).srights += 1;
            }
            return t;
        }
    }
    -1
}

// ---- public -------------------------------------------------------------------------------

/// Creates the shared IPC tables (in the shared arena) and the first task.
pub fn init(pid: i32) {
    // SAFETY: called once at startup before fork or any other thread.
    unsafe {
        *g.get() = shm::make::<Ipc>(1);
        *g_names_all.get() = shm::make::<Entry>((kMaxTasks as usize) * kMaxNames);
        *g_rev_all.get() = shm::make::<u32>((kMaxTasks as usize) * kMaxPorts);
        let ig = ipc_g();
        (*ig).port_hi = 1;
        (*ig).port_free_head = 0;
        (*ig).port_free_tail = 0;
        let globals = [
            (ptr::addr_of_mut!((*ig).host_port), Kobj::kHost),
            (ptr::addr_of_mut!((*ig).host_priv_port), Kobj::kHostPriv),
            (ptr::addr_of_mut!((*ig).clock_port), Kobj::kClock),
        ];
        for (slot, kind) in globals {
            let id = alloc_port(Kind::kKobj);
            *slot = id;
            (*port_ptr(id)).kobj = kind;
        }
    }
    let _h = IpcHold::new();
    g_task.store(new_task(pid), Ordering::Relaxed);
}

pub fn current_task() -> c_int {
    cur_task()
}

pub fn task_create_for_spawn(pid: i32, parent: c_int) -> c_int {
    let _h = IpcHold::new();
    let t = new_task(pid);
    if t < 0 {
        return -1;
    }
    // Special and registered ports are inherited: each copy holds a send right.
    // SAFETY: hold g->lock.
    unsafe {
        let ptk = task_ptr(parent);
        let tk = task_ptr(t);
        for i in 0..3 {
            let id = (*ptk).registered[i];
            if id != 0 && id != kDead && (*port_ptr(id)).alive {
                (*tk).registered[i] = id;
                (*port_ptr(id)).srights += 1;
            }
        }
        for i in 0..16 {
            let id = (*ptk).special[i];
            if id != 0 && id != kDead && (*port_ptr(id)).alive {
                (*tk).special[i] = id;
                (*port_ptr(id)).srights += 1;
            }
        }
    }
    t
}

pub fn become_task(t: c_int) {
    // In a new process (after fork): this process is task t; helper threads restart.
    g_task.store(t, Ordering::Relaxed);
    G_IN_HOLD.with(|b| b.set(false));
    G_WAKES.with(|c| {
        // SAFETY: post-fork single-threaded reset of thread-local batch.
        unsafe { (*c.get()).n = 0 };
    });
    G_GONE_SURFACES.with(|c| {
        // SAFETY: post-fork single-threaded reset of thread-local list.
        unsafe {
            let s = &mut *c.get();
            s.n = 0;
            s.extra.clear();
        }
    });
    g_timer_started.store(false, Ordering::Relaxed);
    g_watch_started.store(false, Ordering::Relaxed);
    // SAFETY: post-fork single-threaded reset of per-process timer list.
    unsafe {
        *g_ntimers.get() = 0;
        *g_timers_all.get() = false;
    }
}

/// A late reaper must not destroy another process that reused the slot.
pub fn task_destroy(t: c_int, pid: i32) {
    let _h = IpcHold::new();
    let tk = task_ptr(t);
    // SAFETY: hold g->lock.
    unsafe {
        if !(*tk).used || (*tk).pid != pid {
            return;
        }
        let tbl = names(t);
        let mut hi = (*tk).name_hi;
        if hi as usize > kMaxNames {
            hi = kMaxNames as u32;
        }
        for i in 0x10..hi {
            let e = tbl.add(i as usize);
            if !(*e).used {
                continue;
            }
            let ep = (*e).port;
            let ep_gen = (*e).port_gen;
            let was_pset = (*e).pset;
            let was_recv = (*e).recv;
            let send_urefs = (*e).send_urefs;
            let sonce = (*e).sonce;
            let dn = (*e).dn_notify;
            detach_dn_notify(t, i, e);
            clear_rev(t, ep, i);
            *e = Entry::default();
            if was_pset {
                destroy_set(ep, false);
            } else {
                if was_recv && port_alive(ep, ep_gen) {
                    kill_port(ep, false);
                }
                // If a port-destroyed notification kept the port alive, still drop this task's send rights.
                if send_urefs != 0 && port_alive(ep, ep_gen) {
                    for _ in 0..send_urefs {
                        drop_send(ep);
                    }
                }
            }
            if sonce != 0 && port_alive(ep, ep_gen) {
                for _ in 0..sonce {
                    notify_send_once(ep);
                }
            }
            if notify_alive(dn) && (*port_ptr(dn.port)).recv_task != t {
                notify(dn, 65 /*MACH_NOTIFY_PORT_DELETED*/, name_of(i));
            }
        }
        for i in 0..0x10u32 {
            let e = tbl.add(i as usize);
            if !(*e).used {
                continue;
            }
            let dn = (*e).dn_notify;
            let ep = (*e).port;
            detach_dn_notify(t, i, e);
            clear_rev(t, ep, i);
            *e = Entry::default();
            if notify_alive(dn) && (*port_ptr(dn.port)).recv_task != t {
                notify(dn, 65 /*MACH_NOTIFY_PORT_DELETED*/, name_of(i));
            }
        }
        for i in 0..16 {
            drop_send((*tk).special[i]);
        }
        for i in 0..3 {
            drop_send((*tk).registered[i]);
        }
        // Its threads and semaphores go with it (whoever else holds a right has a dead name).
        loop {
            let id = (*tk).owned_head;
            if id == 0 {
                break;
            }
            owner_unlink(id);
            kill_port(id, true);
        }
        (*tk).owned = 0;
        kill_port((*tk).task_port, true);
        (*tk).used = false;
        memobj::task_gone(t);
    }
}

/// The guest pid of task t (-1: none).
pub fn pid_of_task(t: c_int) -> i32 {
    let _h = IpcHold::new();
    if !(0..kMaxTasks).contains(&t) {
        return -1;
    }
    let tk = task_ptr(t);
    // SAFETY: hold g->lock.
    unsafe {
        if (*tk).used {
            (*tk).pid
        } else {
            -1
        }
    }
}

/// A send right to task t's task port, inserted into this task's space; with a pid (not -1), only
/// while task t is that process's (0 when it is not).
pub fn task_port_name(t: c_int, pid: i32) -> u32 {
    // A send right to task t's task port in this task's space.
    let _h = IpcHold::new();
    if !(0..kMaxTasks).contains(&t) {
        return 0;
    }
    let tk = task_ptr(t);
    // SAFETY: hold g->lock.
    let id = unsafe {
        if !(*tk).used || (pid >= 0 && (*tk).pid != pid) {
            return 0;
        }
        let id = (*tk).task_port;
        (*port_ptr(id)).srights += 1;
        id
    };
    insert(id, R_SEND)
}

/// Task special ports (TASK_BOOTSTRAP_PORT 4, ...): get inserts a send right into this
/// task's space; set takes a name from this task's space.
pub fn special_port_get(t: c_int, which: c_int, name: &mut u32) -> c_int {
    let _h = IpcHold::new();
    *name = 0;
    if !(0..kMaxTasks).contains(&t) || !(0..16).contains(&which) {
        return 4;
    }
    // SAFETY: hold g->lock.
    let id = unsafe {
        let tk = task_ptr(t);
        let mut id = (*tk).special[which as usize];
        // TASK_KERNEL_PORT, TASK_NAME_PORT, TASK_INSPECT_PORT, TASK_READ_PORT: the task port
        if which == 1 || which == 3 || which == 5 || which == 6 {
            id = (*tk).task_port;
        }
        if which == 2 {
            id = (*ipc_g()).host_port; // TASK_HOST_PORT
        }
        if id == 0 {
            return 0;
        }
        if id == kDead || !(*port_ptr(id)).alive {
            *name = kDead;
            return 0;
        }
        (*port_ptr(id)).srights += 1;
        id
    };
    *name = insert(id, R_SEND);
    0
}

pub fn special_port_set(t: c_int, which: c_int, name: u32) -> c_int {
    let _h = IpcHold::new();
    if !(0..kMaxTasks).contains(&t) || !(0..16).contains(&which) {
        return 4;
    }
    let mut id = 0u32;
    if name != 0 && name != kDead {
        let e = entry(name);
        // SAFETY: hold g->lock.
        unsafe {
            if e.is_null() || ((*e).send_urefs == 0 && !(*e).recv) {
                return 17;
            }
            id = (*e).port;
            (*port_ptr(id)).srights += 1;
        }
    }
    // SAFETY: hold g->lock.
    let old = unsafe { (*task_ptr(t)).special[which as usize] };
    drop_send(old);
    unsafe { (*task_ptr(t)).special[which as usize] = id };
    0
}

/// Host special ports (HOST_PORT 1, HOST_PRIV_PORT 2, others set by launchd).
pub fn host_special_get(which: c_int, name: &mut u32) -> c_int {
    let _h = IpcHold::new();
    *name = 0;
    // SAFETY: hold g->lock.
    let id = unsafe {
        let ig = ipc_g();
        let id = if which == 1 {
            (*ig).host_port
        } else if which == 2 {
            (*ig).host_priv_port
        } else if which > 0 && which < 64 {
            (*ig).host_special[which as usize]
        } else {
            return 4;
        };
        if id == 0 {
            return 0;
        }
        if id == kDead || !(*port_ptr(id)).alive {
            *name = kDead;
            return 0;
        }
        (*port_ptr(id)).srights += 1;
        id
    };
    *name = insert(id, R_SEND);
    0
}

pub fn host_special_set(which: c_int, name: u32) -> c_int {
    let _h = IpcHold::new();
    if which <= 2 || which >= 64 {
        return 4;
    }
    let mut id = 0u32;
    if name != 0 && name != kDead {
        let e = entry(name);
        // SAFETY: hold g->lock.
        unsafe {
            if e.is_null() || ((*e).send_urefs == 0 && !(*e).recv) {
                return 17;
            }
            id = (*e).port;
            (*port_ptr(id)).srights += 1;
        }
    }
    // SAFETY: hold g->lock.
    let old = unsafe { (*ipc_g()).host_special[which as usize] };
    drop_send(old);
    unsafe { (*ipc_g()).host_special[which as usize] = id };
    0
}

/// Registered ports (mach_ports_register/lookup, posix_spawn PSPA_REGISTERED_PORTS).
pub fn registered_get(t: c_int, which: c_int, name: &mut u32) -> c_int {
    let _h = IpcHold::new();
    *name = 0;
    if !(0..kMaxTasks).contains(&t) || !(0..3).contains(&which) {
        return 4;
    }
    // SAFETY: hold g->lock.
    let id = unsafe {
        let id = (*task_ptr(t)).registered[which as usize];
        if id == 0 {
            return 0;
        }
        if id == kDead || !(*port_ptr(id)).alive {
            *name = kDead;
            return 0;
        }
        (*port_ptr(id)).srights += 1;
        id
    };
    *name = insert(id, R_SEND);
    0
}

pub fn registered_set(t: c_int, which: c_int, name: u32) -> c_int {
    let _h = IpcHold::new();
    if !(0..kMaxTasks).contains(&t) || !(0..3).contains(&which) {
        return 4;
    }
    let mut id = 0u32;
    if name != 0 && name != kDead {
        let e = entry(name);
        // SAFETY: hold g->lock.
        unsafe {
            if e.is_null() || ((*e).send_urefs == 0 && !(*e).recv) {
                return 17;
            }
            id = (*e).port;
            (*port_ptr(id)).srights += 1;
        }
    }
    // SAFETY: hold g->lock.
    let old = unsafe { (*task_ptr(t)).registered[which as usize] };
    drop_send(old);
    unsafe { (*task_ptr(t)).registered[which as usize] = id };
    0
}

/// A new kernel-object port (thread, semaphore, ...) with a send right in the task's
/// space; returns its name.
pub fn kobject_port(kind: Kobj, data: u64) -> u32 {
    let _h = IpcHold::new();
    let id = alloc_port(Kind::kKobj);
    let p = port_ptr(id);
    // SAFETY: hold g->lock.
    unsafe {
        (*p).kobj = kind;
        (*p).kobj_data = data;
        (*p).srights = 1;
    }
    if kind == Kobj::kThread || kind == Kobj::kSemaphore {
        owner_link(cur_task(), id);
    }
    insert(id, R_SEND)
}

/// Ends the kernel object of this task that `name` stands for (a thread, a semaphore):
/// its port dies, and the names tasks have for it become dead names.
pub fn kobject_destroy(name: u32) {
    let _h = IpcHold::new();
    let e = entry(name);
    // SAFETY: hold g->lock.
    let ep = unsafe {
        if e.is_null() || (*e).dead_urefs != 0 || (*e).port == kDead {
            return;
        }
        let ep = (*e).port;
        let p = port_ptr(ep);
        if (*p).kind != Kind::kKobj || (*p).owner_task != cur_task() {
            return;
        }
        ep
    };
    kill_port(ep, true);
}

/// The kernel object behind a name (kNone if it is not one).
pub fn kobject_of(name: u32, data: Option<&mut u64>) -> Kobj {
    let _h = IpcHold::new();
    let e = entry(name);
    // SAFETY: hold g->lock.
    unsafe {
        if e.is_null() || (*e).dead_urefs != 0 || (*e).port == kDead {
            return Kobj::kNone;
        }
        let p = port_ptr((*e).port);
        if (*p).kind != Kind::kKobj {
            return Kobj::kNone;
        }
        if let Some(d) = data {
            *d = (*p).kobj_data;
        }
        (*p).kobj
    }
}

// WebKit passes semaphore send rights between WebContent and the GPU process.
// Keep the count on their shared port and use its normal wait and death notifications.
pub fn semaphore_create(value: i32) -> u32 {
    kobject_port(Kobj::kSemaphore, if value > 0 { value as u64 } else { 0 })
}

fn semaphore_port(name: u32) -> *mut Port {
    let e = entry(name);
    // SAFETY: caller holds g->lock.
    unsafe {
        if e.is_null() || (*e).send_urefs == 0 || (*e).port == kDead {
            return ptr::null_mut();
        }
        let p = port_ptr((*e).port);
        if (*p).used && (*p).alive && (*p).kind == Kind::kKobj && (*p).kobj == Kobj::kSemaphore {
            p
        } else {
            ptr::null_mut()
        }
    }
}

// What a name that is no semaphore is refused with (tests/abi/semaphore.c): no such name,
// or a dead one, is KERN_INVALID_NAME; a name without a send right (a receive right
// alone, a port set) KERN_INVALID_RIGHT; a send right to something else
// KERN_INVALID_CAPABILITY.
fn not_a_semaphore(name: u32) -> u64 {
    let e = entry(name);
    // SAFETY: caller holds g->lock.
    unsafe {
        if e.is_null() || (*e).port == kDead || (*e).dead_urefs != 0 {
            return 15;
        }
        if (*e).send_urefs != 0 {
            20
        } else {
            17
        }
    }
}

pub fn semaphore_destroy(name: u32) -> u64 {
    let _h = IpcHold::new();
    let p = semaphore_port(name);
    // SAFETY: hold g->lock.
    if p.is_null() || unsafe { (*p).owner_task != cur_task() } {
        return 15;
    }
    kill_port(port_id(p), true);
    // The request moves the caller's send right (now a dead name after kill_port).
    let e = entry(name);
    // SAFETY: hold g->lock.
    let zero = unsafe {
        if !e.is_null() && (*e).dead_urefs != 0 {
            (*e).dead_urefs -= 1;
            (*e).dead_urefs == 0
        } else {
            false
        }
    };
    if zero {
        free_name(name);
    }
    0
}

pub fn semaphore_signal(name: u32, all: bool) -> u64 {
    let _h = IpcHold::new();
    let p = semaphore_port(name);
    if p.is_null() {
        return not_a_semaphore(name);
    }
    if all {
        // Advance the broadcast generation (seqno is unused on kobject ports) so all current
        // waiters wake without leaving excess count behind for future waiters.
        // SAFETY: hold g->lock.
        unsafe { (*p).seqno = (*p).seqno.wrapping_add(1) };
        wake(port_id(p), true);
    } else {
        // SAFETY: hold g->lock.
        unsafe { (*p).kobj_data = (*p).kobj_data.wrapping_add(1) };
        wake(port_id(p), false);
    }
    0
}

fn monotonic_now_ns() -> i64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime into local timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    (t.tv_sec as i64) * 1_000_000_000 + (t.tv_nsec as i64)
}

/// timeout_ns < 0: forever. Returns KERN_SUCCESS or KERN_OPERATION_TIMED_OUT.
pub fn semaphore_wait(name: u32, timeout_ns: i64) -> u64 {
    let mut deadline = 0i64;
    if timeout_ns >= 0 {
        let t = monotonic_now_ns();
        deadline = if timeout_ns > i64::MAX - t { i64::MAX } else { t + timeout_ns };
    }
    let mut waited = false;
    let mut gen = 0u32;
    loop {
        let p: *mut Port;
        let seq: u32;
        let mut left = -1i64;
        {
            let _h = IpcHold::new();
            p = semaphore_port(name);
            if p.is_null() {
                return if waited {
                    37 /*KERN_TERMINATED*/
                } else {
                    not_a_semaphore(name)
                };
            }
            // SAFETY: hold g->lock.
            unsafe {
                if waited && (*p).seqno != gen {
                    return 0;
                }
                if (*p).kobj_data != 0 {
                    (*p).kobj_data -= 1;
                    return 0;
                }
                if timeout_ns >= 0 {
                    left = deadline - monotonic_now_ns();
                    if left <= 0 {
                        return 49;
                    }
                }
                if !waited {
                    gen = (*p).seqno;
                    waited = true;
                }
                seq = (*ptr::addr_of!((*p).seq)).load(Ordering::Relaxed);
                (*ptr::addr_of!((*p).waiters)).fetch_add(1, Ordering::Relaxed);
            }
        }
        let mut interrupted = false;
        // SAFETY: p points into permanent g->ports array; seq and waiters are preserved across reuse.
        unsafe {
            shm::wait(&*ptr::addr_of!((*p).seq), seq, left, Some(&mut interrupted));
            (*ptr::addr_of!((*p).waiters)).fetch_sub(1, Ordering::Relaxed);
        }
        // A signal ends the wait, as it does XNU's abortable one: the caller gets
        // KERN_ABORTED (EINTR) rather than sleeping out the timeout.
        if interrupted {
            return 14; // KERN_ABORTED
        }
    }
}

// Eventlinks (os_eventlink: the real-time threads of Core Audio's out-of-process converters):
// two ends, each a port with a count. Signaling one end counts on the other and wakes the
// thread waiting there; a wait returns once its end's count is past the one the caller has.
// The ends usually live in two processes, so the counts are on the shared ports.
pub fn eventlink_create(names_out: &mut [u32; 2]) {
    let _h = IpcHold::new();
    let ids = [alloc_port(Kind::kKobj), alloc_port(Kind::kKobj)];
    // SAFETY: hold g->lock.
    unsafe {
        for k in 0..2 {
            let p = port_ptr(ids[k]);
            (*p).kobj = Kobj::kEventlink;
            (*p).kobj_data = 0;
            (*p).srights = 1;
            (*p).el_peer = ids[1 - k];
        }
        for k in 0..2 {
            (*port_ptr(ids[k])).el_peer_gen = (*port_ptr(ids[1 - k])).gen;
            names_out[k] = insert(ids[k], R_SEND);
        }
    }
}

fn eventlink_port(name: u32) -> *mut Port {
    let e = entry(name);
    // SAFETY: caller holds g->lock.
    unsafe {
        if e.is_null() || (*e).send_urefs == 0 || (*e).port == kDead {
            return ptr::null_mut();
        }
        let p = port_ptr((*e).port);
        if (*p).used && (*p).alive && (*p).kind == Kind::kKobj && (*p).kobj == Kobj::kEventlink {
            p
        } else {
            ptr::null_mut()
        }
    }
}

/// Ends the eventlink: both ends stay ports, and their waits and signals return KERN_TERMINATED.
/// Consumes the send right `name` holds, as mach_eventlink_destroy does (libdispatch
/// adds a reference for it before the call, and drops its own afterwards).
pub fn eventlink_destroy(name: u32) -> u64 {
    let _h = IpcHold::new();
    let p = eventlink_port(name);
    if p.is_null() {
        return not_a_semaphore(name);
    }
    eventlink_end(p);
    let e = entry(name);
    // SAFETY: hold g->lock; e is non-null since eventlink_port succeeded.
    let (id, should_free) = unsafe {
        let id = (*e).port;
        (*e).send_urefs -= 1;
        (id, (*e).send_urefs == 0 && !(*e).recv && (*e).sonce == 0 && !(*e).pset)
    };
    if should_free {
        free_name(name);
    }
    drop_send(id);
    0
}

pub fn eventlink_associate(name: u32, mode: u8) -> u64 {
    let _h = IpcHold::new();
    let p = eventlink_port(name);
    if p.is_null() {
        return not_a_semaphore(name);
    }
    // SAFETY: hold g->lock.
    unsafe {
        if (*p).el_peer == 0 {
            return 37; // KERN_TERMINATED
        }
        if mode != kEventlinkNoThread {
            if (*p).el_assoc != kEventlinkNoThread {
                return 13; // KERN_NAME_EXISTS
            }
            (*p).el_assoc = mode;
            return 0;
        }
        if (*p).el_assoc == kEventlinkNoThread {
            return 4; // KERN_INVALID_ARGUMENT
        }
        (*p).el_assoc = kEventlinkNoThread;
        (*p).el_assoc_gen = (*p).el_assoc_gen.wrapping_add(1);
    }
    wake(port_id(p), true); // its waiter ends, terminated
    0
}

/// Waits until this end's count is past *count (after signaling the other end, with
/// `signal`), and sets *count to it (timed out: to the count it had when the wait began).
/// timeout_ns < 0: forever; 0: not at all. Returns a kern_return_t: 0, KERN_INVALID_ARGUMENT
/// (no thread associated), KERN_OPERATION_TIMED_OUT or KERN_TERMINATED.
pub fn eventlink_wait(name: u32, count: &mut u64, signal: bool, timeout_ns: i64) -> u64 {
    let mut deadline = 0i64;
    if timeout_ns > 0 {
        let t = monotonic_now_ns();
        deadline = if timeout_ns > i64::MAX - t { i64::MAX } else { t + timeout_ns };
    }
    // A wait needs a thread associated with the end (associate-on-wait takes one waiter at a
    // time), and ends, terminated, when the eventlink ends or the end is disassociated, even
    // if it is associated again before the waiter runs. Timed out, it gives back the count
    // the end had when it began.
    let mut waited = false;
    let mut claimed = false;
    let mut gen = 0u32;
    let mut observed = 0u64;
    loop {
        let p: *mut Port;
        let seq: u32;
        let mut left = -1i64;
        {
            let _h = IpcHold::new();
            p = eventlink_port(name);
            if p.is_null() {
                return if waited {
                    37 /*KERN_TERMINATED*/
                } else {
                    not_a_semaphore(name)
                };
            }
            // SAFETY: hold g->lock.
            unsafe {
                let done = |p: *mut Port, kr: u64, claimed: bool| -> u64 {
                    if claimed {
                        (*p).el_waiting = false;
                    }
                    kr
                };
                if (*p).el_peer == 0 {
                    return done(p, 37, claimed); // the eventlink ended
                }
                if !waited {
                    if (*p).el_assoc == kEventlinkNoThread {
                        return 4; // KERN_INVALID_ARGUMENT
                    }
                    if (*p).el_assoc == kEventlinkOnWait {
                        if (*p).el_waiting {
                            return 4;
                        }
                        (*p).el_waiting = true;
                        claimed = true;
                    }
                    gen = (*p).el_assoc_gen;
                    if signal {
                        let q = eventlink_peer(p);
                        if q.is_null() {
                            return done(p, 37, claimed);
                        }
                        (*q).kobj_data = (*q).kobj_data.wrapping_add(1);
                        wake(port_id(q), true);
                    }
                    observed = (*p).kobj_data;
                } else if (*p).el_assoc_gen != gen {
                    return done(p, 37, claimed); // disassociated while waiting
                }
                if (*p).kobj_data > *count {
                    *count = (*p).kobj_data;
                    return done(p, 0, claimed);
                }
                if timeout_ns == 0 {
                    *count = observed;
                    return done(p, 49, claimed); // KERN_OPERATION_TIMED_OUT
                }
                if timeout_ns > 0 {
                    left = deadline - monotonic_now_ns();
                    if left <= 0 {
                        *count = observed;
                        return done(p, 49, claimed); // KERN_OPERATION_TIMED_OUT
                    }
                }
                waited = true;
                seq = (*ptr::addr_of!((*p).seq)).load(Ordering::Relaxed);
                (*ptr::addr_of!((*p).waiters)).fetch_add(1, Ordering::Relaxed);
            }
        }
        // SAFETY: p points into permanent g->ports array.
        unsafe {
            shm::wait(&*ptr::addr_of!((*p).seq), seq, left, None);
            (*ptr::addr_of!((*p).waiters)).fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Counts one on the other end and wakes its waiter.
pub fn eventlink_signal(name: u32) -> u64 {
    let _h = IpcHold::new();
    let p = eventlink_port(name);
    if p.is_null() {
        return not_a_semaphore(name);
    }
    let q = eventlink_peer(p);
    if q.is_null() {
        return 37;
    }
    // SAFETY: hold g->lock.
    unsafe { (*q).kobj_data = (*q).kobj_data.wrapping_add(1) };
    wake(port_id(q), true);
    0
}

// --- name space -------------------------------------------------------------------

/// MACH_PORT_RIGHT_RECEIVE 1, PORT_SET 3, DEAD_NAME 4.
pub fn port_allocate(right: u32) -> u32 {
    let _h = IpcHold::new();
    if right == 1 {
        let id = alloc_port(Kind::kNormal);
        return insert(id, R_RECEIVE);
    }
    if right == 3 {
        let id = alloc_port(Kind::kSet);
        let n = alloc_name(0);
        let e = entry(n);
        let p = port_ptr(id);
        // SAFETY: hold g->lock.
        unsafe {
            (*e).port = id;
            (*e).port_gen = (*p).gen;
            (*e).pset = true;
            set_rev(cur_task(), id, index_of(n));
            (*p).recv_task = cur_task();
        }
        return n;
    }
    if right == 4 {
        let n = alloc_name(0);
        let e = entry(n);
        // SAFETY: hold g->lock.
        unsafe {
            (*e).dead_urefs = 1;
            (*e).port = kDead;
        }
        return n;
    }
    0
}

pub fn port_construct(options_ptr: u64, context: u64) -> u32 {
    let mut flags = 0u32;
    if options_ptr != 0 {
        // SAFETY: guest options pointer passed by caller.
        flags = unsafe { ptr::read_unaligned(options_ptr as *const u32) };
    }
    let _h = IpcHold::new();
    let id = alloc_port(Kind::kNormal);
    let n = insert(id, R_RECEIVE);
    let e = entry(n);
    let p = port_ptr(id);
    // SAFETY: hold g->lock.
    unsafe {
        (*p).context = context;
        if (flags & 0x10/*MPO_INSERT_SEND_RIGHT*/) != 0 {
            (*e).send_urefs = 1;
            (*p).srights += 1;
            (*p).mscount += 1;
        }
    }
    n
}

pub fn port_destruct(name: u32, srdelta: i32, _guard: u64) -> c_int {
    let _h = IpcHold::new();
    let e = entry(name);
    // SAFETY: hold g->lock.
    unsafe {
        if e.is_null() || !(*e).recv {
            return 17;
        }
        if srdelta < 0 {
            let dlt = srdelta.unsigned_abs();
            if (*e).send_urefs >= dlt {
                (*e).send_urefs -= dlt;
                for _ in 0..dlt {
                    drop_send((*e).port);
                }
            }
        }
        let id = (*e).port;
        (*e).recv = false;
        kill_port(id, true);
        if (*e).send_urefs == 0 && (*e).sonce == 0 && (*e).dead_urefs == 0 {
            free_name(name);
        }
    }
    0
}

fn fixed_kobj(p: *const Port) -> bool {
    // SAFETY: caller holds g->lock.
    unsafe {
        (*p).kind == Kind::kKobj
            && (*p).kobj != Kobj::kThread
            && (*p).kobj != Kobj::kSemaphore
            && !handle_object((*p).kobj)
    }
}

pub fn port_deallocate(name: u32) -> c_int {
    if name == 0 || name == kDead {
        return 0;
    }
    let _h = IpcHold::new();
    if name == 0 || name == kDead {
        return 0;
    }
    let e = entry(name);
    if e.is_null() {
        return 15;
    }
    // SAFETY: hold g->lock.
    unsafe {
        if (*e).dead_urefs != 0 {
            (*e).dead_urefs -= 1;
            if (*e).dead_urefs == 0 {
                free_name(name);
            }
            return 0;
        }
        if (*e).send_urefs != 0 {
            let id = (*e).port;
            if fixed_kobj(port_ptr(id)) && (*e).send_urefs == 1 {
                return 0; // keep the task's own ports
            }
            (*e).send_urefs -= 1;
            drop_send(id);
            if (*e).send_urefs == 0 && !(*e).recv && (*e).sonce == 0 {
                free_name(name);
            }
            return 0;
        }
        if (*e).sonce != 0 {
            // Given up unused: its port is told (MACH_NOTIFY_SEND_ONCE). Core Animation's render
            // server answers a commit's sync request this way, by letting go of the right.
            let id = (*e).port;
            let gen = (*e).port_gen;
            (*e).sonce -= 1;
            if (*e).sonce == 0 && !(*e).recv && (*e).send_urefs == 0 {
                free_name(name);
            }
            if port_alive(id, gen) {
                notify_send_once(id);
            }
            return 0;
        }
    }
    17
}

pub fn port_get_refs(task: c_int, name: u32, right: u32, refs: &mut u32) -> c_int {
    let _h = IpcHold::new();
    if !(0..kMaxTasks).contains(&task) || unsafe { !(*task_ptr(task)).used } {
        return 4;
    }
    if right > 4 {
        return 18; // KERN_INVALID_VALUE
    }
    if name == 0 || name == kDead {
        if right == 0 || right == 2 {
            *refs = 1;
            return 0;
        }
        return 15;
    }
    let e = entry_in(task, name);
    if e.is_null() {
        return 15;
    }
    // An existing name can lack the requested right. WebKit checks SEND, then DEAD_NAME.
    // SAFETY: hold g->lock.
    unsafe {
        match right {
            0 => *refs = (*e).send_urefs,
            1 => *refs = u32::from((*e).recv),
            2 => *refs = (*e).sonce,
            3 => *refs = u32::from((*e).pset),
            4 => *refs = (*e).dead_urefs,
            _ => return 18, // KERN_INVALID_VALUE
        }
    }
    0
}

pub fn port_mod_refs(name: u32, right: u32, delta: i32) -> c_int {
    if right > 4 {
        return 18; // KERN_INVALID_VALUE
    }
    if name == 0 || name == kDead {
        return if right == 0 || right == 2 { 0 } else { 15 };
    }
    let _h = IpcHold::new();
    if name == 0 || (name == kDead && (right == 0 || right == 2)) {
        return 0;
    }
    let e = entry(name);
    if e.is_null() {
        return 15;
    }
    // SAFETY: hold g->lock.
    unsafe {
        match right {
            0 => {
                // SEND
                if (*e).dead_urefs != 0 {
                    (*e).dead_urefs = ((*e).dead_urefs as i32).wrapping_add(delta) as u32;
                    if (*e).dead_urefs == 0 {
                        free_name(name);
                    }
                    return 0;
                }
                if delta < 0 && delta.unsigned_abs() > (*e).send_urefs {
                    return 18;
                }
                if fixed_kobj(port_ptr((*e).port)) {
                    let v = ((*e).send_urefs as i32).wrapping_add(delta);
                    (*e).send_urefs = if v < 1 { 1 } else { v as u32 };
                    return 0;
                }
                if delta > 0 {
                    (*e).send_urefs += delta as u32;
                    (*port_ptr((*e).port)).srights += delta;
                } else {
                    for _ in 0..delta.unsigned_abs() {
                        (*e).send_urefs -= 1;
                        drop_send((*e).port);
                    }
                }
                if (*e).send_urefs == 0 && !(*e).recv && (*e).sonce == 0 && !(*e).pset {
                    free_name(name);
                }
                0
            }
            1 => {
                // RECEIVE
                if delta < 0 {
                    if !(*e).recv {
                        return 17;
                    }
                    (*e).recv = false;
                    kill_port((*e).port, true);
                    if (*e).send_urefs == 0 && (*e).sonce == 0 && (*e).dead_urefs == 0 {
                        free_name(name);
                    }
                }
                0
            }
            2 => {
                // SEND_ONCE
                if delta < 0 && (*e).sonce != 0 {
                    let id = (*e).port;
                    let gen = (*e).port_gen;
                    (*e).sonce -= 1;
                    if (*e).sonce == 0 && !(*e).recv && (*e).send_urefs == 0 {
                        free_name(name);
                    }
                    if port_alive(id, gen) {
                        notify_send_once(id);
                    }
                }
                0
            }
            3 => {
                // PORT_SET
                if delta < 0 && (*e).pset {
                    destroy_set((*e).port, true);
                    free_name(name);
                }
                0
            }
            4 => {
                // DEAD_NAME
                if (*e).dead_urefs != 0 {
                    (*e).dead_urefs = ((*e).dead_urefs as i32).wrapping_add(delta) as u32;
                    if (*e).dead_urefs == 0 {
                        free_name(name);
                    }
                }
                0
            }
            _ => 4,
        }
    }
}

pub fn port_insert_right(name: u32, poly: u32, disposition: u32) -> c_int {
    let _h = IpcHold::new();
    let e = entry(name);
    if e.is_null() {
        return 15;
    }
    // SAFETY: hold g->lock.
    unsafe {
        if disposition == 20 || disposition == 19 || disposition == 17 {
            if name != poly {
                return 4;
            }
            // A send right is made from the receive right and copied from a send right: a name
            // that holds neither (a dead name, a port set) has no port to count them on.
            if if disposition == 19 { (*e).send_urefs == 0 } else { !(*e).recv } {
                return 17; // KERN_INVALID_RIGHT
            }
            if disposition == 20 {
                let p = port_ptr((*e).port);
                (*p).srights += 1;
                (*p).mscount += 1;
                (*e).send_urefs += 1;
            } else if disposition == 19 {
                (*port_ptr((*e).port)).srights += 1;
                (*e).send_urefs += 1;
            }
            return 0;
        }
        if disposition == 21 {
            if !(*e).recv {
                return 17;
            }
            (*e).sonce += 1;
            return 0;
        }
    }
    4
}

/// mach_port_insert_member: the port becomes a member of this set too (it stays in the
/// sets it is in already).
pub fn port_insert_member(name: u32, pset: u32) -> c_int {
    let _h = IpcHold::new();
    let e = entry(name);
    let s = entry(pset);
    if e.is_null() || s.is_null() {
        return 15; // KERN_INVALID_NAME
    }
    // SAFETY: hold g->lock.
    unsafe {
        if !(*s).pset || !(*e).recv {
            return 17; // KERN_INVALID_RIGHT
        }
        let set_id = (*s).port;
        let pid = (*e).port;
        let set = port_ptr(set_id);
        let p = port_ptr(pid);
        if in_set(p, set_id) {
            return 11; // KERN_ALREADY_IN_SET
        }
        list_add(
            ptr::addr_of_mut!((*set).members),
            ptr::addr_of_mut!((*set).nmembers),
            ptr::addr_of_mut!((*set).cap_members),
            pid,
        );
        list_add(ptr::addr_of_mut!((*p).sets), ptr::addr_of_mut!((*p).nsets), ptr::addr_of_mut!((*p).cap_sets), set_id);
        if !(*p).head.is_null() {
            wake(set_id, true);
        }
    }
    0
}

pub fn port_extract_member(name: u32, pset: u32) -> c_int {
    let _h = IpcHold::new();
    let e = entry(name);
    let s = entry(pset);
    // SAFETY: hold g->lock.
    unsafe {
        if e.is_null() || s.is_null() || !(*s).pset || !(*e).recv {
            return 15;
        }
        let set_id = (*s).port;
        let pid = (*e).port;
        let set = port_ptr(set_id);
        let p = port_ptr(pid);
        if !list_remove((*p).sets, ptr::addr_of_mut!((*p).nsets), set_id) {
            return 12; // KERN_NOT_IN_SET
        }
        list_remove((*set).members, ptr::addr_of_mut!((*set).nmembers), pid);
    }
    0
}

/// mach_port_move_member: out of every set it is in, then into `after` (0: into none).
pub fn port_move_member(member: u32, after: u32) -> c_int {
    let _h = IpcHold::new();
    let e = entry(member);
    // SAFETY: hold g->lock.
    unsafe {
        if e.is_null() || !(*e).recv {
            return 15;
        }
        let mut s = ptr::null_mut();
        if after != 0 {
            s = entry(after);
            if s.is_null() || !(*s).pset {
                return 15;
            }
        }
        let pid = (*e).port;
        if after == 0 && (*port_ptr(pid)).nsets == 0 {
            return 12; // KERN_NOT_IN_SET
        }
        leave_sets(pid);
        if after == 0 {
            return 0;
        }
        let set_id = (*s).port;
        let set = port_ptr(set_id);
        let p = port_ptr(pid);
        if !in_set(p, set_id) {
            list_add(
                ptr::addr_of_mut!((*set).members),
                ptr::addr_of_mut!((*set).nmembers),
                ptr::addr_of_mut!((*set).cap_members),
                pid,
            );
            list_add(
                ptr::addr_of_mut!((*p).sets),
                ptr::addr_of_mut!((*p).nsets),
                ptr::addr_of_mut!((*p).cap_sets),
                set_id,
            );
            if !(*p).head.is_null() {
                wake(set_id, true);
            }
        }
    }
    0
}

pub fn port_type(name: u32, type_: &mut u32) -> c_int {
    if name == 0 {
        return 15;
    }
    if name == kDead {
        *type_ = TYPE_DEAD_NAME;
        return 0;
    }
    let _h = IpcHold::new();
    let e = entry(name);
    if e.is_null() {
        return 15;
    }
    let mut t = 0u32;
    // SAFETY: hold g->lock.
    unsafe {
        if (*e).send_urefs != 0 {
            t |= TYPE_SEND;
        }
        if (*e).recv {
            t |= TYPE_RECEIVE;
        }
        if (*e).sonce != 0 {
            t |= TYPE_SEND_ONCE;
        }
        if (*e).pset {
            t |= TYPE_PORT_SET;
        }
        if (*e).dead_urefs != 0 {
            t |= TYPE_DEAD_NAME;
        }
    }
    *type_ = t;
    0
}

pub fn port_request_notification(
    name: u32,
    msgid: i32,
    sync: u32,
    notify_name: u32,
    disposition: u32,
    previous: &mut u32,
) -> c_int {
    let _h = IpcHold::new();
    *previous = 0;
    if notify_name != 0 && notify_name != kDead && result_type(disposition) != R_SEND_ONCE {
        return 17;
    }
    let mut nid = 0u32;
    let mut right = R_NONE;
    if notify_name != 0 && !copyin(notify_name, disposition, &mut nid, &mut right) {
        return 17;
    }
    let nref = make_notify_ref(nid);
    let fail = |kr: c_int| -> c_int {
        if notify_alive(nref) {
            notify_send_once(nref.port);
        }
        kr
    };
    if notify_name != 0 && !nref.is_set() {
        return 20; // KERN_INVALID_CAPABILITY
    }
    if name == 0 || name == kDead {
        return fail(4); // KERN_INVALID_ARGUMENT
    }
    let e = entry(name);
    if e.is_null() {
        return fail(15); // KERN_INVALID_NAME
    }
    // SAFETY: hold g->lock.
    unsafe {
        match msgid {
            70 => {
                // NO_SENDERS
                if !(*e).recv {
                    return fail(17);
                }
                let p = port_ptr((*e).port);
                let prev = (*p).ns_notify;
                (*p).ns_notify = nref;
                if nref.is_set() && (*p).srights == 0 && sync <= (*p).mscount {
                    (*p).ns_notify = NotifyRef::default();
                    notify(nref, 70, (*p).mscount);
                }
                if prev.is_set() {
                    *previous = insert_notify_prev(prev);
                }
                0
            }
            72 | 66 => {
                // 72: DEAD_NAME
                // 66: SEND_POSSIBLE: queues here never fill; sync=0 still arms DEAD_NAME (XNU)
                if (*e).dead_urefs == 0
                    && (*e).port != kDead
                    && (*e).sonce != 0
                    && !(*e).recv
                    && (*e).send_urefs == 0
                    && !port_alive((*e).port, (*e).port_gen)
                {
                    (*e).dead_urefs = (*e).sonce;
                    (*e).sonce = 0;
                    (*e).was_port = (*e).port;
                    (*e).port = kDead;
                    (*e).port_gen = 0;
                }
                if (*e).dead_urefs != 0 || (*e).port == kDead {
                    // Only a send-possible request takes a name that is dead already, and is answered
                    // at once; a dead-name request for one is refused, whatever `sync`
                    // (tests/abi/deadname.c).
                    // Taking a request back (no port given) finds none there and is no error.
                    if msgid == 72 && notify_name != 0 {
                        return fail(4); // KERN_INVALID_ARGUMENT
                    }
                    if nref.is_set() {
                        (*e).dead_urefs += 1; // the notification's own reference, as when the port dies later
                        notify(nref, 72, name);
                    }
                    return 0;
                }
                if (*e).send_urefs == 0 && !(*e).recv && (*e).sonce == 0 {
                    return fail(17);
                }
                let idx = index_of(name);
                let prev = (*e).dn_notify;
                let my_task = cur_task();
                detach_dn_notify(my_task, idx, e);
                if prev.is_set() {
                    *previous = insert_notify_prev(prev);
                }
                if nref.is_set() {
                    if msgid == 66 && sync != 0 {
                        notify(nref, 66, name); // fires at once when armed with sync
                    } else {
                        (*e).dn_notify = nref;
                        if *rev(my_task).add((*e).port as usize) != idx {
                            so_dn_add(port_ptr((*e).port), my_task, idx);
                        }
                    }
                }
                0
            }
            69 => {
                // PORT_DESTROYED (on a receive right)
                if !(*e).recv {
                    return fail(17);
                }
                (*port_ptr((*e).port)).pd_notify = nref;
                0
            }
            74 => 0,
            _ => fail(4),
        }
    }
}

pub fn port_get_attributes(name: u32, flavor: i32, info: u64, count_ptr: u64) -> c_int {
    let _h = IpcHold::new();
    let e = entry(name);
    if e.is_null() {
        return 15;
    }
    // SAFETY: hold g->lock; count_ptr and info are guest pointers provided by the trap caller.
    unsafe {
        let cnt = ptr::read_unaligned(count_ptr as *const u32);
        let mut out = [0i32; 10];
        let mut n = 1u32;
        let pid = if (*e).port == kDead { 0 } else { (*e).port };
        let p = port_ptr(pid);
        match flavor {
            1 => out[0] = 1024,
            2 => {
                out[0] = i32::from((*p).nsets > 0); // mps_pset: whether a set contains it, not how many
                out[1] = (*p).seqno as i32;
                out[2] = (*p).mscount as i32;
                out[3] = 1024;
                out[4] = (*p).count as i32;
                out[6] = i32::from((*p).srights > 0);
                out[8] = i32::from((*p).ns_notify.is_set());
                n = 10;
            }
            _ => {}
        }
        if n > cnt {
            n = cnt;
        }
        ptr::copy_nonoverlapping(out.as_ptr().cast::<u8>(), info as *mut u8, (n as usize) * 4);
        ptr::write_unaligned(count_ptr as *mut u32, n);
    }
    0
}

pub fn port_set_attributes(_name: u32, _flavor: i32, _info: &[i32]) -> c_int {
    0
}

pub fn port_get_context(name: u32, context: &mut u64) -> c_int {
    let _h = IpcHold::new();
    let e = entry(name);
    // SAFETY: hold g->lock.
    unsafe {
        if e.is_null() || !(*e).recv {
            return 15;
        }
        *context = (*port_ptr((*e).port)).context;
    }
    0
}

pub fn port_set_context(name: u32, context: u64) -> c_int {
    let _h = IpcHold::new();
    let e = entry(name);
    // SAFETY: hold g->lock.
    unsafe {
        if e.is_null() || !(*e).recv {
            return 15;
        }
        (*port_ptr((*e).port)).context = context;
    }
    0
}

pub fn port_is_receive(name: u32) -> bool {
    let _h = IpcHold::new();
    let e = entry(name);
    // SAFETY: hold g->lock.
    unsafe { !e.is_null() && ((*e).recv || (*e).pset) }
}

/// Create the initial notifier right in the kernel. kernel_send transfers it with
/// the registration reply. The watcher holds a weak key.
pub fn io_interest_create(wake_port: u32, service_node: u64) -> u64 {
    let _h = IpcHold::new();
    create_interest_locked(wake_port, service_node)
}

fn create_interest_locked(wake_port: u32, service_node: u64) -> u64 {
    let wake_e = entry(wake_port);
    // SAFETY: hold g->lock.
    unsafe {
        if wake_e.is_null()
            || (*wake_e).dead_urefs != 0
            || (!(*wake_e).recv && (*wake_e).send_urefs == 0)
            || (*port_ptr((*wake_e).port)).kind != Kind::kNormal
        {
            return 0;
        }
        let wp_id = (*wake_e).port;
        (*port_ptr(wp_id)).srights += 1;
        let service = alloc_port(Kind::kKobj);
        let sp = port_ptr(service);
        (*sp).kobj = Kobj::kIoObject;
        (*sp).kobj_data = service_node;
        (*sp).srights = 1;
        let id = alloc_port(Kind::kKobj);
        let notifier = port_ptr(id);
        (*notifier).kobj = Kobj::kIoInterest;
        (*notifier).kobj_data = port_key(wp_id);
        (*notifier).interest_service = service;
        (*notifier).srights = 1;
        port_key(id)
    }
}

pub fn io_interest_cancel(key: u64) {
    let _h = IpcHold::new();
    drop_send(port_for_key(key));
}

pub fn io_interest_notify(key: u64, msg_id: u32, body: *const c_void, size: u32) -> bool {
    let _h = IpcHold::new();
    notify_interest(key, msg_id, body, size, true)
}

pub fn add_modem_interest(
    service: crate::baseband::ServiceKind,
    service_node: u64,
    wake_port: u32,
    refs: [u64; 8],
) -> u64 {
    let _h = IpcHold::new();
    let key = create_interest_locked(wake_port, service_node);
    if key != 0 {
        // SAFETY: g->lock serializes registration, delivery and last-right cleanup.
        unsafe {
            let ig = ipc_g();
            let entry = shm::make::<ModemInterest>(1);
            entry.write(ModemInterest { key, service, refs, next: (*ig).modem_interests });
            (*ig).modem_interests = entry;
        }
    }
    key
}

fn remove_modem_interest(key: u64) {
    // SAFETY: drop_send holds g->lock. These weak entries own no rights.
    unsafe {
        let mut link = ptr::addr_of_mut!((*ipc_g()).modem_interests);
        while !(*link).is_null() {
            let entry = *link;
            if (*entry).key == key {
                *link = (*entry).next;
                shm::free(entry.cast());
                break;
            }
            link = ptr::addr_of_mut!((*entry).next);
        }
    }
}

/// A platform power request and the first modem state report can come from
/// different tasks. Queue each transition once, independent of the caller's task.
pub fn modem_event(
    service: crate::baseband::ServiceKind,
    only: Option<u64>,
    msg_id: u32,
    build: impl Fn(&[u64; 8]) -> Vec<u8>,
) -> usize {
    let _h = IpcHold::new();
    let mut delivered = 0;
    // SAFETY: g->lock pins the list. The builder only serializes the callback body.
    unsafe {
        let mut entry = (*ipc_g()).modem_interests;
        while !entry.is_null() {
            if (*entry).service == service && only.is_none_or(|key| key == (*entry).key) {
                let body = build(&(*entry).refs);
                delivered +=
                    usize::from(notify_interest((*entry).key, msg_id, body.as_ptr().cast(), body.len() as u32, false));
            }
            entry = (*entry).next;
        }
    }
    delivered
}

// Caller holds g->lock.
fn notify_interest(key: u64, msg_id: u32, body: *const c_void, size: u32, coalesce: bool) -> bool {
    let id = port_for_key(key);
    if id == 0 {
        return false;
    }
    let notifier = port_ptr(id);
    // SAFETY: hold g->lock.
    unsafe {
        let dest = port_for_key((*notifier).kobj_data);
        if dest == 0 {
            return false;
        }
        // Every callback says the same (the gauge changed: read it), so one unread is enough,
        // even while its receiver is suspended.
        if coalesce && (*notifier).interest_queued {
            return true;
        }
        let service = (*notifier).interest_service;
        (*port_ptr(service)).srights += 1;
        let m = shm::make::<Msg>(1);
        (*m).id = msg_id;
        (*m).bits = 0x80000000u32;
        (*m).dest_right = R_SEND as u32;
        (*m).io_notifier = key;
        (*m).ndesc = 1;
        (*m).descs = shm::make::<Desc>(1);
        (*(*m).descs).type_ = 0;
        (*(*m).descs).port = service;
        (*(*m).descs).right = R_SEND;
        (*m).body_len = size;
        (*m).body = shm::alloc(size as usize).cast::<u8>();
        if size != 0 {
            ptr::copy_nonoverlapping(body.cast::<u8>(), (*m).body, size as usize);
        }
        if (*notifier).interest_active {
            (*notifier).interest_queued = true;
            enqueue(dest, m);
        } else {
            if coalesce {
                drain_interest_pending(notifier, 0);
            }
            let tail = (*notifier).interest_tail;
            if tail.is_null() {
                (*notifier).interest_pending = m;
            } else {
                (*tail).next = m;
            }
            (*notifier).interest_tail = m;
        }
    }
    true
}

/// Sends a message the kernel built (a MIG reply, a notification, a timer expiry) to
/// `dest_name` in the task's space with `dest_disposition` (MOVE_SEND_ONCE, ...). `msg` is a
/// complete message with header; port descriptors carry names in the task's space.
pub fn kernel_send(dest_name: u32, dest_disposition: u32, msg: &[u8], reply_notifier: u64) -> u64 {
    let _h = IpcHold::new();
    let notifier = port_for_key(reply_notifier);
    if msg.len() < 24 {
        drop_send(notifier);
        return MACH_SEND_INVALID_DATA as u64;
    }
    let mut dest_id = 0u32;
    let mut right = R_NONE;
    if !copyin(dest_name, dest_disposition, &mut dest_id, &mut right) || dest_id == 0 || dest_id == kDead {
        drop_send(notifier);
        return MACH_SEND_INVALID_DEST as u64;
    }
    let bits = u32::from_ne_bytes(msg[0..4].try_into().unwrap());
    let id = u32::from_ne_bytes(msg[20..24].try_into().unwrap());
    let mut m: *mut Msg = ptr::null_mut();
    let r = copyin_msg(msg.as_ptr(), msg.len() as u32, bits & !0x1F1Fu32, 0, id, &mut m, None);
    if r != 0 {
        if right == R_SEND {
            drop_send(dest_id);
        }
        drop_send(notifier);
        return r;
    }
    // SAFETY: hold g->lock; copyin_msg succeeded so m is valid.
    unsafe {
        (*m).sender_pid = 0;
        (*m).sender_uid = 0;
        (*m).sender_gid = 0;
        (*m).sender_ruid = 0;
        (*m).sender_rgid = 0;
        (*m).sender_auid = -1;
        (*m).sender_asid = 100000;
        (*m).dest_right = right as u32;
        (*m).owns_dest_send = right == R_SEND;
        if notifier != 0 {
            (*(*m).descs).port = notifier;
            (*m).starts_io_interest = true;
        }
    }
    enqueue(dest_id, m);
    MACH_MSG_SUCCESS as u64
}

pub fn mach_msg(c: &mut Ctx, a: &MsgArgs) -> u64 {
    if (a.options & 1) != 0 {
        let buf = a.buf as *mut u8;
        let remote_disp = a.bits & 0x1F;
        let mut kind = Kobj::kNone;
        let mut kdata = 0u64;
        let mut send_err = MACH_MSG_SUCCESS as u64;
        let mut deallocs = DeallocList::new();
        {
            let _h = IpcHold::new();
            let re = entry(a.remote);
            // SAFETY: hold g->lock.
            let is_kobj = unsafe {
                !re.is_null()
                    && (*re).dead_urefs == 0
                    && (*re).port != kDead
                    && (*port_ptr((*re).port)).kind == Kind::kKobj
            };
            if is_kobj {
                // SAFETY: hold g->lock; re is valid.
                unsafe {
                    let p = port_ptr((*re).port);
                    kind = (*p).kobj;
                    kdata = (*p).kobj_data;
                }
            } else {
                let mut dest_id = 0u32;
                let mut right = R_NONE;
                if !copyin(a.remote, remote_disp, &mut dest_id, &mut right) || dest_id == 0 || dest_id == kDead {
                    let de = entry(a.remote);
                    let (my_pid, reason, was_port) = unsafe {
                        let pid = (*task_ptr(cur_task())).pid;
                        if de.is_null() {
                            (pid, c"no such name".as_ptr(), 0u32)
                        } else if (*de).dead_urefs != 0 {
                            (pid, c"dead name".as_ptr(), (*de).was_port)
                        } else {
                            (pid, c"no send right".as_ptr(), (*de).was_port)
                        }
                    };
                    ilog!(
                        kMissing,
                        "ikernel: pid %d send id %#x to %#x: invalid dest (%s, was port %u)",
                        my_pid,
                        a.id,
                        a.remote,
                        reason,
                        was_port
                    );
                    send_err = MACH_SEND_INVALID_DEST as u64;
                } else {
                    let mut m: *mut Msg = ptr::null_mut();
                    send_err = copyin_msg(buf, a.send_size, a.bits, a.local, a.id, &mut m, Some(&mut deallocs));
                    if send_err == 0 {
                        // SAFETY: hold g->lock; m is valid.
                        unsafe {
                            (*m).dest_right = if right == R_RECEIVE { R_SEND as u32 } else { right as u32 };
                            (*m).owns_dest_send = right == R_SEND;
                        }
                        enqueue(dest_id, m);
                    } else if right == R_SEND {
                        drop_send(dest_id);
                    }
                }
            }
        }
        deallocs.run();
        if send_err != 0 {
            return send_err;
        }
        if kind != Kobj::kNone {
            let mut rq = mig::Request {
                bits: a.bits,
                size: a.send_size,
                remote: a.remote,
                local: a.local,
                voucher: a.voucher,
                id: a.id,
                body: buf.wrapping_add(24),
                kobj_data: kdata,
                ..mig::Request::default()
            };
            if !mig::parse(&mut rq) {
                return MACH_SEND_INVALID_DATA as u64;
            }
            let mut reply = [0u8; 4096 + 512]; // an io_connect_method reply carries up to 4096 bytes inband
            let mut rsize = 0u32;
            let mut reply_notifier = 0u64;
            mig::serve(c, kind, &rq, reply.as_mut_ptr(), reply.len() as u32, &mut rsize, &mut reply_notifier);
            ilog!(kTrap, "  kobject %d id %u -> reply %u", kind.0 as c_int, a.id, rsize);
            let local_disp = (a.bits >> 8) & 0x1F;
            if (a.local != 0 && rsize != 0) || reply_notifier != 0 {
                let r = kernel_send(
                    if rsize != 0 { a.local } else { 0 },
                    local_disp,
                    &reply[..rsize as usize],
                    reply_notifier,
                );
                if r != 0 && a.local != 0 && rsize != 0 {
                    logf!("ikernel: MIG %u reply to %#x failed: %#llx", a.id, a.local, r as libc::c_ulonglong);
                    return 0x10000009; // MACH_SEND_INVALID_REPLY
                }
            }
        }
    }
    if (a.options & 2) != 0 {
        let timeout = if (a.options & 0x100) != 0 { a.timeout_ms as i64 } else { -1 };
        let mut out_size = 0u32;
        return receive(a.rcv_name, a.options, a.buf as *mut u8, a.rcv_size, timeout, &mut out_size);
    }
    MACH_MSG_SUCCESS as u64
}

/// Receive readiness for kevent: does the port or port set have a message, and its size.
pub fn peek(name: u32, size: &mut u32, member_name: Option<&mut u32>) -> bool {
    let _h = IpcHold::new();
    let mut bad = false;
    let id = ready_port(name, &mut bad);
    if id == 0 {
        return false;
    }
    // SAFETY: hold g->lock; id came from ready_port so head is non-null.
    unsafe {
        *size = msg_size((*port_ptr(id)).head);
        if let Some(mn) = member_name {
            let idx = *rev(cur_task()).add(id as usize);
            *mn = if idx != 0 { name_of(idx) } else { name };
        }
    }
    true
}

/// Receives into buf (kevent's MACH_RCV_MSG); returns a mach_msg return code.
pub fn receive_into(name: u32, options: u64, buf: u64, size: u32, out_size: &mut u32) -> u64 {
    receive(name, options, buf as *mut u8, size, 0, out_size)
}

// A late kevent change from a former receiver can still find a send-only name.
// Only the current receiver can install or remove the queue's watcher.
fn watchable_port(name: u32) -> Option<*mut Port> {
    let e = entry(name);
    // SAFETY: caller holds g->lock. A receive or set right names a live port.
    unsafe {
        if e.is_null() || !((*e).recv || (*e).pset) {
            return None;
        }
        let p = port_ptr((*e).port);
        ((*p).recv_task == cur_task()).then_some(p)
    }
}

pub fn set_ready_hook(name: u32, hook: ReadyHook, cookie: u64) {
    let ready = {
        let _h = IpcHold::new();
        let Some(p) = watchable_port(name) else { return };
        // SAFETY: hold g->lock.
        unsafe {
            g_hook.store(hook as usize, Ordering::Relaxed);
            (*p).hook_task = cur_task();
            (*p).hook_cookie = cookie;
            (*p).hook_posted = false;
            let mut r = !(*p).head.is_null();
            if (*p).kind == Kind::kSet {
                for i in 0..(*p).nmembers as usize {
                    r |= !(*port_ptr(*(*p).members.add(i))).head.is_null();
                }
            }
            r
        }
    };
    start_watch();
    if ready {
        hook(cookie);
    }
}

pub fn clear_ready_hook(name: u32) {
    let _h = IpcHold::new();
    if let Some(p) = watchable_port(name) {
        // SAFETY: hold g->lock, this task owns the receive or set right.
        unsafe { (*p).hook_task = -1 };
    }
}

// --- mk_timer ----------------------------------------------------------------------

pub fn mk_timer_create() -> u32 {
    let _h = IpcHold::new();
    let id = alloc_port(Kind::kTimer);
    insert(id, R_RECEIVE)
}

pub fn mk_timer_destroy(name: u32) -> c_int {
    let _h = IpcHold::new();
    let e = entry(name);
    // SAFETY: hold g->lock.
    let ep = unsafe {
        if e.is_null() || (*port_ptr((*e).port)).kind != Kind::kTimer {
            return 4;
        }
        (*e).recv = false;
        (*e).port
    };
    kill_port(ep, true);
    free_name(name);
    0
}

pub fn mk_timer_arm(name: u32, deadline_abs: u64) -> c_int {
    {
        let _h = IpcHold::new();
        let e = entry(name);
        // SAFETY: hold g->lock.
        unsafe {
            if e.is_null() || (*port_ptr((*e).port)).kind != Kind::kTimer {
                return 4;
            }
            let p = port_ptr((*e).port);
            (*p).deadline = deadline_abs;
            (*p).armed = true;
        }
    }
    kick_timer();
    0
}

pub fn mk_timer_cancel(name: u32, result_time: &mut u64) -> c_int {
    let _h = IpcHold::new();
    let e = entry(name);
    // SAFETY: hold g->lock.
    unsafe {
        if e.is_null() || (*port_ptr((*e).port)).kind != Kind::kTimer {
            return 4;
        }
        let p = port_ptr((*e).port);
        *result_time = if (*p).armed { (*p).deadline } else { 0 };
        (*p).armed = false;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_gets_no_senders_after_the_last_queued_request_leaves() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init(1);
        proc::init_first(1);
        let mut ctx = Ctx { uc: ptr::null_mut(), th: ptr::null_mut() };
        let mut buf = [0u32; 16];
        let addr = buf.as_mut_ptr() as u64;
        let service = port_allocate(1);
        let notices = port_allocate(1);
        assert_eq!(port_insert_right(service, service, 20), 0);
        assert_eq!(port_request_notification(service, 70, 1, notices, 21, &mut 0), 0);
        let request = MsgArgs { options: 1, bits: 19, remote: service, buf: addr, send_size: 24, ..Default::default() };
        assert_eq!(mach_msg(&mut ctx, &request), 0); // COPY_SEND
        assert_eq!(kernel_send(service, 17, &[0; 24], 0), 0); // MOVE_SEND
        assert!(!peek(notices, &mut 0, None));
        assert_eq!(receive_into(service, 4, addr, 8, &mut 0), MACH_RCV_TOO_LARGE as u64); // leave queued
        assert_eq!(receive_into(service, 0, addr, 64, &mut 0), 0);
        assert!(!peek(notices, &mut 0, None));
        assert_eq!(receive_into(service, 0, addr, 8, &mut 0), MACH_RCV_TOO_LARGE as u64); // discard
        assert_eq!(receive_into(notices, 0, addr, 64, &mut 0), 0);
        assert_eq!((buf[5], buf[8]), (70, 1));
        assert!(!peek(notices, &mut 0, None));
    }

    #[test]
    fn port_destroyed_recovery_returns_a_clean_receiver_and_pending_requests() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init(1);
        let service = port_allocate(1);
        let backup = port_allocate(1);
        assert_eq!(port_insert_right(service, service, 20), 0);
        assert_eq!(port_request_notification(service, 69, 0, backup, 21, &mut 0), 0);
        {
            let _h = IpcHold::new();
            // SAFETY: both names are live under the IPC lock.
            unsafe {
                let id = (*entry(service)).port;
                (*port_ptr(id)).seqno = 23;
                notify(make_notify_ref(id), 70, 42);
            }
        }
        assert_eq!(port_destruct(service, 0, 0), 0);
        let mut buf = [0u32; 16];
        let addr = buf.as_mut_ptr() as u64;
        assert_eq!(receive_into(backup, 0, addr, 64, &mut 0), 0);
        assert_eq!((buf[5], buf[6], buf[7]), (69, 1, service));
        assert_eq!(receive_into(service, 1 << 24, addr, 64, &mut 0), 0);
        assert_eq!((buf[5], buf[8], buf[11]), (70, 42, 0)); // sequence restarts at zero
    }

    #[test]
    fn receive_handoff_keeps_requests_but_detaches_old_sets_and_watches() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init(1);
        let launcher = cur_task();
        let service = task_create_for_spawn(2, launcher);
        assert!(service >= 0);
        let name = port_allocate(1);
        assert_eq!(port_insert_right(name, name, 20), 0);
        let sets = [port_allocate(3), port_allocate(3)];
        for set in sets {
            assert_eq!(port_insert_member(name, set), 0);
        }
        let mut id = 0;
        let mut right = R_NONE;
        {
            let _h = IpcHold::new();
            // SAFETY: the launcher holds the receive right under the IPC lock.
            unsafe {
                let p = port_ptr((*entry(name)).port);
                (*p).hook_task = launcher;
                (*p).context = 123;
                (*p).seqno = 17;
                notify(make_notify_ref(port_id(p)), 70, 1);
                assert!((*p).hook_posted);
                let before = (*p).seq.load(Ordering::Relaxed);
                assert!(copyin(name, 16, &mut id, &mut right));
                assert_eq!(right, R_RECEIVE);
                assert_eq!((*p).hook_task, -1);
                assert!(!(*p).hook_posted);
                assert_ne!((*p).seq.load(Ordering::Relaxed), before);
                assert_eq!(((*p).mscount, (*p).seqno, (*p).context), (0, 0, 0));
            }
        }
        for set in sets {
            assert!(!peek(set, &mut 0, None), "the old set must not consume a queued request");
        }
        let new_name = {
            let _h = IpcHold::new();
            let new_name = insert_in(service, id, right);
            // SAFETY: model the service registering its knote without starting a watcher thread.
            unsafe { (*port_ptr(id)).hook_task = service };
            new_name
        };
        // A deferred EV_DELETE from the launcher can still resolve its retained send name.
        clear_ready_hook(name);
        {
            let _h = IpcHold::new();
            // SAFETY: the service owns the port under the IPC lock.
            unsafe { assert_eq!((*port_ptr(id)).hook_task, service) };
            notify(make_notify_ref(id), 70, 2);
        }
        become_task(service);
        for expected in [1u32, 2] {
            let mut buf = [0u32; 16];
            assert_eq!(receive_into(new_name, 0, buf.as_mut_ptr() as u64, 64, &mut 0), 0);
            assert_eq!((buf[3], buf[8]), (new_name, expected));
        }
        assert!(!peek(new_name, &mut 0, None));
        become_task(launcher);
    }

    #[test]
    fn wake_batch_coalesces_duplicates_preserves_counts_and_handles_overflow() {
        let words: Vec<AtomicU32> = (0..40).map(|_| AtomicU32::new(0)).collect();
        let mut batch = WakeBatch::new();

        // Duplicate broadcasts on words[0] coalesce into one broadcast.
        batch.push(&raw const words[0], true);
        batch.push(&raw const words[0], true);
        batch.push(&raw const words[0], false);

        // Two wake-ones on words[1] accumulate to count=2 (never drop a single-waiter wake).
        batch.push(&raw const words[1], false);
        batch.push(&raw const words[1], false);

        // Wake-one upgraded by wake-all on words[2] becomes broadcast.
        batch.push(&raw const words[2], false);
        batch.push(&raw const words[2], true);

        // Fill past kWakeMax (32) and duplicate both inline and overflow entries.
        for w in &words[3..] {
            batch.push(&raw const *w, true);
        }
        batch.push(&raw const words[35], true);
        batch.push(&raw const words[39], false);
        batch.push(&raw const words[5], true);

        let mut taken = WakeBatch::new();
        batch.take_into(&mut taken);
        assert_eq!(batch.n, 0);
        assert!(batch.extra.is_empty());

        let mut flushed = Vec::new();
        taken.flush_with(|addr, count| flushed.push((addr, count)));
        assert_eq!(flushed.len(), 40, "all 40 unique futex words coalesced once each");
        assert_eq!(flushed[0], (&raw const words[0], WakeItem::ALL));
        assert_eq!(flushed[1], (&raw const words[1], 2));
        assert_eq!(flushed[2], (&raw const words[2], WakeItem::ALL));
        assert_eq!(flushed[35], (&raw const words[35], WakeItem::ALL));
        assert_eq!(flushed[39], (&raw const words[39], WakeItem::ALL));
    }

    #[test]
    fn post_hook_coalesces_task_wakeups_while_preserving_seq_and_ring() {
        let _guard = shm::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        shm::init();
        init(1);

        let t = cur_task();
        let tk = task_ptr(t);
        let events_addr = unsafe { ptr::addr_of!((*tk).events) };

        let (p1, p2, set_id) = {
            let _h = IpcHold::new();
            let p1 = alloc_port(Kind::kNormal);
            let p2 = alloc_port(Kind::kNormal);
            let set_id = alloc_port(Kind::kSet);
            unsafe {
                (*tk).ring_head = 0;
                (*tk).ring_tail = 0;
                (*tk).ring_overflow = false;
                (*tk).waiters.store(1, Ordering::Relaxed);
                for (idx, id) in [p1, p2, set_id].into_iter().enumerate() {
                    let p = port_ptr(id);
                    (*p).hook_task = t;
                    (*p).hook_cookie = 100 + idx as u64;
                    (*p).hook_posted = false;
                    (*p).waiters.store(1, Ordering::Relaxed);
                }
            }
            (p1, p2, set_id)
        };

        // Inside one locked batch, wake p1 twice, p2 once, and set_id once:
        // - each port's seq increments on every wake;
        // - task.events increments 4 times (sequence preserved);
        // - task.ring records each distinct hooked port/set once;
        // - G_WAKES coalesces all task notifications to `&tk.events` into a single broadcast wake.
        let mut flushed = Vec::new();
        let (ev_before, p1_before, p2_before, set_before) = unsafe {
            (
                (*tk).events.load(Ordering::Relaxed),
                (*port_ptr(p1)).seq.load(Ordering::Relaxed),
                (*port_ptr(p2)).seq.load(Ordering::Relaxed),
                (*port_ptr(set_id)).seq.load(Ordering::Relaxed),
            )
        };
        {
            let _h = IpcHold::new();
            wake(p1, true);
            wake(p2, true);
            wake(set_id, true);
            wake(p1, true);

            let mut captured = WakeBatch::new();
            G_WAKES.with(|c| unsafe { (*c.get()).take_into(&mut captured) });
            captured.flush_with(|addr, count| flushed.push((addr, count)));
        }

        unsafe {
            assert_eq!((*port_ptr(p1)).seq.load(Ordering::Relaxed), p1_before + 2);
            assert_eq!((*port_ptr(p2)).seq.load(Ordering::Relaxed), p2_before + 1);
            assert_eq!((*port_ptr(set_id)).seq.load(Ordering::Relaxed), set_before + 1);
            assert_eq!((*tk).events.load(Ordering::Relaxed), ev_before + 4);
            assert_eq!((*tk).ring_head, 0);
            assert_eq!((*tk).ring_tail, 3);
            assert_eq!([(*tk).ring[0], (*tk).ring[1], (*tk).ring[2]], [p1, p2, set_id]);
        }

        let task_wakes: Vec<_> = flushed.iter().filter(|&&(addr, _)| addr == events_addr).collect();
        assert_eq!(task_wakes, vec![&(events_addr, WakeItem::ALL)], "duplicate task wakes must coalesce to one");
        assert_eq!(flushed.len(), 4, "3 distinct port seqs + 1 coalesced task events wake");

        // Second locked batch on already-posted p1 still increments task.events but skips redundant task futex wake.
        let mut flushed2 = Vec::new();
        {
            let _h = IpcHold::new();
            post_hook(port_ptr(p1), p1);
            let mut captured = WakeBatch::new();
            G_WAKES.with(|c| unsafe { (*c.get()).take_into(&mut captured) });
            captured.flush_with(|addr, count| flushed2.push((addr, count)));
        }
        unsafe {
            assert_eq!((*tk).events.load(Ordering::Relaxed), ev_before + 5);
            (*tk).waiters.store(0, Ordering::Relaxed);
        }
        assert!(flushed2.is_empty(), "already-posted port must not amplify task futex wakes");
    }
}
