// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/bsd_misc.cpp (G1): policy, accounting, and diagnostics calls.

use core::cell::Cell;
use core::ffi::c_int;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicPtr, AtomicU32, AtomicU64, Ordering};

use crate::bsd_net;
use crate::darwin as d;
use crate::gen::*;
use crate::identity;
use crate::ipc;
use crate::kevent;
use crate::mig::Kobj;
use crate::proc;
use crate::shm::{Hold, Lock};
use crate::sys::errno;
use crate::trap::{Ctx, Sys};

fn gp<T>(addr: u64) -> *mut T {
    addr as usize as *mut T
}

// The reference uses memcpy for these guest buffers, which need not be aligned.
unsafe fn read_guest<T: Copy>(addr: u64) -> T {
    unsafe { gp::<T>(addr).read_unaligned() }
}

unsafe fn write_guest<T: Copy>(addr: u64, value: T) {
    unsafe { gp::<T>(addr).write_unaligned(value) }
}

static NEXT_COALITION: AtomicU64 = AtomicU64::new(100);

#[repr(C)]
struct PersonaTable {
    lock: Lock,
    next_id: u32,
    n: c_int,
    info: [[u8; 348]; 64], // struct kpersona_info
}

#[repr(C)]
struct AuditSession {
    used: bool,
    asid: i32,
    auid: i32,
    mask_s: u32,
    mask_f: u32,
    termid: [u8; 24],
    flags: u64,
}

#[repr(C)]
struct AuditTable {
    lock: Lock,
    next_asid: i32,
    sessions: [AuditSession; 128],
}

static PERSONAS: AtomicPtr<PersonaTable> = AtomicPtr::new(ptr::null_mut());
static AUDIT: AtomicPtr<AuditTable> = AtomicPtr::new(ptr::null_mut());

fn audit_table() -> *mut AuditTable {
    let mut t = AUDIT.load(Ordering::Acquire);
    if t.is_null() {
        t = proc::shared_slot(c"audit", size_of::<AuditTable>()).cast();
        // SAFETY: shared_slot returns the shared audit table, initialized under its lock.
        unsafe {
            let _hold = Hold::new(&(*t).lock);
            if (*t).next_asid == 0 {
                (*t).next_asid = 100001;
                let s = &mut (*t).sessions[0];
                s.used = true;
                s.asid = 100000;
                s.auid = -1;
                s.flags = 0x1; // AU_SESSION_FLAG_IS_INITIAL
            }
        }
        AUDIT.store(t, Ordering::Release);
    }
    t
}

fn audit_find_locked(sessions: &mut [AuditSession; 128], asid: i32) -> Option<&mut AuditSession> {
    sessions.iter_mut().find(|s| s.used && s.asid == asid)
}

fn audit_alloc_locked(sessions: &mut [AuditSession; 128], asid: i32) -> Option<&mut AuditSession> {
    if let Some(i) = sessions.iter().position(|s| s.used && s.asid == asid) {
        return Some(&mut sessions[i]);
    }
    let s = sessions.iter_mut().find(|s| !s.used)?;
    // SAFETY: all-zero is valid for this integer/bool record, and matches memset in the reference.
    unsafe { ptr::write_bytes(s, 0, 1) };
    s.used = true;
    s.asid = asid;
    s.auid = -1;
    Some(s)
}

unsafe fn audit_write_addr(s: &AuditSession, dst: u64, len: usize) {
    // SAFETY: caller supplies len writable guest bytes.
    unsafe {
        gp::<u8>(dst).write_bytes(0, len);
        if len >= 4 {
            write_guest(dst, s.auid);
        }
        if len >= 12 {
            write_guest(dst + 4, s.mask_s);
            write_guest(dst + 8, s.mask_f);
        }
        if len >= 36 {
            write_guest(dst + 12, s.termid);
        }
        if len >= 40 {
            write_guest(dst + 36, s.asid);
        }
        if len >= 48 {
            write_guest(dst + 40, s.flags);
        }
    }
}

fn persona_fill(info: &mut [u8; 348], id: u32, kind: i32, uid: u32, name: &[u8]) {
    info.fill(0);
    info[..4].copy_from_slice(&2u32.to_ne_bytes()); // PERSONA_INFO_V2
    info[4..8].copy_from_slice(&id.to_ne_bytes());
    info[8..12].copy_from_slice(&kind.to_ne_bytes());
    info[12..16].copy_from_slice(&uid.to_ne_bytes()); // gid
    info[84..88].copy_from_slice(&uid.to_ne_bytes()); // gmuid
    let n = name.len().min(255);
    info[88..88 + n].copy_from_slice(&name[..n]);
    info[344..348].copy_from_slice(&uid.to_ne_bytes());
}

fn personas() -> *mut PersonaTable {
    let mut t = PERSONAS.load(Ordering::Acquire);
    if t.is_null() {
        t = proc::shared_slot(c"personas", size_of::<PersonaTable>()).cast();
        if t.is_null() {
            return t;
        }
        // SAFETY: shared_slot returns the shared persona table, initialized under its lock.
        unsafe {
            let _hold = Hold::new(&(*t).lock);
            if (*t).n == 0 {
                persona_fill(&mut (*t).info[0], 1000, 5, 501, b"mobile");
                persona_fill(&mut (*t).info[1], 1001, 6, 0, b"systemproxy");
                (*t).n = 2;
                (*t).next_id = 2;
                if identity::watch() {
                    persona_fill(&mut (*t).info[2], proc::kSystemPersona, 4, 0, b"system");
                    (*t).n = 3;
                }
            }
        }
        PERSONAS.store(t, Ordering::Release);
    }
    t
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Fileport {
    host_pid: i32,
    fd: i32,
}

#[repr(C)]
struct FileportTable {
    lock: Lock,
    n: u32,
    f: [Fileport; 4096],
}

fn fileports() -> *mut FileportTable {
    static TABLE: AtomicPtr<FileportTable> = AtomicPtr::new(ptr::null_mut());
    let mut t = TABLE.load(Ordering::Acquire);
    if t.is_null() {
        t = proc::shared_slot(c"fileports", size_of::<FileportTable>()).cast();
        TABLE.store(t, Ordering::Release);
    }
    t
}

fn fileport_makeport(fd: c_int, name_out: u64) -> Sys {
    let t = fileports();
    if t.is_null() {
        return Sys::fail(d::ENOMEM_);
    }
    // SAFETY: fcntl and getpid use scalar arguments. The table is held while updating its slot.
    let keep = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 2000) };
    if keep < 0 {
        return Sys::fail(d::err(errno()));
    }
    kevent::socket_duplicated(fd, keep);
    bsd_net::necp_duplicated(fd, keep, true);
    let idx = unsafe {
        let _hold = Hold::new(&(*t).lock);
        let idx = (*t).n % 4096;
        (*t).n = (*t).n.wrapping_add(1);
        (*t).f[idx as usize] = Fileport { host_pid: libc::getpid(), fd: keep };
        idx
    };
    let name = ipc::kobject_port(Kobj::kFileport, u64::from(idx));
    // SAFETY: the guest supplies the result address.
    unsafe { write_guest(name_out, name) };
    Sys::ok(0)
}

fn fileport_makefd(name: u32) -> Sys {
    let mut idx = 0;
    if ipc::kobject_of(name, Some(&mut idx)) != Kobj::kFileport {
        return Sys::fail(d::EINVAL_);
    }
    let t = fileports();
    // SAFETY: the shared table remains mapped and the slot is read under its lock.
    let fp = unsafe {
        let _hold = Hold::new(&(*t).lock);
        (*t).f[(idx % 4096) as usize]
    };
    // SAFETY: kernel calls use scalar arguments and the path is built in a local buffer.
    let fd = unsafe {
        if fp.host_pid == libc::getpid() {
            let fd = libc::fcntl(fp.fd, libc::F_DUPFD, 0);
            if fd >= 0 {
                kevent::socket_duplicated(fp.fd, fd);
                bsd_net::necp_duplicated(fp.fd, fd, false);
            }
            fd
        } else {
            let mut fd = -1;
            let pfd = libc::syscall(libc::SYS_pidfd_open, fp.host_pid, 0) as c_int;
            if pfd >= 0 {
                fd = libc::syscall(libc::SYS_pidfd_getfd, pfd, fp.fd, 0) as c_int;
                libc::close(pfd);
            }
            if fd < 0 {
                let mut path = [0u8; 64];
                libc::snprintf(path.as_mut_ptr().cast(), path.len(), c"/proc/%d/fd/%d".as_ptr(), fp.host_pid, fp.fd);
                fd = libc::open(path.as_ptr().cast(), libc::O_RDWR);
                if fd < 0 {
                    fd = libc::open(path.as_ptr().cast(), libc::O_RDONLY);
                }
            }
            fd
        }
    };
    if fd < 0 {
        let err = errno();
        ilog!(kMissing, "fileport_makefd: pid %d fd %d: %s", fp.host_pid, fp.fd, libc::strerror(err));
        return Sys::fail(d::err(err));
    }
    Sys::ok(fd as u64)
}

fn persona_call(a: &[u64]) -> Sys {
    // (operation, flags, kpersona_info* info, uid_t* id, size_t* idlen, char* path)
    let op = a[0] as u32;
    let t = personas();
    if t.is_null() {
        return Sys::fail(d::ENOMEM_);
    }
    let mut about = proc::self_pid();
    // SAFETY: guest input pointers follow the persona syscall ABI.
    unsafe {
        if op == 6 && a[3] != 0 {
            about = read_guest(a[3]);
        }
        if op == 10 && a[3] != 0 {
            about = read_guest(a[3] + 20);
        }
    }
    let current = proc::persona_of_pid(about);
    // SAFETY: t is the shared PersonaTable; fields are accessed only while _hold holds its lock.
    let _hold = unsafe { Hold::new(&(*t).lock) };
    let id_of = |info: &[u8; 348]| u32::from_ne_bytes(info[4..8].try_into().unwrap());
    let type_of = |info: &[u8; 348]| i32::from_ne_bytes(info[8..12].try_into().unwrap());
    let n = unsafe { (*t).n as usize };
    let info = unsafe { &mut (*t).info };
    match op {
        1 | 2 => {
            // ALLOC, PALLOC
            if a[2] == 0 || n >= 64 {
                return Sys::fail(d::EINVAL_);
            }
            // SAFETY: guest supplies 348-byte kpersona_info and optional id_out; lock is held.
            let (id, kind) = unsafe {
                let mut entry: [u8; 348] = read_guest(a[2]);
                let mut id = id_of(&entry);
                if id == 0 || id == u32::MAX {
                    id = 1000u32.wrapping_add((*t).next_id);
                    (*t).next_id = (*t).next_id.wrapping_add(1);
                }
                entry[4..8].copy_from_slice(&id.to_ne_bytes());
                info[n] = entry;
                (*t).n += 1;
                if a[3] != 0 {
                    write_guest(a[3], id);
                }
                (id, type_of(&entry))
            };
            ilog!(kLoad, "persona alloc id %u type %d", id, kind);
            Sys::ok(0)
        }
        3 => {
            // DEALLOC
            // SAFETY: optional guest id pointer; lock is held.
            let id: u32 = if a[3] != 0 { unsafe { read_guest(a[3]) } } else { 0 };
            if let Some(i) = info[..n].iter().position(|entry| id_of(entry) == id) {
                info.copy_within(i + 1..n, i);
                unsafe { (*t).n -= 1 };
                return Sys::ok(0);
            }
            Sys::fail(d::ESRCH_)
        }
        4 | 6 | 10 => {
            // GET, PIDINFO, PIDINFO by audit token
            for entry in &info[..n] {
                if id_of(entry) != current {
                    continue;
                }
                // SAFETY: guest output buffers follow the persona syscall ABI.
                unsafe {
                    if op == 4 && a[3] != 0 {
                        write_guest(a[3], current);
                    }
                    if op != 4 && a[2] != 0 {
                        write_guest(a[2], *entry);
                    }
                }
                return Sys::ok(0);
            }
            Sys::fail(d::ESRCH_)
        }
        5 => {
            // INFO (id 0 means the caller)
            // SAFETY: optional guest id input and info output pointers.
            let mut id: u32 = if a[3] != 0 { unsafe { read_guest(a[3]) } } else { 0 };
            if id == 0 {
                id = current;
            }
            for entry in &info[..n] {
                if id_of(entry) == id {
                    if a[2] != 0 {
                        unsafe { write_guest(a[2], *entry) };
                    }
                    return Sys::ok(0);
                }
            }
            Sys::fail(d::ESRCH_)
        }
        7 | 9 => {
            // FIND, FIND_BY_TYPE
            // SAFETY: guest pointers follow the persona FIND/FIND_BY_TYPE ABI.
            unsafe {
                let want_type: i32 = if op == 9 && a[2] != 0 { read_guest(a[2] + 8) } else { -1 };
                let cap: u64 = if a[4] != 0 { read_guest(a[4]) } else { 0 };
                let mut found = 0u64;
                for entry in &info[..n] {
                    if op == 9 && type_of(entry) != want_type {
                        continue;
                    }
                    if a[3] != 0 && found < cap {
                        write_guest(a[3] + 4 * found, id_of(entry));
                    }
                    found += 1;
                }
                if a[4] != 0 {
                    write_guest(a[4], found);
                }
            }
            Sys::ok(0)
        }
        _ => {
            ilog!(kMissing, "persona op %u", op);
            Sys::fail(d::ENOTSUP_)
        }
    }
}

/// The audit user id (auid) for an audit session id, or -1 (AU_DEFAUDITID).
pub fn audit_auid_of(asid: i32) -> i32 {
    let t = audit_table();
    let asid = if asid == 0 { 100000 } else { asid };
    // SAFETY: the audit table is shared and accessed only under its lock.
    unsafe {
        let _hold = Hold::new(&(*t).lock);
        audit_find_locked(&mut (*t).sessions, asid).map_or(-1, |s| s.auid)
    }
}

fn auditon(cmd: i32, addr: u64, len: usize) -> Sys {
    // SAFETY: the guest buffer follows the command ABI; the shared table is used under its lock.
    unsafe {
        match cmd {
            32 => {
                // A_GETSINFO_ADDR
                if addr == 0 || len < 48 {
                    return Sys::fail(d::EINVAL_);
                }
                let req: i32 = read_guest(addr + 36);
                let t = audit_table();
                let _hold = Hold::new(&(*t).lock);
                let asid = if req == 0 { proc::asid() } else { req };
                let Some(s) = audit_find_locked(&mut (*t).sessions, asid) else {
                    return Sys::fail(d::EINVAL_);
                };
                audit_write_addr(s, addr, len);
            }
            39 => {
                // A_GETSFLAGS
                if addr == 0 || len < 8 {
                    return Sys::fail(d::EINVAL_);
                }
                let t = audit_table();
                let _hold = Hold::new(&(*t).lock);
                let flags = audit_find_locked(&mut (*t).sessions, proc::asid()).map_or(0, |s| s.flags);
                write_guest(addr, flags);
            }
            40 => {
                // A_SETSFLAGS
                if addr == 0 || len < 8 {
                    return Sys::fail(d::EINVAL_);
                }
                let flags: u64 = read_guest(addr);
                let t = audit_table();
                let _hold = Hold::new(&(*t).lock);
                if let Some(s) = audit_alloc_locked(&mut (*t).sessions, proc::asid()) {
                    s.flags = flags;
                }
            }
            28 => {
                // A_GETPINFO_ADDR
                if addr == 0 || len < 44 {
                    return Sys::fail(d::EINVAL_);
                }
                let pid = read_guest(addr);
                let asid = proc::asid_of_pid(pid);
                let t = audit_table();
                let _hold = Hold::new(&(*t).lock);
                let Some(s) = audit_find_locked(&mut (*t).sessions, asid) else {
                    return Sys::fail(d::EINVAL_);
                };
                audit_write_addr(s, addr + 4, len - 4);
            }
            _ => {}
        }
    }
    Sys::ok(0)
}

fn setaudit_addr(addr: u64, len: u64) -> Sys {
    if addr == 0 || len < 48 {
        return Sys::fail(d::EINVAL_);
    }
    // SAFETY: the guest supplies at least 48 bytes; session records are updated under their lock.
    let new_asid = unsafe {
        let auid = read_guest(addr);
        let mask_s = read_guest(addr + 4);
        let mask_f = read_guest(addr + 8);
        let req_asid: i32 = read_guest(addr + 36);
        let flags = read_guest(addr + 40);
        let t = audit_table();
        let _hold = Hold::new(&(*t).lock);
        let new_asid = match req_asid {
            -1 => {
                // AU_ASSIGN_ASID
                let id = (*t).next_asid;
                (*t).next_asid = id.wrapping_add(1);
                id
            }
            0 => proc::asid(),
            id => id,
        };
        let Some(s) = audit_alloc_locked(&mut (*t).sessions, new_asid) else {
            return Sys::fail(d::ENOMEM_);
        };
        s.auid = auid;
        s.mask_s = mask_s;
        s.mask_f = mask_f;
        s.termid = read_guest(addr + 12);
        s.flags = flags;
        new_asid
    };
    proc::set_asid(new_asid);
    Sys::ok(0)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CreateParams {
    id: u64,
    port: u32,
    flags: u32,
}

fn work_interval_ctl(a: &[u64]) -> Sys {
    // Joinable work intervals retain their flags in the port's data.
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let addr = a[2];
    let size_ok = addr != 0 && a[3] >= size_of::<CreateParams>() as u64;
    match a[0] as u32 {
        4 => {
            // CREATE2
            if !size_ok {
                return Sys::fail(d::EINVAL_);
            }
            // SAFETY: CREATE2 supplies an in/out CreateParams buffer.
            let mut p: CreateParams = unsafe { read_guest(addr) };
            p.id = (unsafe { libc::getpid() } as u64) << 32 | u64::from(NEXT.fetch_add(1, Ordering::SeqCst));
            p.port = if p.flags & 0x1 != 0 { ipc::kobject_port(Kobj::kWorkInterval, p.flags.into()) } else { 0 };
            unsafe { write_guest(addr, p) };
            Sys::ok(0)
        }
        9 => {
            // GET_FLAGS
            let mut flags = 0u64;
            let name = a[1] as u32;
            if !size_ok || ipc::kobject_of(name, Some(&mut flags)) != Kobj::kWorkInterval {
                return Sys::fail(d::EINVAL_);
            }
            // SAFETY: GET_FLAGS supplies an output CreateParams buffer.
            unsafe { write_guest(addr, CreateParams { id: 0, port: name, flags: flags as u32 }) };
            Sys::ok(0)
        }
        1 => Sys::fail(d::ENOTSUP_), // CREATE: removed from XNU
        _ => Sys::ok(0),
    }
}

fn iopolicysys(cmd: u64, addr: u64) -> Sys {
    static PROCESS: [[AtomicI32; 32]; 3] = [const { [const { AtomicI32::new(0) }; 32] }; 3];
    thread_local! {
        static THREAD: [Cell<i32>; 32] = const { [const { Cell::new(0) }; 32] };
    }
    if addr == 0 {
        return Sys::fail(d::EFAULT_);
    }
    // SAFETY: the guest supplies a struct _iopol_param_t of three int32_t values.
    let [scope, kind, policy]: [i32; 3] = unsafe { read_guest(addr) };
    if !(0..=2).contains(&scope) || !(0..32).contains(&kind) {
        return Sys::fail(d::EINVAL_);
    }
    let scope = scope as usize;
    let kind = kind as usize;
    match (cmd, scope) {
        (2, 1) => THREAD.with(|p| p[kind].set(policy)),
        (2, _) => PROCESS[scope][kind].store(policy, Ordering::Relaxed),
        (1, _) => {
            let value =
                if scope == 1 { THREAD.with(|p| p[kind].get()) } else { PROCESS[scope][kind].load(Ordering::Relaxed) };
            // SAFETY: the result field is the third int32_t in the guest buffer.
            unsafe { write_guest(addr + 8, value) };
        }
        _ => return Sys::fail(d::EINVAL_),
    }
    Sys::ok(0)
}

/// Returns true if n is one of the calls here, with its result in *out (declared in bsd.cpp).
pub fn misc_call(_c: &mut Ctx, n: c_int, a: &[u64], out: &mut Sys) -> bool {
    *out = match n {
        B_memorystatus_control => {
            let cmd = a[0] as u32;
            if cmd != 1 && cmd != 3 {
                ilog!(kTrap, "  memorystatus_control cmd %u pid %d", cmd, a[1] as c_int);
            }
            Sys::ok(0)
        }
        B_memorystatus_get_level => {
            if a[0] != 0 {
                // SAFETY: guest supplies a writable int32_t pointer.
                unsafe { write_guest(a[0], proc::memorystatus_level()) };
            }
            Sys::ok(0)
        }
        B_proc_rlimit_control
        | B_process_policy
        | B_proc_uuid_policy
        | B_usrctl
        | B_ledger
        | B_vfs_purge
        | B_sfi_ctl
        | B_sfi_pidctl
        | B_system_override
        | B_telemetry
        | B_log_data
        | B_debug_syscall_reject
        | B_debug_syscall_reject_config
        | B_coalition_ledger
        | B_objc_bp_assist_cfg_np
        | B_pid_shutdown_sockets => Sys::ok(0),
        B_auditon => auditon(a[0] as i32, a[1], a[2] as u32 as usize),
        B_setaudit_addr => setaudit_addr(a[0], a[1]),
        B_identitysvc => {
            // KAUTH_EXTLOOKUP_WORKER blocks waiting for identity requests.
            if a[0] == 2 {
                let mut never = 0u32;
                // SAFETY: futex(FUTEX_WAIT_PRIVATE) on a local stack word.
                unsafe {
                    libc::syscall(libc::SYS_futex, &mut never as *mut u32, 128, 0, ptr::null::<libc::timespec>());
                }
                Sys::fail(d::EINTR_)
            } else {
                Sys::ok(0)
            }
        }
        B_audit_session_join => {
            let mut asid = 0;
            if ipc::kobject_of(a[0] as u32, Some(&mut asid)) == Kobj::kAuditSession && asid != 0 {
                proc::set_asid(asid as i32);
                Sys::ok(asid)
            } else {
                Sys::ok(proc::asid() as u64)
            }
        }
        B_work_interval_ctl => work_interval_ctl(a),
        B_iopolicysys => iopolicysys(a[0], a[1]),
        B_coalition => {
            if a[0] == 1 && a[1] != 0 {
                // SAFETY: guest supplies a writable uint64_t pointer.
                unsafe { write_guest(a[1], NEXT_COALITION.fetch_add(1, Ordering::SeqCst)) };
            }
            Sys::ok(0)
        }
        B_coalition_info => Sys::fail(d::ENOTSUP_),
        B_persona => persona_call(a),
        B_fileport_makeport => fileport_makeport(a[0] as c_int, a[1]),
        B_fileport_makefd => fileport_makefd(a[0] as u32),
        B_csrctl => {
            if a[0] == 1 && a[1] != 0 && a[2] >= 4 {
                // SAFETY: guest supplies at least 4 writable bytes.
                unsafe { write_guest(a[1], 0u32) };
                Sys::ok(0)
            } else {
                Sys::fail(d::EPERM_)
            }
        }
        B_audit_session_self => Sys::ok(ipc::kobject_port(Kobj::kAuditSession, proc::asid() as u64).into()),
        B_audit_session_port => {
            if a[1] == 0 {
                Sys::fail(d::EFAULT_)
            } else {
                let req = a[0] as i32;
                let asid = if req > 0 { req } else { proc::asid() };
                // SAFETY: guest supplies a writable mach_port_name_t pointer.
                unsafe { write_guest(a[1], ipc::kobject_port(Kobj::kAuditSession, asid as u64)) };
                Sys::ok(0)
            }
        }
        B_getaudit_addr => {
            if a[0] != 0 && a[1] != 0 {
                let t = audit_table();
                // SAFETY: audit table is accessed under its lock; guest supplies a[1] writable bytes.
                unsafe {
                    let _hold = Hold::new(&(*t).lock);
                    if let Some(s) = audit_find_locked(&mut (*t).sessions, proc::asid()) {
                        audit_write_addr(s, a[0], a[1] as usize);
                    } else {
                        gp::<u8>(a[0]).write_bytes(0, a[1] as usize);
                        if a[1] >= 40 {
                            write_guest(a[0] + 36, proc::asid());
                        }
                    }
                }
            }
            Sys::ok(0)
        }
        B_kas_info | B_stack_snapshot_with_config | B_microstackshot | B_grab_pgo_data => Sys::fail(d::ENOTSUP_),
        B_thread_selfusage => Sys::ok(0),
        B_thread_selfcounts => {
            if a[1] != 0 && a[2] != 0 {
                // SAFETY: guest supplies a[2] writable bytes.
                unsafe { gp::<u8>(a[1]).write_bytes(0, a[2] as usize) };
            }
            Sys::ok(0)
        }
        B_os_fault_with_payload => {
            let text = if a[4] != 0 { gp::<libc::c_char>(a[4]).cast_const() } else { c"".as_ptr() };
            logf!("ikernel: os_fault_with_payload ns %llu code %#llx: %s", a[0], a[1], text);
            Sys::ok(0)
        }
        B_gethostuuid => {
            const UUID: [u8; 16] =
                [0x6B, 0x0E, 0x3C, 0x9A, 0x1D, 0x27, 0x4F, 0x2A, 0x9C, 0x11, 0xD2, 0x7A, 0x00, 0x00, 0x00, 0x01];
            // SAFETY: guest supplies a 16-byte uuid_t buffer.
            unsafe { write_guest(a[0], UUID) };
            Sys::ok(0)
        }
        B_getrusage => {
            if a[1] != 0 {
                // SAFETY: guest supplies a 144-byte struct rusage buffer.
                unsafe { gp::<u8>(a[1]).write_bytes(0, 144) };
            }
            Sys::ok(0)
        }
        B_setrlimit => Sys::ok(0),
        B_sigpending => {
            if a[0] != 0 {
                // SAFETY: guest supplies a writable 4-byte sigset_t pointer.
                unsafe { write_guest(a[0], 0u32) };
            }
            Sys::ok(0)
        }
        B_task_read_for_pid | B_task_inspect_for_pid => Sys::fail(d::EPERM_),
        _ => return false,
    };
    true
}

const _: () = {
    assert!(size_of::<PersonaTable>() == 22284);
    assert!(size_of::<AuditSession>() == 56);
    assert!(size_of::<AuditTable>() == 7176);
    assert!(size_of::<Fileport>() == 8);
    assert!(size_of::<FileportTable>() == 32776);
    assert!(size_of::<CreateParams>() == 16);
};
