// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/shm.h, kernel/shm.cpp (G4). Kernel memory shared by every guest process: one memfd mapped by the first
//! ikernel process before anything else and inherited by fork at the same address, so pointers
//! into it are valid in every process. Holds the IPC tables, messages and the process
//! table. Locks and futexes in it are process-shared.

use core::ffi::c_void;
use core::sync::atomic::AtomicU32;

/// Maps the arena (call once, in the first process).
pub fn init() {
    todo_port!("shm.cpp: init")
}

/// Allocation from the arena (zeroed). Thread- and process-safe.
pub fn alloc(size: usize) -> *mut c_void {
    todo_port!("shm.cpp: alloc", size)
}
pub fn free(p: *mut c_void) {
    todo_port!("shm.cpp: free", p)
}
/// Zeroes [p, p+len) of arena memory, giving whole pages back to the system.
pub fn zero(p: *mut c_void, len: usize) {
    todo_port!("shm.cpp: zero", p, len)
}
/// make<T>(count): count zeroed T in the arena (C++ default count 1).
pub fn make<T>(count: usize) -> *mut T {
    alloc(core::mem::size_of::<T>() * count).cast()
}

/// A futex lock that works across processes (shared, not private, futexes). The word
/// holds the owner's thread id: if a process dies holding the lock (SIGKILL from launchd,
/// a crash inside the kernel), a locker that has waited a while finds the owner gone and
/// takes it. (Not Linux's robust futex list: Android's seccomp filter for app processes
/// rejects set_robust_list.) Lives in the arena: #[repr(C)], zero is unlocked.
#[repr(C)]
#[derive(Default)]
pub struct Lock {
    pub s_: AtomicU32,
}

impl Lock {
    pub const fn new() -> Self {
        Self { s_: AtomicU32::new(0) }
    }
    pub fn lock(&self) {
        todo_port!("shm.cpp: Lock::lock")
    }
    pub fn unlock(&self) {
        todo_port!("shm.cpp: Lock::unlock")
    }
}

/// struct Hold: holds the shared lock for its scope.
pub struct Hold<'a> {
    pub l_: &'a Lock,
}

impl<'a> Hold<'a> {
    pub fn new(l: &'a Lock) -> Self {
        l.lock();
        Self { l_: l }
    }
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        self.l_.unlock();
    }
}

// Shared futex helpers.
pub fn wake_all(word: &AtomicU32) {
    todo_port!("shm.cpp: wake_all", word)
}
/// Wakes waiters on *word without modifying *word (for unlock-before-wake after incrementing under lock).
pub fn futex_wake_one(word: &AtomicU32) {
    todo_port!("shm.cpp: futex_wake_one", word)
}
pub fn futex_wake_all(word: &AtomicU32) {
    todo_port!("shm.cpp: futex_wake_all", word)
}
/// Waits while *word == expect; timeout_ns < 0: forever. Returns false on timeout.
/// interrupted, when given, says a signal ended the wait (futex EINTR) rather than a
/// wake: the caller decides whether to re-enter or report it, as XNU's abortable waits do.
pub fn wait(word: &AtomicU32, expect: u32, timeout_ns: i64, interrupted: Option<&mut bool>) -> bool {
    todo_port!("shm.cpp: wait", word, expect, timeout_ns, interrupted)
}
