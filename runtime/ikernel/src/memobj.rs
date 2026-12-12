// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/memobj.h, kernel/memobj.cpp (G4). Mach memory entries (named memory objects) shared between processes:
//! each is a backing file in /.ikernel-shm/mem-<id> whose metadata sits in the shared arena.
//!
//! Mutable entries (MAP_MEM_VM_SHARE / NAMED_CREATE) are mapped MAP_SHARED so writes are
//! visible across processes. Immutable CoW snapshot entries (MAP_MEM_VM_COPY / large
//! mach_vm_copy) are always mapped MAP_PRIVATE, and write-protected in the local process
//! until a write occurs (on_write_fault / prepare_write), allowing repeated mach_vm_copy +
//! make_entry(VM_COPY) handoffs (e.g. lsd's 11.5 MiB CSStore) to run zero-copy.

use core::ffi::c_int;

/// Creates the shared table (first process, before any fork).
pub fn init() {
    todo_port!("memobj.cpp: init")
}

/// mach_make_memory_entry_64. *size in/out; returns a kern_return_t and the new entry's
/// send right name in *name.
pub fn make_entry(size: &mut u64, offset: u64, permission: u32, parent: u32, name: &mut u32) -> c_int {
    todo_port!("memobj.cpp: make_entry", size, offset, permission, parent, name)
}

/// A port naming entry `index` is gone (its last send right was released).
pub fn port_gone(index: u64) {
    todo_port!("memobj.cpp: port_gone", index)
}

/// mach_vm_map of a memory entry (by its index, the kobject data). Returns a kern_return_t.
#[allow(clippy::too_many_arguments)]
pub fn map_entry(
    index: u64,
    addr: &mut u64,
    size: u64,
    mask: u64,
    flags: u32,
    offset: u64,
    copy: bool,
    cur_prot: c_int,
) -> c_int {
    todo_port!("memobj.cpp: map_entry", index, addr, size, mask, flags, offset, copy, cur_prot)
}
/// Cross-task mach_vm_map / mach_vm_remap into another guest task (mapped lazily on first access).
#[allow(clippy::too_many_arguments)]
pub fn map_entry_remote(
    target_task: c_int,
    index: u64,
    addr: &mut u64,
    size: u64,
    mask: u64,
    flags: u32,
    offset: u64,
    copy: bool,
    cur_prot: c_int,
) -> c_int {
    todo_port!("memobj.cpp: map_entry_remote", target_task, index, addr, size, mask, flags, offset, copy, cur_prot)
}
#[allow(clippy::too_many_arguments)]
pub fn remap_remote(
    target_task: c_int,
    addr: &mut u64,
    size: u64,
    mask: u64,
    flags: u32,
    src: u64,
    copy: bool,
    cur: &mut c_int,
    max: &mut c_int,
) -> c_int {
    todo_port!("memobj.cpp: remap_remote", target_task, addr, size, mask, flags, src, copy, cur, max)
}
/// Async-signal-safe SIGSEGV hook for lazily realizing cross-task mappings.
pub fn on_remote_fault(addr: u64) -> bool {
    todo_port!("memobj.cpp: on_remote_fault", addr)
}
/// Releases any pending cross-task mappings owned by a dying task.
pub fn task_gone(task: c_int) {
    todo_port!("memobj.cpp: task_gone", task)
}

/// mach_vm_remap within this task: maps the pages at src again at *addr (file-backed
/// ranges map the same file; others are copied). Returns a kern_return_t.
#[allow(clippy::too_many_arguments)]
pub fn remap(
    addr: &mut u64,
    size: u64,
    mask: u64,
    flags: u32,
    src: u64,
    copy: bool,
    cur: &mut c_int,
    max: &mut c_int,
) -> c_int {
    todo_port!("memobj.cpp: remap", addr, size, mask, flags, src, copy, cur, max)
}

/// mach_vm_copy within this task: large aligned, non-overlapping copies use CoW for one
/// private destination mapping and stage the source before copying across writable mappings.
pub fn vm_copy(src: u64, size: u64, dst: u64) -> c_int {
    todo_port!("memobj.cpp: vm_copy", src, size, dst)
}

/// madvise(MADV_ZERO) within this task: the whole guest pages [addr, addr + size) read as zeroes
/// after. Whatever the memory is, ikernel does not fault on it. It ends at a page that XNU does
/// not zero, with the reason (a kern_return_t): one that cannot be written (1 if nothing is
/// mapped there, else 2), one of a file (2 if shared, 8 if private), or of a copy not written to
/// yet (8). The pages before it are zeroed, it and those after it are left as they were.
pub fn zero(addr: u64, size: u64) -> c_int {
    todo_port!("memobj.cpp: zero", addr, size)
}

/// Async-signal-safe SIGSEGV (SEGV_ACCERR) handler hook: if `addr` lies in a write-protected
/// CoW snapshot range whose logical protection includes PROT_WRITE, restores writable
/// protection (letting Linux MAP_PRIVATE CoW duplicate only touched pages) and returns true.
pub fn on_write_fault(addr: u64) -> bool {
    todo_port!("memobj.cpp: on_write_fault", addr)
}

/// Unprotects any write-protected CoW snapshot range overlapping [addr, addr + len) before
/// host kernel syscalls (read/pread/recv/madvise) write into it. Returns true if any range
/// was unprotected.
pub fn prepare_write(addr: u64, len: u64) -> bool {
    todo_port!("memobj.cpp: prepare_write", addr, len)
}

/// Keeps the per-process VMA cache in sync with unmaps, overwrites, mprotect, fork, and exec.
pub fn on_unmap(addr: u64, len: u64) {
    todo_port!("memobj.cpp: on_unmap", addr, len)
}
pub fn on_protect(addr: u64, len: u64, new_prot: c_int) {
    todo_port!("memobj.cpp: on_protect", addr, len, new_prot)
}
pub fn reset_local() {
    todo_port!("memobj.cpp: reset_local")
}
pub fn reset_lock_after_fork() {
    todo_port!("memobj.cpp: reset_lock_after_fork")
}

/// Returns the logical guest protection for `addr` (restoring PROT_WRITE if `addr` is
/// temporarily write-protected for CoW). O(1) fast exit when no CoW mappings exist.
pub fn logical_prot(addr: u64, host_prot: c_int) -> c_int {
    todo_port!("memobj.cpp: logical_prot", addr, host_prot)
}
