// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/vm.h, kernel/vm.cpp (G4). The guest's address space: the iOS user range, reserved in the host process at
//! start, at the addresses the guest knows. Guest pages are 16 KiB (iOS); the host may use 4 KiB.

use core::ffi::{c_int, c_void};

pub const kPage: u64 = 0x4000;
pub const kGuestLo: u64 = 0x100000000; // 4 GiB: end of __PAGEZERO
                                       // WebKit needs a contiguous 32 GiB mmap for Gigacage. The fixed 34–50 GiB
                                       // reservation splits the address space below the commpages.
pub const kGuestHi: u64 = 0x1800000000; // 96 GiB
pub const kSharedRegionBase: u64 = 0x180000000;
pub const kCommpage: u64 = 0xFFFFFC000;
pub const kCommpageRo: u64 = 0xFFFFF4000;
pub const kNestingStart: u64 = 0xFC0000000;
pub const kNestingEnd: u64 = 0x1000000000;
// iOS user ranges (CONFIG_MAP_RANGES): allocations tagged with a heap VM tag
// (malloc's small/large/tiny/..., IOSurface, CoreGraphics, ...) go to the heap range;
// everything else to the default range. vm.malloc_ranges reports the holes.
pub const kDefaultRangeEnd: u64 = 0x400000000; // ~ARM64_MAX_OFFSET_DEVICE_LARGE
pub const kHeapRangeLo: u64 = 0x500000000; // 10 GiB data range, as XNU carves it
pub const kHeapRangeHi: u64 = 0x780000000;
pub const kAllocHint: u64 = 0x310000000; // default range, above the cache

pub fn is_heap_tag(tag: u32) -> bool {
    todo_port!("vm.cpp: is_heap_tag", tag)
}

#[inline]
pub fn round_up(v: u64) -> u64 {
    (v.wrapping_add(kPage - 1)) & !(kPage - 1)
}
#[inline]
pub fn round_down(v: u64) -> u64 {
    v & !(kPage - 1)
}
#[inline]
pub fn in_guest(a: u64) -> bool {
    (kGuestLo..kGuestHi).contains(&a)
}
#[inline]
pub fn range_in_guest(a: u64, len: u64) -> bool {
    a >= kGuestLo && a <= kGuestHi && len <= kGuestHi - a
}

/// Reserves the whole range PROT_NONE. Called once, before anything else maps.
pub fn reserve_all() {
    todo_port!("vm.cpp: reserve_all")
}

/// Drops every guest mapping and starts over (exec).
pub fn reset() {
    todo_port!("vm.cpp: reset")
}

/// Page-aligned [lo, hi).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Range {
    pub lo: u64,
    pub hi: u64,
}

/// Drops every guest mapping except the sorted, non-overlapping `kept` ranges (inherited
/// read-only shared cache segments) and starts over.
pub fn reset_keeping(kept: &[Range]) {
    todo_port!("vm.cpp: reset_keeping", kept)
}
/// Registers the immutable read-only shared cache ranges so any subsequent write/unmap
/// overlapping them forces a full remap on the next exec.
pub fn set_ro_cache_ranges(ranges: &[Range]) {
    todo_port!("vm.cpp: set_ro_cache_ranges", ranges)
}
pub fn note_ro_cache_write(addr: u64, len: u64) {
    todo_port!("vm.cpp: note_ro_cache_write", addr, len)
}
pub fn ro_cache_dirty() -> bool {
    todo_port!("vm.cpp: ro_cache_dirty")
}
pub fn clear_ro_cache_dirty() {
    todo_port!("vm.cpp: clear_ro_cache_dirty")
}

/// Marks [addr, addr+len) used or free in the allocator (no host mapping change).
pub fn mark(addr: u64, len: u64, used: bool) {
    todo_port!("vm.cpp: mark", addr, len, used)
}
pub fn is_free(addr: u64, len: u64) -> bool {
    todo_port!("vm.cpp: is_free", addr, len)
}

/// Finds a free, page-aligned range of len bytes at or above hint (first fit), marks it
/// used and returns it; 0 if none. align is a power of two >= kPage. (C++ defaults: hint
/// kAllocHint, align kPage.)
pub fn allocate(len: u64, hint: u64, align: u64) -> u64 {
    todo_port!("vm.cpp: allocate", len, hint, align)
}

/// Returns a range to PROT_NONE reservation and marks it free.
pub fn release(addr: u64, len: u64) {
    todo_port!("vm.cpp: release", addr, len)
}

/// mach_vm_allocate / mach_vm_map of anonymous memory. *addr in/out; flags are VM_FLAGS_*
/// (ANYWHERE 0x1, OVERWRITE 0x4000); mask is the alignment mask. Returns a kern_return_t.
pub fn map_anon(addr: &mut u64, size: u64, mask: u64, flags: u32, prot: c_int) -> c_int {
    todo_port!("vm.cpp: map_anon", addr, size, mask, flags, prot)
}
pub fn protect(addr: u64, size: u64, prot: c_int) -> c_int {
    todo_port!("vm.cpp: protect", addr, size, prot)
}
pub fn deallocate(addr: u64, size: u64) -> c_int {
    todo_port!("vm.cpp: deallocate", addr, size)
}

/// Writes n bytes over executable guest code and leaves the pages readable and executable.
/// In place where the host lets a mapping be writable and executable at once; else the
/// pages become memory of the process's own with the same bytes, put there in one step
/// (other threads may be running in them). False if neither can be done.
pub fn write_code(addr: u64, bytes: *const c_void, n: usize) -> bool {
    todo_port!("vm.cpp: write_code", addr, bytes, n)
}

/// Makes the private anonymous memory [addr, addr + len) memory that can be mapped a second
/// time (share_at): its bytes go into a memory file, which takes their place at the same
/// addresses with protection `prot`. Threads that write there meanwhile wait (their write
/// faults are held: write_held), so no write is lost. False if the host refuses.
pub fn make_shareable(addr: u64, len: u64, prot: c_int) -> bool {
    todo_port!("vm.cpp: make_shareable", addr, len, prot)
}
/// Maps the shared memory at [src, src + len) (one host mapping) again at dst, over what is
/// there: the same pages at both. False if src is not shared memory.
pub fn share_at(src: u64, len: u64, dst: u64) -> bool {
    todo_port!("vm.cpp: share_at", src, len, dst)
}
/// In the fault handler: whether a write fault at `addr` is one make_shareable caused. It
/// returns once the memory is writable again, and the instruction is to be run again.
pub fn write_held(addr: u64) -> bool {
    todo_port!("vm.cpp: write_held", addr)
}
