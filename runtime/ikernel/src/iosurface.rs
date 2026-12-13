// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/iosurface.cpp, kernel/iosurface.h. G6 (docs/port-handoff/g6.md).
//!
//! IOSurface, as IOSurface.framework's client sees the kernel (IOSurfaceRootUserClient):
//! surfaces are files beside the guest root that every process maps by id, a table of them
//! sits in the shared arena. Each file starts with one page of state shared by all clients
//! (seed, use count, ...) followed by the pixels.
//!
//! With a GPU whose host has a surface RAM (kernel/gpu.h), a surface is a part of that one file
//! instead, laid out the same, so the GPU works on its pixels in place: the host's device keeps
//! its own copy of a surface it draws into, and a CPU's lock of the surface (the lock trap) is
//! where that copy reaches the pixels.
//!
//! Nothing here touches pixels: the frame path (hold, cpu_reads) only maps and hands out pages.

use core::cell::RefCell;
use core::ffi::{c_char, c_int, c_uint, c_ulonglong};
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

use crate::global::{cbuf, Global};
use crate::lock::{Hold, Lock};
use crate::mig::Kobj;
use crate::sys::errno;
use crate::{gpu, ipc, path, shm, vm};

/// struct Plane.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Plane {
    pub width: u64,
    pub height: u64,
    pub offset: u64,
    pub bytes_per_row: u64,
    pub size: u64,
    pub bytes_per_element: u16,
    pub element_width: u8,
    pub element_height: u8,
}

/// struct Props: the creation properties that decide a surface's layout (0: derive it).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Props {
    pub width: u64,
    pub height: u64,
    pub bytes_per_row: u64,
    pub alloc_size: u64,
    pub pixel_format: u32,
    pub plane_count: u32,
    pub cache_mode: u32,
    pub bytes_per_element: u16,
    pub element_width: u8,
    pub element_height: u8,
    pub planes: [Plane; 4],
}

const kIOReturnBadArgument: i32 = 0xe00002c2_u32 as i32;
const kIOReturnNoMemory: i32 = 0xe00002bd_u32 as i32;
const kIOReturnNotFound: i32 = 0xe00002f0_u32 as i32;
const kIOReturnUnsupported: i32 = 0xe00002c7_u32 as i32;

const kMaxSurfaces: usize = 4096;
const kStatePage: u64 = vm::kPage; // the shared state before the pixels
const kState2: u64 = 0x2000; // the second shared block (timestamps, ...)

// State every client reads through the pointer at reply + 8 (offsets from
// IOSurface.framework's accessors).
const kStRegistryId: u64 = 0x0;
const kStSeed: u64 = 0xc;
const kStUseCount: u64 = 0x18;
const kStDisplayable: u64 = 0x2d;
// ikernel's own word at the state page's end, which no client reads: nonzero once the GPU was
// asked to work on the surface in place, so its CPU locks go to the GPU's host.
const kStOnGpu: u64 = kStatePage - 8;

#[repr(C)]
#[derive(Clone, Copy)]
struct Surface {
    used: bool,
    id: u32,
    refs: i32, // client references in all processes (and one per port made for it)
    p: Props,
    // In the surface RAM: its state page and pixels are the `ram_len` bytes from `ram_at`.
    in_ram: bool,
    // No longer a surface (find passes it by): its part of the surface RAM is not given out
    // again until the GPU's host uses it no more.
    dying: bool,
    on_gpu: bool, // the GPU was asked to work on it in place
    ram_at: u64,
    ram_len: u64,
}

#[repr(C)]
struct Table {
    lock: shm::Lock,
    next_id: u32,
    s: [Surface; kMaxSurfaces],
}

static g: Global<*mut Table> = Global::new(core::ptr::null_mut());

fn table() -> &'static mut Table {
    // SAFETY: init() made it before the first fork; its fields are used under its shared lock, as in the C++.
    unsafe { &mut **g.get() }
}

// This process's mappings (g_local_lock: its threads make and drop them at the same time,
// the one that shows the display's swaps among them).
#[derive(Clone, Copy, Default)]
struct Local {
    id: u32,
    addr: u64,
    len: u64,
    refs: c_int,
    in_ram: bool,
    ram_at: u64,
}

/// `std::mutex g_local_lock`, which a fork's child constructs again.
static g_local_lock: Global<Lock> = Global::new(Lock::new());
static g_local: Global<Vec<Local>> = Global::new(Vec::new());

fn local_hold() -> Hold<'static> {
    // SAFETY: the lock is only replaced in reset/reset_after_fork, with one thread.
    Hold::new(unsafe { &*g_local_lock.get() })
}

/// The mappings; only under g_local_lock.
fn locals() -> &'static mut Vec<Local> {
    // SAFETY: the caller holds g_local_lock (or is the only thread).
    unsafe { &mut *g_local.get() }
}

fn file_of(id: u32, out: &mut [u8]) {
    // SAFETY: a NUL-terminated format and C arguments, into out's bytes.
    unsafe {
        libc::snprintf(out.as_mut_ptr().cast(), out.len(), c"%s/ios-%u".as_ptr(), path::shm_dir().as_ptr(), id);
    }
}

fn find(id: u32) -> Option<&'static mut Surface> {
    table().s.iter_mut().find(|s| s.used && !s.dying && s.id == id)
}

thread_local! {
    // The parts taken, in order: few enough (kMaxSurfaces) to sort at each create.
    static taken: RefCell<Vec<(u64, u64)>> = const { RefCell::new(Vec::new()) };
}

// Room for `len` bytes in the surface RAM of `size` bytes, among the surfaces there (g->lock
// held): the lowest that fits, whole pages. False where none does.
fn ram_room(len: u64, size: u64, at: &mut u64) -> bool {
    taken.with(|t| {
        let mut taken_ = t.borrow_mut();
        taken_.clear();
        for s in table().s.iter() {
            if s.used && s.in_ram {
                taken_.push((s.ram_at, s.ram_len));
            }
        }
        taken_.sort();
        let mut from: u64 = 0;
        for &(start, bytes) in taken_.iter() {
            if start >= from && start - from >= len {
                break;
            }
            if start + bytes > from {
                from = start + bytes;
            }
        }
        if from > size || len > size - from {
            return false;
        }
        *at = from;
        true
    })
}

// This process's mapping of surface id, as it is now.
fn local(id: u32, out: &mut Local) -> bool {
    let _hold = local_hold();
    for l in locals().iter() {
        if l.id == id {
            *out = *l;
            return true;
        }
    }
    false
}

fn align(v: u64, a: u64) -> u64 {
    v.wrapping_add(a - 1) / a * a
}

// IOSurface's own alignment of the rows and plane offsets it works out.
const kRowAlign: u64 = 64;

// IOSurface reports dimensions in pixels, even when one element stores a tile. A stride left out
// is the row's bytes rounded up to `row_align`. `bytes_known`: the element's bytes are the
// creator's or its format's, not a guess. `extent` is what full rows of the stride take, which a
// size the creator gave may stop short of.
#[allow(clippy::too_many_arguments)]
fn layout_rows(
    width: u64,
    height: u64,
    ew: u64,
    eh: u64,
    bytes: u64,
    row_align: u64,
    bytes_known: bool,
    stride: &mut u64,
    size: &mut u64,
    extent: &mut u64,
) -> bool {
    let columns = width / ew + (width % ew != 0) as u64;
    let rows = height / eh + (height % eh != 0) as u64;
    let mut row_bytes = match columns.checked_mul(bytes) {
        Some(v) => v,
        None => return false,
    };
    if *stride == 0 {
        if row_bytes > u64::MAX - (row_align - 1) {
            return false;
        }
        *stride = align(row_bytes, row_align);
    } else if !bytes_known {
        // A row's elements of a guessed size say nothing of the creator's stride: hold it to full rows.
        row_bytes = *stride;
    } else if rows != 0 && *stride < row_bytes {
        return false;
    }
    *extent = match rows.checked_mul(*stride) {
        Some(v) => v,
        None => return false,
    };
    if *size == 0 {
        *size = *extent;
        return true;
    }
    // A caller may size the buffer to the last row's elements without trailing stride padding
    // (e.g. (rows - 1) * stride + row_bytes, or row_bytes for a single row).
    let min_extent = if rows != 0 { (rows - 1) * *stride + row_bytes } else { 0 };
    min_extent <= *size
}

// layout() with the strides and plane offsets it derives aligned to `row_align`.
fn layout_at(p: &mut Props, row_align: u64) -> bool {
    if p.pixel_format == 0 && p.bytes_per_element == 0 && p.plane_count == 0 && p.alloc_size == 0 {
        p.pixel_format = 0x42475241; // BGRA
    }
    if p.element_width == 0 {
        p.element_width = 1;
    }
    if p.element_height == 0 {
        p.element_height = 1;
    }
    let biplanar = p.pixel_format == 0x34323076 || p.pixel_format == 0x34323066 // 420v 420f
        || p.pixel_format == 0x78343230 || p.pixel_format == 0x78663230; // x420 xf20
    if biplanar && p.plane_count == 0 {
        let ten = (p.pixel_format >> 24) == b'x' as u32;
        p.plane_count = 2;
        p.planes[0] = Plane {
            width: p.width,
            height: p.height,
            offset: 0,
            bytes_per_row: 0,
            size: 0,
            bytes_per_element: if ten { 2 } else { 1 },
            element_width: 1,
            element_height: 1,
        };
        p.planes[1] = Plane {
            width: p.width.wrapping_add(1) / 2,
            height: p.height.wrapping_add(1) / 2,
            offset: 0,
            bytes_per_row: 0,
            size: 0,
            bytes_per_element: if ten { 4 } else { 2 },
            element_width: 1,
            element_height: 1,
        };
    }
    if p.plane_count > 4 {
        return false;
    }
    // The bytes full rows of every plane take: the GPU's copy of a surface (the Metal bundle's
    // upload and write-back) moves each plane's rows at their stride, the last one's padding too.
    let mut backed: u64 = 0;
    if p.plane_count != 0 {
        let mut at: u64 = 0;
        for i in 0..p.plane_count as usize {
            let pl = &mut p.planes[i];
            if pl.element_width == 0 {
                pl.element_width = 1;
            }
            if pl.element_height == 0 {
                pl.element_height = 1;
            }
            let bytes_known = pl.bytes_per_element != 0;
            if pl.bytes_per_element == 0 {
                pl.bytes_per_element = 1;
            }
            let mut extent: u64 = 0;
            if !layout_rows(
                pl.width,
                pl.height,
                pl.element_width as u64,
                pl.element_height as u64,
                pl.bytes_per_element as u64,
                row_align,
                bytes_known,
                &mut pl.bytes_per_row,
                &mut pl.size,
                &mut extent,
            ) {
                return false;
            }
            if pl.offset == 0 && i != 0 {
                pl.offset = align(at, row_align);
            }
            if pl.offset > (1u64 << 31) || pl.size > (1u64 << 31) - pl.offset {
                return false;
            }
            if extent > (1u64 << 31) - pl.offset {
                return false;
            }
            at = at.max(pl.offset + pl.size);
            backed = backed.max(pl.offset + extent);
        }
        if p.alloc_size == 0 {
            p.alloc_size = at;
        }
        if p.alloc_size < at {
            return false;
        }
        if p.bytes_per_row == 0 {
            p.bytes_per_row = p.planes[0].bytes_per_row;
        }
        if p.bytes_per_element == 0 {
            p.bytes_per_element = p.planes[0].bytes_per_element;
        }
    } else {
        let mut bytes_known = true;
        if p.bytes_per_element == 0 {
            p.bytes_per_element = match p.pixel_format {
                0x4c303038 | 0x41303038 => 1,              // L008 A008
                0x4c303068 | 0x4c303136 | 0x32433038 => 2, // L00h L016 2C08
                0x32433066 | 0x52476841 => 8,              // 2C0f RGhA
                0x52476641 => 16,                          // RGfA
                0x42475241 | 0x52474241 => 4,              // BGRA RGBA
                _ => {
                    bytes_known = false;
                    4
                }
            };
        }
        if !layout_rows(
            p.width,
            p.height,
            p.element_width as u64,
            p.element_height as u64,
            p.bytes_per_element as u64,
            row_align,
            bytes_known,
            &mut p.bytes_per_row,
            &mut p.alloc_size,
            &mut backed,
        ) {
            return false;
        }
    }
    // A size the creator gave that stops short of the last row's padding is backed to the end of
    // that padding, so that no copy of whole rows passes the surface's memory.
    if p.alloc_size != 0 && p.alloc_size < backed {
        p.alloc_size = backed;
    }
    if p.alloc_size == 0 {
        p.alloc_size = vm::kPage;
    }
    if p.alloc_size > (1u64 << 31) {
        return false;
    }
    p.alloc_size = vm::round_up(p.alloc_size);
    true
}

// Whether two of the planes laid out share bytes.
fn planes_overlap(p: &Props) -> bool {
    for i in 0..p.plane_count as usize {
        for j in (i + 1)..p.plane_count as usize {
            let a = &p.planes[i];
            let b = &p.planes[j];
            if a.size != 0 && b.size != 0 && a.offset < b.offset + b.size && b.offset < a.offset + a.size {
                return true;
            }
        }
    }
    false
}

/// Fills in what the creator left out, the way IOSurface derives it. Where the GPU's host takes
/// linear images in place only at rows wider than IOSurface's 64 bytes (gpu::surface_row_alignment),
/// the strides and plane offsets left out are aligned to that, so that the GPU can work on the
/// surface's own pages. A layout the wider rows no longer fit (a size the creator gave, or a plane
/// at an offset it gave) is laid out at 64 bytes, as it was without a host: the GPU then works on a
/// copy of the surface, and no surface that a 64-byte layout takes is refused.
pub fn layout(p: &mut Props) -> bool {
    let host = gpu::surface_row_alignment() as u64;
    if host > kRowAlign {
        let mut wide = *p;
        if layout_at(&mut wide, host) && !planes_overlap(&wide) {
            *p = wide;
            return true;
        }
    }
    layout_at(p, kRowAlign)
}

fn strerror_now() -> *const c_char {
    // SAFETY: strerror returns a static string.
    unsafe { libc::strerror(errno()) }
}

// Maps surface id here (or adds a reference to its mapping): its own file, or with `in_ram`
// its part of the surface RAM from `ram_at`.
fn attach(id: u32, alloc_size: u64, create: bool, out: &mut Local, in_ram: bool, ram_at: u64) -> bool {
    let _hold = local_hold();
    for l in locals().iter_mut() {
        if l.id == id {
            l.refs += 1;
            *out = *l;
            return true;
        }
    }
    let mut f = [0u8; path::kMax + 64];
    let len = kStatePage + alloc_size;
    let mut fd: c_int = -1;
    let mut ram_size: u64 = 0;
    if in_ram {
        if !gpu::surface_ram(&mut fd, &mut ram_size) || ram_at > ram_size || len > ram_size - ram_at {
            logf!(
                "ikernel: IOSurface %u: no surface RAM here for its %llu bytes at %#llx",
                id as c_uint,
                len as c_ulonglong,
                ram_at as c_ulonglong
            );
            return false;
        }
    } else {
        file_of(id, &mut f);
        // SAFETY: plain syscalls on NUL-terminated paths.
        let failed = unsafe {
            if create {
                libc::mkdir(path::shm_dir().as_ptr(), 0o777);
            }
            fd = libc::open(
                f.as_ptr().cast(),
                if create {
                    libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC
                } else {
                    libc::O_RDWR | libc::O_CLOEXEC
                },
                0o600 as c_uint,
            );
            fd < 0 || (create && libc::ftruncate(fd, len as libc::off_t) != 0)
        };
        if failed {
            logf!("ikernel: IOSurface %u: %s: %s", id as c_uint, f.as_ptr() as *const c_char, strerror_now());
            if fd >= 0 {
                // SAFETY: our own descriptor.
                unsafe { libc::close(fd) };
            }
            return false;
        }
    }
    let addr = vm::allocate(len, vm::kHeapRangeLo, vm::kPage);
    // SAFETY: MAP_FIXED over the range vm::allocate just reserved for this mapping.
    let r = if addr != 0 {
        unsafe {
            libc::mmap(
                addr as *mut libc::c_void,
                len as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_FIXED,
                fd,
                (if in_ram { ram_at } else { 0 }) as libc::off_t,
            )
        }
    } else {
        libc::MAP_FAILED
    };
    if !in_ram {
        // SAFETY: our own descriptor (the surface RAM's file is the process's, kept).
        unsafe { libc::close(fd) };
    }
    if r == libc::MAP_FAILED {
        if addr != 0 {
            vm::release(addr, len);
        }
        return false;
    }
    locals().push(Local { id, addr, len, refs: 1, in_ram, ram_at });
    *out = *locals().last().unwrap();
    true
}

fn detach(id: u32) {
    let _hold = local_hold();
    let v = locals();
    for i in 0..v.len() {
        if v[i].id != id {
            continue;
        }
        v[i].refs -= 1;
        if v[i].refs > 0 {
            return;
        }
        vm::release(v[i].addr, v[i].len);
        v.remove(i);
        return;
    }
}

fn drop_global(id: u32) {
    let mut gone = false;
    let mut in_ram = false;
    let mut on_gpu = false;
    let mut ram_at: u64 = 0;
    let mut ram_len: u64 = 0;
    {
        let _h = shm::Hold::new(&table().lock);
        if let Some(s) = find(id) {
            s.refs -= 1;
            if s.refs <= 0 {
                gone = true;
                in_ram = s.in_ram;
                on_gpu = s.on_gpu;
                ram_at = s.ram_at;
                ram_len = s.ram_len;
                if in_ram {
                    s.dying = true; // its part of the surface RAM stays its own for now
                } else {
                    s.used = false;
                }
            }
        }
    }
    if !gone {
        return;
    }
    if !in_ram {
        let mut f = [0u8; path::kMax + 64];
        file_of(id, &mut f);
        // SAFETY: a NUL-terminated path.
        unsafe { libc::unlink(f.as_ptr().cast()) };
        return;
    }
    // The GPU's host writes its copy of a surface to the pixels as it lets go of them, after the
    // surface's last holder has: the part is given out again only once it has.
    if on_gpu && !gpu::surface_gone(id) {
        logf!(
            "ikernel: IOSurface %u is gone and the GPU's host still uses its pixels: their %llu bytes stay unused",
            id as c_uint,
            ram_len as c_ulonglong
        );
        return;
    }
    // Its memory back to the system, and zeros for the surface that takes the part next.
    let mut fd: c_int = -1;
    let mut ram_size: u64 = 0;
    if gpu::surface_ram(&mut fd, &mut ram_size) {
        // SAFETY: a hole in the surface RAM's file, in this surface's own part.
        unsafe {
            libc::fallocate(
                fd,
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                ram_at as libc::off_t,
                ram_len as libc::off_t,
            );
        }
    }
    let _h = shm::Hold::new(&table().lock);
    for s in table().s.iter_mut() {
        if s.used && s.dying && s.id == id {
            s.used = false;
        }
    }
}

// The create/lookup reply ("lock result"): 0x88 bytes, then one 0x98-byte record per
// plane (at least one).
fn reply(p: &Props, id: u32, l: &Local, out: &mut Vec<u8>) {
    let n = if p.plane_count != 0 { p.plane_count } else { 1 };
    out.clear();
    out.resize(0x88 + n as usize * 0x98, 0);
    let b = out.as_mut_slice();
    fn u64_(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn u32_(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn u16_(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    u64_(b, 0x00, l.addr + kStatePage);
    u64_(b, 0x08, l.addr);
    u64_(b, 0x10, l.addr + kState2);
    u32_(b, 0x18, id);
    u64_(b, 0x20, p.alloc_size);
    u64_(b, 0x28, p.width);
    u64_(b, 0x30, p.height);
    u64_(b, 0x38, p.bytes_per_row);
    u64_(b, 0x40, 0); // offset
    u32_(b, 0x48, p.pixel_format);
    u32_(b, 0x58, p.plane_count);
    u16_(b, 0x60, p.bytes_per_element);
    b[0x62] = p.element_width;
    b[0x63] = p.element_height;
    u32_(b, 0x64, p.cache_mode);
    u64_(b, 0x78, 0x100001000u64 + id as u64); // trace id
    for i in 0..p.plane_count as usize {
        let o = 0x88 + i * 0x98;
        let pl = &p.planes[i];
        u64_(b, o, pl.width);
        u64_(b, o + 0x08, pl.height);
        u64_(b, o + 0x18, pl.offset);
        u64_(b, o + 0x20, pl.bytes_per_row);
        u64_(b, o + 0x28, pl.size);
        u16_(b, o + 0x30, pl.bytes_per_element);
        b[o + 0x32] = pl.element_width;
        b[o + 0x33] = pl.element_height;
    }
}

fn word(l: &Local, off: u64) -> &'static AtomicU32 {
    // SAFETY: off is inside the state page of a live mapping of this process.
    unsafe { &*((l.addr + off) as *const AtomicU32) }
}

fn lookup(id: u32, out: &mut Vec<u8>) -> i32 {
    let p;
    let in_ram;
    let ram_at;
    {
        let _h = shm::Hold::new(&table().lock);
        let Some(s) = find(id) else { return kIOReturnNotFound };
        s.refs += 1;
        p = s.p;
        in_ram = s.in_ram;
        ram_at = s.ram_at;
    }
    let mut l = Local::default();
    if !attach(id, p.alloc_size, false, &mut l, in_ram, ram_at) {
        drop_global(id);
        return kIOReturnNoMemory;
    }
    reply(&p, id, &l, out);
    0
}

pub fn port_gone(id: u32) {
    drop_global(id);
}

/// Creates the shared table (first process, before any fork).
pub fn init() {
    // SAFETY: start-up, one thread.
    unsafe {
        if (*g.get()).is_null() {
            *g.get() = shm::make::<Table>(1);
        }
    }
    table().next_id = 1;
}

// How many refused creates this process has logged: allocation failures, and the compressed
// formats WebKit is expected to retry as linear, each with a limit of its own. A new process
// (fork, spawn, exec) starts again at 0.
static g_fails_logged: AtomicU32 = AtomicU32::new(0);
static g_fallbacks_logged: AtomicU32 = AtomicU32::new(0);

/// Forgets this process's mappings (exec: the address space is gone).
pub fn reset() {
    // SAFETY: exec: one thread.
    unsafe {
        g_local_lock.get().write(Lock::new());
    }
    locals().clear();
    g_fails_logged.store(0, Ordering::Relaxed);
    g_fallbacks_logged.store(0, Ordering::Relaxed);
}

/// In a fork's child: a lock a thread of the parent's held is not held here.
pub fn reset_after_fork() {
    // Held, perhaps, by a thread of the parent's that is not here.
    // SAFETY: the child has one thread.
    unsafe {
        g_local_lock.get().write(Lock::new());
    }
    g_fails_logged.store(0, Ordering::Relaxed);
    g_fallbacks_logged.store(0, Ordering::Relaxed);
}

// A surface that could not be made: a picture that stays blank (a wallpaper, a widget, a
// folder icon) often starts as one. Said without --log, with the program and what was asked:
// at most 32 failures and 4 expected fallbacks in a process, so the fallbacks never use up
// the failures' room.
fn create_failed(why: &core::ffi::CStr, p: &Props, ret: i32, fallback: bool) {
    let limit: u32 = if fallback { 4 } else { 32 };
    let n = if fallback { &g_fallbacks_logged } else { &g_fails_logged }.fetch_add(1, Ordering::Relaxed) + 1;
    if n > limit {
        return;
    }
    // SAFETY: g_exe_path is set at exec, before the program's threads.
    let exe = cbuf(unsafe { &*crate::g_exe_path.get() });
    let exe_b = exe.to_bytes_with_nul();
    let base = match exe_b.iter().rposition(|&c| c == b'/') {
        Some(i) => exe_b[i + 1..].as_ptr(),
        None => exe_b.as_ptr(),
    };
    let mut fmt = [
        (p.pixel_format >> 24) as u8,
        (p.pixel_format >> 16) as u8,
        (p.pixel_format >> 8) as u8,
        p.pixel_format as u8,
        0,
    ];
    for c in fmt.iter_mut() {
        if *c != 0 && (*c < 0x20 || *c > 0x7e) {
            *c = b'?';
        }
    }
    let tail: &core::ffi::CStr = if n == limit { c" (no more of these from this process)" } else { c"" };
    logf!(
        "ikernel: %s: IOSurface create refused (%s): %llux%llu fmt %#x '%s' planes %u bpr %llu bpe %u size %#llx: %#x%s",
        base as *const c_char,
        why.as_ptr(),
        p.width as c_ulonglong,
        p.height as c_ulonglong,
        p.pixel_format as c_uint,
        fmt.as_ptr() as *const c_char,
        p.plane_count as c_uint,
        p.bytes_per_row as c_ulonglong,
        p.bytes_per_element as c_uint,
        p.alloc_size as c_ulonglong,
        ret as u32 as c_uint,
        tail.as_ptr()
    );
}

/// A user-client method (io_connect_method on IOSurfaceRoot). props is set for selector 0.
/// Returns an IOReturn; struct_out is resized to the bytes produced.
pub fn method(
    selector: u32,
    in_: &[u64],
    _struct_in: &[u8],
    props: Option<&Props>,
    out: &mut Vec<u64>,
    struct_out: &mut Vec<u8>,
) -> i32 {
    match selector {
        0 => {
            // create(parent id; serialized properties) -> lock result
            let Some(props) = props else { return kIOReturnBadArgument };
            // Apple's lossless formats, whose name starts with '&' (the compressed ones): a caller that
            // cannot get one retries with a linear surface, and an allocation that succeeded would leave
            // its tiles blank, since nothing here compresses or decompresses them. Any of them answers
            // Unsupported, not only the two WebKit asks for today ('&w3r', '&b38'): '&RhA', a 16-bit
            // float RGBA surface that SBRendererService asks for, is the same family.
            if (props.pixel_format >> 24) == b'&' as u32 {
                create_failed(c"compressed format, retried linear", props, kIOReturnUnsupported, true);
                return kIOReturnUnsupported;
            }
            let mut p = *props;
            if !layout(&mut p) {
                create_failed(c"no layout", &p, kIOReturnBadArgument, false);
                return kIOReturnBadArgument;
            }
            let mut id: u32 = 0;
            // In the surface RAM where the GPU's host has one with room; a file of its own otherwise.
            let mut ram_fd: c_int = -1;
            let mut ram_size: u64 = 0;
            let mut ram_at: u64 = 0;
            let ram_len = kStatePage + p.alloc_size;
            let mut in_ram = gpu::surface_ram(&mut ram_fd, &mut ram_size);
            {
                let _h = shm::Hold::new(&table().lock);
                in_ram = in_ram && ram_room(ram_len, ram_size, &mut ram_at);
                let t = table();
                for s in t.s.iter_mut() {
                    if !s.used {
                        id = t.next_id;
                        t.next_id += 1;
                        *s = Surface {
                            used: true,
                            id,
                            refs: 1,
                            p,
                            in_ram,
                            dying: false,
                            on_gpu: false,
                            ram_at,
                            ram_len,
                        };
                        break;
                    }
                }
            }
            if id == 0 {
                create_failed(c"surface table full", &p, kIOReturnNoMemory, false);
                return kIOReturnNoMemory;
            }
            let mut l = Local::default();
            if !attach(id, p.alloc_size, true, &mut l, in_ram, ram_at) {
                drop_global(id);
                create_failed(c"cannot map its memory", &p, kIOReturnNoMemory, false);
                return kIOReturnNoMemory;
            }
            let rid: u64 = 0x100001000u64 + id as u64;
            // SAFETY: the state page of the mapping just made.
            unsafe {
                core::ptr::write_unaligned((l.addr + kStRegistryId) as *mut u64, rid);
                (*((l.addr + kStDisplayable) as *const AtomicU8)).store(1, Ordering::Relaxed);
            }
            word(&l, kStSeed).store(1, Ordering::SeqCst);
            reply(&p, id, &l, struct_out);
            ilog!(
                kMissing,
                "IOSurface create id %u %llux%llu fmt %#x planes %u size %#llx at %#llx",
                id as c_uint,
                p.width as c_ulonglong,
                p.height as c_ulonglong,
                p.pixel_format as c_uint,
                p.plane_count as c_uint,
                p.alloc_size as c_ulonglong,
                l.addr as c_ulonglong
            );
            0
        }
        4 => {
            // lookup(id) -> lock result
            if in_.is_empty() {
                return kIOReturnBadArgument;
            }
            lookup(in_[0] as u32, struct_out)
        }
        13 => {
            // limits: offset/row alignment masks, max bytes per row, width, height; version 1 at 0x22
            struct_out.clear();
            struct_out.resize(40, 0);
            // The alignment masks of plane offsets and row strides, as layout() works them out: 64 bytes,
            // or the GPU host's linear images' alignment where it is more (gpu::surface_row_alignment),
            // as reims-vgpu's guest kext updates IOSurfaceRoot's limits with it.
            let mask = gpu::surface_row_alignment() - 1;
            struct_out[0..4].copy_from_slice(&mask.to_le_bytes());
            struct_out[4..8].copy_from_slice(&mask.to_le_bytes());
            let v: [u64; 3] = [16384 * 16, 16384, 16384];
            for (i, x) in v.iter().enumerate() {
                struct_out[8 + i * 8..16 + i * 8].copy_from_slice(&x.to_le_bytes());
            }
            struct_out[0x22..0x24].copy_from_slice(&1u16.to_le_bytes());
            0
        }
        34 => {
            // lookup from a mach port(name) -> lock result
            if in_.is_empty() {
                return kIOReturnBadArgument;
            }
            let mut id: u64 = 0;
            if ipc::kobject_of(in_[0] as u32, Some(&mut id)) != Kobj::kIoSurface {
                return kIOReturnBadArgument;
            }
            lookup(id as u32, struct_out)
        }
        35 => {
            // create a mach port(id, options) -> name
            if in_.is_empty() {
                return kIOReturnBadArgument;
            }
            {
                let _h = shm::Hold::new(&table().lock);
                let Some(s) = find(in_[0] as u32) else { return kIOReturnNotFound };
                s.refs += 1; // held until the last send right goes away
            }
            if out.is_empty() {
                out.resize(1, 0);
            }
            out[0] = ipc::kobject_port(Kobj::kIoSurface, in_[0]) as u64;
            0
        }
        // Properties and bookkeeping the kernel only stores: values, attachments, purgeable
        // state, ownership, timestamps, accelerator binding, notifications.
        5 | 9 | 11 | 12 | 17 | 18 | 19 | 20 | 21 | 22 | 24 | 27 | 31 | 33 | 43 | 44 | 50 | 52 | 54 => 0,
        _ => kIOReturnUnsupported,
    }
}

/// iokit_user_client_trap on IOSurfaceRoot: index and its arguments. Returns an IOReturn.
pub fn trap(index: u32, p: &[u64]) -> u64 {
    let id = p[0] as u32;
    let not_found = kIOReturnNotFound as u32 as u64;
    match index {
        0 | 1 => {
            // increment / decrement the global use count (id, category)
            let mut l = Local::default();
            if !local(id, &mut l) {
                return not_found;
            }
            // SAFETY: the state page of this process's mapping.
            let n = unsafe { &*((l.addr + kStUseCount) as *const AtomicU64) };
            if index == 0 {
                n.fetch_add(1, Ordering::SeqCst);
            } else if n.load(Ordering::SeqCst) != 0 {
                n.fetch_sub(1, Ordering::SeqCst);
            }
            0
        }
        2 | 3 => {
            // lock / unlock (id, options, seed*): writers change the seed
            let mut l = Local::default();
            if !local(id, &mut l) {
                return not_found;
            }
            let read_only = p[1] & 1 != 0;
            // A surface the GPU works on in place: its pixels hold what the GPU drew once the lock
            // is given, and what a CPU writes under it the GPU reads at its next use.
            if index == 2 && word(&l, kStOnGpu).load(Ordering::Relaxed) != 0 {
                gpu::surface_lock(id, read_only);
            }
            let seed = if index == 3 && !read_only {
                word(&l, kStSeed).fetch_add(1, Ordering::SeqCst) + 1
            } else {
                word(&l, kStSeed).load(Ordering::SeqCst)
            };
            if p[2] != 0 {
                // SAFETY: the guest's seed pointer, as the C++ writes it (memcpy of 4 bytes).
                unsafe { core::ptr::write_unaligned(p[2] as *mut u32, seed) };
            }
            0
        }
        4 => {
            // The client's end (id), which IOSurfaceClientRelease calls at its last reference,
            // before trap 5: it lets go of no reference. Counted as one, a lookup that another
            // thread made meanwhile lost its mapping at the trap 5 that followed.
            let mut l = Local::default();
            if local(id, &mut l) {
                0
            } else {
                not_found
            }
        }
        5 => {
            // Lets go of one reference (id): the one a create or a lookup gave. The framework
            // keeps one client a surface in a process, and calls this for each lookup that found
            // the client it already had, and once more as that client ends.
            let mut l = Local::default();
            if !local(id, &mut l) {
                return not_found;
            }
            detach(id);
            drop_global(id);
            0
        }
        8 | 9 => 0, // remove bridged values / bulk attachments
        _ => {
            ilog!(kMissing, "IOSurface trap %u", index as c_uint);
            kIOReturnUnsupported as u32 as u64
        }
    }
}

/// For the framebuffer: takes a reference to the surface (as the display does to the
/// buffer it shows) and gives its layout and its pixels in this process, which stay mapped
/// until unhold. False if there is no such surface.
pub fn hold(id: u32, layout_out: &mut Props, base: &mut *mut libc::c_void) -> bool {
    let p;
    let in_ram;
    let ram_at;
    {
        let _h = shm::Hold::new(&table().lock);
        let Some(s) = find(id) else { return false };
        p = s.p;
        s.refs += 1;
        in_ram = s.in_ram;
        ram_at = s.ram_at;
    }
    let mut l = Local::default();
    if !attach(id, p.alloc_size, false, &mut l, in_ram, ram_at) {
        drop_global(id);
        return false;
    }
    *layout_out = p;
    *base = (l.addr + kStatePage) as *mut libc::c_void;
    true
}

pub fn unhold(id: u32) {
    detach(id);
    drop_global(id);
}

/// For the GPU (the bundle's ask for a surface's block in place): where the pixels of surface
/// `id`, which this process maps at `base` and asks `length` bytes of, lie in the surface RAM,
/// as whole pages. False for a surface that lies in none, or is not that. The surface's CPU
/// locks go to the GPU's host from here on.
pub fn pages_for_gpu(id: u32, base: u64, length: u64, at: &mut u64, pages_length: &mut u64) -> bool {
    let mut l = Local::default();
    if !local(id, &mut l) || !l.in_ram || base != l.addr + kStatePage || length > l.len - kStatePage {
        return false;
    }
    {
        let _h = shm::Hold::new(&table().lock);
        match find(id) {
            Some(s) if s.in_ram => s.on_gpu = true,
            _ => return false,
        }
    }
    word(&l, kStOnGpu).store(1, Ordering::SeqCst);
    *at = l.ram_at + kStatePage;
    *pages_length = l.len - kStatePage;
    true
}

/// Before this process reads the pixels of surface `id` without a lock of the client's (the
/// panel link's scan of the front buffer): they hold what the GPU drew.
pub fn cpu_reads(id: u32) {
    let mut l = Local::default();
    if local(id, &mut l) && word(&l, kStOnGpu).load(Ordering::Relaxed) != 0 {
        gpu::surface_lock(id, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_bgra_and_biplanar() {
        let _guard = TEST_ROWS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        gpu::set_surface_row_alignment_for_test(64);

        let mut p = Props { width: 100, height: 10, ..Default::default() };
        assert!(layout(&mut p));
        assert_eq!(p.pixel_format, 0x42475241);
        assert_eq!(p.bytes_per_element, 4);
        assert_eq!(p.bytes_per_row, 448);
        assert_eq!(p.alloc_size, vm::kPage);

        let mut q = Props { width: 64, height: 64, pixel_format: 0x34323076, ..Default::default() };
        assert!(layout(&mut q));
        assert_eq!(q.plane_count, 2);
        assert_eq!(q.planes[0].size, 64 * 64);
        assert_eq!(q.planes[1].offset, 64 * 64);
        assert_eq!(q.planes[1].bytes_per_row, 64);
        assert_eq!(q.bytes_per_row, 64);

        let mut bad = Props { plane_count: 5, ..Default::default() };
        assert!(!layout(&mut bad));
    }

    static TEST_ROWS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn layout_tight_rows_and_host_alignment() {
        let _guard = TEST_ROWS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        gpu::set_surface_row_alignment_for_test(64);

        // 514x514 RGBA with 32-byte aligned stride (2080) and tight last-row alloc_size (513*2080 + 514*4).
        let mut p = Props {
            width: 514,
            height: 514,
            pixel_format: 0x52474241,
            bytes_per_row: 2080,
            alloc_size: 0x105028,
            ..Default::default()
        };
        assert!(layout(&mut p));
        assert_eq!(p.bytes_per_element, 4);
        assert_eq!(p.bytes_per_row, 2080);
        assert_eq!(p.alloc_size, vm::round_up(0x105028));

        let mut short = Props {
            width: 514,
            height: 514,
            pixel_format: 0x52474241,
            bytes_per_row: 2080,
            alloc_size: 0x105027,
            ..Default::default()
        };
        assert!(!layout(&mut short));

        // 360x1 A008 with omitted stride (derived 384) and exact single-row alloc_size 0x168 (360).
        let mut p = Props { width: 360, height: 1, pixel_format: 0x41303038, alloc_size: 0x168, ..Default::default() };
        assert!(layout(&mut p));
        assert_eq!(p.bytes_per_element, 1);
        assert_eq!(p.bytes_per_row, 384);
        assert_eq!(p.alloc_size, vm::kPage);

        let mut p = Props { width: 360, height: 1, pixel_format: 0x41303038, alloc_size: 0x167, ..Default::default() };
        assert!(!layout(&mut p));

        // Explicit stride narrower than a row's elements must be refused.
        let mut p = Props {
            width: 514,
            height: 514,
            pixel_format: 0x52474241,
            bytes_per_row: 2052,
            alloc_size: 0x200000,
            ..Default::default()
        };
        assert!(!layout(&mut p));

        // Omitted alloc_size still derives full rows * stride (including tiled elements).
        let mut p = Props { width: 35, height: 33, plane_count: 1, ..Default::default() };
        p.planes[0] = Plane {
            width: 35,
            height: 33,
            offset: 0,
            bytes_per_row: 0,
            size: 0,
            bytes_per_element: 2048,
            element_width: 16,
            element_height: 16,
        };
        assert!(layout(&mut p));
        assert_eq!(p.planes[0].bytes_per_row, 3 * 2048);
        assert_eq!(p.planes[0].size, 3 * 3 * 2048);
        assert_eq!(p.alloc_size, vm::round_up(3 * 3 * 2048));

        // Multi-plane surface with tight last-row plane sizes keeps explicit offsets.
        let mut p = Props { width: 100, height: 2, plane_count: 2, alloc_size: 256 + 100, ..Default::default() };
        p.planes[0] = Plane {
            width: 100,
            height: 2,
            offset: 0,
            bytes_per_row: 128,
            size: 128 + 100,
            bytes_per_element: 1,
            element_width: 1,
            element_height: 1,
        };
        p.planes[1] = Plane {
            width: 50,
            height: 1,
            offset: 256,
            bytes_per_row: 128,
            size: 100,
            bytes_per_element: 2,
            element_width: 1,
            element_height: 1,
        };
        assert!(layout(&mut p));
        assert_eq!(p.alloc_size, vm::kPage);

        // Raw 1D alloc_size-only surface (0x0 dimensions).
        let mut p = Props { alloc_size: 4096, ..Default::default() };
        assert!(layout(&mut p));
        assert_eq!(p.alloc_size, vm::kPage);

        // Overflow in row_bytes or rows * stride must be refused.
        let mut p = Props { width: u64::MAX, height: 2, bytes_per_element: 4, ..Default::default() };
        assert!(!layout(&mut p));
        let mut p =
            Props { width: 16, height: u64::MAX, bytes_per_element: 4, bytes_per_row: 64, ..Default::default() };
        assert!(!layout(&mut p));

        // A tight size whose last row ends on a page boundary is backed to the end of that row's padding.
        let mut p = Props {
            width: 128,
            height: 43,
            pixel_format: 0x42475241,
            bytes_per_row: 768,
            alloc_size: 32768,
            ..Default::default()
        };
        assert!(layout(&mut p));
        assert!(p.alloc_size >= 43 * 768 && p.alloc_size == vm::round_up(43 * 768));

        let mut p = Props { plane_count: 1, alloc_size: 32768, ..Default::default() };
        p.planes[0] = Plane {
            width: 128,
            height: 43,
            offset: 0,
            bytes_per_row: 768,
            size: 32768,
            bytes_per_element: 4,
            element_width: 1,
            element_height: 1,
        };
        assert!(layout(&mut p));
        assert_eq!(p.alloc_size, vm::round_up(43 * 768));

        // A format whose element size is a guess keeps the creator's stride, held to full rows.
        let mut p = Props {
            width: 640,
            height: 2,
            pixel_format: 0x00000018,
            bytes_per_row: 1920,
            alloc_size: 3840,
            ..Default::default()
        };
        assert!(layout(&mut p));
        assert_eq!(p.bytes_per_row, 1920);
        let mut p = Props {
            width: 640,
            height: 2,
            pixel_format: 0x00000018,
            bytes_per_row: 1920,
            alloc_size: 3839,
            ..Default::default()
        };
        assert!(!layout(&mut p));

        // GPU host linear alignment = 256 (Turnip, RADV).
        gpu::set_surface_row_alignment_for_test(256);

        let mut p = Props { width: 1179, height: 10, pixel_format: 0x42475241, ..Default::default() };
        assert!(layout(&mut p));
        assert_eq!(p.bytes_per_row, 4864);
        assert_eq!(p.alloc_size, vm::round_up(4864 * 10));

        let mut p = Props { width: 100, height: 3, pixel_format: 0x34323076, ..Default::default() };
        assert!(layout(&mut p));
        assert_eq!(p.planes[0].bytes_per_row, 256);
        assert_eq!(p.planes[1].bytes_per_row, 256);
        assert_eq!(p.planes[1].offset, 768);

        let mut p = Props {
            width: 514,
            height: 514,
            pixel_format: 0x52474241,
            bytes_per_row: 2080,
            alloc_size: 0x105028,
            ..Default::default()
        };
        assert!(layout(&mut p) && p.bytes_per_row == 2080);

        let mut p = Props { width: 360, height: 1, pixel_format: 0x41303038, alloc_size: 0x168, ..Default::default() };
        assert!(layout(&mut p) && p.bytes_per_row == 512);

        // Fallback to 64 bytes when 256-byte rows would overlap an explicit second plane offset.
        let mut p = Props { plane_count: 2, ..Default::default() };
        p.planes[0] = Plane {
            width: 128,
            height: 2,
            offset: 0,
            bytes_per_row: 0,
            size: 0,
            bytes_per_element: 1,
            element_width: 1,
            element_height: 1,
        };
        p.planes[1] = Plane {
            width: 64,
            height: 1,
            offset: 256,
            bytes_per_row: 0,
            size: 0,
            bytes_per_element: 1,
            element_width: 1,
            element_height: 1,
        };
        assert!(layout(&mut p));
        assert_eq!(p.planes[0].bytes_per_row, 128);
        assert_eq!(p.planes[0].size, 256);
        assert_eq!(p.planes[1].offset, 256);

        let mut p = Props { width: 100, height: 2, pixel_format: 0x41303038, alloc_size: 228, ..Default::default() };
        assert!(layout(&mut p) && p.bytes_per_row == 128);

        let mut p = Props { plane_count: 2, alloc_size: 384, ..Default::default() };
        p.planes[0] = Plane {
            width: 100,
            height: 2,
            offset: 0,
            bytes_per_row: 0,
            size: 0,
            bytes_per_element: 1,
            element_width: 1,
            element_height: 1,
        };
        p.planes[1] = Plane {
            width: 50,
            height: 1,
            offset: 0,
            bytes_per_row: 0,
            size: 0,
            bytes_per_element: 2,
            element_width: 1,
            element_height: 1,
        };
        assert!(layout(&mut p) && p.planes[0].bytes_per_row == 128 && p.planes[1].offset == 256);

        let mut p = Props { width: 128, height: 1, pixel_format: 0x41303038, alloc_size: 128, ..Default::default() };
        assert!(layout(&mut p) && p.bytes_per_row == 256);

        // Limits selector reports host alignment mask.
        let mut out_scalars = Vec::new();
        let mut struct_out = Vec::new();
        assert_eq!(method(13, &[], &[], None, &mut out_scalars, &mut struct_out), 0);
        assert_eq!(u32::from_le_bytes(struct_out[0..4].try_into().unwrap()), 255);
        assert_eq!(u32::from_le_bytes(struct_out[4..8].try_into().unwrap()), 255);

        gpu::set_surface_row_alignment_for_test(64);
    }

    #[test]
    fn reply_layout() {
        let p = Props { width: 2, height: 3, plane_count: 0, alloc_size: 0x4000, ..Default::default() };
        let l = Local { id: 7, addr: 0x500000000, len: 0x8000, refs: 1, in_ram: false, ram_at: 0 };
        let mut out = Vec::new();
        reply(&p, 7, &l, &mut out);
        assert_eq!(out.len(), 0x88 + 0x98);
        assert_eq!(u64::from_le_bytes(out[0..8].try_into().unwrap()), 0x500004000);
        assert_eq!(u32::from_le_bytes(out[0x18..0x1c].try_into().unwrap()), 7);
        assert_eq!(u64::from_le_bytes(out[0x78..0x80].try_into().unwrap()), 0x100001007);
    }
}
