// SPDX-License-Identifier: GPL-3.0-or-later
//! Port of kernel/commpage.cpp and kernel/commpage.h from iDroid commit 2340844.

use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::{sys::*, vm};

// mach_timebase_info: ticks * numer / denom = nanoseconds.
pub const kTimebaseNumer: u64 = 125;
pub const kTimebaseDenom: u64 = 3;
pub const kFrequency: u64 = 24_000_000;

unsafe fn put<T: Copy>(page: *mut u8, off: usize, value: T) {
    // SAFETY: the caller supplies a mapped writable field of size T.
    unsafe { page.add(off).cast::<T>().write_unaligned(value) };
}

#[cfg(target_arch = "aarch64")]
fn cntfrq() -> u64 {
    let frequency: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frequency, options(nomem, nostack)) };
    frequency
}

#[cfg(target_arch = "aarch64")]
fn cntvct() -> u64 {
    let counter: u64;
    unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) counter, options(nomem, nostack)) };
    counter
}

// Allow the crate's Linux host tests to build without the ARM counter registers.
#[cfg(not(target_arch = "aarch64"))]
fn cntfrq() -> u64 {
    1_000_000_000
}

#[cfg(not(target_arch = "aarch64"))]
fn cntvct() -> u64 {
    let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    now.tv_sec as u64 * cntfrq() + now.tv_nsec as u64
}

static HOST_FREQUENCY: AtomicU64 = AtomicU64::new(0);
static BOOT_COUNTER: AtomicU64 = AtomicU64::new(0);

extern "C" fn init_counters() {
    HOST_FREQUENCY.store(cntfrq(), Ordering::Relaxed);
    BOOT_COUNTER.store(cntvct(), Ordering::Relaxed);
}

// Match the C++ static initialization before main.
#[used]
#[link_section = ".init_array"]
static INIT_COUNTERS: extern "C" fn() = init_counters;

/// Host HWCAPs to Darwin cpu_capabilities64.
fn capabilities(ncpu: c_int) -> u64 {
    let hw = unsafe { libc::getauxval(libc::AT_HWCAP) } as u64;
    let hw2 = unsafe { libc::getauxval(libc::AT_HWCAP2) } as u64;
    let mut caps = 0x100 /* AdvSIMD */ | 0x400 /* Vfp */ | 0x1000 /* Event */ | 0x2000 /* FMA */ |
        0x20 /* Cache64 */ | 0x80 /* FastThreadLocalStorage */ | 0x800 /* UCNormalMemory */;
    caps |= ((ncpu & 0xFF) as u64) << 16;
    if ncpu == 1 {
        caps |= 0x8000;
    }
    for (host_bit, guest_bit) in [
        (HWCAP_FPHP, 0x8),
        (HWCAP_ASIMDHP, 0x200),
        (HWCAP_ASIMDFHM, 0x4000),
        (HWCAP_AES, 0x01000000),
        (HWCAP_ATOMICS, 0x02000000),
        (HWCAP_CRC32, 0x04000000),
        (HWCAP_SHA512, 0x80000000),
        (HWCAP_SHA3, 0x100000000),
        (HWCAP_FCMA, 0x200000000),
        (HWCAP_FLAGM, 0x10000000000),
        (HWCAP_ASIMDDP, 0x40000000000),
        (HWCAP_ASIMDRDM, 0x80000000000),
        (HWCAP_SB, 0x200000000000),
        (HWCAP_LRCPC, 0x1000000000000),
        (HWCAP_ILRCPC, 0x2000000000000),
        (HWCAP_JSCVT, 0x4000000000000),
        (HWCAP_PACA, 0x8000000000000),
        (HWCAP_DCPOP, 0x10000000000000),
        (HWCAP_USCAT, 0x40000000000000),
        (HWCAP_DIT, 0x200000000000000),
    ] {
        if hw & host_bit != 0 {
            caps |= guest_bit;
        }
    }
    for (host_bit, guest_bit) in
        [(HWCAP2_FLAGM2, 0x20000000000), (HWCAP2_FRINT, 0x400000000000), (HWCAP2_DCPODP, 0x20000000000000)]
    {
        if hw2 & host_bit != 0 {
            caps |= guest_bit;
        }
    }
    caps
}

pub fn frequency() -> u64 {
    kFrequency
}

pub fn absolute_time() -> u64 {
    let host_frequency = HOST_FREQUENCY.load(Ordering::Relaxed);
    let elapsed = cntvct().wrapping_sub(BOOT_COUNTER.load(Ordering::Relaxed));
    if host_frequency == kFrequency {
        return kFrequency.wrapping_add(elapsed);
    }
    kFrequency
        .wrapping_add((elapsed / host_frequency).wrapping_mul(kFrequency))
        .wrapping_add((elapsed % host_frequency).wrapping_mul(kFrequency) / host_frequency)
}

/// Maps and fills both commpages. Call after vm::reserve_all().
pub fn install() {
    for addr in [vm::kCommpage, vm::kCommpageRo] {
        // SAFETY: vm::reserve_all reserves both commpage addresses.
        let page = unsafe {
            libc::mmap(
                addr as *mut c_void,
                vm::kPage as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if page == libc::MAP_FAILED {
            fatal!("commpage map failed");
        }
        vm::mark(addr, vm::kPage, true);
    }
    let rw = vm::kCommpage as *mut u8;
    let ro = vm::kCommpageRo as *mut u8;
    let ncpu = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_CONF) } as c_int;
    let caps = capabilities(ncpu);
    let mut si: libc::sysinfo = unsafe { core::mem::zeroed() };
    unsafe { libc::sysinfo(&mut si) };
    let mem = (si.totalram as u64).wrapping_mul(si.mem_unit as u64);

    // SAFETY: both pages are mapped writable and all fields are within their bounds.
    unsafe {
        for page in [rw, ro] {
            let signature = b"commpage 64-bit\0\0";
            core::ptr::copy_nonoverlapping(signature.as_ptr(), page, signature.len());
            put::<u64>(page, 0x010, caps);
            put::<u16>(page, 0x01E, 3); // _COMM_PAGE_THIS_VERSION
            put::<u32>(page, 0x020, caps as u32);
            put::<u8>(page, 0x022, ncpu as u8);
            put::<u8>(page, 0x024, 14); // user page shift 32
            put::<u8>(page, 0x025, 14); // user page shift 64
            put::<u16>(page, 0x026, 64); // cache line
            put::<u8>(page, 0x02F, 1); // clusters
            put::<u8>(page, 0x034, ncpu as u8);
            put::<u8>(page, 0x035, ncpu as u8);
            put::<u8>(page, 0x036, ncpu as u8);
            put::<u8>(page, 0x037, 14); // kernel page shift
            put::<u64>(page, 0x038, mem);
            put::<u32>(page, 0x080, 0xda33d83d); // CPUFAMILY_ARM_BLIZZARD_AVALANCHE (A15)
            put::<u32>(page, 0x084, 0); // dev firmware
        }

        // The guest can read the hardware counter directly when its frequency matches the A15 timebase.
        let direct = HOST_FREQUENCY.load(Ordering::Relaxed) == kFrequency;
        put::<u64>(rw, 0x088, if direct { kFrequency.wrapping_sub(BOOT_COUNTER.load(Ordering::Relaxed)) } else { 0 });
        put::<u8>(rw, 0x090, direct as u8); // USER_TIMEBASE_SPEC or USER_TIMEBASE_NONE
        put::<u8>(rw, 0x091, 0); // no continuous hw clock
        put::<u64>(rw, 0x098, 0); // continuous == absolute (no sleep)
        let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut now);
        let wall_us = (now.tv_sec as u64).wrapping_mul(1_000_000).wrapping_add((now.tv_nsec / 1_000) as u64);
        put::<u64>(rw, 0x0A0, wall_us.wrapping_sub(absolute_time() / (kFrequency / 1_000_000)));
        put::<u8>(rw, 0x0C8, 0); // no approximate time
        libc::mprotect(ro.cast(), vm::kPage as usize, libc::PROT_READ);
        libc::mprotect(rw.cast(), vm::kPage as usize, libc::PROT_READ); // the kernel remaps to write
    }

    ilog!(
        kLoad,
        "commpage caps %#llx ncpu %d mem %llu timebase %llu/%llu",
        caps as libc::c_ulonglong,
        ncpu,
        mem as libc::c_ulonglong,
        kTimebaseNumer as libc::c_ulonglong,
        kTimebaseDenom as libc::c_ulonglong,
    );
}
