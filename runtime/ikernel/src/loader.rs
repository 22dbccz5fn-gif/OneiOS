// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/loader.h, kernel/loader.cpp (G7). Builds a guest process image: the shared cache, the commpages, the main
//! executable and the initial stack dyld expects (KernelArgs).

use core::ffi::{c_char, c_int, CStr};
use core::sync::atomic::{AtomicU32, Ordering};

use crate::global::Global;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct SharedCache {
    pub base: u64, // mapped address of the first subcache header
    pub size: u64, // shared region size (end of the last mapping - base)
    pub uuid: [u8; 16],
    pub dyld_entry: u64, // dyldInCacheEntry
    pub dyld_mh: u64,    // dyldInCacheMH
    pub dev: u64,
    pub ino: u64,
    pub dynamic_offset: u64,
    pub dynamic_size: u64,
}

impl SharedCache {
    pub const fn new() -> Self {
        Self {
            base: 0,
            size: 0,
            uuid: [0; 16],
            dyld_entry: 0,
            dyld_mh: 0,
            dev: 0,
            ino: 0,
            dynamic_offset: 0,
            dynamic_size: 0,
        }
    }
}

pub static g_cache: Global<SharedCache> = Global::new(SharedCache::new());
/// LC_BUILD_VERSION platform: 1 macOS, 2 iOS (PLATFORM_IOS by default; updated from LC_BUILD_VERSION).
pub static g_platform: AtomicU32 = AtomicU32::new(2);

#[inline]
pub fn is_macos() -> bool {
    g_platform.load(Ordering::Relaxed) == 1
}

/// (device, inode) -> guest path for the files the kernel opened itself (fsgetpath).
pub fn register_file(dev: u64, ino: u64, guest_path: &CStr) {
    todo_port!("loader.cpp: register_file", dev, ino, guest_path)
}
/// Null when unknown.
pub fn known_path(dev: u64, ino: u64) -> Option<&'static CStr> {
    todo_port!("loader.cpp: known_path", dev, ino)
}

/// The guest directory of the firmware's shared cache (the OS cryptex's, or the System
/// volume's where the firmware has no cryptex).
pub fn shared_cache_dir() -> &'static CStr {
    todo_port!("loader.cpp: shared_cache_dir")
}
/// Maps every subcache found in the guest directory with the cache (resolved under the
/// root). Fatal on failure.
pub fn map_shared_cache(guest_dir: &CStr) {
    todo_port!("loader.cpp: map_shared_cache", guest_dir)
}
/// Resets guest VM and prepares the shared cache for a fresh exec: when this process
/// inherited pristine read-only/RX shared cache mappings, keeps them intact and only
/// remaps the writable subcache data segments; otherwise performs a full vm::reset +
/// map_shared_cache.
pub fn reset_and_map_shared_cache(guest_dir: &CStr) {
    todo_port!("loader.cpp: reset_and_map_shared_cache", guest_dir)
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Image {
    pub mh: u64,    // address of the image's mach_header_64
    pub entry: u64, // LC_UNIXTHREAD pc (dyld), slid
    pub dev: u64,
    pub ino: u64,
    pub platform: u32, // LC_BUILD_VERSION platform (default PLATFORM_IOS)
}

impl Default for Image {
    fn default() -> Self {
        Self { mh: 0, entry: 0, dev: 0, ino: 0, platform: 2 }
    }
}

/// Maps /usr/lib/dyld (MH_DYLINKER) at a slide. Returns 0 or a Darwin errno.
pub fn map_dylinker(guest_path: &CStr, out: &mut Image) -> c_int {
    todo_port!("loader.cpp: map_dylinker", guest_path, out)
}
/// Rewrites `mrs xN, tpidrro_el0` to `mov xN, x18` in a writable code range.
pub fn rewrite_tpidrro(addr: u64, len: u64) {
    todo_port!("loader.cpp: rewrite_tpidrro", addr, len)
}
/// Maps a thin or fat arm64/arm64e MH_EXECUTE. Returns 0 or a Darwin errno.
pub fn map_executable(guest_path: &CStr, out: &mut Image) -> c_int {
    todo_port!("loader.cpp: map_executable", guest_path, out)
}

/// Allocates the main thread's stack and writes KernelArgs:
///   [mh] [argc] argv... 0 envp... 0 apple... 0
/// Returns the initial sp. argv and envp are null-terminated arrays of C strings.
#[allow(clippy::too_many_arguments)]
pub fn build_stack(
    exe: &Image,
    guest_path: &CStr,
    argc: c_int,
    argv: *const *const c_char,
    envp: *const *const c_char,
    stack_lo: &mut u64,
    stack_hi: &mut u64,
    main_thread_port: u32,
) -> u64 {
    todo_port!("loader.cpp: build_stack", exe, guest_path, argc, argv, envp, stack_lo, stack_hi, main_thread_port)
}
