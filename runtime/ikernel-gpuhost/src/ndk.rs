// SPDX-License-Identifier: GPL-3.0-or-later

//! Dynamic loader (`dlopen`) for Android's `libmediandk.so` (`AImageReader`, `AImage`) and `libnativewindow.so`
//! (`AHardwareBuffer`, `AHardwareBuffer_getNativeHandle`).

use std::ffi::{c_char, c_int, c_void, CStr};
use std::os::fd::RawFd;
use std::sync::OnceLock;

pub type MediaStatus = i32;

pub const AMEDIA_OK: MediaStatus = 0;
pub const AIMAGE_FORMAT_RGBA_8888: i32 = 0x1;

pub const AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE: u64 = 1 << 8;
pub const AHARDWAREBUFFER_USAGE_COMPOSER_OVERLAY: u64 = 1 << 11;

/// Opaque Android `AImageReader`.
#[repr(C)]
pub struct AImageReader {
    _private: [u8; 0],
}

/// Opaque Android `AImage`.
#[repr(C)]
pub struct AImage {
    _private: [u8; 0],
}

/// Opaque Android `ANativeWindow`.
#[repr(C)]
pub struct ANativeWindow {
    _private: [u8; 0],
}

/// Opaque Android `AHardwareBuffer`.
#[repr(C)]
pub struct AHardwareBuffer {
    _private: [u8; 0],
}

/// `AHardwareBuffer_Desc` from `<android/hardware_buffer.h>`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AHardwareBufferDesc {
    pub width: u32,
    pub height: u32,
    pub layers: u32,
    pub format: u32,
    pub usage: u64,
    pub stride: u32,
    pub rfu0: u32,
    pub rfu1: u64,
}

/// `native_handle_t` from `<cutils/native_handle.h>`: `num_fds` file descriptors at `data[0..num_fds]`, then
/// `num_ints` ints.
#[repr(C)]
pub struct NativeHandle {
    pub version: c_int,
    pub num_fds: c_int,
    pub num_ints: c_int,
    pub data: [c_int; 0],
}

pub type AImageReaderImageCallback = unsafe extern "C" fn(context: *mut c_void, reader: *mut AImageReader);

/// `AImageReader_ImageListener` from `<media/NdkImageReader.h>`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AImageReaderImageListener {
    pub context: *mut c_void,
    pub on_image_available: Option<AImageReaderImageCallback>,
}

pub type NewWithUsageFn = unsafe extern "C" fn(
    width: i32,
    height: i32,
    format: i32,
    usage: u64,
    max_images: i32,
    reader: *mut *mut AImageReader,
) -> MediaStatus;
pub type ReaderDeleteFn = unsafe extern "C" fn(reader: *mut AImageReader);
pub type ReaderGetWindowFn =
    unsafe extern "C" fn(reader: *mut AImageReader, window: *mut *mut ANativeWindow) -> MediaStatus;
pub type ReaderSetImageListenerFn =
    unsafe extern "C" fn(reader: *mut AImageReader, listener: *mut AImageReaderImageListener) -> MediaStatus;
pub type ReaderAcquireNextImageAsyncFn = unsafe extern "C" fn(
    reader: *mut AImageReader,
    image: *mut *mut AImage,
    acquire_fence_fd: *mut c_int,
) -> MediaStatus;
pub type ImageDeleteAsyncFn = unsafe extern "C" fn(image: *mut AImage, release_fence_fd: c_int);
pub type ImageGetHardwareBufferFn =
    unsafe extern "C" fn(image: *const AImage, buffer: *mut *mut AHardwareBuffer) -> MediaStatus;

pub type AhbDescribeFn = unsafe extern "C" fn(buffer: *const AHardwareBuffer, out_desc: *mut AHardwareBufferDesc);
pub type AhbGetIdFn = unsafe extern "C" fn(buffer: *const AHardwareBuffer, out_id: *mut u64) -> c_int;
pub type AhbSendHandleFn = unsafe extern "C" fn(buffer: *const AHardwareBuffer, socket_fd: c_int) -> c_int;
pub type AhbGetNativeHandleFn = unsafe extern "C" fn(buffer: *const AHardwareBuffer) -> *const NativeHandle;

/// Resolved NDK display/buffer symbols from `libmediandk.so` and `libnativewindow.so`.
pub struct Ndk {
    pub image_reader_new_with_usage: NewWithUsageFn,
    pub image_reader_delete: ReaderDeleteFn,
    pub image_reader_get_window: ReaderGetWindowFn,
    pub image_reader_set_image_listener: ReaderSetImageListenerFn,
    pub image_reader_acquire_next_image_async: ReaderAcquireNextImageAsyncFn,
    pub image_delete_async: ImageDeleteAsyncFn,
    pub image_get_hardware_buffer: ImageGetHardwareBufferFn,
    pub ahb_describe: AhbDescribeFn,
    pub ahb_get_id: AhbGetIdFn,
    pub ahb_send_handle_to_unix_socket: AhbSendHandleFn,
    /// Platform/VNDK symbol in `libnativewindow.so`, used by `--scanout` to extract the buffer's dma-buf fd.
    pub ahb_get_native_handle: Option<AhbGetNativeHandleFn>,
}

static NDK: OnceLock<Result<Ndk, String>> = OnceLock::new();

fn dlerror_string() -> String {
    unsafe {
        let p = libc::dlerror();
        if p.is_null() {
            "unknown dlerror".to_string()
        } else {
            CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    }
}

unsafe fn dlsym_any(libs: &[*mut c_void], name: &CStr) -> *mut c_void {
    for &lib in libs {
        if lib.is_null() {
            continue;
        }
        let p = libc::dlsym(lib, name.as_ptr() as *const c_char);
        if !p.is_null() {
            return p;
        }
    }
    std::ptr::null_mut()
}

fn load_table() -> Result<Ndk, String> {
    unsafe {
        let media = libc::dlopen(c"libmediandk.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if media.is_null() {
            return Err(format!("cannot open libmediandk.so: {}", dlerror_string()));
        }
        let nativewindow = libc::dlopen(c"libnativewindow.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        let android = libc::dlopen(c"libandroid.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if nativewindow.is_null() && android.is_null() {
            return Err(format!("cannot open libnativewindow.so or libandroid.so: {}", dlerror_string()));
        }
        let ahb_libs = [nativewindow, android];

        macro_rules! req {
            ($libs:expr, $name:expr, $t:ty) => {{
                let p = dlsym_any($libs, $name);
                if p.is_null() {
                    return Err(format!("missing NDK symbol {}", $name.to_string_lossy()));
                }
                std::mem::transmute::<*mut c_void, $t>(p)
            }};
        }
        macro_rules! opt {
            ($libs:expr, $name:expr, $t:ty) => {{
                let p = dlsym_any($libs, $name);
                if p.is_null() {
                    None
                } else {
                    Some(std::mem::transmute::<*mut c_void, $t>(p))
                }
            }};
        }

        Ok(Ndk {
            image_reader_new_with_usage: req!(&[media], c"AImageReader_newWithUsage", NewWithUsageFn),
            image_reader_delete: req!(&[media], c"AImageReader_delete", ReaderDeleteFn),
            image_reader_get_window: req!(&[media], c"AImageReader_getWindow", ReaderGetWindowFn),
            image_reader_set_image_listener: req!(&[media], c"AImageReader_setImageListener", ReaderSetImageListenerFn),
            image_reader_acquire_next_image_async: req!(
                &[media],
                c"AImageReader_acquireNextImageAsync",
                ReaderAcquireNextImageAsyncFn
            ),
            image_delete_async: req!(&[media], c"AImage_deleteAsync", ImageDeleteAsyncFn),
            image_get_hardware_buffer: req!(&[media], c"AImage_getHardwareBuffer", ImageGetHardwareBufferFn),
            ahb_describe: req!(&ahb_libs, c"AHardwareBuffer_describe", AhbDescribeFn),
            ahb_get_id: req!(&ahb_libs, c"AHardwareBuffer_getId", AhbGetIdFn),
            ahb_send_handle_to_unix_socket: req!(&ahb_libs, c"AHardwareBuffer_sendHandleToUnixSocket", AhbSendHandleFn),
            ahb_get_native_handle: opt!(&ahb_libs, c"AHardwareBuffer_getNativeHandle", AhbGetNativeHandleFn),
        })
    }
}

/// Loads `libmediandk.so` and `libnativewindow.so` once and returns their resolved symbols.
pub fn get() -> Result<&'static Ndk, &'static str> {
    NDK.get_or_init(load_table).as_ref().map_err(|s| s.as_str())
}

/// Extracts the buffer's first file descriptor (the gralloc dma-buf) from a `native_handle_t`.
///
/// # Safety
/// `handle` must be null or point to a valid `native_handle_t` with at least `num_fds` ints in `data`.
pub unsafe fn native_handle_dmabuf(handle: *const NativeHandle) -> Option<RawFd> {
    if handle.is_null() {
        return None;
    }
    if (*handle).num_fds < 1 {
        return None;
    }
    let fd = (*handle).data.as_ptr().read();
    (fd >= 0).then_some(fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn ahb_desc_layout() {
        assert_eq!(size_of::<AHardwareBufferDesc>(), 40);
        assert_eq!(offset_of!(AHardwareBufferDesc, width), 0);
        assert_eq!(offset_of!(AHardwareBufferDesc, height), 4);
        assert_eq!(offset_of!(AHardwareBufferDesc, layers), 8);
        assert_eq!(offset_of!(AHardwareBufferDesc, format), 12);
        assert_eq!(offset_of!(AHardwareBufferDesc, usage), 16);
        assert_eq!(offset_of!(AHardwareBufferDesc, stride), 24);
        assert_eq!(offset_of!(AHardwareBufferDesc, rfu0), 28);
        assert_eq!(offset_of!(AHardwareBufferDesc, rfu1), 32);
    }

    #[test]
    fn native_handle_extracts_first_fd() {
        #[repr(C)]
        struct FakeHandle {
            hdr: NativeHandle,
            fds: [c_int; 2],
        }
        let h = FakeHandle { hdr: NativeHandle { version: 12, num_fds: 2, num_ints: 0, data: [] }, fds: [17, 19] };
        let empty = FakeHandle { hdr: NativeHandle { version: 12, num_fds: 0, num_ints: 0, data: [] }, fds: [17, 19] };
        let bad = FakeHandle { hdr: NativeHandle { version: 12, num_fds: 1, num_ints: 0, data: [] }, fds: [-1, 19] };
        unsafe {
            assert_eq!(native_handle_dmabuf(std::ptr::null()), None);
            assert_eq!(native_handle_dmabuf(&h.hdr), Some(17));
            assert_eq!(native_handle_dmabuf(&empty.hdr), None);
            assert_eq!(native_handle_dmabuf(&bad.hdr), None);
        }
    }
}
