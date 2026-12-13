# Handoff: GPU host port (`runtime/ikernel-gpuhost/`)

One-to-one Rust port of iDroid's `gpu/host` (tiann/iDroid `2340844`: `gpu-host.cpp`, `display_out.hpp`,
`frame_hint.hpp`, `vulkan_shim.c`), plus the scanout backend that hands each presented frame to xnuhost as a dma-buf
with no copy (`runtime/ikernel-gpuhost/PROTOCOL.md`).

## Done

- `PROTOCOL.md`: the scanout link (GPU host -> xnuhost: HELLO, BUFFER with dma-buf, FRAME with acquire fence,
  FORGET; xnuhost -> GPU host: READY, RELEASED with release fence). The xnuhost side is implemented from it.
- The crate builds (`cargo check`, tests, clippy, `--target aarch64-linux-android` for `-p ikernel-gpuhost`); `wire.rs`, `gpulink.rs`, `display_link.rs` (the kernel headers' wire), `vulkan-shim/` (`vulkan_shim.c`, Rust cdylib; its Android link needs `ADRENOTOOLS_DIR`).
- `src/frame_hint.rs`: `frame_hint.hpp` in full (APerformanceHint session over this process's threads, the halving fallback, the once-a-second line), with tests of the target, the idle pad and the fallback.
- `src/scanout.rs`: the PROTOCOL.md sender: `fd:N`, `@name` or path addresses; HELLO at connect; per presented image a BUFFER (dma-buf as SCM_RIGHTS, once per connection) and a FRAME (acquire fence as SCM_RIGHTS); READY and RELEASED on the link's own thread; at most `--scanout-images` frames held (a condition wait, not a poll); reconnect at a frame at most once every 500 ms (never for `fd:N`); every held frame handed back at the link's end; the once-a-second `the scanout:` line. Images are a trait (`Image::release(fence)`), so display_out.rs plugs in its AImage. Tested over a socketpair standing in for xnuhost (buffer once, fences both ways, the ring's wait, a protocol error ending the link).
- `src/rgfx.rs`: one-to-one port of the reims-vgpu `guest/kext/src` headers (`RgfxContextSlots.hpp`, `RgfxIdChunks.hpp`, `RgfxRegionSpans.hpp`, `RgfxSubmitGate.hpp`, `RgfxQueuePublish.hpp`, `RgfxSharedEventPorts.hpp`, `RgfxFeatures.hpp`) plus wire byte field helpers, with unit tests.
- `src/rvg.rs`, `src/ndk.rs`: lazy `dlopen` function tables and `#[repr(C)]` ABI mirrors for `libreims_vgpu.so` (verified against `wire.rs` offsets/sizes), `libmediandk.so`, and `libnativewindow.so` (including `AHardwareBuffer_getNativeHandle` and `native_handle_dmabuf`).
- `src/display_out.rs`: port of `display_out.hpp` supporting both `--scanout` (zero-copy `AImage` -> `AHardwareBuffer_getNativeHandle` dma-buf -> `scanout::Scanout` via `scanout::Image`, with `AImage_deleteAsync` release fence handoff and no CPU pixel copies) and `--display RELAY` (iDroid app relay via `display_link.rs`, `replace_reader`, and `AHardwareBuffer_sendHandleToUnixSocket`).

## In progress

- `src/host.rs`, `src/main.rs`.

## Next step

- Port `gpu-host.cpp` -> `host.rs` and `main.rs` (zero `todo!()`).

## Test commands

```sh
cd runtime/ikernel-gpuhost
cargo fmt --all --check
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release --target aarch64-linux-android
```
