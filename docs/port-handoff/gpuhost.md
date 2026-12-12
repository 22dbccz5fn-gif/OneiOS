# Handoff: GPU host port (`runtime/ikernel-gpuhost/`)

One-to-one Rust port of iDroid's `gpu/host` (tiann/iDroid `2340844`: `gpu-host.cpp`, `display_out.hpp`,
`frame_hint.hpp`, `vulkan_shim.c`), plus the scanout backend that hands each presented frame to xnuhost as a dma-buf
with no copy (`runtime/ikernel-gpuhost/PROTOCOL.md`).

## Done

- `PROTOCOL.md`: the scanout link (GPU host -> xnuhost: HELLO, BUFFER with dma-buf, FRAME with acquire fence,
  FORGET; xnuhost -> GPU host: READY, RELEASED with release fence). The xnuhost side is implemented from it.
- The crate builds (`cargo check`, tests, clippy, `--target aarch64-linux-android` for `-p ikernel-gpuhost`); `wire.rs`, `gpulink.rs`, `display_link.rs` (the kernel headers' wire), `vulkan-shim/` (`vulkan_shim.c`, Rust cdylib; its Android link needs `ADRENOTOOLS_DIR`).
- `src/frame_hint.rs`: `frame_hint.hpp` in full (APerformanceHint session over this process's threads, the halving fallback, the once-a-second line), with tests of the target, the idle pad and the fallback.

## In progress

- The crate and the module port (see `runtime/ikernel-gpuhost/PORTING.md` once committed).

## Next step

- Port `gpu-host.cpp`, `display_out.hpp`, `frame_hint.hpp`, add `scanout.rs` (the PROTOCOL.md sender).

## Test commands

```sh
cd runtime/ikernel-gpuhost
cargo fmt --all --check
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release --target aarch64-linux-android
```
