# iKernel build tooling

## Done

- Repaired the CLI module declarations, the build-all source check, and the build planner's result type.
- Defaulted `oneios-tool build ikernel` to the Rust pair (`rust` + `gpuhost` -> `bin/ikernel` and
  `bin/ikernel-gpuhost`; explicit `all` selects every target) and wired `--with-ikernel` / `WITH_IKERNEL=1` and
  `IKERNEL_DIR` reuse across `build runtime`, `build package` (including `LICENSE.ikernel`, `NOTICE`, executable
  validation, and archive/manifest layout tests), and `build all`.
- Implemented `oneios-tool build ikernel gpu` (`build_ikernel_gpu.rs`) from iDroid's `gpu/sources.lock` and
  `gpu/patches`: clones/fetches `reims-vgpu`, `metal2vulkan`, `libadrenotools`, and `mesa` into
  `out/ikernel-cache/gpu/src` (override `IDROID_GPU_SRC`), runs the mechanical Linux->Android rewrite and Turnip
  notice collection in pure Rust (no Python glue), applies each patch series, and builds `libreims_vgpu.so`,
  `reims-vgpu-compile`, `gpu-host`, `record-device`, `libadrenotools` + `libidroid_vulkan.so` + Mesa Turnip (or
  prebuilt `TURNIP`/`TURNIP_NOTICES`), and `reims-graphics.bundle` (with `--gpu-parts` for targeted sub-steps).
- The CLI has target selection, pinned iDroid source extraction, shared build caches, and per-target build logs.
  Guest-helper target returns an explicit error until its build step is implemented.

## Next

- Build and sign the iOS-side guest helpers (`build_ikernel_guest.rs`) with the OneiOS iOS toolchain.
- Wire `oneios-tool phone ikernel diff` (and `build ikernel ref`) cleanly and support Rust `oneios-fwprep` alongside
  the pinned Go reference.
- Update `docs/building.md`, `docs/references.md`, and final host checks.

## Host checks

From `tools/oneios-tool`:

```sh
cargo check -p oneios-tool --offline
cargo clippy -p oneios-tool --offline
cargo test -p oneios-tool --bin oneios-tool --offline
```

No phone boot was run.

Formatting (`rustfmt --edition 2021` on owned files), `cargo check`, `cargo clippy` (0 warnings in touched files),
and 46 unit tests in `oneios-tool` passed (including `build_ikernel_gpu` source lock, Linux->Android rewrite,
Meson cross-file, Turnip notice scanner, bundle plist/wire-version, and sub-step planner tests). Workspace-wide
checks hit concurrent in-progress edits in `oneios-fwprep`.
