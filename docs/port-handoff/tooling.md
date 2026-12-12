# iKernel build tooling

## Done

- Repaired the CLI module declarations, the build-all source check, and the build planner's result type.
- The CLI has target selection, pinned iDroid source extraction, shared build caches, and per-target build logs.
  GPU stack and guest-helper targets return explicit errors until their build steps are implemented.

## Next

- Cross-build the two Rust executables and stage them with the Android runtime and its package.
- Build reims-vgpu, metal2vulkan, libadrenotools and Mesa from iDroid's `gpu/sources.lock` with the corresponding
  patches under `gpu/patches`. Build and sign the iOS-side guest helpers with the OneiOS iOS toolchain.
- Verify the pinned C++ reference build with `oneios-tool build ikernel ref` for `phone ikernel diff`.
- Verify `oneios-tool build ikernel fwprep` for the host and Android. It builds the pinned Go reference while
  the Rust port in [fwprep.md](fwprep.md) is in progress.

## Host checks

From `tools/oneios-tool`:

```sh
cargo fmt --all --check
cargo check --workspace
cargo test --workspace
cargo clippy --workspace
```

No phone boot was run.

Format, check and Clippy passed. The workspace tests need loopback permission and the XnuPrelink fixtures.
With both present, the rerun found concurrent build errors in the in-progress `oneios-fwprep` workspace member.
