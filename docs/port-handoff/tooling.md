# iKernel build tooling

## Done

- Repaired the CLI module declarations, the build-all source check, and the build planner's result type.
- Defaulted `oneios-tool build ikernel` to the Rust pair (`rust` + `gpuhost` -> `bin/ikernel` and
  `bin/ikernel-gpuhost`; explicit `all` selects every target) and wired `--with-ikernel` / `WITH_IKERNEL=1` and
  `IKERNEL_DIR` reuse across `build runtime`, `build package` (including `LICENSE.ikernel`, `NOTICE`, executable
  validation, and archive/manifest layout tests), and `build all`.
- The CLI has target selection, pinned iDroid source extraction, shared build caches, and per-target build logs.
  GPU stack and guest-helper targets return explicit errors until their build steps are implemented.

## Next

- Build reims-vgpu, metal2vulkan, libadrenotools and Mesa from iDroid's `gpu/sources.lock` with the corresponding
  patches under `gpu/patches`. Build and sign the iOS-side guest helpers with the OneiOS iOS toolchain.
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

Formatting (`rustfmt --edition 2021` on owned files), `cargo check`, `cargo clippy`, and 40 unit tests in
`oneios-tool` passed (including `build_package::tests::ikernel_package_layout_passes_manifest_and_archive` and
`build_all::tests::ikernel_runs_once_only_when_requested`). Workspace-wide checks hit concurrent in-progress edits
in `oneios-fwprep`.
