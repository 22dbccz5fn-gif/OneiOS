# Small ikernel ports

## isa_compat

- Ported iDroid `kernel/isa_compat.cpp` and `kernel/isa_compat.h` at `2340844`. The Rust module handles FJCVTZS,
  PACGA, address PAuth, LDAPR, and guest timer reads. It uses the existing signal-context types in `sys.rs`.
- All three ISA unit tests and the AArch64 Android check passed in an isolated crate using the port, the shared
  `global`, `log` and `sys` modules, and the guest-range check from `vm.rs`. Commands were
  `cargo fmt --all`, `cargo fmt --all --check`, `cargo test --offline isa_compat::tests`, and
  `cargo check --offline --target aarch64-linux-android`.
- In `runtime/ikernel`, `cargo check --target aarch64-linux-android` reached Rust compilation and reported
  errors in the concurrent GPU, shared-memory, and thread ports. The shared crate's `cargo fmt --all --check`
  reported formatting in `gpu.rs`. `rustfmt --edition 2021 --check src/isa_compat.rs` passed.
- Remaining integration: call `init` at startup and `emulate` from guest SIGILL dispatch. Phone boot pending.
