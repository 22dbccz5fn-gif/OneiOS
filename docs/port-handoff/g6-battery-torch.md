# G6 battery and torch

## Battery

Ported iDroid's shared battery reading, two-second first-report wait, full-charge estimate, IOKit interest message, notifier lifetime, and fork cleanup. The report is 36 bytes and the packed interest body is 84 bytes. Both sizes are checked at compile time.

The IOKit property names and registry mapping belong to `iokit.rs`. Startup, hostlink, process lifecycle, and IPC notifier integration remain with their respective owners. The battery module uses the existing shared arena, thread, and IPC interfaces.

## Torch

Pending.

## Validation

From `runtime/ikernel`, run `cargo fmt --all`, `cargo fmt --all --check`, and `cargo check --target aarch64-linux-android`. The battery check was run in a temporary crate snapshot so formatting would not rewrite other agents' files. The check reached Rust compilation and reported unrelated errors in `shm.rs`, `threads.rs`, and `trap.rs`. There were no battery errors. No phone boot was performed.
