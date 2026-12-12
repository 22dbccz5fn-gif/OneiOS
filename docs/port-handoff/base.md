# Base part: shared contract of runtime/ikernel

Owner: the base agent. Paths: `runtime/ikernel/{Cargo.toml,build.rs,gen.rs,gen/,src/main.rs,src/entry.S,src/global.rs,
src/sys.rs,src/lock.rs,src/log.rs,src/path.rs,src/macho.rs}`, `runtime/ikernel/PORTING.md`, this note.
`commpage.rs`, `identity.rs` and `isa_compat.rs` moved to two Codex agents (2026-12-13); the base only declares them.
Base drafts of the three (full ports, not committed; identity.rs has one line mangled by a bad edit at
`let text = ...` in `get()`) are archived in `out/session-logs/base-drafts-20261213/` for those agents.

## Done

- `cargo check --target aarch64-linux-android` passes on the committed tree (build.rs `Vec<String>`; `sys.rs`
  mcontext_t padding so `__reserved` sits at 288 like the C header's 16-byte alignment; raw-pointer autoref in path.rs).
- `sys.rs` has what the libc crate does not export on Android: `dup3`, `FUTEX_WAIT_PRIVATE`, `FUTEX_WAKE_PRIVATE`,
  `FUTEX_WAITERS`, `FUTEX_TID_MASK`, `SCHED_OTHER`. Groups: use `crate::sys::X` instead of `libc::X` for these.
- Every module of kernel/ is declared in `main.rs`; empty files (GPL header only) for iokit, iosurface, gpu, battery,
  torch (G6) and commpage, identity, isa_compat.
- `entry.S` is kernel/entry.S verbatim (with `#define` offsets), assembled by build.rs with the NDK's
  `aarch64-linux-android30-clang -c` and linked as `libidroid_entry.a` (whole-archive), aarch64-android only; the NDK
  is found as runtime/ndk-cc finds it.
- `main.rs`: main.cpp ported in full (`mod main_cpp`), built with `--features main`. Without the feature, main is
  todo! so the crate compiles while modules are missing. `g_exe_path` is `crate::g_exe_path`.

## The names main.rs calls that are not there yet (the contract for their owners)

- G6 iokit: `g_panel_width`, `g_panel_height`, `g_panel_ppi: AtomicU32`; `g_touch_rotate: AtomicI32`;
  `init_panel_power()`, `init()`, `init_input()`.
- G6 gpu: `keep_from(&CStr)`, `use_host(&CStr) -> bool`, `use_record(&CStr) -> bool`.
- G6 battery: `init()`, `wait_for_report() -> bool`. torch: `init()`. iosurface: `init()`.
- identity: `configure_display(&CStr) -> bool`, `get() -> &'static Identity` (fields `panel_width`, `panel_height`,
  `panel_ppi: u32`), `mac() -> bool`. commpage: `absolute_time()` (trap.rs calls it).

- `cargo build --release --target aarch64-linux-android` of the committed tree links a static aarch64 ELF (Android 30,
  NDK r28c). entry.S's symbols are dropped by --gc-sections while main is todo! (nothing calls them yet).
  signals.rs no longer `global_asm!`s entry.S (it has `#define`s now and would define the symbols twice).
- `g_exe_path` lives in main.rs (`crate::g_exe_path`); G6: drop gpu.rs's copy (its TODO(base)).

## Next

1. Shared types from kernel/*.h that more than one group needs: none requested yet (no `TODO(base)` notes in the
   tree as of 2026-12-13); check `grep -rn "TODO(base)" runtime/ikernel/src`.
2. Reviewed against the C++ (2026-12-13): lock.rs, log.rs, macho.rs match. path.rs matched except publish_blob and
   unlink_file, which wrote `links` directly while a raw pointer to it was still used for the xattr calls (undefined
   behaviour; rustc warned the increment was never read): each call now reborrows `&raw mut links`.
3. Integration: turn `main` on by default, `cargo build --release --target aarch64-linux-android` for the static
   binary, fix cross-module compile errors.

## Test

```sh
cd runtime/ikernel && cargo fmt --all --check && cargo check --target aarch64-linux-android && cargo test
cargo check --target aarch64-linux-android --features main   # lists what main still misses
```

The shared worktree has other groups' uncommitted edits; to check only committed files plus yours, `git archive HEAD
runtime/ndk-cc runtime/ikernel | tar -x -C DIR`, copy your files over, and build there with its own CARGO_TARGET_DIR.
