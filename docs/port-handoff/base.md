# Base part: shared contract of runtime/ikernel

Owner: the base agent. Paths: `runtime/ikernel/{Cargo.toml,build.rs,gen.rs,gen/,src/main.rs,src/entry.S,src/global.rs,
src/sys.rs,src/lock.rs,src/log.rs,src/path.rs,src/macho.rs,src/commpage.rs,src/identity.rs,src/isa_compat.rs}`,
`runtime/ikernel/PORTING.md`, this note.

## Done

- `cargo check --target aarch64-linux-android` passes (build.rs `Vec<String>`; `sys.rs` mcontext_t padding so
  `__reserved` sits at 288 like the C header's 16-byte alignment; `sys::dup3`, `sys::FUTEX_{WAIT,WAKE}_PRIVATE`
  because the libc crate does not export them on Android; raw-pointer autoref in path.rs).
- Every module of kernel/ is declared in `main.rs`; empty files (GPL header only) for iokit, iosurface, gpu, battery,
  torch (G6) and commpage, identity, isa_compat (base).

## In progress / next

1. Shared types from kernel/*.h needed by more than one group (TODO(base) notes in groups' files).
2. Port main.cpp, entry.S (assembled by build.rs with the NDK clang), commpage, identity, isa_compat; review lock,
   log, path, macho against the C++.
3. `cargo build --release --target aarch64-linux-android`: static binary.

## Test

```sh
cd runtime/ikernel && cargo fmt --all --check && cargo check --target aarch64-linux-android
```
