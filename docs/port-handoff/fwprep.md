# Firmware preparation port

## A. AEA and small modules

The library declares the modules for the parallel port.
The macOS watermark uses the image crate with JPEG support.
Done: `flags.rs`, `plistx.rs`, `util.rs`, `readat.rs` (`ReadAt`, `Section`, `ReadAtStream`), `localfd.rs` (`receive_firmware_fd` with SCM_RIGHTS round-trip and bad-marker tests), and `localipsw.rs` (`open_local_ipsw`, `parse_local_ipsw`, `IpswMember`, `LocalIpsw::section`, `LocalIpsw::tree`, ZIP64 and CRC tests).
Next: wire and complete `aea/` (`decrypt.rs`, `reader.rs`, tests), port `identity.rs`, and wire `main.go` dispatch in `lib.rs`.
Workspace offline check reaches `oneios-fwprep` and is currently blocked only by concurrent WIP errors in sibling B/C/D modules (`data.rs`, `launchd.rs`, `macos.rs`); slice A unit tests pass cleanly in the `out/agents/fwprep-a/files/check/` snapshot (7/7 passed).

## B. Cache and registry

The ordered OSSerializeBinary values, DeviceTree and registry node types, and shared service helpers are available to the macOS port. The remaining registry, migration, and cache logic is in progress. The workspace check reached fwprep but was blocked by unfinished data, launchd, and macOS modules.

## C. macOS

## D. Launchd, image, install, data, and camera
