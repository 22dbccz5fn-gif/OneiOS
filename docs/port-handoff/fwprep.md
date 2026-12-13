# Firmware preparation port

## A. AEA and small modules

The library declares the modules for the parallel port.
The macOS watermark uses the image crate with JPEG support.
Done: `flags.rs`, `plistx.rs`, `util.rs`, `readat.rs` (`ReadAt`, `Section`, `ReadAtStream`), `localfd.rs` (`receive_firmware_fd` with SCM_RIGHTS round-trip and bad-marker tests), `localipsw.rs` (`open_local_ipsw`, `parse_local_ipsw`, `IpswMember`, `LocalIpsw::section`, `LocalIpsw::tree`, ZIP64 and CRC tests), `aea/` (`Metadata`, `read_metadata`, `info`, `fetch_fcs_key`, `decrypt`/`decrypt_file`, `Reader`, `Compression`; LZFSE/LZVN/LZBITMAP/LZMA/ZLIB codecs, SHA-256/Murmur64 checksums, multi-threaded cluster decrypt + padding verification, concurrent LRU single-flight `Reader`), and `identity.rs` (`IDENTITY_FILE`, `PHONE_MODEL`, `panel_for_model`, `write_identity`).
Next: wire `main.go` CLI/library dispatch in `lib.rs`.
Full workspace `cargo test -p oneios-fwprep --offline` passes (57/57 tests).

## B. Cache and registry

The ordered OSSerializeBinary values, DeviceTree and registry node types, and shared service helpers are available to the macOS port. The remaining registry, migration, and cache logic is in progress. The workspace check reached fwprep but was blocked by unfinished data, launchd, and macOS modules.

## C. macOS

## D. Launchd, image, install, data, and camera
