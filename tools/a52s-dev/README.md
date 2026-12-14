# a52s-dev

One entry point for port development logs. This binary is thin glue: it invokes `op10tool`, `oneios-tool`, the existing iOSPlus10 USB logger, or `adb`/`tail`; it does not reimplement their parsing or protocols.

```sh
cargo install --git https://github.com/akshaynexus/iOSPlus10 op10tool
cargo install --git https://github.com/akshaynexus/OneiOS oneios-tool
cargo install --path tools/a52s-dev
```

Examples:

```sh
a52s-dev --transport native-usb boot-log
a52s-dev --transport native-usb ctl ping
IOSPLUS10_ROOT=../iOSPlus10 a52s-dev --transport native-usb log --follow
a52s-dev --transport hosted-adb boot-log
a52s-dev --transport hosted-adb log --follow
a52s-dev --transport hosted-adb phone stage --help
a52s-dev --transport hosted-adb panic --log session.log
```

`--transport` is mandatory so commands cannot silently use a different boot path. Native persistent log/ctl require the corresponding XNU implementation; the iOSPlus10 0367/0360 patches are Negroni-specific and are not installed on A52s. Native `log --follow` delegates to iOSPlus10's `scripts/debug/usblog.sh`, which requires that reference checkout and a working USB Ethernet path. Hosted `log --follow` follows the selected OneiOS log through adb. The A52s UEFI port currently reports USB device mode unavailable, so neither the native USB stream nor persistent native log is considered proven for this device.

Rust/Cargo 1.85+ is needed for this wrapper's Rust 2024 edition and `clap`. `oneios-tool` itself requires Rust 1.95+ when built from source.
