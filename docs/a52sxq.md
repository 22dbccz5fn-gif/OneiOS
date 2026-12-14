# Galaxy A52s 5G (`a52sxq`)

Status: experimental hosted profile; no iOS guest boot has been attempted.

The host row is `galaxy-a52s` in `runtime/bridges/hw/host_device.rs`, mirrored by `tools/oneios-tool/crates/oneios-phone/src/host.rs`. It is limited to SM-A528B / `a52sxq` / SM7325 and keeps Android takeover disabled. Its initial defaults request a 2D guest frame at 720x1600, 60 Hz on the measured 1080x2400@60 panel mode. No GPU backend or memory tuning beyond the conservative runtime defaults is enabled.

## Live host facts

Read-only ADB snapshot, 2026-12-14, on the owner's rooted Samsung SM-A528B:

| Area | Observation |
|---|---|
| Android | Android 17 / API 37; One UI property 90000 (9.0); build ID `CP2A.260605.016`; Linux `5.4.302-bone-machine-qgki`; KernelSU root |
| Chip | Qualcomm SM7325 / Snapdragon 778G; platform `lahaina`; device tree identifies `qcom,yupik` |
| CPU | CPUs 0-3 Cortex-A55 (`MIDR 0x412fd050`); CPUs 4-7 Cortex-A78 (`MIDR 0x411fd411`); ARMv8.2 feature string has LSE, RCpc and FP16, but no PAC flags |
| RAM | Latest `MemTotal` 5,403,860 kB; `SwapTotal` 8,388,604 kB; `MemAvailable` 2,117,692 kB; CMA total 292 MiB |
| Display | `card0-DSI-1` connected, 1080x2400@120 and @60 `cmdHS`; backlight max 486 |
| Touch and keys | Linux input name `sec_touchscreen`, 0-4095 X/Y, 10 multitouch slots; sanitized live DT identifies `stm,stm_ts` at I²C `0x49` (FTS5CU56A family); `qpnp_pon` power/volume-down and `gpio-keys` volume-up |
| GPU | `Adreno642Lv1`, `/dev/kgsl-3d0`; `/dev/dri/renderD128` and `/dev/dri/card0` are present. No `/dev/udmabuf` was reported. 3D remains unverified. |
| Storage | `/data` reports about 96 GiB free after the owner's storage change. No Windows or ESP partition contents were read. |

The raw `oneios-tool phone hw` files stay in ignored `out/port-baseline/`; they include a binary DTB and device properties and are not for commit. The A52s is unknown to the upstream host matcher before this fork's row; the OneOS app is not installed and `phone status` reported no active session.

## Latest read-only phone check

On 2026-12-14, ADB first reconnected to a rooted custom recovery environment. The owner later returned the phone to normal Android 17; ADB now reports `SM-A528B` / `a52sxq`, build `CP2A.260605.016`, with root available through `su`. The latest sample has `MemAvailable` 2,117,692 kB and `SwapTotal` 8,388,604 kB; `/data` has about 96 GiB free. No phone files or partitions were written, and no Windows or ESP contents were read. The hosted path does not enter UEFI.

## Hosted runtime build

On 2026-12-14, the 2D-only runtime package built with the pinned Android NDK r28c and Rust 1.100.1 targets. The private Bionic target-SDK setter is now an optional `dlsym` lookup: if it is unavailable, the existing PAC fork/thread probes decide whether to use native PAC or the configured software path. The build checked all 18 dynamic ELF files against API 30 stubs and produced a roughly 12 MiB runtime package. The optional Virgl renderer is absent, so this is a 2D build; it has not been staged or booted on the phone.

## First hosted attempt requirements

- Build the matching OneiOS kernel/runtime and image profile. Upstream OneiOS currently exposes iOS 27.2.1 (`24B156`) and 27.0.1 (`24A446`) build profiles; the locally prepared HackiOS image is 27.2 (`24B119`) and is not assumed interchangeable.
- Let the runtime's `ram=auto` fit calculation use live `MemAvailable` after Android's hosted-start preparation. The 2.42 GiB APFS system volume is storage size, not a RAM requirement; the current 2.02 GiB `MemAvailable` sample still makes guest RAM fit uncertain. Android swap is not a substitute for the guest's locked RAM.
- Keep `gpu=2d`, `session-mode=hosted`, and `takeover=false` for the first run. Verify a clean return to Android before attempting display takeover or GPU acceleration.
- Never enter UEFI for this hosted route. The owner changed the phone's storage layout; do not assume old Windows boot entries or partition labels remain, and do not inspect or use them.

The row proves only selection/defaults after the OneiOS code builds. It does not claim that XNU boots, the display presents, touch is forwarded, memory fits, or any device bridge works.
