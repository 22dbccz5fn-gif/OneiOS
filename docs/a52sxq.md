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
| RAM | `MemTotal` 5,490,628 kB; `SwapTotal` 8,388,604 kB on Android; idle `MemAvailable` samples 2.64-2.73 GiB; CMA total 292 MiB |
| Display | `card0-DSI-1` connected, 1080x2400@120 and @60 `cmdHS`; backlight max 486 |
| Touch and keys | Linux input name `sec_touchscreen`, 0-4095 X/Y, 10 multitouch slots; sanitized live DT identifies `stm,stm_ts` at I²C `0x49` (FTS5CU56A family); `qpnp_pon` power/volume-down and `gpio-keys` volume-up |
| GPU | `Adreno642Lv1`, `/dev/kgsl-3d0`; `/dev/dri/renderD128` and `/dev/dri/card0` are present. No `/dev/udmabuf` was reported. 3D remains unverified. |
| Storage | `/data` had about 29.9 GiB free when checked. No Windows or ESP partition contents were read. |

The raw `oneios-tool phone hw` files stay in ignored `out/port-baseline/`; they include a binary DTB and device properties and are not for commit. The A52s is unknown to the upstream host matcher before this fork's row; the OneOS app is not installed and `phone status` reported no active session.

## Latest read-only phone check

On 2026-12-14, ADB reconnected to a rooted custom recovery environment (`SAMSUNG_a52sxq`, Android 12, `eng/test-keys`), not the normal Android 17 / One UI system in the earlier baseline. `/data` was mounted read/write by recovery. An explicit `adb reboot system` returned to the same recovery ADB state. No phone files or partitions were written, and no Windows or ESP contents were read. Resume hosted checks after the phone is available in normal Android.

## Host build blocker

The 2D-only runtime build was attempted on 2026-12-14 with the pinned Android NDK r28c. Rust and the bare-metal task stub compiled; the final `xnuhost` link failed because `runtime/xnuhost/src/session.rs` calls `android_set_application_target_sdk_version`, which is absent from the NDK's public Android API stubs. AOSP identifies non-NDK platform symbols as private APIs that app code cannot rely on ([Android linker changes for NDK developers](https://android.googlesource.com/platform/bionic/+/HEAD/android-changes-for-ndk-developers.md#private-api-enforced-for-api-level--24)). No runtime package was produced or staged to the phone. This needs a supported upstream fix before the hosted image can be assembled.

## First hosted attempt requirements

- Build the matching OneiOS kernel/runtime and image profile. Upstream OneiOS currently exposes iOS 27.2.1 (`24B156`) and 27.0.1 (`24A446`) build profiles; the locally prepared HackiOS image is 27.2 (`24B119`) and is not assumed interchangeable.
- Check the guest memory request against live Android `MemAvailable` before starting. iOS guest RAM is not swapped; the local 2.42 GiB system image is close to the host's available memory even before runtime and graphics allocations.
- Keep `gpu=2d`, `session-mode=hosted`, and `takeover=false` for the first run. Verify a clean return to Android before attempting display takeover or GPU acceleration.
- Never enter UEFI for this hosted route. The phone's 41 GiB `win` partition and 260 MiB `esp` remain outside the boot and image paths.

The row proves only selection/defaults after the OneiOS code builds. It does not claim that XNU boots, the display presents, touch is forwarded, memory fits, or any device bridge works.
