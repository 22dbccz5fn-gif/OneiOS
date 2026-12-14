# Ultra Dynamic Island for iKernel

The SpringBoard dylib aligns the idle Island with the Samsung Ultra front camera. The constructor requires
the SpringBoard bundle identifier and a supported `ONEIOS_ULTRA_MODEL` (`SM-S928*`, `SM-S938*` or
`SM-S948*`). The 480 × 1040 pt portrait profile models a 23 pt lens at y=6.7 pt. The 440 pt and
360 pt tiers scale the lens. S26 Ultra uses the same family profile pending a phone measurement.

## SpringBoard layout

Boot 24 on SM-S928B recorded a 480 × 1040 pt guest and `ultra-island: injecting`. The staging hashes
match the previous app and tweak. The saved host log does not establish whether SpringBoard applied
the preferences.

On 24B156, `SBSystemApertureViewController.viewWillLayoutSubviews` calls `hostWillPerformLayout`,
then uses `_frameForSensorRegionInBounds:` to position two `_SBSystemApertureMagiciansCurtainView`
views. These sensor covers are separate from `_primaryContainerView`, which returns the first entry
in the ordered container array and can be nil. The tweak tracks both cover frame assignments during
layout, then looks up the primary `SBSystemApertureContainerView` after SpringBoard has updated the
array. The high-level cover may live in a different window. Both use screen coordinates. The tweak
checks method signatures before installing hooks and keeps the stock frame and alpha of each view.

## Preferences

OneiOS.app atomically replaces `/private/var/mobile/Library/Preferences/com.oneios.island.plist` and
posts `org.oneios.island.changed`. iKernel supports socket readability but lacks vnode event delivery.
The UIKit app also sends a nonblocking wakeup to `.oneios-island.sock` in the preferences directory.
SpringBoard reads settings only from the plist, coalesces duplicate notifications by file metadata
and reapplies the layout on its main queue. The preview updates immediately during a drag. The app
shares intermediate values at most once per 125 ms and saves the final value on release.

| Key | Default | Effect |
|---|---|---|
| `mode` | `punch_dot` | Compact when idle. `off` hides the idle pill. `standard` restores stock geometry and opacity. |
| `topOffsetPt` | `-5.5` | Offset from the 11 pt reference top. The slider spans −11.0 to −4.3 pt, giving 0 to 6.7 pt of travel on the 480 pt tier. |
| `compactScale` | `0.50` | Scale stock dimensions by 0.30–1.0. Height is at least 24 pt and grows as needed to cover the lens. |
| `hideActive` | `false` | Inverse of Expand for Live Activities. When set, `punch_dot` keeps activities compact and `off` hides them. |

The current and outgoing elements count as active during transitions. Standard always uses stock
geometry. Select Standard to roll back the customization. Older offsets outside the slider range
remain in the plist until edited and are bounded at layout time by the screen edge and lens top.

## Verification

From the checkout root, run the geometry tests and build the signed guest pair.

```sh
cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined \
  userland/ultra-island/ultra_island_geometry.c userland/ultra-island/test_ultra_island.c \
  -lm -o /tmp/oneios-ultra-island-test
/tmp/oneios-ultra-island-test

tools/oneios-tool/target/release/oneios-tool build ikernel guest \
  --guest-parts ultra-island,oneios-app --out out/ikernel-boot24-island-layout
```

Host-tested on Linux. Six geometry tests passed, including every slider step and the compact active
case. The arm64e app and dylib built with embedded ad hoc signatures. The revised pair is **not booted**.

For the next S24 Ultra check, stage both `guest/usr/local/lib/liboneios-ultra-island.dylib` and
`guest/Applications/OneiOS.app` from the same output using `phone ikernel sync-v54`. In SpringBoard's
guest log look for `oneios-island: SpringBoard aperture installed` with `curtain=1` and `socket=1`,
`preferences reloaded` with the saved mode and nonzero view count, and `oneios-island: compact`
with the actual frame. Verify the idle pill moves while dragging, Off leaves only the camera hole,
Standard restores the original frame and opacity, and a timer expands and returns to idle.
