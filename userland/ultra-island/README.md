# Ultra Dynamic Island for ikernel

The SpringBoard dylib uses the Samsung Ultra front-camera cutout to size and position the idle Island. The default
is a half-width pill with a minimum 24 pt height. On the 480 × 1040 pt layout the physical lens ring is 23 pt across,
with its top at 6.7 pt. The 440 pt and 360 pt tiers scale the lens dimensions. The S24 Ultra and S25 Ultra use that
geometry. The S26 Ultra uses the same family profile pending a phone measurement.

The constructor requires both the SpringBoard bundle identifier and a matching `ONEIOS_ULTRA_MODEL` (`SM-S928*`,
`SM-S938*` or `SM-S948*`) in its launch environment. Portrait scene dimensions must match a supported tier. On
24B156 the SpringBoard framework defines `SBSystemApertureViewController` and its `_primaryContainerView` selector.
The primary `SBSystemApertureContainerView` provides frame, bounds and alpha setters, plus the current and outgoing
element view controllers. The tweak checks their Objective-C signatures before installing any hooks. SystemAperture
and SystemApertureUI provide supporting classes. The tweak hooks SpringBoard's primary container.

## Preferences

OneiOS.app writes `/private/var/mobile/Library/Preferences/com.oneios.island.plist` and posts
`org.oneios.island.changed`. While dragging the geometry sliders, the in-app preview shows the
compact state and the app shares the latest values with SpringBoard at most once every 125 ms.
Releasing a slider saves the final value immediately. SpringBoard reads each new plist once and
schedules layout on the main queue. Physical alignment and live updates still need a phone check.

| Key | Default | Effect |
|---|---|---|
| `mode` | `punch_dot` | Compact pill while idle. `off` hides the idle pill. `standard` restores stock layout. |
| `topOffsetPt` | `-5.5` | Shift the stock top in logical points, bounded by camera coverage and the screen edge. |
| `compactScale` | `0.50` | Scale stock dimensions in compact mode, clamped to 0.30–1.0 with a 24 pt minimum height. |
| `hideActive` | `false` | Controls the app's Expand for Live Activities toggle. With expansion disabled, `punch_dot` keeps the active presentation compact and `off` hides it. |

Live Activities, Calls, and Timers expand to stock geometry by default. The tweak treats the outgoing element as
active until SpringBoard finishes the transition. Standard and stock active layouts bypass coordinate conversion,
and alpha changes in Standard and Punch Dot modes use the system value directly. The preview uses the same 23 pt cutout at y=6.7 pt as the QHD+
geometry. Select `standard` to restore stock layout and alpha. The launch
job can also be restored by removing the dylib path and model key from its environment before relaunching SpringBoard.

## Local verification

Run both checks from the repository root.

```sh
cc -std=c11 -Wall -Wextra -Werror \
  userland/ultra-island/ultra_island_geometry.c userland/ultra-island/test_ultra_island.c \
  -lm -o /tmp/oneios-ultra-island-test
/tmp/oneios-ultra-island-test

scripts/ios/ios-clang -target arm64e-apple-ios27.0 -O2 -Wall -Wextra -Werror \
  -fobjc-arc -dynamiclib -install_name /usr/local/lib/liboneios-ultra-island.dylib \
  userland/ultra-island/UltraIslandTweak.m userland/ultra-island/ultra_island_geometry.c \
  -framework Foundation -framework UIKit -framework CoreGraphics \
  -o /tmp/liboneios-ultra-island.dylib
```

These commands exercise five geometry tests and link the dylib against the local iOS SDK and 24B156 stubs. The
normal guest build signs the dylib once its `GuestPart` is wired. SpringBoard injection, active transitions,
notification delivery, and physical alignment still need a phone boot.
