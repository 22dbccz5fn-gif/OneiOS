# Native Wi-Fi, AirDrop and AirPlay

These notes apply to `engine=ikernel` on the Galaxy S24 Ultra. The hosted XNU path has separate
[hardware notes](hardware.md).

## Wi-Fi association and DHCP

On 2026-12-14, Boot 23 recorded a scan and a power cycle. Boot 24 recorded a successful
5 GHz association at 313434.689, two more scans, `wifi control: leave` at 313545.362,
`supplicant: disconnected (reason 3, by the phone)` at 313545.602 and another join to
the same network at 313551.513. The worker logs that leave only for a guest disconnect
request. The capture has no lease timers or wifid decision log. It cannot establish why
iOS left the network.

The native control now keeps the associated access point's information elements, including
its security advertisement, independently of the scan cache. Clearing the scan list or
missing the AP in a later scan used to replace this record with a rates-only fallback.
`CURRENT_BSS` (operation 19 on `wifi.sock`) returns the record as a one-entry scan page.
iKernel checks both the SSID and BSSID against the live link. It also avoids replaying
join, disconnect and power requests after losing a reply.

The host requires a DHCP ACK with a server identifier and lifetime before assigning an
offered address. If initial DHCP fails, a successful retry fills in the BSSID and
channel on the existing association. The Wi-Fi worker uses
the lease's T1 and T2 deadlines, defaulting to half and seven-eighths of the lease.
It renews on the station interface, rebroadcasts at T2 if necessary and reacquires an
address after a NAK or expiry without leaving the Wi-Fi network. Normal renewal leaves
the configured address and routes in place. Leaving or turning off Wi-Fi cancels renewal.
There is no new setting or image change.

## Peer discovery

Boot 24 reached `awdl: Wonder wiphy`, `ikernel: native awdl: awdl0 TAP` and the
`wifip2pd` VMM query. These establish radio discovery, interface creation and daemon
startup. The capture contains no Wonder activation or reachable peer.

The native TAP already exists when the AirLink service appears. Its Apple80211 controls
now work without a redundant virtual-interface create. The AirLink client accepts inline
sets, keeps them scoped to `awdl0`, and can return all 32 advertiser records. The station
forwards userspace P2P options to the AWDL control. A failed neighbor install retries on
a one-second deadline while the peer remains reachable. Subscribers see presence only
after successful installation. Peer loss cancels retries and removes a possibly installed
neighbor even if its ACK never arrived.

## AirPlay discovery

Boot 35 recorded Wi-Fi scans and the `wifip2pd` query. Boot 36 on 2026-12-14
recorded `kern.hv_vmm_present -> 1` for `bluetoothd` at 322363.692 and `-> 0`
for `wifip2pd` at 322364.390 and `airplayd` at 322444.375. Wi-Fi association
completed at 322455.442 and the DHCP lease arrived at 322470.815. The AirPlay
daemon therefore started before the LAN address was ready. Wonder came up but
closed with zero received action and data frames. The log does not establish
whether a receiver advertised a service or the phone discovered one.

On hosted XNU, [Batch 13](https://github.com/akshaynexus/OneiOS/commit/fc833875d06e0a200917fc0f9a73d9e91617626e)
adds `wifip2pd` and `airplayd` to `owner-hide-vmm` when the station starts.
Hosted XNU warns about `bluetoothd` and `mediaplaybackd` in that list and
[removes audiomxd](https://github.com/akshaynexus/OneiOS/commit/db553c0764bccc8f816ee14db190bdf133b40af4)
to preserve haptics. Native iKernel has no such boot argument. Its existing
policy returns 1 only to `bluetoothd` with a live bridge. The discovery daemons
already get the same values as on hosted Wi-Fi. Named and numeric queries share
the same policy, writes to this read-only key return `EPERM`, and name-to-OID
lookups handle size queries and reject short output buffers.

Native NECP now advertises multicast on `en0`. Browsers bound to `en0` or
requiring infrastructure Wi-Fi follow its address even when `pdp_ip0` remains
primary. They get an update on join, address change and disconnect. A scoped
IPv6 link-local or mDNS endpoint waits for its own interface's link-local
address. The indexed form of IPv4 `IP_MULTICAST_IF` translates the Darwin
interface index before passing it to Linux and preserves that index for
`IP_MULTICAST_IFINDEX` reads. These changes leave listener restrictions,
pairing and authentication in place.

## AirPlay mirroring

Boot 24 started `airplayd` and the MediaCodec helper. Its only logged encoder open
was the 96x96 HEVC warm-up. Boot 36 also showed only that encoder warm-up.
Its subsequent VP9 sessions decoded video. Neither capture shows mirroring.

For VideoToolbox video sessions (`esta`), iKernel now requests variable bitrate for AVC
and HEVC. This selects the streaming encoder settings even at non-camera resolutions.
HEIC tiles (`ests`) still use independent intra frames. The encoder converts presentation
times to microseconds for MediaCodec, falling back to frame duration or 30 fps when a
timestamp is missing, repeated or moves backwards. A late output cannot consume a
different frame. iOS receives its original frame ID and sample timing.

The parallel strip workers pack into a reusable socket packet. The socket writer
retains that packet across partial writes, avoiding two full-frame copies. The client
checks the 32 MiB link limit before opening a session and counts queued submissions
toward its pending-frame limit. A successful encode requires a guest acknowledgment.

## Validation

Host checks from the worktree root, without a phone or a guest boot, include

```sh
cargo test --manifest-path runtime/Cargo.toml -p xnuhost --lib -- ikernel_host::net_uplink:: ikernel_host::awdl_
(cd runtime/ikernel && cargo test --locked -- --test-threads=16)
(cd runtime/ikernel && cargo check --locked --target aarch64-linux-android)
(cd runtime/ikernel && cargo check --locked --release --target aarch64-linux-android)
```

The changes above are host-tested only. Stage the updated native runtime with matching
`xnuhost` and `ikernel` binaries. On the phone, keep the same network connected through
background scans, the previous 111-second failure point and a DHCP renewal. Check
`wifi control: DHCP lease` for the timers, verify uninterrupted traffic and confirm
that no unexpected `guest leave` or `link down` appears. Test explicit disconnect,
Forget Network and power off separately. A `guest leave` records the executable and
Apple80211 request (22 disassociate or 29 deauthenticate).

For AirDrop, look for `awdl: Wonder wonder0 up` and an `AWDL: peer` line marked
`reachable`. Verify visibility on an Apple peer, accept a file in each direction and
compare checksums. Repeat after toggling Wi-Fi. Check that returning to One UI removes
the session TAP and restores station connectivity.

The Bonjour host test joins the IPv4 mDNS group on loopback at an ephemeral
port, sends a service name with TTL zero and checks the received interface.
It does not exercise a receiver or the phone radio.

For AirPlay, first confirm an Apple receiver advertises `_airplay._tcp` or
`_raop._tcp` on the same LAN. Verify that the receiver appears after the
phone gets a lease and reappears after Wi-Fi reconnects, including with
cellular enabled. Complete normal pairing and mirror a moving screen. Look for a full-size
`ikernel: codec: encode session` with `avc1` or `hvc1` and verify sustained playback
on the receiver through rotation, stop and restart. The host codec tests exercise
the socket protocol, packed BGRA input, tile encoding and delayed duplicate replies.
They do not measure hardware latency or establish receiver compatibility.
