// SPDX-License-Identifier: MIT
//! `xnuhost --mode ikernel` (engine=ikernel): iOS's processes run as Linux processes under ikernel (a separate GPL
//! executable, `runtime/ikernel`), and xnuhost is its driver bridge and session supervisor. xnuhost owns the phone's
//! hardware with OneiOS's drivers and serves ikernel the host side of its links (wire.rs): the panel (DRM takeover),
//! touch and the side keys, the motion sensors, the battery, the torch, the speaker and the GPU host's frames. No XNU,
//! no vCPUs, no virtio, no guest RAM block. docs/booter.md "ikernel mode", docs/native-runtime.md.

pub mod options;
pub mod realtime;
pub mod wire;
