// SPDX-License-Identifier: GPL-3.0-or-later

//! oneios-fwprep: a one-to-one port of iDroid's `tools/fwprep` (Go, tiann/iDroid 2340844, GPL-3.0-or-later).
//! In progress: PORTING.md has which Go file is which module and what is done.

pub mod aea;
pub mod flags;
pub mod plistx;
pub mod readat;
pub mod util;

pub mod cache;
pub mod camera;
pub mod data;
pub mod identity;
pub mod image;
pub mod install;
pub mod launchd;
pub mod localfd;
pub mod localipsw;
pub mod macos;
pub mod registry;
pub mod registry_migrate;
