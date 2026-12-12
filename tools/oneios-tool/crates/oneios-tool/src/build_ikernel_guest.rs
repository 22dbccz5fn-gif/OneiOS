// SPDX-License-Identifier: MIT

//! `oneios-tool build ikernel guest`: iDroid's iOS-side programs. Not written yet (docs/port-handoff/tooling.md).

use crate::build_ikernel::{Ctx, Result};
use std::path::PathBuf;

pub(crate) fn build(_ctx: &Ctx) -> Result<Vec<PathBuf>> {
    Err("the guest target is not written yet (docs/port-handoff/tooling.md)".into())
}
