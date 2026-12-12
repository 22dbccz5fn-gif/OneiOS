// SPDX-License-Identifier: MIT

//! `oneios-tool build ikernel gpu`: the pinned GPU stack. Not written yet (docs/port-handoff/tooling.md).

use crate::build_ikernel::{Ctx, Result};
use std::path::PathBuf;

pub(crate) fn build(_ctx: &Ctx) -> Result<Vec<PathBuf>> {
    Err("the gpu target is not written yet (docs/port-handoff/tooling.md)".into())
}
