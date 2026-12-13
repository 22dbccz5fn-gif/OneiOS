// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of iDroid's `identity.go`: the device ikernel answers as (`kernel/identity.h`) when
//! the root's firmware is not the phone's.

use crate::plistx::{str_field, unmarshal};
use crate::registry::DtNode;
use crate::util::{cstr, remove, write_file_atomic, Result};
use std::path::Path;

/// The identity file written beside the registry in `System/Library/Caches/idroid`.
pub const IDENTITY_FILE: &str = "identity";

/// The default phone model; roots for this model have no identity file.
pub const PHONE_MODEL: &str = "iPhone14,7";

/// The built-in panels, in pixels and pixels per inch, by model (Apple's published sizes).
pub fn panel_for_model(model: &str) -> Option<[i32; 3]> {
    match model {
        "iPhone18,2" => Some([1320, 2868, 460]), // iPhone 17 Pro Max (V54AP, @3x 120 Hz ProMotion)
        "Watch7,1" | "Watch7,3" => Some([352, 430, 326]), // Series 9, 41 mm
        "Watch7,2" | "Watch7,4" => Some([396, 484, 326]), // Series 9, 45 mm
        "Watch7,5" => Some([410, 502, 338]),     // Ultra 2
        "MacBookAir10,1" => Some([2560, 1600, 227]), // MacBook Air 13" M1
        "iPad14,1" | "iPad14,2" => Some([1488, 2266, 326]), // iPad mini (6th generation)
        _ => None,
    }
}

/// Write or remove the identity file beside the registry in `dir`
/// (`System/Library/Caches/idroid` of a root, or a standalone directory).
pub fn write_identity(dir: impl AsRef<Path>, dt: &DtNode) -> Result<()> {
    let dir = dir.as_ref();
    let path = dir.join(IDENTITY_FILE);
    let model = dt.prop("model").map(cstr).unwrap_or_default();
    if model.is_empty() || model == PHONE_MODEL {
        match remove(&path) {
            Err(err) if !err.is_not_exist() => return Err(err),
            _ => return Ok(()),
        }
    }
    let compat = dt.prop("compatible").map(cstr).unwrap_or_default();
    let target_type = dt.prop("target-type").map(cstr).unwrap_or_default();
    let mut lines = vec![format!("machine={model}"), format!("board={compat}"), format!("target_type={target_type}")];
    if model.starts_with("Watch") {
        lines.push("hostname=Apple-Watch".to_string());
    } else if model.starts_with("Mac") {
        lines.push("hostname=Mac".to_string());
    }
    if model.starts_with("iPad") {
        lines.push("hostname=iPad".to_string());
    }
    let root = dir.join("../../../..");
    if let Ok(bytes) = std::fs::read(root.join("System/Library/CoreServices/SystemVersion.plist")) {
        if let Ok(sv) = unmarshal(&bytes) {
            lines.push(format!("os_version={}", str_field(&sv, "ProductVersion")));
            lines.push(format!("os_build={}", str_field(&sv, "ProductBuildVersion")));
        }
    }
    if let Some([w, h, ppi]) = panel_for_model(&model) {
        lines.push(format!("panel_width={w}"));
        lines.push(format!("panel_height={h}"));
        lines.push(format!("panel_ppi={ppi}"));
    }
    let mut body = lines.join("\n");
    body.push('\n');
    write_file_atomic(&path, body.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plistx::{dict, marshal_xml, s};
    use crate::registry::DtProp;
    use crate::util::testutil::TempDir;

    fn dt_with(props: &[(&str, &[u8])]) -> DtNode {
        DtNode {
            props: props
                .iter()
                .map(|(name, value)| DtProp { name: (*name).to_string(), value: value.to_vec(), placeholder: false })
                .collect(),
            children: Vec::new(),
        }
    }

    #[test]
    fn phone_model_removes_identity_file() {
        let dir = TempDir::new();
        let id_path = dir.join(IDENTITY_FILE);
        std::fs::write(&id_path, b"stale").unwrap();
        let dt = dt_with(&[("model", b"iPhone14,7\0")]);
        write_identity(dir.path(), &dt).unwrap();
        assert!(!id_path.exists());
        // Missing file is also Ok.
        write_identity(dir.path(), &dt).unwrap();
    }

    #[test]
    fn watch_mac_and_ipad_write_identity_with_system_version() {
        let tmp = TempDir::new();
        let id_dir = tmp.join("System/Library/Caches/idroid");
        let cs_dir = tmp.join("System/Library/CoreServices");
        std::fs::create_dir_all(&id_dir).unwrap();
        std::fs::create_dir_all(&cs_dir).unwrap();
        let sv = dict([("ProductVersion", s("11.4")), ("ProductBuildVersion", s("22T251"))]);
        std::fs::write(cs_dir.join("SystemVersion.plist"), marshal_xml(&sv).unwrap()).unwrap();

        let watch_dt =
            dt_with(&[("model", b"Watch7,1\0"), ("compatible", b"N207sAP\0Watch7,1\0"), ("target-type", b"N207s\0")]);
        write_identity(&id_dir, &watch_dt).unwrap();
        let text = std::fs::read_to_string(id_dir.join(IDENTITY_FILE)).unwrap();
        assert_eq!(
            text,
            "machine=Watch7,1\nboard=N207sAP\ntarget_type=N207s\nhostname=Apple-Watch\nos_version=11.4\nos_build=22T251\npanel_width=352\npanel_height=430\npanel_ppi=326\n"
        );

        let mac_dt =
            dt_with(&[("model", b"MacBookAir10,1\0"), ("compatible", b"J313AP\0"), ("target-type", b"J313\0")]);
        write_identity(&id_dir, &mac_dt).unwrap();
        let text = std::fs::read_to_string(id_dir.join(IDENTITY_FILE)).unwrap();
        assert!(text.contains("hostname=Mac\n"));
        assert!(text.contains("panel_width=2560\npanel_height=1600\npanel_ppi=227\n"));

        let ipad_dt = dt_with(&[("model", b"iPad14,1\0"), ("compatible", b"J310AP\0"), ("target-type", b"J310\0")]);
        write_identity(&id_dir, &ipad_dt).unwrap();
        let text = std::fs::read_to_string(id_dir.join(IDENTITY_FILE)).unwrap();
        assert!(text.contains("hostname=iPad\n"));
        assert!(text.contains("panel_width=1488\npanel_height=2266\npanel_ppi=326\n"));
    }
}
