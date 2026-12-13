// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use plist::{Dictionary, Value as PlistValue};
use serde_json::Value as JsonValue;

use crate::plistx::{b, dict, int, marshal_binary, s, unmarshal};
use crate::registry::{
    camera_services, node_value, serialize_registry, v_str, Ids, Value as RegValue, REGISTRY_DIR, REGISTRY_FILE,
};
use crate::registry_migrate::{max_registry_id, read_registry};
use crate::util::{errorf, mkdir_all, quote, read_file, write_file_atomic, Result};

#[derive(Clone, Debug, Default)]
pub struct CameraLens {
    pub width: i64,
    pub height: i64,
    pub pixel_size: Option<f64>,
    pub focal_length: Option<f64>,
    pub lens_f_number: Option<f64>,
    pub has_auto_focus: Option<bool>,
}

const CAMERA_PROFILE: &str = "System/Library/PrivateFrameworks/CMCapture.framework/D27/AVCaptureSession.plist";

fn parse_lenses(inventory: &[u8]) -> Result<HashMap<String, CameraLens>> {
    let val: JsonValue = serde_json::from_slice(inventory).map_err(|e| errorf!("{e}"))?;
    if val.is_null() {
        return Ok(HashMap::new());
    }
    let Some(map) = val.as_object() else {
        return Err(errorf!("json: cannot unmarshal into camera lens map"));
    };
    let mut lenses = HashMap::with_capacity(map.len());
    for (name, entry) in map {
        let Some(obj) = entry.as_object() else {
            return Err(errorf!("json: cannot unmarshal lens {name}"));
        };
        let mut lens = CameraLens::default();
        for (k, v) in obj {
            if v.is_null() {
                continue;
            }
            if k.eq_ignore_ascii_case("width") {
                lens.width = v.as_i64().ok_or_else(|| errorf!("json: invalid width for {name}"))?;
            } else if k.eq_ignore_ascii_case("height") {
                lens.height = v.as_i64().ok_or_else(|| errorf!("json: invalid height for {name}"))?;
            } else if k.eq_ignore_ascii_case("pixelsize") {
                lens.pixel_size = Some(v.as_f64().ok_or_else(|| errorf!("json: invalid pixelSize for {name}"))?);
            } else if k.eq_ignore_ascii_case("focallength") {
                lens.focal_length = Some(v.as_f64().ok_or_else(|| errorf!("json: invalid focalLength for {name}"))?);
            } else if k.eq_ignore_ascii_case("lensfnumber") {
                lens.lens_f_number = Some(v.as_f64().ok_or_else(|| errorf!("json: invalid lensFNumber for {name}"))?);
            } else if k.eq_ignore_ascii_case("hasautofocus") {
                lens.has_auto_focus =
                    Some(v.as_bool().ok_or_else(|| errorf!("json: invalid hasAutoFocus for {name}"))?);
            }
        }
        lenses.insert(name.clone(), lens);
    }
    Ok(lenses)
}

pub fn camera_cmd(args: &[String]) -> Result<()> {
    if args.len() != 3 {
        return Err(errorf!("camera needs ROOT PROVIDER CAPABILITIES.json"));
    }
    let inventory = read_file(&args[2])?;
    let lenses = parse_lenses(&inventory)?;
    for (name, lens) in &lenses {
        if (name != "Front Camera" && name != "Back Camera")
            || lens.width <= 0
            || lens.height <= 0
            || lens.width > 4096
            || lens.height > 4096
            || lens.width * lens.height > 4096 * 3072
            || (lens.width | lens.height) & 1 != 0
        {
            return Err(errorf!("unsupported camera {} geometry {}x{}", quote(name), lens.width, lens.height));
        }
    }
    let root = Path::new(&args[0]);
    let path = root.join(CAMERA_PROFILE);
    let original = PathBuf::from(format!("{}.idroid-original", path.display()));
    let source = match read_file(&original) {
        Ok(raw) => raw,
        Err(err) if err.is_not_exist() => {
            let raw = read_file(&path)?;
            write_file_atomic(&original, &raw)?;
            raw
        }
        Err(err) => return Err(err),
    };
    let profile = configure_camera_profile(&source, &lenses)?;
    let module = read_file(&args[1])?;
    if module.is_empty() {
        return Err(errorf!("empty camera provider"));
    }
    let target = root.join("System/Library/MediaCapture/ISP.mediacapture");
    mkdir_all(target.parent().unwrap_or(Path::new("")), 0o755)?;
    write_camera_file(&target, &module)?;
    write_camera_file(&path, &profile)?;
    default_camera_encoding(root)?;
    publish_camera_services(&root.join(REGISTRY_DIR).join(REGISTRY_FILE))
}

pub fn configure_camera_profile(source: &[u8], lenses: &HashMap<String, CameraLens>) -> Result<Vec<u8>> {
    let mut profile =
        unmarshal(source)?.into_dictionary().ok_or_else(|| errorf!("camera profile is not a dictionary"))?;
    let devices = profile.get("AVCaptureDevices").and_then(PlistValue::as_array).cloned().unwrap_or_default();
    let mut active = Vec::new();
    for entry in devices {
        let Some(mut device) = entry.into_dictionary() else {
            continue;
        };
        let name = device.get("uniqueName").and_then(PlistValue::as_string).unwrap_or_default().to_string();
        let Some(lens) = lenses.get(&name) else {
            continue;
        };
        let mut presets = device
            .get("MultiStream")
            .and_then(PlistValue::as_dictionary)
            .and_then(|m| m.get("AVCaptureSessionPresets"))
            .and_then(PlistValue::as_dictionary)
            .cloned()
            .unwrap_or_default();
        if presets.is_empty() {
            return Err(errorf!("{name} has no D27 session presets"));
        }
        let format = format!("{}x{}", lens.width, lens.height);
        let mut video = format.clone();
        let mut formats = Dictionary::new();
        formats.insert("Common".into(), dict([]));
        formats.insert(
            format.clone(),
            dict([
                ("Width", int(lens.width)),
                ("Height", int(lens.height)),
                ("CaptureStreamFormat", s(&format)),
                ("MaxFrameRateOverride", int(30)),
            ]),
        );
        if lens.width >= 1280 && lens.height >= 720 {
            video = "720p30".into();
            formats.insert(
                video.clone(),
                dict([
                    ("Width", int(1280)),
                    ("Height", int(720)),
                    ("CaptureStreamFormat", s(&format)),
                    ("MaxFrameRateOverride", int(30)),
                ]),
            );
        }
        for (p, val) in presets.iter_mut() {
            if p == "Common" {
                continue;
            }
            let f = if p.contains("Photo") { &format } else { &video };
            *val = dict([("DeviceFormat", s(f)), ("MinFrameRate", int(15)), ("MaxFrameRate", int(30))]);
        }
        device.insert("stillImageNoiseReductionAndFusionScheme".into(), int(0));
        device.insert(
            "MultiStream".into(),
            dict([
                ("AVCaptureSessionPresets", PlistValue::Dictionary(presets)),
                ("AVCaptureDeviceFormats", PlistValue::Dictionary(formats)),
                (
                    "FigCaptureStreamFormats",
                    dict([(
                        format.as_str(),
                        dict([
                            ("SensorWidth", int(lens.width)),
                            ("SensorHeight", int(lens.height)),
                            ("MaxFrameRate", int(30)),
                        ]),
                    )]),
                ),
            ]),
        );
        if let Some(has_af) = lens.has_auto_focus {
            device.insert("hasAutoFocus".into(), b(has_af));
            if !has_af {
                device.insert("smoothAutoFocusSupported".into(), b(false));
            }
        }
        let mut props = Dictionary::new();
        for (key, value) in
            [("PixelSize", lens.pixel_size), ("FocalLength", lens.focal_length), ("LensFNumber", lens.lens_f_number)]
        {
            if let Some(v) = value {
                props.insert(key.into(), PlistValue::Real(v));
            }
        }
        device.insert("iDroidLensProperties".into(), PlistValue::Dictionary(props));
        active.push(PlistValue::Dictionary(device));
    }
    if active.is_empty() || active.len() != lenses.len() {
        return Err(errorf!("no matching D27 profile for the available lenses"));
    }
    profile.insert("AVCaptureDevices".into(), PlistValue::Array(active));
    // Trim the firmware's large initial camera memory pools and turn off Apple-ISP/Neural
    // effects (Portrait blur/lighting, SemanticRendering, SoftISP, SmartCamera) that the
    // Camera2 NV12 passthrough never uses, so cameracaptured fits alongside iOS on 8 GB
    // phones without pinning hundreds of megabytes or prewarming unused compute shaders.
    if let Some(common) = profile.get_mut("AVCaptureDeviceCommonSettings").and_then(PlistValue::as_dictionary_mut) {
        if common.get("initialMemoryPoolSizeDistributionsMB").and_then(PlistValue::as_dictionary).is_some() {
            common.insert(
                "initialMemoryPoolSizeDistributionsMB".into(),
                dict([("Default", int(8)), ("RealTime", int(24)), ("WriteCombine", int(4))]),
            );
        }
        for k in [
            "BackgroundBlurSupported",
            "BackgroundReplacementSupported",
            "ReactionEffectsSupported",
            "StudioLightingSupported",
            "smartCameraSupported",
            "softISPSupported",
            "livePhotoVitalityScoringSupported",
            "objectDetectionSupported",
            "faceTrackingSupported",
        ] {
            if common.contains_key(k) {
                common.insert(k.into(), b(false));
            }
        }
        if common.contains_key("SemanticRenderingVersion") {
            common.insert("SemanticRenderingVersion".into(), int(0));
        }
    }
    marshal_binary(&PlistValue::Dictionary(profile))
}

fn write_camera_file(path: &Path, data: &[u8]) -> Result<()> {
    match read_file(path) {
        Ok(old) if old == data => Ok(()),
        Ok(_) => write_file_atomic(path, data),
        Err(err) if err.is_not_exist() => write_file_atomic(path, data),
        Err(err) => Err(err),
    }
}

// The D27 software capture path can encode JPEG. Only seed the default when
// the guest user has not already selected a capture format.
fn default_camera_encoding(root: &Path) -> Result<()> {
    let path = root.join("private/var/mobile/Library/Preferences/com.apple.camera.plist");
    let mut prefs = match read_file(&path) {
        Ok(raw) => unmarshal(&raw)?.into_dictionary().unwrap_or_default(),
        Err(err) if err.is_not_exist() => Dictionary::new(),
        Err(err) => return Err(err),
    };
    if prefs.contains_key("CAMUserPreferenceCaptureEncodingBehavior") {
        return Ok(());
    }
    prefs.insert("CAMUserPreferenceCaptureEncodingBehavior".into(), int(1));
    // CameraUI otherwise migrates Most Compatible back to High Efficiency
    // on first launch, requesting a file type the software encoder lacks.
    prefs.insert("CAMUserPreferenceDidPerformSpatialOverCaptureHighEfficiencyUpgrade".into(), b(true));
    let out = marshal_binary(&PlistValue::Dictionary(prefs))?;
    mkdir_all(path.parent().unwrap_or(Path::new("")), 0o755)?;
    write_file_atomic(&path, &out)
}

fn publish_camera_services(path: &Path) -> Result<()> {
    let mut tree = read_registry(path)?;
    let next_id = max_registry_id(&tree) + 1;
    let RegValue::Dict(root_dict) = &mut tree else {
        return Err(errorf!("camera registry has no AppleARMPE"));
    };
    let Some(RegValue::Array(children)) = root_dict.get_mut("children") else {
        return Err(errorf!("camera registry has no AppleARMPE"));
    };
    for child in children.iter_mut() {
        let RegValue::Dict(platform) = child else {
            continue;
        };
        if platform.get("class") != Some(&v_str("AppleARMPE")) {
            continue;
        }
        let mut ids = Ids { next: next_id };
        let mut services = match platform.get("children") {
            Some(RegValue::Array(a)) => a.clone(),
            _ => Vec::new(),
        };
        for mut svc in camera_services(&mut ids) {
            let mut idx = None;
            for (i, entry) in services.iter().enumerate() {
                if let RegValue::Dict(node) = entry {
                    if node.get("class") == Some(&v_str(&svc.class)) {
                        match node.get("id") {
                            Some(RegValue::Num(v)) => {
                                svc.id = *v;
                                idx = Some(i);
                                break;
                            }
                            _ => return Err(errorf!("invalid {} service ID", svc.class)),
                        }
                    }
                }
            }
            let val = node_value(&svc);
            match idx {
                Some(i) => services[i] = val,
                None => services.push(val),
            }
        }
        platform.set("children", RegValue::Array(services));
        return write_camera_file(path, &serialize_registry(&tree));
    }
    Err(errorf!("camera registry has no AppleARMPE"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plistx::write_plist;
    use crate::registry::{install_registry, u32 as dt_u32, REGISTRY_TREE};
    use crate::util::testutil::TempDir;
    use std::fs;

    fn tiny_tree() -> Vec<u8> {
        let mut out = dt_u32(1);
        out.extend_from_slice(&dt_u32(0));
        let mut name = [0u8; 32];
        name[..4].copy_from_slice(b"name");
        out.extend_from_slice(&name);
        out.extend_from_slice(&dt_u32(12));
        out.extend_from_slice(b"device-tree\0");
        out
    }

    #[test]
    fn test_camera_install_and_upgrade() {
        let root_dir = TempDir::new();
        let root = root_dir.path();
        let profile_path = root.join(CAMERA_PROFILE);
        fs::create_dir_all(profile_path.parent().unwrap()).unwrap();
        let devices: Vec<PlistValue> = ["Back Camera", "Front Camera"]
            .into_iter()
            .map(|name| {
                dict([
                    ("uniqueName", s(name)),
                    (
                        "MultiStream",
                        dict([(
                            "AVCaptureSessionPresets",
                            dict([("Common", dict([])), ("Photo", dict([])), ("Video", dict([]))]),
                        )]),
                    ),
                ])
            })
            .collect();
        write_plist(
            &profile_path,
            &dict([
                ("AVCaptureDevices", PlistValue::Array(devices)),
                (
                    "AVCaptureDeviceCommonSettings",
                    dict([
                        (
                            "initialMemoryPoolSizeDistributionsMB",
                            dict([("Default", int(100)), ("RealTime", int(200)), ("WriteCombine", int(50))]),
                        ),
                        ("BackgroundBlurSupported", b(true)),
                        ("SemanticRenderingVersion", int(3)),
                        ("softISPSupported", b(true)),
                    ]),
                ),
            ]),
        )
        .unwrap();

        let tree_dir = TempDir::new();
        let tree = tree_dir.join("DeviceTree");
        fs::write(&tree, tiny_tree()).unwrap();
        install_registry(root, &tree).unwrap();
        // Older local IPSW installs retain only the generated registry.
        fs::remove_file(root.join(REGISTRY_DIR).join(REGISTRY_TREE)).unwrap();

        let tmp = TempDir::new();
        let module = tmp.join("provider");
        let caps = tmp.join("caps.json");
        let run = |payload: &str, inventory: &str| {
            fs::write(&module, payload).unwrap();
            fs::write(&caps, inventory).unwrap();
            camera_cmd(&[
                root.to_string_lossy().into_owned(),
                module.to_string_lossy().into_owned(),
                caps.to_string_lossy().into_owned(),
            ])
            .unwrap();
        };

        let original = fs::read(&profile_path).unwrap();
        let rear = r#"{"Back Camera":{"width":4096,"height":3072}}"#;
        let both = r#"{"Back Camera":{"width":4096,"height":3072},"Front Camera":{"width":3264,"height":2448}}"#;
        run("first", rear);
        let registry = root.join(REGISTRY_DIR).join(REGISTRY_FILE);
        let first = fs::read(&registry).unwrap();
        run("first", rear);
        assert_eq!(first, fs::read(&registry).unwrap(), "second boot changed service IDs or duplicated services");

        let pref = root.join("private/var/mobile/Library/Preferences/com.apple.camera.plist");
        let defaults = unmarshal(&fs::read(&pref).unwrap()).unwrap();
        let defaults_dict = defaults.as_dictionary().unwrap();
        assert_eq!(
            defaults_dict.get("CAMUserPreferenceCaptureEncodingBehavior").and_then(PlistValue::as_signed_integer),
            Some(1)
        );
        assert_eq!(
            defaults_dict
                .get("CAMUserPreferenceDidPerformSpatialOverCaptureHighEfficiencyUpgrade")
                .and_then(PlistValue::as_boolean),
            Some(true)
        );

        write_plist(&pref, &dict([("CAMUserPreferenceCaptureEncodingBehavior", int(2)), ("other", b(true))])).unwrap();
        let chosen = fs::read(&pref).unwrap();
        run("updated", both);
        assert_eq!(chosen, fs::read(&pref).unwrap(), "upgrade replaced user preferences");
        assert_eq!(
            original,
            fs::read(format!("{}.idroid-original", profile_path.display())).unwrap(),
            "upgrade replaced source profile"
        );
        assert_eq!(fs::read(root.join("System/Library/MediaCapture/ISP.mediacapture")).unwrap(), b"updated");

        let got = unmarshal(&fs::read(&profile_path).unwrap()).unwrap();
        let got_dict = got.as_dictionary().unwrap();
        assert_eq!(got_dict.get("AVCaptureDevices").and_then(PlistValue::as_array).unwrap().len(), 2);
        let common = got_dict.get("AVCaptureDeviceCommonSettings").and_then(PlistValue::as_dictionary).unwrap();
        let pools = common.get("initialMemoryPoolSizeDistributionsMB").and_then(PlistValue::as_dictionary).unwrap();
        assert_eq!(pools.get("RealTime").and_then(PlistValue::as_unsigned_integer), Some(24));
        assert_eq!(common.get("BackgroundBlurSupported").and_then(PlistValue::as_boolean), Some(false));
        assert_eq!(common.get("SemanticRenderingVersion").and_then(PlistValue::as_unsigned_integer), Some(0));

        for class in [b"AppleCamera".as_slice(), b"AppleM2ScalerCSCDriver".as_slice()] {
            assert!(
                first.windows(class.len()).any(|w| w == class),
                "missing registry class {}",
                String::from_utf8_lossy(class)
            );
        }
    }
}
