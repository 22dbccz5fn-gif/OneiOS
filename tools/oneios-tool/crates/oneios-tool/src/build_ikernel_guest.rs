// SPDX-License-Identifier: MIT

//! `oneios-tool build ikernel guest`: builds and ad-hoc signs iDroid's iOS-side guest helpers
//! (docs/port-handoff/guest.md) and guest/ABI test programs (`scripts/build-guest.sh`) with OneiOS's
//! iOS toolchain (`scripts/ios/ios-clang` + `oneios_ios::sign`), laid out under `guest/` as in the
//! iOS root:
//!
//! - `audio`: CoreAudio server plug-in (`arm64e`, iOS 27.0) -> `guest/Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/`
//! - `camera`: capture provider dylib (`arm64e`, iOS 16.0) -> `guest/System/Library/MediaCapture/ISP.mediacapture`
//! - `clipboard`: foreground UIKit helper (`arm64`, iOS 15.0) -> `guest/usr/local/share/idroid/clip/Payload/Clip.app/`
//! - `dns`: DNS bridge daemon (`arm64e`, iOS 27.0, entitled) -> `guest/usr/libexec/idroid-dns`
//! - `installer`: app installer daemon (`arm64e`, iOS 27.0, entitled) -> `guest/usr/libexec/idroid-installd`
//! - `tests`: `tests/guest/*.{c,m}` -> `guest/usr/local/bin/<name>` and `tests/abi/*.c` -> `guest/usr/local/bin/abi-<name>`
//!
//! Build artifacts and SHA-256 input stamps are cached under `out/ikernel-cache/guest` and shared
//! across runs; independent targets compile and sign in parallel up to `--jobs` (all CPUs by default).

use crate::build_guest::IosEnv;
use crate::build_ikernel::{copy_into_place, ios_allocator, logged, run_parallel, Ctx, GuestPart, Result};
use crate::build_ikernel_gpu::parse_bundle_id;
use oneios_common::job;
use oneios_ios::macho::MachO;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

const DEFAULT_PARTS: [GuestPart; 6] =
    [GuestPart::Audio, GuestPart::Camera, GuestPart::Clipboard, GuestPart::Dns, GuestPart::Installer, GuestPart::Tests];

const SHADER_TESTS: [&str; 4] = ["metaltri", "metalsurf", "metalblur", "metalfetch"];

const INSTALLER_HEADERS: [&str; 3] =
    ["guest/installer/adhoc_sign.h", "guest/installer/install_registration.h", "guest/installer/install_transaction.h"];

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GuestUnit {
    pub cache_key: String,
    pub label: String,
    pub sources: Vec<PathBuf>,
    pub extra_inputs: Vec<PathBuf>,
    pub entitlements: Option<PathBuf>,
    pub plist_copy: Option<(PathBuf, PathBuf)>,
    pub dest_rel: PathBuf,
    pub expected_arch: &'static str,
    pub min_ios: String,
    pub target: String,
    pub flags: Vec<String>,
    pub sign_id: String,
}

/// Resolve the guest sub-steps to build in canonical order, deduplicated.
pub(crate) fn resolve_parts(requested: &[GuestPart]) -> Vec<GuestPart> {
    if requested.is_empty() {
        return DEFAULT_PARTS.to_vec();
    }
    DEFAULT_PARTS.into_iter().filter(|part| requested.contains(part)).collect()
}

/// Extra link flags for a `tests/guest/<name>` program (from iDroid's `scripts/build-guest.sh`).
/// Returns `None` when a shader-carrying Metal test needs `metaltri.metallib` and none is available.
pub(crate) fn test_extra_flags(name: &str, metallib: Option<&Path>) -> Option<Vec<String>> {
    match name {
        "surfaceport" => {
            Some(vec!["-framework".into(), "CoreFoundation".into(), "-framework".into(), "IOSurface".into()])
        }
        "metaldev" => Some(vec!["-framework".into(), "Metal".into()]),
        "tone" => Some(vec!["-framework".into(), "AVFAudio".into()]),
        "surfacetiles" => Some(vec!["-framework".into(), "IOSurface".into()]),
        "atxwrite" => Some(vec![
            "-framework".into(),
            "CoreGraphics".into(),
            "-framework".into(),
            "ImageIO".into(),
            "-framework".into(),
            "IOSurface".into(),
        ]),
        n if SHADER_TESTS.contains(&n) => metallib.map(|path| {
            vec![
                "-framework".into(),
                "Metal".into(),
                "-framework".into(),
                "IOSurface".into(),
                format!("-Wl,-sectcreate,__DATA,__metallib,{}", path.display()),
            ]
        }),
        _ => Some(Vec::new()),
    }
}

fn require_file(path: &Path) -> Result<PathBuf> {
    if !path.is_file() {
        return Err(format!("missing required iDroid guest source {}", path.display()));
    }
    Ok(path.to_path_buf())
}

fn sorted_sources(dir: &Path, exts: &[&str]) -> Result<Vec<PathBuf>> {
    if !dir.is_dir() {
        return Err(format!("missing iDroid source directory {}", dir.display()));
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()).is_some_and(|e| exts.contains(&e)) {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// Plan every iOS guest unit for the selected parts. Returns `(units, skipped_shader_tests)`.
pub(crate) fn plan_units(
    idroid_src: &Path,
    parts: &[GuestPart],
    ios_min: &str,
    metallib: Option<&Path>,
) -> Result<(Vec<GuestUnit>, Vec<String>)> {
    let mut units = Vec::new();
    let mut skipped = Vec::new();
    let target27 = format!("arm64e-apple-ios{ios_min}");

    for &part in parts {
        match part {
            GuestPart::Audio => {
                let src = require_file(&idroid_src.join("guest/audio/idroid_audio.c"))?;
                let plist = require_file(&idroid_src.join("guest/audio/Info.plist"))?;
                let plist_text = fs::read_to_string(&plist).map_err(|e| format!("{}: {e}", plist.display()))?;
                let sign_id = parse_bundle_id(&plist_text, "dev.idroid.audio");
                units.push(GuestUnit {
                    cache_key: "audio".into(),
                    label: "iDroidAudio.driver".into(),
                    sources: vec![src],
                    extra_inputs: vec![plist.clone()],
                    entitlements: None,
                    plist_copy: Some((
                        plist,
                        PathBuf::from("guest/Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/Info.plist"),
                    )),
                    dest_rel: PathBuf::from("guest/Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/iDroidAudio"),
                    expected_arch: "arm64e",
                    min_ios: ios_min.to_owned(),
                    target: target27.clone(),
                    flags: [
                        "-O1",
                        "-g",
                        "-Wall",
                        "-Wno-unused-parameter",
                        "-bundle",
                        "-framework",
                        "CoreFoundation",
                        "-framework",
                        "CoreAudio",
                        "-lobjc",
                    ]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                    sign_id,
                });
            }
            GuestPart::Camera => {
                let provider = require_file(&idroid_src.join("guest/camera/provider.m"))?;
                let preview = require_file(&idroid_src.join("guest/camera/preview-layer.m"))?;
                units.push(GuestUnit {
                    cache_key: "camera".into(),
                    label: "ISP.mediacapture".into(),
                    sources: vec![provider, preview],
                    extra_inputs: Vec::new(),
                    entitlements: None,
                    plist_copy: None,
                    dest_rel: PathBuf::from("guest/System/Library/MediaCapture/ISP.mediacapture"),
                    expected_arch: "arm64e",
                    min_ios: "16.0".into(),
                    target: "arm64e-apple-ios16.0".into(),
                    flags: [
                        "-O2",
                        "-dynamiclib",
                        "-Wl,-not_for_dyld_shared_cache",
                        "-fno-objc-arc",
                        "-fno-objc-msgsend-selector-stubs",
                        "-framework",
                        "Foundation",
                        "-framework",
                        "CoreMedia",
                        "-framework",
                        "CoreVideo",
                        "-framework",
                        "Accelerate",
                        "-framework",
                        "CoreFoundation",
                        "-framework",
                        "VideoToolbox",
                        "-Wl,-U,_BWCMSampleBufferCreateCopyWithNewPixelBuffer",
                        "-Wl,-U,_CMBaseObjectGetDerivedStorage,-U,_CMDerivedObjectCreate",
                        "-Wl,-U,_FigCaptureDeviceGetClassID,-U,_FigCaptureStreamGetClassID",
                        "-Wl,-install_name,/System/Library/MediaCapture/ISP.mediacapture",
                    ]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                    sign_id: "ISP.mediacapture".into(),
                });
            }
            GuestPart::Clipboard => {
                let src = require_file(&idroid_src.join("guest/clipboard/main.m"))?;
                let plist = require_file(&idroid_src.join("guest/clipboard/Info.plist"))?;
                let plist_text = fs::read_to_string(&plist).map_err(|e| format!("{}: {e}", plist.display()))?;
                let sign_id = parse_bundle_id(&plist_text, "dev.idroid.clip");
                units.push(GuestUnit {
                    cache_key: "clipboard".into(),
                    label: "Clip.app".into(),
                    sources: vec![src],
                    extra_inputs: vec![plist.clone()],
                    entitlements: None,
                    plist_copy: Some((
                        plist,
                        PathBuf::from("guest/usr/local/share/idroid/clip/Payload/Clip.app/Info.plist"),
                    )),
                    dest_rel: PathBuf::from("guest/usr/local/share/idroid/clip/Payload/Clip.app/Clip"),
                    expected_arch: "arm64",
                    min_ios: "15.0".into(),
                    target: "arm64-apple-ios15.0".into(),
                    flags: ["-O1", "-Wall", "-fobjc-arc", "-framework", "Foundation", "-framework", "UIKit"]
                        .into_iter()
                        .map(str::to_owned)
                        .collect(),
                    sign_id,
                });
            }
            GuestPart::Dns => {
                let src = require_file(&idroid_src.join("guest/dns/idroid-dns.c"))?;
                let ent = require_file(&idroid_src.join("guest/dns/idroid-dns.entitlements"))?;
                units.push(GuestUnit {
                    cache_key: "dns".into(),
                    label: "idroid-dns".into(),
                    sources: vec![src],
                    extra_inputs: Vec::new(),
                    entitlements: Some(ent),
                    plist_copy: None,
                    dest_rel: PathBuf::from("guest/usr/libexec/idroid-dns"),
                    expected_arch: "arm64e",
                    min_ios: ios_min.to_owned(),
                    target: target27.clone(),
                    flags: [
                        "-O1",
                        "-Wall",
                        "-fblocks",
                        "-framework",
                        "CoreFoundation",
                        "-framework",
                        "SystemConfiguration",
                    ]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                    sign_id: "idroid-dns".into(),
                });
            }
            GuestPart::Installer => {
                let src = require_file(&idroid_src.join("guest/installer/idroid-installd.m"))?;
                let ent = require_file(&idroid_src.join("guest/installer/entitlements.plist"))?;
                let mut headers = Vec::new();
                for rel in INSTALLER_HEADERS {
                    let path = idroid_src.join(rel);
                    if path.is_file() {
                        headers.push(path);
                    }
                }
                units.push(GuestUnit {
                    cache_key: "installer".into(),
                    label: "idroid-installd".into(),
                    sources: vec![src],
                    extra_inputs: headers,
                    entitlements: Some(ent),
                    plist_copy: None,
                    dest_rel: PathBuf::from("guest/usr/libexec/idroid-installd"),
                    expected_arch: "arm64e",
                    min_ios: ios_min.to_owned(),
                    target: target27.clone(),
                    flags: ["-O1", "-g", "-Wall", "-fobjc-arc", "-framework", "Foundation"]
                        .into_iter()
                        .map(str::to_owned)
                        .collect(),
                    sign_id: "idroid-installd".into(),
                });
            }
            GuestPart::Tests => {
                for src in sorted_sources(&idroid_src.join("tests/guest"), &["c", "m"])? {
                    let name = src
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .ok_or_else(|| format!("non-UTF-8 test source {}", src.display()))?
                        .to_owned();
                    let Some(extra) = test_extra_flags(&name, metallib) else {
                        skipped.push(name);
                        continue;
                    };
                    let mut flags: Vec<String> =
                        ["-O1", "-g", "-fobjc-arc", "-framework", "Foundation", "-framework", "IOKit"]
                            .into_iter()
                            .map(str::to_owned)
                            .collect();
                    flags.extend(extra);
                    flags.push("-lsqlite3".into());
                    let mut extra_inputs = Vec::new();
                    if name == "installtxn" {
                        for rel in ["guest/installer/install_transaction.h", "guest/installer/install_registration.h"] {
                            let h = idroid_src.join(rel);
                            if h.is_file() {
                                extra_inputs.push(h);
                            }
                        }
                    }
                    if SHADER_TESTS.contains(&name.as_str()) {
                        if let Some(lib) = metallib {
                            extra_inputs.push(lib.to_path_buf());
                        }
                    }
                    units.push(GuestUnit {
                        cache_key: format!("test-{name}"),
                        label: format!("tests/guest/{name}"),
                        sources: vec![src],
                        extra_inputs,
                        entitlements: None,
                        plist_copy: None,
                        dest_rel: PathBuf::from(format!("guest/usr/local/bin/{name}")),
                        expected_arch: "arm64e",
                        min_ios: ios_min.to_owned(),
                        target: target27.clone(),
                        flags,
                        sign_id: name,
                    });
                }

                let abi_header = idroid_src.join("tests/abi/abi.h");
                for src in sorted_sources(&idroid_src.join("tests/abi"), &["c"])? {
                    let name = src
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .ok_or_else(|| format!("non-UTF-8 ABI test source {}", src.display()))?
                        .to_owned();
                    let bin_name = format!("abi-{name}");
                    let extra_inputs = if abi_header.is_file() { vec![abi_header.clone()] } else { Vec::new() };
                    units.push(GuestUnit {
                        cache_key: format!("abi-{name}"),
                        label: format!("tests/abi/{name}"),
                        sources: vec![src],
                        extra_inputs,
                        entitlements: None,
                        plist_copy: None,
                        dest_rel: PathBuf::from(format!("guest/usr/local/bin/{bin_name}")),
                        expected_arch: "arm64e",
                        min_ios: ios_min.to_owned(),
                        target: target27.clone(),
                        flags: ["-O1", "-g"].into_iter().map(str::to_owned).collect(),
                        sign_id: bin_name,
                    });
                }
            }
        }
    }

    Ok((units, skipped))
}

/// Stable SHA-256 cache stamp over a guest unit's target, flags, toolchain identity, and every input file.
pub(crate) fn unit_stamp(unit: &GuestUnit, sdk: &Path, tbd: &Path, ld_version: &str) -> Result<String> {
    let mut hasher = Sha256::new();
    for field in [
        "oneios-ikernel-guest-v1",
        unit.cache_key.as_str(),
        unit.expected_arch,
        unit.min_ios.as_str(),
        unit.target.as_str(),
        unit.sign_id.as_str(),
        ld_version,
    ] {
        hasher.update(field.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(sdk.to_string_lossy().as_bytes());
    hasher.update(b"\0");
    if tbd.join("usr/lib/libSystem.B.tbd").is_file() {
        hasher.update(tbd.to_string_lossy().as_bytes());
    }
    hasher.update(b"\0");
    for flag in &unit.flags {
        hasher.update(flag.as_bytes());
        hasher.update(b"\0");
    }
    for path in unit.sources.iter().chain(unit.extra_inputs.iter()).chain(unit.entitlements.iter()) {
        hasher.update(path.file_name().unwrap_or_default().to_string_lossy().as_bytes());
        hasher.update(b"\0");
        let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        hasher.update(&bytes);
        hasher.update(b"\0");
    }
    Ok(oneios_common::hex(&hasher.finalize()))
}

fn resolve_metallib(ctx: &Ctx, idroid_src: &Path, ios_min: &str) -> Result<Option<PathBuf>> {
    if let Some(prebuilt) = std::env::var_os("IOS_METALLIB").filter(|v| !v.is_empty()).map(PathBuf::from) {
        if !prebuilt.is_file() {
            return Err(format!("IOS_METALLIB={} does not exist", prebuilt.display()));
        }
        return Ok(Some(prebuilt));
    }
    let shader = idroid_src.join("tests/guest/metaltri.metal");
    if !shader.is_file() || !cfg!(target_os = "macos") {
        return Ok(None);
    }
    let shader_dir = ctx.cache.join("guest/shaders");
    fs::create_dir_all(&shader_dir).map_err(|e| format!("{}: {e}", shader_dir.display()))?;
    let air = shader_dir.join("metaltri.air");
    let lib = shader_dir.join("metaltri.metallib");
    let stamp_path = shader_dir.join("metaltri.sha256");

    let mut hasher = Sha256::new();
    hasher.update(ios_min.as_bytes());
    hasher.update(b"\0");
    hasher.update(fs::read(&shader).map_err(|e| format!("{}: {e}", shader.display()))?);
    let stamp = oneios_common::hex(&hasher.finalize());
    if lib.is_file() && fs::read_to_string(&stamp_path).ok().as_deref() == Some(stamp.as_str()) {
        return Ok(Some(lib));
    }

    job::step("compile metaltri.metallib (xcrun metal)");
    logged(
        Command::new("xcrun")
            .args(["-sdk", "iphoneos", "metal", &format!("-mios-version-min={ios_min}"), "-c"])
            .arg(&shader)
            .arg("-o")
            .arg(&air),
        &ctx.cache.join("logs/guest-metaltri-air.log"),
        "xcrun metal (metaltri.metal)",
        |_| {},
    )?;
    logged(
        Command::new("xcrun").args(["-sdk", "iphoneos", "metallib"]).arg(&air).arg("-o").arg(&lib),
        &ctx.cache.join("logs/guest-metaltri-lib.log"),
        "xcrun metallib (metaltri.air)",
        |_| {},
    )?;
    fs::write(&stamp_path, &stamp).map_err(|e| format!("{}: {e}", stamp_path.display()))?;
    Ok(Some(lib))
}

fn build_unit(ctx: &Ctx, ios: &IosEnv, clang: &Path, allocate: &Path, unit: &GuestUnit) -> Result<Vec<PathBuf>> {
    let stamp = unit_stamp(unit, &ios.sdk, &ios.tbd, &ios.ld_version)?;
    let staged = ctx.cache.join("guest/stage").join(&unit.dest_rel);
    let stamp_path = ctx.cache.join("guest/stamps").join(format!("{}.sha256", unit.cache_key));

    let cached_ok = staged.is_file()
        && fs::read_to_string(&stamp_path).ok().as_deref() == Some(stamp.as_str())
        && fs::read(&staged)
            .ok()
            .is_some_and(|bytes| MachO::parse(&bytes).is_ok_and(|m| m.arch() == unit.expected_arch));

    if !cached_ok {
        if let Some(parent) = staged.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        if let Some(parent) = stamp_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let staged_name = staged.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let staged_tmp = staged.with_file_name(format!(".{staged_name}.{}.tmp", std::process::id()));
        let _ = fs::remove_file(&staged_tmp);
        let temp = job::temp(staged_tmp.clone());

        let mut cmd = Command::new(clang);
        cmd.current_dir(&ctx.root);
        ios.apply(&mut cmd);
        cmd.env("IOS_MIN", &unit.min_ios)
            .env("IOS_TARGET", &unit.target)
            .arg("-target")
            .arg(&unit.target)
            .args(&unit.flags)
            .args(&unit.sources)
            .arg("-o")
            .arg(&staged_tmp);
        let log = ctx.cache.join(format!("logs/guest-{}.log", unit.cache_key));
        logged(&mut cmd, &log, &format!("ios-clang ({})", unit.label), |_| {})?;

        let dsym = PathBuf::from(format!("{}.dSYM", staged_tmp.display()));
        if dsym.exists() {
            let _ = fs::remove_dir_all(&dsym);
        }

        let bytes = fs::read(&staged_tmp).map_err(|e| format!("{}: {e}", staged_tmp.display()))?;
        let macho = MachO::parse(&bytes).map_err(|e| format!("{}: invalid Mach-O: {e:#}", unit.label))?;
        if macho.arch() != unit.expected_arch {
            return Err(format!(
                "{}: built Mach-O arch is {}, expected {}",
                unit.label,
                macho.arch(),
                unit.expected_arch
            ));
        }

        let ent_bytes = match &unit.entitlements {
            Some(path) => Some(fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?),
            None => None,
        };
        let staged_str = staged_tmp.to_str().ok_or_else(|| format!("{}: non-UTF-8 path", staged_tmp.display()))?;
        oneios_ios::sign::sign(staged_str, &unit.sign_id, ent_bytes.as_deref(), allocate)
            .map_err(|e| format!("sign {}: {e:#}", unit.label))?;

        fs::rename(temp.path(), &staged)
            .map_err(|e| format!("{} -> {}: {e}", temp.path().display(), staged.display()))?;
        temp.keep();
        fs::write(&stamp_path, &stamp).map_err(|e| format!("{}: {e}", stamp_path.display()))?;
    }

    let mut outputs = Vec::new();
    let dest = ctx.out.join(&unit.dest_rel);
    copy_into_place(&staged, &dest, 0o755)?;
    outputs.push(dest);

    if let Some((src_plist, dest_plist_rel)) = &unit.plist_copy {
        let dest_plist = ctx.out.join(dest_plist_rel);
        copy_into_place(src_plist, &dest_plist, 0o644)?;
        outputs.push(dest_plist);
    }

    Ok(outputs)
}

pub(crate) fn build(ctx: &Ctx) -> Result<Vec<PathBuf>> {
    let idroid_src = ctx.source()?;
    let parts = resolve_parts(&ctx.guest_parts);
    let clang = ctx.root.join("scripts/ios/ios-clang");
    if !oneios_ios::is_executable(&clang) {
        return Err(format!("missing iOS clang wrapper at {}", clang.display()));
    }
    let ios = IosEnv::load(&ctx.root).map_err(|e| e.to_string())?;
    let allocate = ios_allocator(&ctx.root)?;
    let ios_min = std::env::var("IOS_MIN").unwrap_or_else(|_| "27.0".to_owned());

    let metallib = if parts.contains(&GuestPart::Tests) { resolve_metallib(ctx, &idroid_src, &ios_min)? } else { None };

    let (units, skipped) = plan_units(&idroid_src, &parts, &ios_min, metallib.as_deref())?;
    if !skipped.is_empty() {
        eprintln!(
            "build ikernel: guest: skipping {} (Metal shader compilation needs macOS Xcode or IOS_METALLIB=FILE)",
            skipped.join(", ")
        );
    }

    job::step(&format!("compile & sign iKernel guest ({} binaries)", units.len()));
    let progress = job::Progress::new("build ikernel guest", "binaries", units.len() as u64);
    let results: Vec<Mutex<Option<Vec<PathBuf>>>> = (0..units.len()).map(|_| Mutex::new(None)).collect();
    let indexed: Vec<(usize, &GuestUnit)> = units.iter().enumerate().collect();

    let status = run_parallel(&indexed, ctx.jobs, |(idx, unit)| {
        let built = build_unit(ctx, &ios, &clang, &allocate, unit)?;
        *results[*idx].lock().unwrap() = Some(built);
        progress.add(1);
        Ok(())
    });
    if status.is_ok() {
        progress.finish();
    }
    status?;

    let mut outputs = Vec::new();
    for slot in results {
        if let Some(paths) = slot.into_inner().unwrap() {
            outputs.extend(paths);
        }
    }
    Ok(outputs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_fixture_idroid(root: &Path) {
        for (rel, content) in [
            ("guest/audio/idroid_audio.c", "void IDroidAudio_Create(void) {}\n"),
            (
                "guest/audio/Info.plist",
                "<plist><dict><key>CFBundleIdentifier</key><string>dev.idroid.audio</string></dict></plist>",
            ),
            ("guest/camera/provider.m", "void provider(void) {}\n"),
            ("guest/camera/preview-layer.m", "void preview(void) {}\n"),
            ("guest/clipboard/main.m", "int main(void) { return 0; }\n"),
            (
                "guest/clipboard/Info.plist",
                "<plist><dict><key>CFBundleIdentifier</key><string>dev.idroid.clip</string></dict></plist>",
            ),
            ("guest/dns/idroid-dns.c", "int main(void) { return 0; }\n"),
            (
                "guest/dns/idroid-dns.entitlements",
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.SystemConfiguration.SCDynamicStore-write-access</key>
  <dict><key>keys</key><array>
    <string>State:/Network/Service/dev.idroid.en0/IPv4</string>
    <string>State:/Network/Service/dev.idroid.en0/DNS</string>
  </array></dict>
</dict></plist>"#,
            ),
            ("guest/installer/idroid-installd.m", "int main(void) { return 0; }\n"),
            ("guest/installer/adhoc_sign.h", "// header\n"),
            ("guest/installer/install_registration.h", "// reg\n"),
            ("guest/installer/install_transaction.h", "// txn\n"),
            (
                "guest/installer/entitlements.plist",
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>platform-application</key><true/>
  <key>com.apple.private.security.no-sandbox</key><true/>
</dict></plist>"#,
            ),
            ("tests/guest/hello.c", "int main(void) { return 0; }\n"),
            ("tests/guest/surfaceport.c", "int main(void) { return 0; }\n"),
            ("tests/guest/installtxn.m", "int main(void) { return 0; }\n"),
            ("tests/guest/metaltri.m", "int main(void) { return 0; }\n"),
            ("tests/guest/metaltri.metal", "kernel void k() {}\n"),
            ("tests/abi/abi.h", "// abi\n"),
            ("tests/abi/deadname.c", "int main(void) { return 0; }\n"),
        ] {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, content).unwrap();
        }
    }

    #[test]
    fn resolve_parts_defaults_to_all_and_deduplicates_in_order() {
        assert_eq!(resolve_parts(&[]), DEFAULT_PARTS);
        assert_eq!(
            resolve_parts(&[GuestPart::Installer, GuestPart::Audio, GuestPart::Installer]),
            [GuestPart::Audio, GuestPart::Installer]
        );
    }

    #[test]
    fn test_extra_flags_matches_idroid_script() {
        assert_eq!(
            test_extra_flags("surfaceport", None).unwrap(),
            ["-framework", "CoreFoundation", "-framework", "IOSurface"]
        );
        assert_eq!(test_extra_flags("metaldev", None).unwrap(), ["-framework", "Metal"]);
        assert_eq!(test_extra_flags("tone", None).unwrap(), ["-framework", "AVFAudio"]);
        assert_eq!(test_extra_flags("surfacetiles", None).unwrap(), ["-framework", "IOSurface"]);
        assert_eq!(
            test_extra_flags("atxwrite", None).unwrap(),
            ["-framework", "CoreGraphics", "-framework", "ImageIO", "-framework", "IOSurface"]
        );
        assert!(test_extra_flags("metaltri", None).is_none());
        let with_lib = test_extra_flags("metaltri", Some(Path::new("/cache/metaltri.metallib"))).unwrap();
        assert!(with_lib.iter().any(|f| f == "-Wl,-sectcreate,__DATA,__metallib,/cache/metaltri.metallib"));
        assert!(test_extra_flags("hello", None).unwrap().is_empty());
    }

    #[test]
    fn plan_units_preserves_arches_targets_entitlements_and_paths() {
        let dir = std::env::temp_dir().join(format!("oneios-ikernel-guest-plan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        write_fixture_idroid(&dir);

        let (units, skipped) = plan_units(&dir, &DEFAULT_PARTS, "27.0", None).unwrap();
        assert_eq!(skipped, ["metaltri"]);

        let by_key = |k: &str| units.iter().find(|u| u.cache_key == k).unwrap();

        let audio = by_key("audio");
        assert_eq!(audio.expected_arch, "arm64e");
        assert_eq!(audio.target, "arm64e-apple-ios27.0");
        assert_eq!(audio.sign_id, "dev.idroid.audio");
        assert_eq!(audio.dest_rel, Path::new("guest/Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/iDroidAudio"));
        assert!(audio.plist_copy.is_some());
        assert!(audio.entitlements.is_none());

        let camera = by_key("camera");
        assert_eq!(camera.expected_arch, "arm64e");
        assert_eq!(camera.target, "arm64e-apple-ios16.0");
        assert_eq!(camera.sources.len(), 2);
        assert_eq!(camera.dest_rel, Path::new("guest/System/Library/MediaCapture/ISP.mediacapture"));

        let clip = by_key("clipboard");
        assert_eq!(clip.expected_arch, "arm64");
        assert_eq!(clip.target, "arm64-apple-ios15.0");
        assert_eq!(clip.sign_id, "dev.idroid.clip");
        assert_eq!(clip.dest_rel, Path::new("guest/usr/local/share/idroid/clip/Payload/Clip.app/Clip"));
        assert!(clip.plist_copy.is_some());

        let dns = by_key("dns");
        assert_eq!(dns.expected_arch, "arm64e");
        assert_eq!(dns.dest_rel, Path::new("guest/usr/libexec/idroid-dns"));
        assert!(dns.entitlements.is_some());

        let inst = by_key("installer");
        assert_eq!(inst.expected_arch, "arm64e");
        assert_eq!(inst.dest_rel, Path::new("guest/usr/libexec/idroid-installd"));
        assert!(inst.entitlements.is_some());
        assert_eq!(inst.extra_inputs.len(), 3);

        let txn = by_key("test-installtxn");
        assert_eq!(txn.dest_rel, Path::new("guest/usr/local/bin/installtxn"));
        assert_eq!(txn.extra_inputs.len(), 2);

        let abi = by_key("abi-deadname");
        assert_eq!(abi.dest_rel, Path::new("guest/usr/local/bin/abi-deadname"));
        assert_eq!(abi.sign_id, "abi-deadname");
        assert_eq!(abi.extra_inputs.len(), 1);

        // With a metallib, metaltri is included and not skipped.
        let lib = dir.join("metaltri.metallib");
        fs::write(&lib, b"MTLB").unwrap();
        let (units2, skipped2) = plan_units(&dir, &[GuestPart::Tests], "27.0", Some(&lib)).unwrap();
        assert!(skipped2.is_empty());
        let tri = units2.iter().find(|u| u.cache_key == "test-metaltri").unwrap();
        assert!(tri.extra_inputs.contains(&lib));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unit_stamp_changes_when_inputs_or_toolchain_change() {
        let dir = std::env::temp_dir().join(format!("oneios-ikernel-guest-stamp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        write_fixture_idroid(&dir);

        let (units, _) = plan_units(&dir, &[GuestPart::Installer], "27.0", None).unwrap();
        let u = &units[0];
        let s1 = unit_stamp(u, Path::new("/sdk/27"), Path::new("/tbd"), "956.6").unwrap();
        let s2 = unit_stamp(u, Path::new("/sdk/27"), Path::new("/tbd"), "956.6").unwrap();
        assert_eq!(s1, s2);

        // Changing a sibling header invalidates the stamp.
        fs::write(dir.join("guest/installer/adhoc_sign.h"), "// modified\n").unwrap();
        let s3 = unit_stamp(u, Path::new("/sdk/27"), Path::new("/tbd"), "956.6").unwrap();
        assert_ne!(s1, s3);

        // Changing the SDK path invalidates the stamp.
        let s4 = unit_stamp(u, Path::new("/sdk/28"), Path::new("/tbd"), "956.6").unwrap();
        assert_ne!(s3, s4);

        let _ = fs::remove_dir_all(&dir);
    }
}
