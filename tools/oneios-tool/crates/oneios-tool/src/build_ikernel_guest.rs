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

const DEFAULT_PARTS: [GuestPart; 7] = [
    GuestPart::Audio,
    GuestPart::Camera,
    GuestPart::Clipboard,
    GuestPart::Dns,
    GuestPart::Gpsd,
    GuestPart::Installer,
    GuestPart::Tests,
];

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

fn replace_once(src: &str, needle: &str, replacement: &str, label: &str) -> Result<String> {
    let mut parts = src.splitn(2, needle);
    let head = parts.next().unwrap();
    let Some(tail) = parts.next() else {
        return Err(format!("camera provider patch failed: missing anchor '{label}'"));
    };
    if tail.contains(needle) {
        return Err(format!("camera provider patch failed: ambiguous anchor '{label}'"));
    }
    let mut out = String::with_capacity(head.len() + replacement.len() + tail.len());
    out.push_str(head);
    out.push_str(replacement);
    out.push_str(tail);
    Ok(out)
}

/// Patches upstream iDroid's `guest/camera/provider.m` in our build scratch directory (never touching
/// `out/ref/idroid/`) so `ISP.mediacapture` resolves `CMCapture.framework/<TARGET>/AVCaptureSession.plist`
/// dynamically (V54 on iPhone18,2, D27 on iPhone14,7, or any future target), supplies iOS 27 `ModuleInfo` and
/// `WhiteBalanceGain`, honors `iDroidPortType`, and disables ANE-only SmartStyle/TextureStyle hooks.
pub(crate) fn patch_camera_provider(source: &str) -> Result<String> {
    let mut out = replace_once(
        source,
        "#import <Foundation/Foundation.h>",
        "#import <Foundation/Foundation.h>\n#import <objc/runtime.h>\n#include <stdlib.h>",
        "Foundation import",
    )?;
    out = replace_once(
        &out,
        "  bool front;\n  int control; /* fd + 1 while active, zero-initialized by Core Media */",
        "  bool front;\n  NSString *portType;\n  uint32_t sensorID;\n  int control; /* fd + 1 while active, zero-initialized by Core Media */",
        "StreamState fields",
    )?;
    out = replace_once(
        &out,
        concat!(
            "    @\"SupportedColorSpaces\" : @[ @0 ],\n",
            "    @\"FormatIndex\" : @0,\n",
            "    @\"PortType\" : state->front ? @\"PortTypeFront\" : @\"PortTypeBack\",\n",
            "    @\"UniqueID\" : state->front ? @\"Front Camera\" : @\"Back Camera\"\n",
            "  };"
        ),
        concat!(
            "    @\"SupportedColorSpaces\" : @[ @0 ],\n",
            "    @\"FormatIndex\" : @0,\n",
            "    @\"PortType\" : state->portType ?: (state->front ? @\"PortTypeFront\" : @\"PortTypeBack\"),\n",
            "    @\"UniqueID\" : state->front ? @\"Front Camera\" : @\"Back Camera\",\n",
            "    @\"ModelID\" : state->front ? @\"Front Camera\" : @\"Back Camera\",\n",
            "    @\"LocalizedName\" : state->front ? @\"Front Camera\" : @\"Back Camera\",\n",
            "    @\"Manufacturer\" : @\"Apple Inc.\",\n",
            "    @\"SceneClassifierVersion\" : @0,\n",
            "    @\"WhiteBalanceGain\" : @{@\"RedGain\" : @4096, @\"GreenGain\" : @4096, @\"BlueGain\" : @4096},\n",
            "    @\"ModuleInfo\" : @{\n",
            "      @\"sensorID\" : @(state->sensorID ? state->sensorID : (state->front ? 0x0914u : 0x0903u)),\n",
            "      @\"ModuleLensID\" : @(state->sensorID ? state->sensorID : (state->front ? 0x0914u : 0x0903u)),\n",
            "      @\"ModuleActuatorID\" : @(state->sensorID ? state->sensorID : (state->front ? 0x0914u : 0x0903u)),\n",
            "      @\"ModuleIntegratorID\" : @(state->sensorID ? state->sensorID : (state->front ? 0x0914u : 0x0903u)),\n",
            "      @\"ModuleFocusID\" : @1,\n",
            "      @\"ModuleIRFilterID\" : @0\n",
            "    }\n",
            "  };"
        ),
        "stream_copy values",
    )?;
    out = replace_once(
        &out,
        concat!(
            "          CVBufferSetAttachment(pixel, CFSTR(\"MetadataDictionary\"),\n",
            "                                (CFTypeRef) @{@\"PortType\" : front ? @\"PortTypeFront\" : @\"PortTypeBack\"},\n",
            "                                kCVAttachmentMode_ShouldPropagate);"
        ),
        concat!(
            "          NSString *metaPort = state->portType ?: (front ? @\"PortTypeFront\" : @\"PortTypeBack\");\n",
            "          CVBufferSetAttachment(pixel, CFSTR(\"MetadataDictionary\"),\n",
            "                                (CFTypeRef) @{@\"PortType\" : metaPort},\n",
            "                                kCVAttachmentMode_ShouldPropagate);"
        ),
        "pump MetadataDictionary",
    )?;
    out = replace_once(
        &out,
        "  [state->properties release];\n  state->properties = nil;",
        "  [state->properties release];\n  state->properties = nil;\n  [state->portType release];\n  state->portType = nil;",
        "stream_dispose",
    )?;
    out = replace_once(
        &out,
        concat!(
            "int ISPCaptureDeviceCreate(CFAllocatorRef alloc, CFTypeRef deviceID,\n",
            "                           CFTypeRef *out) {\n",
            "  (void)deviceID;\n",
            "  NSDictionary *profile = [NSDictionary dictionaryWithContentsOfFile:\n",
            "      @\"/System/Library/PrivateFrameworks/CMCapture.framework/D27/AVCaptureSession.plist\"];\n",
            "  NSMutableArray *streams = [NSMutableArray array];\n",
            "  NSArray *devices = profile[@\"AVCaptureDevices\"];\n",
            "  for (NSDictionary *device in devices) {\n",
            "    NSString *name = device[@\"uniqueName\"];\n",
            "    BOOL front = [name isEqualToString:@\"Front Camera\"];\n",
            "    if (!front && ![name isEqualToString:@\"Back Camera\"]) continue;\n",
            "    NSDictionary *formats = device[@\"MultiStream\"][@\"FigCaptureStreamFormats\"];\n",
            "    // Prepared profiles have one physical stream format per wide-angle lens.\n",
            "    NSDictionary *format = formats.count == 1 ? [formats allValues].firstObject : nil;\n",
            "    if (!format) continue;\n",
            "    CFTypeRef stream = NULL;\n",
            "    int err = CMDerivedObjectCreate(alloc, &stream_table, FigCaptureStreamGetClassID(), &stream);\n",
            "    if (err) return err;\n",
            "    struct StreamState *state = CMBaseObjectGetDerivedStorage(stream);\n",
            "    pthread_mutex_init(&state->lock, NULL);\n",
            "    pthread_cond_init(&state->done, NULL);\n",
            "    state->lockInit = true;\n",
            "    state->width = [format[@\"SensorWidth\"] intValue];\n",
            "    state->height = [format[@\"SensorHeight\"] intValue];\n",
            "    state->front = front;\n",
            "    state->properties = [device[@\"iDroidLensProperties\"] mutableCopy];\n",
            "    [streams addObject:(id)stream];\n",
            "    CFRelease(stream);\n",
            "  }"
        ),
        concat!(
            "static int oneios_ret_zero_int(id self, SEL _cmd) {\n",
            "  (void)self;\n",
            "  (void)_cmd;\n",
            "  return 0;\n",
            "}\n",
            "static BOOL oneios_ret_false_bool(id self, SEL _cmd) {\n",
            "  (void)self;\n",
            "  (void)_cmd;\n",
            "  return NO;\n",
            "}\n",
            "static void oneios_disable_ane_smartstyle(void) {\n",
            "  static bool done = false;\n",
            "  if (done) return;\n",
            "  done = true;\n",
            "  static const struct {\n",
            "    const char *cls;\n",
            "    const char *sel;\n",
            "    bool isInt;\n",
            "  } hooks[] = {\n",
            "    {\"FigCaptureSourceCommonSettings\", \"smartStyleRenderingVersion\", true},\n",
            "    {\"FigCaptureSourceCommonSettings\", \"textureStyleRenderingVersion\", true},\n",
            "    {\"FigCaptureSourceVideoFormat\", \"isSmartStyleRenderingSupported\", false},\n",
            "    {\"FigCaptureSourceVideoFormat\", \"isTextureStyleSupported\", false},\n",
            "    {\"FigCaptureSessionConfiguration\", \"smartStyleRenderingEnabled\", false},\n",
            "    {\"FigCaptureSessionConfiguration\", \"smartStyleReversibilityEnabled\", false},\n",
            "    {\"FigCaptureSessionConfiguration\", \"textureStyleEnabled\", false},\n",
            "    {\"FigCaptureSessionParsedConfiguration\", \"smartStyleRenderingEnabled\", false},\n",
            "    {\"FigCaptureSessionParsedConfiguration\", \"smartStyleReversibilityEnabled\", false},\n",
            "    {\"FigCaptureSessionParsedConfiguration\", \"textureStyleEnabled\", false},\n",
            "  };\n",
            "  unsigned patched = 0;\n",
            "  for (size_t i = 0; i < sizeof(hooks) / sizeof(hooks[0]); i++) {\n",
            "    Class c = objc_getClass(hooks[i].cls);\n",
            "    if (!c) continue;\n",
            "    Method m = class_getInstanceMethod(c, sel_registerName(hooks[i].sel));\n",
            "    if (!m) continue;\n",
            "    method_setImplementation(m, hooks[i].isInt ? (IMP)oneios_ret_zero_int : (IMP)oneios_ret_false_bool);\n",
            "    patched++;\n",
            "  }\n",
            "  if (patched > 0)\n",
            "    fprintf(stderr, \"camera-provider disabled ANE SmartStyle/TextureStyle (%u hooks)\\n\", patched);\n",
            "}\n",
            "static void oneios_add_target(NSMutableArray *targets, NSString *raw) {\n",
            "  NSString *val = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];\n",
            "  if (!val.length) return;\n",
            "  if (![targets containsObject:val]) [targets addObject:val];\n",
            "  if ([val hasSuffix:@\"AP\"] && val.length > 2) {\n",
            "    NSString *s = [val substringToIndex:val.length - 2];\n",
            "    if (![targets containsObject:s]) [targets addObject:s];\n",
            "  } else if ([val hasSuffix:@\"DEV\"] && val.length > 3) {\n",
            "    NSString *s = [val substringToIndex:val.length - 3];\n",
            "    if (![targets containsObject:s]) [targets addObject:s];\n",
            "  }\n",
            "}\n",
            "static NSDictionary *oneios_load_camera_profile(NSString **outDir) {\n",
            "  NSString *base = @\"/System/Library/PrivateFrameworks/CMCapture.framework\";\n",
            "  NSMutableArray *targets = [NSMutableArray array];\n",
            "  NSString *ident = [NSString stringWithContentsOfFile:@\"/System/Library/Caches/idroid/identity\"\n",
            "                                              encoding:NSUTF8StringEncoding\n",
            "                                                 error:nil];\n",
            "  if (ident.length) {\n",
            "    NSArray *lines = [ident componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];\n",
            "    for (NSString *prefix in @[@\"target_type=\", @\"board=\"]) {\n",
            "      for (NSString *line in lines) {\n",
            "        if ([line hasPrefix:prefix])\n",
            "          oneios_add_target(targets, [line substringFromIndex:prefix.length]);\n",
            "      }\n",
            "    }\n",
            "  }\n",
            "  oneios_add_target(targets, @\"V54\");\n",
            "  oneios_add_target(targets, @\"D27\");\n",
            "  NSFileManager *fm = [NSFileManager defaultManager];\n",
            "  for (NSString *target in targets) {\n",
            "    NSString *dir = [base stringByAppendingPathComponent:target];\n",
            "    NSString *path = [dir stringByAppendingPathComponent:@\"AVCaptureSession.plist\"];\n",
            "    if ([fm fileExistsAtPath:path]) {\n",
            "      NSDictionary *dict = [NSDictionary dictionaryWithContentsOfFile:path];\n",
            "      if (dict) {\n",
            "        if (outDir) *outDir = dir;\n",
            "        fprintf(stderr, \"camera-provider profile %s\\n\", path.UTF8String);\n",
            "        return dict;\n",
            "      }\n",
            "    }\n",
            "  }\n",
            "  NSArray *entries = [[fm contentsOfDirectoryAtPath:base error:nil]\n",
            "      sortedArrayUsingSelector:@selector(compare:)];\n",
            "  NSDictionary *fallbackDict = nil;\n",
            "  NSString *fallbackDir = nil;\n",
            "  NSString *fallbackPath = nil;\n",
            "  for (NSString *entry in entries) {\n",
            "    NSString *dir = [base stringByAppendingPathComponent:entry];\n",
            "    NSString *path = [dir stringByAppendingPathComponent:@\"AVCaptureSession.plist\"];\n",
            "    if (![fm fileExistsAtPath:path]) continue;\n",
            "    NSDictionary *dict = [NSDictionary dictionaryWithContentsOfFile:path];\n",
            "    if (!dict) continue;\n",
            "    NSArray *devs = dict[@\"AVCaptureDevices\"];\n",
            "    for (NSDictionary *d in devs) {\n",
            "      if ([d isKindOfClass:[NSDictionary class]] && d[@\"iDroidLensProperties\"]) {\n",
            "        if (outDir) *outDir = dir;\n",
            "        fprintf(stderr, \"camera-provider profile %s\\n\", path.UTF8String);\n",
            "        return dict;\n",
            "      }\n",
            "    }\n",
            "    if (!fallbackDict) {\n",
            "      fallbackDict = dict;\n",
            "      fallbackDir = dir;\n",
            "      fallbackPath = path;\n",
            "    }\n",
            "  }\n",
            "  if (fallbackDict) {\n",
            "    if (outDir) *outDir = fallbackDir;\n",
            "    fprintf(stderr, \"camera-provider profile %s\\n\", fallbackPath.UTF8String);\n",
            "  }\n",
            "  return fallbackDict;\n",
            "}\n",
            "static uint32_t oneios_parse_sensor_id(id val) {\n",
            "  if ([val isKindOfClass:[NSNumber class]]) return (uint32_t)[(NSNumber *)val unsignedIntValue];\n",
            "  if ([val isKindOfClass:[NSString class]]) {\n",
            "    unsigned long parsed = strtoul([(NSString *)val UTF8String], NULL, 0);\n",
            "    if (parsed > 0 && parsed <= 0xFFFFFFFFUL) return (uint32_t)parsed;\n",
            "  }\n",
            "  return 0;\n",
            "}\n",
            "static uint32_t oneios_default_sensor_id(NSString *modelDir, NSString *portType, bool front) {\n",
            "  if (modelDir.length) {\n",
            "    NSDictionary *setup = [NSDictionary dictionaryWithContentsOfFile:\n",
            "        [modelDir stringByAppendingPathComponent:@\"CameraSetup.plist\"]];\n",
            "    NSDictionary *defaults = setup[@\"DefaultSensorIDs\"];\n",
            "    if ([defaults isKindOfClass:[NSDictionary class]]) {\n",
            "      uint32_t sid = oneios_parse_sensor_id(defaults[portType]);\n",
            "      if (sid) return sid;\n",
            "      if (front) {\n",
            "        sid = oneios_parse_sensor_id(defaults[@\"PortTypeFrontSuperWide\"]);\n",
            "        if (sid) return sid;\n",
            "        sid = oneios_parse_sensor_id(defaults[@\"PortTypeFront\"]);\n",
            "        if (sid) return sid;\n",
            "      }\n",
            "    }\n",
            "  }\n",
            "  return front ? 0x0914u : 0x0903u;\n",
            "}\n",
            "int ISPCaptureDeviceCreate(CFAllocatorRef alloc, CFTypeRef deviceID,\n",
            "                           CFTypeRef *out) {\n",
            "  (void)deviceID;\n",
            "  oneios_disable_ane_smartstyle();\n",
            "  NSString *modelDir = nil;\n",
            "  NSDictionary *profile = oneios_load_camera_profile(&modelDir);\n",
            "  NSMutableArray *streams = [NSMutableArray array];\n",
            "  NSArray *devices = profile[@\"AVCaptureDevices\"];\n",
            "  for (NSDictionary *device in devices) {\n",
            "    NSString *name = device[@\"uniqueName\"];\n",
            "    BOOL front = [name isEqualToString:@\"Front Camera\"] || [name isEqualToString:@\"Front Ultra Wide Camera\"];\n",
            "    if (!front && ![name isEqualToString:@\"Back Camera\"]) continue;\n",
            "    NSDictionary *formats = device[@\"MultiStream\"][@\"FigCaptureStreamFormats\"];\n",
            "    // Prepared profiles have one physical stream format per wide-angle lens.\n",
            "    NSDictionary *format = formats.count == 1 ? [formats allValues].firstObject : nil;\n",
            "    if (!format) continue;\n",
            "    CFTypeRef stream = NULL;\n",
            "    int err = CMDerivedObjectCreate(alloc, &stream_table, FigCaptureStreamGetClassID(), &stream);\n",
            "    if (err) return err;\n",
            "    struct StreamState *state = CMBaseObjectGetDerivedStorage(stream);\n",
            "    pthread_mutex_init(&state->lock, NULL);\n",
            "    pthread_cond_init(&state->done, NULL);\n",
            "    state->lockInit = true;\n",
            "    state->width = [format[@\"SensorWidth\"] intValue];\n",
            "    state->height = [format[@\"SensorHeight\"] intValue];\n",
            "    state->front = front;\n",
            "    NSString *port = [device[@\"iDroidPortType\"] isKindOfClass:[NSString class]]\n",
            "        ? device[@\"iDroidPortType\"]\n",
            "        : (front ? @\"PortTypeFront\" : @\"PortTypeBack\");\n",
            "    state->portType = [port copy];\n",
            "    state->sensorID = oneios_default_sensor_id(modelDir, state->portType, front);\n",
            "    state->properties = [device[@\"iDroidLensProperties\"] mutableCopy];\n",
            "    [streams addObject:(id)stream];\n",
            "    CFRelease(stream);\n",
            "  }"
        ),
        "ISPCaptureDeviceCreate",
    )?;
    Ok(out)
}

fn prepare_camera_provider(cache: &Path, src: &Path) -> Result<PathBuf> {
    let raw = fs::read_to_string(src).map_err(|e| format!("{}: {e}", src.display()))?;
    let patched = patch_camera_provider(&raw)?;
    let dst = cache.join("guest/camera/provider.m");
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    if fs::read_to_string(&dst).ok().as_deref() != Some(patched.as_str()) {
        fs::write(&dst, &patched).map_err(|e| format!("{}: {e}", dst.display()))?;
    }
    Ok(dst)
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
    repo_root: &Path,
    idroid_src: &Path,
    cache: &Path,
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
                let upstream_provider = require_file(&idroid_src.join("guest/camera/provider.m"))?;
                let provider = prepare_camera_provider(cache, &upstream_provider)?;
                let preview = require_file(&idroid_src.join("guest/camera/preview-layer.m"))?;
                units.push(GuestUnit {
                    cache_key: "camera".into(),
                    label: "ISP.mediacapture".into(),
                    sources: vec![provider, preview],
                    extra_inputs: vec![upstream_provider],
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
            GuestPart::Gpsd => {
                let dir = repo_root.join("userland/ikernel-gpsd");
                let proto = require_file(&dir.join("coregps_proto.c"))?;
                let main = require_file(&dir.join("ikernel-gpsd.m"))?;
                let hdr = require_file(&dir.join("coregps_proto.h"))?;
                let ent = require_file(&dir.join("entitlements.plist"))?;
                units.push(GuestUnit {
                    cache_key: "gpsd".into(),
                    label: "ikernel-gpsd".into(),
                    sources: vec![proto, main],
                    extra_inputs: vec![hdr],
                    entitlements: Some(ent),
                    plist_copy: None,
                    dest_rel: PathBuf::from("guest/usr/libexec/ikernel-gpsd"),
                    expected_arch: "arm64e",
                    min_ios: ios_min.to_owned(),
                    target: target27.clone(),
                    flags: ["-O2", "-Wall", "-Wextra", "-fobjc-arc", "-framework", "Foundation"]
                        .into_iter()
                        .map(str::to_owned)
                        .collect(),
                    sign_id: "com.apple.gpsd".into(),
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

fn audio_plugin_include_dir(ctx: &Ctx, ios_sdk: &Path) -> Option<PathBuf> {
    if ios_sdk.join("System/Library/Frameworks/CoreAudio.framework/Headers/AudioServerPlugIn.h").is_file() {
        return None;
    }
    // iPhoneOS 26.x SDKs omit AudioServerPlugIn.h / AudioHardwareBase.h even though iOS's
    // CoreAudio HAL implements the same ABI; borrow those two headers from the sibling MacOSX.sdk
    // inside the same Platforms directory when present.
    let platforms = ios_sdk.parent()?.parent()?.parent()?.parent()?;
    let mac_headers = platforms.join(
        "MacOSX.platform/Developer/SDKs/MacOSX.sdk/System/Library/Frameworks/CoreAudio.framework/Versions/A/Headers",
    );
    let asp = mac_headers.join("AudioServerPlugIn.h");
    let ahb = mac_headers.join("AudioHardwareBase.h");
    if !asp.is_file() || !ahb.is_file() {
        return None;
    }
    let inc_root = ctx.cache.join("guest/include");
    let ca_dir = inc_root.join("CoreAudio");
    fs::create_dir_all(&ca_dir).ok()?;
    for (name, src) in [("AudioServerPlugIn.h", asp), ("AudioHardwareBase.h", ahb)] {
        let dst = ca_dir.join(name);
        if fs::read_link(&dst).ok().as_deref() != Some(src.as_path()) {
            let _ = fs::remove_file(&dst);
            #[cfg(unix)]
            std::os::unix::fs::symlink(&src, &dst).ok()?;
        }
    }
    Some(inc_root)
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
        cmd.env("IOS_MIN", &unit.min_ios).env("IOS_TARGET", &unit.target).arg("-target").arg(&unit.target);
        if unit.cache_key == "audio" {
            if let Some(inc_dir) = audio_plugin_include_dir(ctx, &ios.sdk) {
                cmd.arg("-isystem").arg(inc_dir);
            }
        }
        cmd.args(&unit.flags).args(&unit.sources).arg("-o").arg(&staged_tmp);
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

    let (units, skipped) = plan_units(&ctx.root, &idroid_src, &ctx.cache, &parts, &ios_min, metallib.as_deref())?;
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
            (
                "guest/camera/provider.m",
                concat!(
                    "#import <Foundation/Foundation.h>\n",
                    "struct StreamState {\n",
                    "  bool front;\n",
                    "  int control; /* fd + 1 while active, zero-initialized by Core Media */\n",
                    "};\n",
                    "static void s(void) {\n",
                    "  NSDictionary *values = @{\n",
                    "    @\"SupportedColorSpaces\" : @[ @0 ],\n",
                    "    @\"FormatIndex\" : @0,\n",
                    "    @\"PortType\" : state->front ? @\"PortTypeFront\" : @\"PortTypeBack\",\n",
                    "    @\"UniqueID\" : state->front ? @\"Front Camera\" : @\"Back Camera\"\n",
                    "  };\n",
                    "          CVBufferSetAttachment(pixel, CFSTR(\"MetadataDictionary\"),\n",
                    "                                (CFTypeRef) @{@\"PortType\" : front ? @\"PortTypeFront\" : @\"PortTypeBack\"},\n",
                    "                                kCVAttachmentMode_ShouldPropagate);\n",
                    "  [state->properties release];\n",
                    "  state->properties = nil;\n",
                    "}\n",
                    "int ISPCaptureDeviceCreate(CFAllocatorRef alloc, CFTypeRef deviceID,\n",
                    "                           CFTypeRef *out) {\n",
                    "  (void)deviceID;\n",
                    "  NSDictionary *profile = [NSDictionary dictionaryWithContentsOfFile:\n",
                    "      @\"/System/Library/PrivateFrameworks/CMCapture.framework/D27/AVCaptureSession.plist\"];\n",
                    "  NSMutableArray *streams = [NSMutableArray array];\n",
                    "  NSArray *devices = profile[@\"AVCaptureDevices\"];\n",
                    "  for (NSDictionary *device in devices) {\n",
                    "    NSString *name = device[@\"uniqueName\"];\n",
                    "    BOOL front = [name isEqualToString:@\"Front Camera\"];\n",
                    "    if (!front && ![name isEqualToString:@\"Back Camera\"]) continue;\n",
                    "    NSDictionary *formats = device[@\"MultiStream\"][@\"FigCaptureStreamFormats\"];\n",
                    "    // Prepared profiles have one physical stream format per wide-angle lens.\n",
                    "    NSDictionary *format = formats.count == 1 ? [formats allValues].firstObject : nil;\n",
                    "    if (!format) continue;\n",
                    "    CFTypeRef stream = NULL;\n",
                    "    int err = CMDerivedObjectCreate(alloc, &stream_table, FigCaptureStreamGetClassID(), &stream);\n",
                    "    if (err) return err;\n",
                    "    struct StreamState *state = CMBaseObjectGetDerivedStorage(stream);\n",
                    "    pthread_mutex_init(&state->lock, NULL);\n",
                    "    pthread_cond_init(&state->done, NULL);\n",
                    "    state->lockInit = true;\n",
                    "    state->width = [format[@\"SensorWidth\"] intValue];\n",
                    "    state->height = [format[@\"SensorHeight\"] intValue];\n",
                    "    state->front = front;\n",
                    "    state->properties = [device[@\"iDroidLensProperties\"] mutableCopy];\n",
                    "    [streams addObject:(id)stream];\n",
                    "    CFRelease(stream);\n",
                    "  }\n",
                    "  return 0;\n",
                    "}\n"
                ),
            ),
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
            ("userland/ikernel-gpsd/coregps_proto.h", "int cg(void);\n"),
            ("userland/ikernel-gpsd/coregps_proto.c", "#include \"coregps_proto.h\"\nint cg(void) { return 0; }\n"),
            ("userland/ikernel-gpsd/ikernel-gpsd.m", "int main(void) { return 0; }\n"),
            ("userland/ikernel-gpsd/entitlements.plist", "<plist><dict/></plist>"),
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

        let cache = dir.join("cache");
        let (units, skipped) = plan_units(&dir, &dir, &cache, &DEFAULT_PARTS, "27.0", None).unwrap();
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
        assert_eq!(camera.sources[0], cache.join("guest/camera/provider.m"));
        assert_eq!(camera.dest_rel, Path::new("guest/System/Library/MediaCapture/ISP.mediacapture"));
        let patched_provider = fs::read_to_string(&camera.sources[0]).unwrap();
        assert!(patched_provider.contains("oneios_load_camera_profile"));
        assert!(patched_provider.contains("oneios_disable_ane_smartstyle"));
        assert!(patched_provider.contains("ModuleInfo"));
        assert!(patched_provider.contains("WhiteBalanceGain"));
        assert!(!patched_provider.contains("CMCapture.framework/D27/AVCaptureSession.plist"));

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

        let gpsd = by_key("gpsd");
        assert_eq!(gpsd.expected_arch, "arm64e");
        assert_eq!(gpsd.dest_rel, Path::new("guest/usr/libexec/ikernel-gpsd"));
        assert_eq!(gpsd.sign_id, "com.apple.gpsd");
        assert!(gpsd.entitlements.is_some());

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
        let (units2, skipped2) = plan_units(&dir, &dir, &cache, &[GuestPart::Tests], "27.0", Some(&lib)).unwrap();
        assert!(skipped2.is_empty());
        let tri = units2.iter().find(|u| u.cache_key == "test-metaltri").unwrap();
        assert!(tri.extra_inputs.contains(&lib));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn patch_camera_provider_fails_loudly_on_missing_anchor() {
        assert!(patch_camera_provider("void provider(void) {}\n").is_err());
    }

    #[test]
    fn unit_stamp_changes_when_inputs_or_toolchain_change() {
        let dir = std::env::temp_dir().join(format!("oneios-ikernel-guest-stamp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        write_fixture_idroid(&dir);

        let cache = dir.join("cache");
        let (units, _) = plan_units(&dir, &dir, &cache, &[GuestPart::Installer], "27.0", None).unwrap();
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
