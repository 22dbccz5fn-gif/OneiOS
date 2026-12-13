// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};

use plist::{Dictionary, Value};

use crate::flags::FlagSet;
use crate::launchd::{disabled_labels, ensure_own_jobs, is_watch, prune_launchd_cache, LAUNCHD_REENABLED_LABELS};
use crate::plistx::{b, dict, int, marshal_xml_indent, s, str_field, unmarshal, write_plist};
use crate::util::{
    chmod, errno_text, errorf, last_lines, mkdir_all, path_err, read_file, remove, remove_all, rename, symlink, touch,
    write_file_atomic, Error, Result,
};

/// Prepare the restore-time Data tree, preserving files that the guest has created.
pub fn prepare_data(root: &Path, ikernel: &str, lockscreen: bool) -> Result<()> {
    let v = root.join("private/var");
    let xarts = root.join("private/xarts");
    mkdir_all(&xarts, 0o755)?;
    touch(xarts.join("6B0E3C9A-1D27-4F2A-9C11-D27A00000001.gl"))?;
    for dir in [
        "tmp",
        "vm",
        "boot",
        "containers/Shared/SystemGroup",
        "containers/Data/System",
        "containers/Bundle/Application",
        "mobile/Library/Preferences",
        "mobile/Library/Caches",
        "mobile/Media",
        "root/Library/Preferences",
        "root/Library/Caches",
        "db/timezone",
        "run/lockdown",
        "logs/CrashReporter",
        "installd/Library/Caches",
        "keybags",
    ] {
        mkdir_all(v.join(dir), 0o755)?;
    }
    chmod(v.join("tmp"), 0o1777)?;
    chmod(v.join("keybags"), 0o700)?;
    let localtime = v.join("db/timezone/localtime");
    let _ = remove(&localtime);
    symlink("/usr/share/zoneinfo/UTC", &localtime)?;
    make_disk(root, ikernel)?;

    let persona = v.join("keybags/persona.kb");
    if fs::symlink_metadata(&persona).is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound) {
        write_plist(
            &persona,
            &dict([
                ("UsePersonaManifestVersion", int(1)),
                ("UsePersonaGenerationID", int(1)),
                ("UserPersonaDictionary", dict([])),
            ]),
        )?;
    }

    let prefs = v.join("mobile/Library/Preferences");
    let setup_date = plist::Date::from_xml_format("2026-12-01T00:00:00Z").map_err(|err| errorf!("plist: {err}"))?;
    write_plist(
        prefs.join("com.apple.purplebuddy.plist"),
        &dict([
            ("SetupDone", b(true)),
            ("SetupFinishedAllSteps", b(true)),
            ("SetupState", s("SetupUsingAssistant")),
            ("SetupVersion", int(11)),
            ("ForceNoBuddy", b(true)),
            ("SetupLastExit", Value::Date(setup_date)),
            ("setupMigratorVersion", int(13)),
            ("HSA2UpgradeMiniBuddy3Ran", b(true)),
            ("PaymentMiniBuddy4Ran", b(true)),
            ("Language", s("en-US")),
            ("Locale", s("en_US")),
        ]),
    )?;
    let watch = is_watch(root);
    if watch {
        write_plist(
            prefs.join("com.apple.nanobuddy.plist"),
            &dict([("ForceNoBuddy", b(true)), ("SetupDone", b(true))]),
        )?;
    }

    let managed = v.join("Managed Preferences/mobile");
    mkdir_all(&managed, 0o755)?;
    let springboard = managed.join("com.apple.springboard.plist");
    if lockscreen {
        let _ = remove(springboard);
    } else {
        write_plist(springboard, &dict([("SBDontLockEver", b(true))]))?;
    }
    let ca_fb_prefs = dict([
        ("CAEnableDeepFramebuffer", b(false)),
        ("CAEnableFramebufferCompression", b(false)),
        ("CAEnableIOSurfaceCompression", b(false)),
    ]);
    let ca_medina_prefs = dict([("CAEnableMedina", b(false))]);
    let root_prefs = v.join("root/Library/Preferences");
    let sys_prefs = v.join("preferences");
    mkdir_all(&root_prefs, 0o755)?;
    mkdir_all(&sys_prefs, 0o755)?;
    // backboardd reads /private/var/preferences/.GlobalPreferences.plist and its own per-user
    // domains rather than Managed Preferences; without disabling 10-bit/compressed framebuffers
    // its swaps are rejected, and on Medina (Dynamic Island) devices like iPhone18,2 (24B156)
    // SpringBoard aborts with CASecureIndicatorLayerInvalidName unless CAEnableMedina is false.
    write_plist(prefs.join("com.apple.backboardd.plist"), &ca_fb_prefs)?;
    write_plist(root_prefs.join("com.apple.backboardd.plist"), &ca_fb_prefs)?;
    write_plist(sys_prefs.join(".GlobalPreferences.plist"), &ca_fb_prefs)?;
    write_plist(prefs.join("com.apple.coreanimation.plist"), &ca_medina_prefs)?;
    write_plist(root_prefs.join("com.apple.coreanimation.plist"), &ca_medina_prefs)?;
    write_plist(managed.join("com.apple.coreanimation.plist"), &ca_medina_prefs)?;
    write_plist(managed.join(".GlobalPreferences.plist"), &ca_fb_prefs)?;
    apply_hosted_ios_prefs(&v)?;
    stage_system_apps(root)?;
    mark_migrated(root, &v)?;
    prune_launchd_cache(root)?;
    ensure_own_jobs(root)?;
    disable_daemons(&v.join("db/com.apple.xpc.launchd"), watch)
}

fn merge_plist_entries(path: impl AsRef<Path>, entries: &[(&str, Value)]) -> Result<()> {
    let path = path.as_ref();
    let mut map = match read_file(path) {
        Ok(raw) => unmarshal(&raw).ok().and_then(Value::into_dictionary).unwrap_or_else(Dictionary::new),
        Err(err) if err.is_not_exist() => Dictionary::new(),
        Err(err) => return Err(err),
    };
    for (k, v) in entries {
        map.insert((*k).to_string(), v.clone());
    }
    write_plist(path, &Value::Dictionary(map))
}

/// Ported hosted OneiOS `userland/config/prefs.toml` preferences for iPhone18,2 (24B156):
/// prevents 10 s `0x8BADF00D` watchdog kills on PosterBoard/SpringBoard extensions, prevents
/// the `AFDictationConnection` 105% CPU keyboard spin loop when `assistantd` is disabled,
/// disables mini-buddy prompts, and keeps the display awake while running.
pub fn apply_hosted_ios_prefs(v: &Path) -> Result<()> {
    let prefs = v.join("mobile/Library/Preferences");
    mkdir_all(&prefs, 0o755)?;

    let poster_exceptions = dict([
        ("com.apple.purplebuddy", Value::Real(100.0)),
        ("com.apple.WallpaperKit.CollectionsPoster", Value::Real(100.0)),
        ("com.apple.MercuryPoster", Value::Real(100.0)),
        ("com.apple.NanoUniverse.AegirProxyApp.AegirPoster", Value::Real(100.0)),
        ("com.apple.Posters.WeatherPosterApp.WeatherPoster", Value::Real(100.0)),
    ]);

    merge_plist_entries(
        prefs.join(".GlobalPreferences.plist"),
        &[
            ("CAEnableDeepFramebuffer", b(false)),
            ("CAEnableFramebufferCompression", b(false)),
            ("CAEnableIOSurfaceCompression", b(false)),
            ("BKNoWatchdogs", b(true)),
        ],
    )?;
    merge_plist_entries(
        prefs.join("com.apple.springboard.plist"),
        &[
            ("BKNoWatchdogs", b(true)),
            ("FBLaunchWatchdogExceptions", poster_exceptions.clone()),
            ("MCForceShowCloudConfigurationUI", b(false)),
            ("FBLaunchWatchdogScale", Value::Real(4.0)),
            ("SBDisableAutoDim", b(true)),
            ("SBDontDimOrLockOnAC", b(true)),
            ("SBDisableIdleSleep", b(true)),
            ("SBMinimumLockscreenIdleTime", int(2_147_483_647)),
        ],
    )?;
    merge_plist_entries(
        prefs.join("com.apple.frontboard.plist"),
        &[
            ("BKNoWatchdogs", b(true)),
            ("FBLaunchWatchdogExceptions", poster_exceptions.clone()),
            ("FBLaunchWatchdogScale", Value::Real(4.0)),
        ],
    )?;
    merge_plist_entries(
        prefs.join("com.apple.PosterBoard.plist"),
        &[
            ("BKNoWatchdogs", b(true)),
            ("FBLaunchWatchdogExceptions", poster_exceptions),
            ("FBLaunchWatchdogScale", Value::Real(4.0)),
        ],
    )?;
    merge_plist_entries(prefs.join("com.apple.assistant.support.plist"), &[("Offline Dictation Status", dict([]))])?;
    merge_plist_entries(
        prefs.join("com.apple.purplebuddy.notbackedup.plist"),
        &[
            ("ShouldRunDiagnosticsMiniBuddy", b(false)),
            ("ShouldRunHSA2MiniBuddy", b(false)),
            ("ShouldRunKeychainSyncMiniBuddy", b(false)),
            ("ShouldRunMesaMiniBuddy", b(false)),
            ("ShouldRunPaymentMiniBuddy", b(false)),
            ("ShouldRunStandardMiniBuddy", b(false)),
            ("SilentICDPUpgrade", b(false)),
        ],
    )?;
    Ok(())
}

const PRUNED_POSTER_APPS: &[&str] = &[
    "AegirProxyApp.app",
    "EmojiPoster.app",
    "GradientPoster.app",
    "KaleidoscopePosterApp.app",
    "PridePosterApp.app",
    "UnityPosterApp.app",
    "WeatherPosterApp.app",
];

fn move_replace(src: &Path, dst: &Path) -> Result<()> {
    mkdir_all(dst.parent().unwrap_or(Path::new("")), 0o755)?;
    if fs::symlink_metadata(dst).is_ok() {
        remove_all(dst)?;
    }
    rename(src, dst)
}

fn stage_system_apps(root: &Path) -> Result<()> {
    let staged = root.join("private/var/staged_system_apps");
    let pruned = staged.join(".pruned");
    let apps = root.join("Applications");
    match fs::read_dir(&staged).map_err(path_err("open", &staged)) {
        Ok(entries) => {
            let mut names = entries
                .map(|entry| entry.map(|entry| entry.file_name()))
                .collect::<std::io::Result<Vec<_>>>()
                .map_err(path_err("readdirent", &staged))?;
            names.sort_unstable();
            for name in names {
                let text = name.to_string_lossy();
                if text.ends_with(".app") {
                    let dst = if PRUNED_POSTER_APPS.contains(&text.as_ref()) { &pruned } else { &apps };
                    move_replace(&staged.join(&name), &dst.join(&name))?;
                }
            }
        }
        Err(err) if err.is_not_exist() => {}
        Err(err) => return Err(err),
    }
    for name in PRUNED_POSTER_APPS {
        let src = apps.join(name);
        if fs::symlink_metadata(&src).is_ok() {
            move_replace(&src, &pruned.join(name))?;
        }
    }
    Ok(())
}

fn mark_migrated(root: &Path, v: &Path) -> Result<()> {
    let path = v.join("mobile/Library/Preferences/com.apple.migration.plist");
    if fs::symlink_metadata(&path).is_ok() {
        return Ok(());
    }
    let raw = read_file(root.join("System/Library/CoreServices/SystemVersion.plist"))
        .map_err(|err| err.wrap("read SystemVersion.plist"))?;
    let version = unmarshal(&raw).map_err(|err| err.wrap("parse SystemVersion.plist"))?;
    let build = str_field(&version, "ProductBuildVersion");
    if build.is_empty() {
        return Err(errorf!("SystemVersion.plist: missing ProductBuildVersion"));
    }
    write_plist(
        path,
        &dict([
            ("DMLastMigrationResults", dict([("buildVersion", s(&build)), ("success", b(true))])),
            (
                "DMUserDataDisposition",
                dict([
                    ("EraseIsRapidReturnToService", b(false)),
                    ("SyntheticDidUpgrade", b(false)),
                    ("buildVersion", s(&build)),
                ]),
            ),
            ("LastSystemVersion", s(&build)),
        ]),
    )
}

fn make_disk(root: &Path, ikernel: &str) -> Result<()> {
    let parent = root.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let disks = parent.join("disks");
    let image = disks.join("disk0s1");
    if fs::metadata(&image).is_ok_and(|info| info.len() > 0) {
        return Ok(());
    }
    mkdir_all(&disks, 0o755)?;
    File::create(&image).map_err(path_err("open", &image))?.set_len(128 << 30).map_err(path_err("truncate", &image))?;

    let scratch = parent.join("fwprep-scratch");
    let _ = remove_all(&scratch);
    mkdir_all(&scratch, 0o755)?;
    let mut cmd = Command::new(ikernel);
    cmd.arg("--root")
        .arg(root)
        .arg("--scratch")
        .arg(&scratch)
        .args(["--panel-port", "0", "/sbin/newfs_apfs", "-C", "-v", "System", "/dev/disk0s1"])
        .current_dir(parent);
    let (out, status) = combined_output(&mut cmd);
    let _ = remove_all(&scratch);
    let mut magic = [0; 4];
    if let Ok(mut disk) = File::open(&image) {
        if disk.seek(SeekFrom::Start(32)).is_ok() {
            let _ = disk.read_exact(&mut magic);
        }
    }
    if &magic != b"NXSB" {
        let _ = remove(&image);
        return Err(errorf!("newfs_apfs did not format disk0s1 ({status}): {}", last_lines(&out, 10)));
    }
    Ok(())
}

fn combined_output(cmd: &mut Command) -> (Vec<u8>, String) {
    let mut run = || -> std::io::Result<_> {
        let (mut read, write) = UnixStream::pair()?;
        let stderr = write.try_clone()?;
        cmd.stdout(Stdio::from(OwnedFd::from(write))).stderr(Stdio::from(OwnedFd::from(stderr)));
        let child = cmd.spawn();
        cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
        let mut child = child?;
        let mut out = Vec::new();
        let read_result = read.read_to_end(&mut out);
        let status = child.wait()?;
        read_result?;
        Ok((out, status))
    };
    match run() {
        Ok((out, status)) => (
            out,
            if status.success() {
                "<nil>".into()
            } else if let Some(code) = status.code() {
                format!("exit status {code}")
            } else {
                status.to_string()
            },
        ),
        Err(err) => (Vec::new(), errno_text(&err)),
    }
}

pub fn disable_daemons(dir: &Path, watch: bool) -> Result<()> {
    mkdir_all(dir, 0o755)?;
    let path = dir.join("disabled.plist");
    let old = match read_file(&path) {
        Ok(raw) => Some(raw),
        Err(err) if err.is_not_exist() => None,
        Err(err) => return Err(err),
    };
    let mut disabled = old
        .as_deref()
        .and_then(|raw| unmarshal(raw).ok())
        .and_then(Value::into_dictionary)
        .unwrap_or_else(Dictionary::new);
    for label in LAUNCHD_REENABLED_LABELS {
        disabled.remove(label);
    }
    for label in disabled_labels(watch) {
        disabled.insert(label.into(), b(true));
    }
    let out = marshal_xml_indent(&Value::Dictionary(disabled))?;
    let migrated = dir.join("disabled.migrated");
    if old.as_deref() == Some(out.as_slice()) && fs::metadata(&migrated).is_ok() {
        return Ok(());
    }
    write_file_atomic(&path, &out)?;
    touch(migrated)
}

pub fn data_cmd(args: &[String]) -> Result<()> {
    let mut flags = FlagSet::new("data");
    flags.string("root", "", "the root");
    flags.string("ikernel", "", "ikernel, which runs the firmware's newfs_apfs for the disk");
    flags.bool("lockscreen", false, "keep the phone's lock screen");
    flags.parse(args)?;
    let root = flags.get_str("root");
    if root.is_empty() || flags.narg() != 0 {
        return Err(Error::Usage);
    }
    let root = Path::new(&root);
    if read_file(root.join("System/Library/CoreServices/SystemVersion.plist"))
        .is_ok_and(|raw| raw.windows(5).any(|window| window == b"macOS"))
    {
        return crate::macos::prepare_macos_data(root);
    }
    let ikernel = flags.get_str("ikernel");
    if ikernel.is_empty() {
        return Err(Error::Usage);
    }
    prepare_data(root, &ikernel, flags.get_bool("lockscreen"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launchd::{
        prune_launchd_cache, LAUNCHD_CORE_KEEP_LABELS, LAUNCHD_DISABLED_APP_EXTENSIONS, LAUNCHD_DISABLED_LABELS,
    };
    use crate::util::testutil::TempDir;
    use std::collections::HashSet;

    #[test]
    fn test_stage_system_apps() {
        let dir = TempDir::new();
        let root = dir.path();
        let staged = root.join("private/var/staged_system_apps");
        fs::create_dir_all(staged.join("Calculator.app")).unwrap();
        fs::write(staged.join("Calculator.app/Info.plist"), b"calc").unwrap();
        fs::create_dir_all(staged.join("EmojiPoster.app")).unwrap();
        fs::write(staged.join(".DS_Store"), b"ignore").unwrap();
        // Pre-existing non-colliding app in /Applications must remain untouched; pre-existing
        // pruned poster proxy apps in /Applications must be moved aside into .pruned.
        fs::create_dir_all(root.join("Applications/Preferences.app")).unwrap();
        fs::create_dir_all(root.join("Applications/PridePosterApp.app")).unwrap();

        stage_system_apps(root).unwrap();
        assert_eq!(fs::read(root.join("Applications/Calculator.app/Info.plist")).unwrap(), b"calc");
        assert!(fs::metadata(staged.join("Calculator.app")).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound));
        for poster in ["EmojiPoster.app", "PridePosterApp.app"] {
            assert!(fs::metadata(root.join("Applications").join(poster))
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound));
            assert!(fs::metadata(staged.join(".pruned").join(poster)).is_ok());
        }
        assert!(fs::metadata(staged.join(".DS_Store")).is_ok());
        assert!(fs::metadata(root.join("Applications/Preferences.app")).is_ok());

        // Second call must be a clean no-op.
        stage_system_apps(root).unwrap();

        // Re-staging over an existing /Applications/<App> replaces cleanly.
        fs::create_dir_all(staged.join("Calculator.app")).unwrap();
        fs::write(staged.join("Calculator.app/Info.plist"), b"calc2").unwrap();
        stage_system_apps(root).unwrap();
        assert_eq!(fs::read(root.join("Applications/Calculator.app/Info.plist")).unwrap(), b"calc2");
    }

    #[test]
    fn test_mark_migrated() {
        let dir = TempDir::new();
        let root = dir.path();
        let v = root.join("private/var");
        fs::create_dir_all(v.join("mobile/Library/Preferences")).unwrap();
        let sys_dir = root.join("System/Library/CoreServices");
        fs::create_dir_all(&sys_dir).unwrap();
        write_plist(
            sys_dir.join("SystemVersion.plist"),
            &dict([("ProductBuildVersion", s("24B156")), ("ProductVersion", s("27.2.1"))]),
        )
        .unwrap();

        mark_migrated(root, &v).unwrap();
        let mig_path = v.join("mobile/Library/Preferences/com.apple.migration.plist");
        let raw = fs::read(&mig_path).unwrap();
        let got = unmarshal(&raw).unwrap();
        let got_dict = got.as_dictionary().unwrap();
        assert_eq!(got_dict.get("LastSystemVersion").and_then(Value::as_string), Some("24B156"));
        let res = got_dict.get("DMLastMigrationResults").and_then(Value::as_dictionary).unwrap();
        assert_eq!(res.get("buildVersion").and_then(Value::as_string), Some("24B156"));
        assert_eq!(res.get("success").and_then(Value::as_boolean), Some(true));

        // Existing migration plist must be preserved across subsequent runs.
        write_plist(&mig_path, &dict([("LastSystemVersion", s("CUSTOM"))])).unwrap();
        mark_migrated(root, &v).unwrap();
        let raw = fs::read(&mig_path).unwrap();
        let got = unmarshal(&raw).unwrap();
        assert_eq!(got.as_dictionary().unwrap().get("LastSystemVersion").and_then(Value::as_string), Some("CUSTOM"));
    }

    #[test]
    fn test_prune_launchd_cache() {
        // Guard against accidental duplicates or overlap between core keep and disabled sets.
        let mut seen = HashSet::new();
        for &lbl in LAUNCHD_DISABLED_LABELS {
            assert!(seen.insert(lbl), "duplicate label {lbl:?} in LAUNCHD_DISABLED_LABELS");
            assert!(
                !LAUNCHD_CORE_KEEP_LABELS.contains(&lbl),
                "label {lbl:?} is in both LAUNCHD_DISABLED_LABELS and LAUNCHD_CORE_KEEP_LABELS"
            );
        }

        let mut seen_ax = HashSet::new();
        for &ax in LAUNCHD_DISABLED_APP_EXTENSIONS {
            assert!(seen_ax.insert(ax), "duplicate appex {ax:?} in LAUNCHD_DISABLED_APP_EXTENSIONS");
        }

        let dir = TempDir::new();
        let root = dir.path();
        // Missing launchd.plist is a clean no-op.
        prune_launchd_cache(root).unwrap();

        let xpc_dir = root.join("System/Library/xpc");
        fs::create_dir_all(&xpc_dir).unwrap();
        let orig_doc = dict([
            ("VersionNumber", Value::Integer(42u64.into())),
            (
                "AppExtensions",
                dict([
                    (
                        "/System/Library/ExtensionKit/Extensions/MercuryPosterExtension.appex",
                        dict([("_executablePath", s("mercury"))]),
                    ),
                    (
                        "/System/Library/ExtensionKit/Extensions/PhotosPosterProvider.appex",
                        dict([("_executablePath", s("photos"))]),
                    ),
                ]),
            ),
            (
                "LaunchDaemons",
                dict([
                    (
                        "/System/Library/LaunchDaemons/com.apple.SpringBoard.plist",
                        dict([
                            ("Label", s("com.apple.SpringBoard")),
                            ("RunAtLoad", b(true)),
                            ("KeepAlive", b(true)),
                            ("MachServices", dict([("com.apple.springboard.services", b(true))])),
                        ]),
                    ),
                    (
                        "/System/Library/LaunchDaemons/com.apple.coreduetd.plist",
                        dict([
                            ("Label", s("com.apple.coreduetd")),
                            ("RunAtLoad", b(true)),
                            ("LaunchEvents", dict([("com.apple.notifyd.matching", dict([]))])),
                            ("MachServices", dict([("com.apple.coreduetd", b(true))])),
                        ]),
                    ),
                    (
                        "/System/Library/LaunchDaemons/com.apple.mobile.installd.plist",
                        dict([
                            ("Label", s("com.apple.mobile.installd")),
                            ("Program", s("/usr/libexec/installd")),
                            ("RunAtLoad", b(true)),
                            ("KeepAlive", dict([("SuccessfulExit", b(false))])),
                            ("LaunchEvents", dict([("com.apple.xpc.activity", dict([]))])),
                            ("MachServices", dict([("com.apple.mobile.installd", b(true))])),
                        ]),
                    ),
                ]),
            ),
        ]);
        let cache_path = xpc_dir.join("launchd.plist");
        write_plist(&cache_path, &orig_doc).unwrap();
        let orig_bytes = fs::read(&cache_path).unwrap();

        prune_launchd_cache(root).unwrap();
        // Original backup preserved byte-for-byte.
        let bak_bytes = fs::read(xpc_dir.join("launchd.plist.orig")).unwrap();
        assert_eq!(bak_bytes, orig_bytes);

        let got = unmarshal(&fs::read(&cache_path).unwrap()).unwrap();
        let got_dict = got.as_dictionary().unwrap();
        let appex = got_dict.get("AppExtensions").and_then(Value::as_dictionary).unwrap();
        assert!(appex.contains_key("/System/Library/ExtensionKit/Extensions/MercuryPosterExtension.appex"));
        assert!(appex.contains_key("/System/Library/ExtensionKit/Extensions/PhotosPosterProvider.appex"));
        let lds = got_dict.get("LaunchDaemons").and_then(Value::as_dictionary).unwrap();

        let sb = lds
            .get("/System/Library/LaunchDaemons/com.apple.SpringBoard.plist")
            .and_then(Value::as_dictionary)
            .unwrap();
        assert_eq!(sb.get("RunAtLoad").and_then(Value::as_boolean), Some(true));
        assert_eq!(sb.get("KeepAlive").and_then(Value::as_boolean), Some(true));

        assert!(!lds.contains_key("/System/Library/LaunchDaemons/com.apple.coreduetd.plist"));

        let inst = lds
            .get("/System/Library/LaunchDaemons/com.apple.mobile.installd.plist")
            .and_then(Value::as_dictionary)
            .unwrap();
        assert_ne!(inst.get("Disabled").and_then(Value::as_boolean), Some(true));
        for k in ["RunAtLoad", "KeepAlive", "LaunchEvents"] {
            assert!(!inst.contains_key(k), "installd still has {k}");
        }
        assert!(inst.get("MachServices").and_then(Value::as_dictionary).is_some());
        assert_eq!(inst.get("Program").and_then(Value::as_string), Some("/usr/libexec/installd"));

        // Second call with matching stamp is a clean no-op; removing stamp re-prunes from .orig.
        prune_launchd_cache(root).unwrap();
        fs::remove_file(xpc_dir.join(".launchd.pruned")).unwrap();
        prune_launchd_cache(root).unwrap();
    }
}
