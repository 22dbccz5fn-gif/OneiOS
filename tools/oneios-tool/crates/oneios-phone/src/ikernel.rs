//! `oneios-tool phone ikernel`: iDroid's ikernel (each iOS process a Linux process, Darwin calls handled in the
//! process) on the phone beside One UI, for the native runtime's bring-up (docs/native-runtime.md). The C++
//! reference (`bin/ikernel-ref`, built from the pinned iDroid source) and the Rust port (`bin/ikernel`, built from
//! `runtime/ikernel`) run the same root with the same options, so the one-to-one port's log text can be compared
//! line for line (`diff`).
//!
//! - `stage [DIR]`: `oneios-tool build ikernel`'s output (default `out/ikernel`) to `/data/local/tmp/oneios/ikernel`:
//!   `bin/` (ikernel, ikernel-ref, fwprep), `guest/` (files for the iOS root, laid out as there) and `gpu/`
//!   (gpu-host and its library). Each file is checked by SHA-256 on the phone before it is put in place.
//! - `prepare-root`: iDroid's firmware (iPhone14,7, iOS 27.2.1 24B156) made into a root ON THE PHONE: the three
//!   IPSW members are downloaded there by the staged runtime's own `oneios-tool remotezip get` (no copy on this
//!   computer), then `fwprep install` (iDroid's, Go) makes `ikernel/root`. Detached; its log is `prepare`.
//! - `run PROGRAM [ARGS]`: one guest program (iDroid's scripts/run.sh), its output printed and kept as a log.
//! - `boot`: `/sbin/launchd` in the background (iDroid's scripts/boot.sh), log `ikernel`. Headless: One UI's display
//!   is not touched (taking the screen over is the existing `phone switch` path's alone).
//! - `stop`: every process of the boot or a run ends (one cgroup, `cgroup.kill`).
//! - `diff PROGRAM [ARGS]`: `run` with the reference, then with the port; their logs compared on this computer.
//! - `status`: what is staged, the root, the running processes.
//! - `log`: the boot's (or a run's, or the root preparation's) log, through `phone log`'s reader.
//!
//! The rules (`adb.rs`'s and these): the phone is named (`--serial` or ANDROID_SERIAL; never the only one attached)
//! and must say it is the model named (default SM-S928, the S24 Ultra; ONEIOS_IKERNEL_MODELS names others);
//! serials listed in ONEIOS_ADB_DENY are refused; root first; refused while an xnuhost session is open; nothing
//! restarts the phone or writes under /sys/power; no walk of /proc: the processes are the cgroup's
//! `/sys/fs/cgroup/oneios_ikernel` (named files only). Every process of it is started at OOM score 0 (never
//! lower) with swap off for the cgroup (`memory.swap.max` 0) where the kernel offers it.

use crate::adb::{last_lines, Adb};
use crate::log;
use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

/// Where ikernel lives on the phone.
pub const IK_DIR: &str = "/data/local/tmp/oneios/ikernel";
/// adb's copy before root checks and places it.
const PUSH: &str = "/data/local/tmp/oneios-ikernel-push";
/// The cgroup of every process a boot or a run starts.
pub const CGROUP: &str = "/sys/fs/cgroup/oneios_ikernel";
/// The staged runtime's Android oneios-tool, for the download on the phone.
const PHONE_TOOL: &str = "/data/local/tmp/oneios/runtime/bin/oneios-tool";
/// iDroid's firmware (app/src/dev/idroid/panel/Device.java, PHONE; tools/fwprep/install.go, `firmwares`).
pub const IPSW_URL: &str = "https://updates.cdn-apple.com/2026FallFCS/c88fcdd7-5c0b-4f57-81f3-42fc081327fc/iPhone14,7_27.2.1_24B156_Restore.ipsw";
pub const IPSW_DEVICE: &str = "iPhone14,7";
/// The IPSW members `fwprep install` reads, by the names it opens them under.
pub const IPSW_MEMBERS: [&str; 3] =
    ["Firmware/all_flash/DeviceTree.d27ap.im4p", "141-09773-235.dmg.aea", "141-10327-223.dmg.aea"];
/// The default models: the Galaxy S24 Ultra (SM-S928B, SM-S928U, ...).
const DEFAULT_MODELS: &str = "SM-S928";

#[derive(clap::Subcommand)]
pub enum Command {
    /// Push `oneios-tool build ikernel`'s output (bin/, guest/, gpu/) to /data/local/tmp/oneios/ikernel, checked
    Stage {
        /// The build's output folder
        #[arg(default_value = "out/ikernel")]
        dir: PathBuf,
    },
    /// Make the iOS root on the phone: download iDroid's IPSW members there and run fwprep install (detached; follow
    /// it with `phone ikernel log --file prepare --follow`)
    PrepareRoot {
        /// An https URL of the IPSW (default: iPhone14,7 iOS 27.2.1 24B156, iDroid's), or the path of a whole IPSW
        /// already on the phone (read in place with fwprep's -local-ipsw)
        #[arg(long, value_name = "URL|PHONE_PATH")]
        ipsw: Option<String>,
        /// Run fwprep's ikernel steps with the Rust port instead of the C++ reference
        #[arg(long)]
        rust: bool,
        /// Least free space on /data before it starts, in GB (the members are 10.8 GB, the root about 24 GB)
        #[arg(long, default_value_t = 40)]
        min_free_gb: u64,
        /// Make the root again when one is there
        #[arg(long)]
        force: bool,
    },
    /// Run one guest program under ikernel and print its output (iDroid's scripts/run.sh)
    Run {
        #[command(flatten)]
        opts: RunOpts,
        /// Seconds before the run is ended
        #[arg(long, default_value_t = 120)]
        timeout: u64,
        /// The program in the iOS root, then its arguments
        #[arg(required = true, num_args = 1.., allow_hyphen_values = true, trailing_var_arg = true)]
        program: Vec<String>,
    },
    /// Boot iOS's launchd in the background (iDroid's scripts/boot.sh); headless, One UI's display stays on
    Boot {
        #[command(flatten)]
        opts: RunOpts,
        /// Start the staged gpu-host first and give ikernel --gpu on its socket (scripts/boot-gpu.sh's options)
        #[arg(long)]
        gpu: bool,
        /// Further ikernel options, as they are (e.g. --only SpringBoard)
        #[arg(last = true)]
        extra: Vec<String>,
    },
    /// End the boot or a run: every process of the cgroup /sys/fs/cgroup/oneios_ikernel
    Stop,
    /// What is staged, whether the root is made, what runs
    Status,
    /// Run PROGRAM with ikernel-ref, then with the Rust ikernel, and compare their logs (one-to-one port check)
    Diff {
        /// ikernel's log classes for both runs
        #[arg(long, value_name = "CLASSES", default_value = "trap,missing")]
        log: String,
        /// Seconds before each run is ended
        #[arg(long, default_value_t = 120)]
        timeout: u64,
        /// Compare the text as it is (by default hexadecimal addresses of 5 digits or more read as 0x#)
        #[arg(long)]
        raw: bool,
        /// Keep both logs here (default: out/ikernel-diff/TIME)
        #[arg(long)]
        out: Option<PathBuf>,
        /// The program in the iOS root, then its arguments
        #[arg(required = true, num_args = 1.., allow_hyphen_values = true, trailing_var_arg = true)]
        program: Vec<String>,
    },
    /// The boot's log (or --file run, run-ref, prepare): print, filter, follow
    Log {
        /// boot (default), run, run-ref or prepare
        #[arg(long, default_value = "boot")]
        file: String,
        /// Keep reading as it grows; Ctrl-C ends it
        #[arg(long, short = 'f')]
        follow: bool,
        /// Only the last N lines
        #[arg(long)]
        tail: Option<u64>,
        /// Print only lines matching REGEX (repeatable)
        #[arg(long)]
        grep: Vec<String>,
        /// Also write every line read to PATH
        #[arg(long)]
        save: Option<String>,
    },
    /// Atomically update staged runtime binaries/libs (updating runtime.sha256 + runtime.ids so status stays ready 1)
    /// and/or ikernel-root files (registry.bin, reims-graphics.bundle) without raw adb commands
    Update {
        /// Replace staged runtime/bin/ikernel-gpuhost with PATH
        #[arg(long)]
        gpuhost: Option<PathBuf>,
        /// Replace staged runtime/bin/ikernel with PATH
        #[arg(long)]
        ikernel: Option<PathBuf>,
        /// Replace staged runtime/bin/xnuhost with PATH
        #[arg(long)]
        xnuhost: Option<PathBuf>,
        /// Replace any staged runtime/<REL> with PATH (format: REL=LOCAL_PATH, repeatable)
        #[arg(long = "runtime-file", value_name = "REL=PATH")]
        runtime_files: Vec<String>,
        /// Replace /data/local/tmp/oneios/ikernel-root/System/Library/Caches/idroid/registry.bin with PATH
        #[arg(long)]
        registry: Option<PathBuf>,
        /// Replace /data/local/tmp/oneios/ikernel-root/System/Library/Extensions/reims-graphics.bundle/reims-graphics with PATH
        #[arg(long)]
        bundle: Option<PathBuf>,
    },
    /// Live takeover-session GPU/display diagnostic: signal ikernel-gpuhost (SIGUSR1, plus SIGUSR2 with --stacks) and
    /// summarize scanout, framebuffer swaps, surfaces, clients, and delivery latency from xnuhost.log
    Diag {
        /// Also send SIGUSR2 to ikernel-gpuhost to dump all thread stacks
        #[arg(long)]
        stacks: bool,
        /// Save the full xnuhost.log snapshot to PATH
        #[arg(long)]
        save: Option<PathBuf>,
    },
    /// Drive a true high-rate (default 120 Hz) continuous touch-drag benchmark on a live ikernel session with zero
    /// phone-side usleep forks, and report scanout FPS, delivery latency, KGSL clock, and temperatures
    Bench {
        /// Duration of the continuous oscillating drag in seconds (default 6)
        #[arg(long, default_value_t = 6)]
        seconds: u64,
        /// Touch input rate in Hz (default 120)
        #[arg(long, default_value_t = 120)]
        hz: u32,
        /// Save the full xnuhost.log snapshot to PATH
        #[arg(long)]
        save: Option<PathBuf>,
        /// Perform a bottom-edge unlock swipe before starting the oscillating drag
        #[arg(long)]
        unlock: bool,
    },
    /// Sync all hosted OneiOS iPhone18,2 (V54AP, 24B156) patches to the phone's staged ikernel-root:
    /// rebuilds V54AP registry.bin (exclaves stripped, sRGB gamut, 256-byte linear display pipe, IOMFBNumLayers dict),
    /// writes identity, merges hosted prefs.toml plists & disabled.plist, updates launchd.plist (dev.idroid.dns +
    /// dev.idroid.installd), patches V54/AVCaptureSession.plist and com.apple.camera.plist, optionally stages
    /// iDroidAudio.driver and ISP.mediacapture, and patches 24B156 preferredScale to @3x
    SyncV54 {
        /// Optional local DeviceTree.v54ap.im4p path (default: reads ikernel-root/System/Library/Caches/idroid/DeviceTree)
        #[arg(long)]
        devicetree: Option<PathBuf>,
        /// Optional local directory containing iDroidAudio.driver (iDroidAudio + Info.plist) to stage into
        /// ikernel-root/Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/
        #[arg(long)]
        audio_driver: Option<PathBuf>,
        /// Optional local ISP.mediacapture binary to stage into
        /// ikernel-root/System/Library/MediaCapture/ISP.mediacapture
        #[arg(long)]
        camera_provider: Option<PathBuf>,
        /// Optional local ikernel-gpsd binary to stage into ikernel-root/usr/libexec/ikernel-gpsd
        #[arg(long)]
        gpsd: Option<PathBuf>,
    },
}

#[derive(clap::Args, Clone, Debug, Default)]
pub struct RunOpts {
    /// The C++ reference (bin/ikernel-ref) instead of the Rust port (bin/ikernel)
    #[arg(long = "ref")]
    pub reference: bool,
    /// ikernel's log classes (--log), e.g. trap,missing
    #[arg(long, value_name = "CLASSES")]
    pub log: Option<String>,
}

/// The log files of `phone ikernel log --file` (also `phone log --file ikernel...`: oneios-common's logs table).
pub fn log_name(file: &str) -> Result<&'static str> {
    Ok(match file {
        "boot" | "ikernel" => "ikernel",
        "run" | "ikernel-run" => "ikernel-run",
        "run-ref" | "ikernel-run-ref" => "ikernel-run-ref",
        "prepare" | "ikernel-prepare" => "ikernel-prepare",
        other => bail!("--file {other}: boot, run, run-ref or prepare"),
    })
}

/// Which ikernel: the Rust port's file name or the reference's.
fn flavor(reference: bool) -> &'static str {
    if reference {
        "ikernel-ref"
    } else {
        "ikernel"
    }
}

/// A word for a root shell, put there single-quoted: letters, digits and `._+-/,=:@` (an ikernel option, a guest
/// path or argument). Nothing a shell reads as syntax, no quote, no space.
pub fn word(text: &str, what: &str) -> Result<String> {
    let ok = !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-/,=:@".contains(&b));
    if !ok {
        bail!("{what} \"{text}\" has characters this tool does not put into a root shell (letters, digits and ._+-/,=:@ only)");
    }
    Ok(format!("'{text}'"))
}

/// A guest program: an absolute path in the iOS root.
fn program_word(text: &str) -> Result<String> {
    if !text.starts_with('/') || text.split('/').any(|part| part == "..") {
        bail!("the program \"{text}\" is not an absolute path in the iOS root (e.g. /usr/local/bin/hello)");
    }
    word(text, "the program")
}

/// The ikernel options common to a run and a boot.
fn ikernel_args(opts: &RunOpts) -> Result<String> {
    let mut args = String::new();
    if let Some(log) = &opts.log {
        args += &format!(" --log {}", word(log, "--log")?);
    }
    Ok(args)
}

/// The phone, named and checked: a serial given (never "the only one attached"), not denied, adb ready, root, the
/// model one of ONEIOS_IKERNEL_MODELS (prefixes; default SM-S928).
pub fn connect(serial: Option<&str>) -> Result<Adb> {
    let wanted = serial
        .map(str::to_string)
        .or_else(|| std::env::var("ANDROID_SERIAL").ok().filter(|s| !s.trim().is_empty()))
        .ok_or_else(|| {
            anyhow!("phone ikernel needs the phone named: --serial SERIAL or ANDROID_SERIAL (adb devices -l lists them); it never picks one by itself")
        })?;
    let denied = std::env::var("ONEIOS_ADB_DENY").unwrap_or_default();
    if denied.split([',', ' ']).any(|d| !d.is_empty() && d == wanted) {
        bail!("{wanted} is in ONEIOS_ADB_DENY: never a target of these commands");
    }
    let adb = Adb::connect(Some(&wanted))?;
    adb.need_root()?;
    let model = adb.shell("getprop ro.product.model")?.out.trim().to_string();
    let models = std::env::var("ONEIOS_IKERNEL_MODELS").ok().filter(|m| !m.trim().is_empty());
    let models = models.as_deref().unwrap_or(DEFAULT_MODELS);
    if !model_allowed(&model, models) {
        bail!(
            "{wanted} says it is \"{model}\", not one of {models} (ONEIOS_IKERNEL_MODELS names other models): nothing was done"
        );
    }
    Ok(adb)
}

pub fn model_allowed(model: &str, models: &str) -> bool {
    !model.is_empty() && models.split([',', ' ']).any(|m| !m.is_empty() && model.starts_with(m))
}

// ---------------------------------------------------------------- stage

/// What `stage` pushes: the build's output folder's files below bin/, guest/ and gpu/, with their sizes and SHA-256.
pub struct StageFile {
    pub rel: String,
    pub size: u64,
    pub sha256: String,
    pub exec: bool,
}

/// The files of `dir` that go to the phone. `bin/` must hold at least one ikernel.
pub fn stage_files(dir: &Path) -> Result<Vec<StageFile>> {
    fn walk(top: &Path, rel: &str, out: &mut Vec<String>) -> Result<()> {
        let here = if rel.is_empty() { top.to_path_buf() } else { top.join(rel) };
        for entry in fs::read_dir(&here).with_context(|| here.display().to_string())? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|n| anyhow!("{}: the name {n:?} is not UTF-8", here.display()))?;
            let path = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            let kind = entry.file_type()?;
            if kind.is_dir() {
                walk(top, &path, out)?;
            } else if kind.is_file() {
                out.push(path);
            }
        }
        Ok(())
    }
    let mut rels = Vec::new();
    for top in ["bin", "guest", "gpu"] {
        if dir.join(top).is_dir() {
            walk(dir, top, &mut rels)?;
        }
    }
    rels.sort();
    if !rels.iter().any(|r| r == "bin/ikernel" || r == "bin/ikernel-ref") {
        bail!(
            "{} has no bin/ikernel or bin/ikernel-ref: build them first (oneios-tool build ikernel --out {})",
            dir.display(),
            dir.display()
        );
    }
    let mut files = Vec::new();
    for rel in rels {
        crate::adb::plain(&rel, "a staged file's name")?;
        let bytes = fs::read(dir.join(&rel)).with_context(|| rel.clone())?;
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.join(&rel))?.permissions().mode();
        let exec = rel.starts_with("bin/") || rel.starts_with("gpu/bin/") || mode & 0o111 != 0;
        files.push(StageFile { rel, size: bytes.len() as u64, sha256: hex(&Sha256::digest(&bytes)), exec });
    }
    Ok(files)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Root's script for `stage`: each pushed file checked (size, SHA-256) and moved into place whole; the list kept
/// as ikernel/stage.sha256. A file that does not match stops it before anything of it is placed.
pub fn stage_script(files: &[StageFile]) -> String {
    let mut s = format!("set -e\nI={IK_DIR}; P={PUSH}\n");
    s += "mkdir -p \"$I\"\n";
    for f in files {
        s += &format!(
            "[ \"$(stat -c %s \"$P/{rel}\")\" = {size} ] && [ \"$(sha256sum < \"$P/{rel}\" | cut -d' ' -f1)\" = {sha} ] || {{ echo \"@@BAD {rel}: not the file sent\"; exit 3; }}\n",
            rel = f.rel,
            size = f.size,
            sha = f.sha256
        );
    }
    for f in files {
        let mode = if f.exec { "0755" } else { "0644" };
        s += &format!(
            "mkdir -p \"$(dirname \"$I/{rel}\")\"; cp \"$P/{rel}\" \"$I/{rel}.new\"; chmod {mode} \"$I/{rel}.new\"; mv -f \"$I/{rel}.new\" \"$I/{rel}\"\n",
            rel = f.rel
        );
    }
    s += "{\n";
    for f in files {
        s += &format!("echo '{}  {}'\n", f.sha256, f.rel);
    }
    s += "} > \"$I/stage.sha256\"\n";
    s += &format!("rm -rf \"$P\"; echo \"@@STAGED {}\"\n", files.len());
    s
}

pub fn stage(adb: &Adb, dir: &Path) -> Result<()> {
    let files = stage_files(dir)?;
    adb.refuse_in_session()?;
    refuse_running(adb)?;
    let r = adb.shell(&format!("rm -rf {PUSH} && mkdir -p {PUSH}"))?;
    if !r.ok() {
        bail!("cannot make {PUSH} on the phone: {}", last_lines(&format!("{}{}", r.out, r.err), 2));
    }
    for top in ["bin", "guest", "gpu"] {
        if dir.join(top).is_dir() {
            adb.push(&dir.join(top).display().to_string(), &format!("{PUSH}/"))?;
        }
    }
    let out = adb.root_ok(&stage_script(&files), "staging ikernel")?;
    for line in out.lines() {
        println!("{line}");
    }
    for f in &files {
        println!("{}  {} ({} bytes)", &f.sha256[..16], f.rel, f.size);
    }
    println!("staged {} files in {IK_DIR}", files.len());
    Ok(())
}

// ---------------------------------------------------------------- the cgroup

/// Root's shell lines that end every process of the cgroup (cgroup.kill; then SIGKILL to each pid it still
/// lists, up to 5 s) and remove it. Prints `@@ENDED N`.
pub fn stop_lines() -> String {
    let mut s = format!("CG={CGROUP}\n");
    s += "n=0\n";
    s += "if [ -d \"$CG\" ]; then\n";
    s += "  n=$(grep -c . \"$CG/cgroup.procs\" 2>/dev/null || true); [ -n \"$n\" ] || n=0\n";
    s += "  [ ! -e \"$CG/cgroup.kill\" ] || echo 1 > \"$CG/cgroup.kill\" 2>/dev/null || true\n";
    s += "  t=0; while [ -s \"$CG/cgroup.procs\" ] && [ $t -lt 50 ]; do\n";
    s += "    for p in $(cat \"$CG/cgroup.procs\" 2>/dev/null); do kill -9 \"$p\" 2>/dev/null || true; done\n";
    s += "    sleep 0.1; t=$((t + 1))\n";
    s += "  done\n";
    s += "  [ -s \"$CG/cgroup.procs\" ] && echo \"@@LEFT $(cat \"$CG/cgroup.procs\" | tr '\\n' ' ')\"\n";
    s += "  rmdir \"$CG\" 2>/dev/null || true\n";
    s += "fi\n";
    s += "echo \"@@ENDED $n\"\n";
    s
}

/// Root's shell lines that make the cgroup and turn its swap off where the kernel offers it (`@@SWAP off|none`).
fn cgroup_lines() -> String {
    let mut s = format!("CG={CGROUP}\n");
    s += "mkdir -p \"$CG\" || { echo \"@@REFUSED cannot make $CG\"; exit 3; }\n";
    s += "if [ -e \"$CG/memory.swap.max\" ] && echo 0 > \"$CG/memory.swap.max\" 2>/dev/null; then echo '@@SWAP off'; else echo '@@SWAP none'; fi\n";
    s
}

/// The command that starts PROGRAM inside the cgroup at OOM score 0: `sh -c` puts itself in, then execs it.
fn in_cgroup(command: &str) -> String {
    format!(
        "sh -c 'echo $$ > {CGROUP}/cgroup.procs || exit 125; echo 0 > /proc/self/oom_score_adj 2>/dev/null; exec {command}'"
    )
}

/// The lines that refuse when the cgroup has processes (a boot or a run is going).
fn busy_check() -> String {
    format!(
        "if [ -s {CGROUP}/cgroup.procs ]; then echo \"@@REFUSED ikernel is running ($(grep -c . {CGROUP}/cgroup.procs) processes): phone ikernel stop first\"; exit 3; fi\n"
    )
}

fn refuse_running(adb: &Adb) -> Result<()> {
    let r = adb.root(&busy_check())?;
    if !r.ok() {
        bail!("{}", refused(&r.out).unwrap_or_else(|| last_lines(&format!("{}{}", r.out, r.err), 3)));
    }
    Ok(())
}

fn refused(out: &str) -> Option<String> {
    out.lines().find_map(|l| l.strip_prefix("@@REFUSED ")).map(str::to_string)
}

/// The lines before a run or a boot: the ikernel and the root are there, the guest files into the root, and
/// fwprep's registry and Data steps (iDroid runs `fwprep data` before every run and boot; `registry -root` makes
/// it again only where an older fwprep made it).
fn prepare_lines(ik: &str) -> String {
    let mut s = format!("I={IK_DIR}; IK=$I/bin/{ik}\n");
    s += "[ -x \"$IK\" ] || { echo \"@@REFUSED no $IK: phone ikernel stage DIR first\"; exit 3; }\n";
    s += "[ -e \"$I/root/sbin/launchd\" ] || { echo \"@@REFUSED no iOS root in $I/root: phone ikernel prepare-root first\"; exit 3; }\n";
    s += "[ -x \"$I/bin/fwprep\" ] || { echo \"@@REFUSED no $I/bin/fwprep: stage a build that has it\"; exit 3; }\n";
    s += "mkdir -p \"$I/logs\"\n";
    s += "[ ! -d \"$I/guest\" ] || cp -R \"$I/guest/.\" \"$I/root/\" || { echo '@@REFUSED copying guest/ into the root failed'; exit 3; }\n";
    s += "\"$I/bin/fwprep\" registry -root \"$I/root\" >> \"$I/logs/fwprep.log\" 2>&1 || { echo '@@REFUSED fwprep registry failed (logs/fwprep.log)'; tail -n 5 \"$I/logs/fwprep.log\"; exit 3; }\n";
    s += "\"$I/bin/fwprep\" data -root \"$I/root\" -ikernel \"$IK\" >> \"$I/logs/fwprep.log\" 2>&1 || { echo '@@REFUSED fwprep data failed (logs/fwprep.log)'; tail -n 5 \"$I/logs/fwprep.log\"; exit 3; }\n";
    s
}

// ---------------------------------------------------------------- run

/// Root's script for one run: the cgroup, the preparation, the program under `timeout`, the cgroup's leftovers
/// ended, the log printed between @@LOG and @@STATUS.
pub fn run_script(opts: &RunOpts, program: &[String], timeout: u64, log_file: &str) -> Result<String> {
    let ik = flavor(opts.reference);
    let mut words = vec![program_word(&program[0])?];
    for arg in &program[1..] {
        words.push(word(arg, "an argument")?);
    }
    let args = ikernel_args(opts)?;
    let mut s = busy_check();
    s += &cgroup_lines();
    s += &prepare_lines(ik);
    s += &format!("L=$I/logs/{log_file}\n");
    s += "cd \"$I\"\n";
    let command = format!("\"$IK\" --root root --panel-port 0{args} {}", words.join(" "));
    // timeout ends ikernel itself; what it forked is the cgroup's and ends below
    s += &format!("timeout -s KILL {} {} > \"$L\" 2>&1 < /dev/null; st=$?\n", timeout.max(1), in_cgroup(&command));
    s += &stop_lines();
    s += "echo @@LOG; cat \"$L\"; echo \"@@STATUS $st\"\n";
    Ok(s)
}

/// What a run printed: its log and ikernel's exit status (137 when the timeout ended it).
#[derive(Debug)]
pub struct Ran {
    pub log: String,
    pub status: i32,
    pub swap: Option<String>,
}

pub fn parse_run(out: &str) -> Result<Ran> {
    if let Some(why) = refused(out) {
        bail!("{why}");
    }
    let swap = out.lines().find_map(|l| l.strip_prefix("@@SWAP ")).map(str::to_string);
    let (_, rest) = out.split_once("@@LOG\n").ok_or_else(|| anyhow!("the run gave no log: {}", last_lines(out, 4)))?;
    let at = rest.rfind("@@STATUS ").ok_or_else(|| anyhow!("the run gave no status"))?;
    let status = rest[at + 9..].trim().parse().map_err(|_| anyhow!("the run's status line: {}", &rest[at..]))?;
    Ok(Ran { log: rest[..at].to_string(), status, swap })
}

fn run_once(adb: &Adb, opts: &RunOpts, program: &[String], timeout: u64) -> Result<Ran> {
    let file = if opts.reference { "run-ref.log" } else { "run.log" };
    let r = adb.root(&run_script(opts, program, timeout, file)?)?;
    parse_run(&format!("{}{}", r.out, r.err))
}

pub fn run(adb: &Adb, opts: &RunOpts, program: &[String], timeout: u64) -> Result<i32> {
    adb.refuse_in_session()?;
    let ran = run_once(adb, opts, program, timeout)?;
    print!("{}", ran.log);
    let ik = flavor(opts.reference);
    match ran.status {
        0 => eprintln!("phone ikernel run: {ik} {} ended with status 0", program[0]),
        137 => eprintln!("phone ikernel run: {ik} {} was ended after {timeout} s (--timeout)", program[0]),
        st => eprintln!("phone ikernel run: {ik} {} ended with status {st}", program[0]),
    }
    Ok(ran.status)
}

// ---------------------------------------------------------------- boot, stop, status

/// The gpu-host socket and the guest options of iDroid's scripts/boot-gpu.sh (why each: that script).
const GPU_SOCKET: &str = "@oneios-ikernel-gpu";
const GPU_OPTIONS: &str = "--gpu-not cameracaptured --guest-env CA_DISABLE_PRECOMPILED_PIPELINES=1 --guest-env CA_DISABLE_COMPRESSED_CG_IMAGES=1 --guest-env RB_DISABLE_GPU=1 --guest-env CA_DISABLE_COMPUTE_BLUR=1 --guest-env CA_DISABLE_BACKDROP_COMPUTE=1";

/// Root's script for a boot: launchd under ikernel, detached, its log logs/boot.log (the last one kept as
/// boot.prev.log). With `gpu`, gpu-host first in the same cgroup, waited for (10 s) until it listens.
pub fn boot_script(opts: &RunOpts, gpu: bool, extra: &[String]) -> Result<String> {
    let ik = flavor(opts.reference);
    let mut args = ikernel_args(opts)?;
    for e in extra {
        args += &format!(" {}", word(e, "an ikernel option")?);
    }
    let mut s = busy_check();
    s += &cgroup_lines();
    s += &prepare_lines(ik);
    s += "cd \"$I\"\n";
    s += "[ ! -f logs/boot.log ] || mv -f logs/boot.log logs/boot.prev.log\n";
    let mut gpu_args = String::new();
    if gpu {
        s += "G=$I/gpu\n";
        s += "[ -x \"$G/bin/gpu-host\" ] || { echo '@@REFUSED no gpu/bin/gpu-host: stage a build with the GPU host (build ikernel gpu)'; exit 3; }\n";
        s += "mkdir -p \"$G/tmp\"; rm -f \"$G/host.log\"\n";
        let host = in_cgroup(&format!(
            "{BB} setsid env HOME=$G TMPDIR=$G/tmp $G/bin/gpu-host -v {GPU_SOCKET}",
            BB = crate::adb::BUSYBOX
        ));
        s += &format!("(cd \"$G\" && {host} > \"$G/host.log\" 2>&1 < /dev/null &)\n");
        s += "t=0; until grep -q 'listening on' \"$G/host.log\" 2>/dev/null || [ $t -ge 100 ]; do sleep 0.1; t=$((t + 1)); done\n";
        s += &format!("ikstop() {{\n{}}}\n", stop_lines());
        s += "grep -q 'listening on' \"$G/host.log\" 2>/dev/null || { echo '@@REFUSED gpu-host did not start (gpu/host.log):'; tail -n 5 \"$G/host.log\"; ikstop; exit 3; }\n";
        gpu_args = format!(" --gpu {GPU_SOCKET} {GPU_OPTIONS}");
    }
    let command = format!("{} setsid \"$IK\" --root root{gpu_args}{args} /sbin/launchd", crate::adb::BUSYBOX);
    s += &format!("({} > logs/boot.log 2>&1 < /dev/null &)\n", in_cgroup(&command));
    s += "sleep 1\n";
    s += &format!("echo \"@@BOOTED {ik} $(grep -c . {CGROUP}/cgroup.procs 2>/dev/null || echo 0)\"\n");
    s += "head -n 5 logs/boot.log 2>/dev/null\n";
    Ok(s)
}

pub fn boot(adb: &Adb, opts: &RunOpts, gpu: bool, extra: &[String]) -> Result<()> {
    adb.refuse_in_session()?;
    let r = adb.root(&boot_script(opts, gpu, extra)?)?;
    let out = format!("{}{}", r.out, r.err);
    if let Some(why) = refused(&out) {
        bail!("{why}{}", tail_after(&out, "@@REFUSED"));
    }
    if !r.ok() {
        bail!("the boot failed on the phone (status {}): {}", r.status, last_lines(&out, 5));
    }
    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("@@BOOTED ") {
            let mut w = rest.split_whitespace();
            let ik = w.next().unwrap_or("ikernel");
            let n = w.next().unwrap_or("0");
            println!("{ik} booting /sbin/launchd: {n} processes in {CGROUP} one second in");
        } else if let Some(swap) = line.strip_prefix("@@SWAP ") {
            println!("swap for the cgroup: {swap}");
        } else {
            println!("{line}");
        }
    }
    println!("log: oneios-tool phone ikernel log --follow   end: oneios-tool phone ikernel stop");
    Ok(())
}

fn tail_after(out: &str, marker: &str) -> String {
    let lines: Vec<&str> = out.lines().skip_while(|l| !l.starts_with(marker)).skip(1).collect();
    if lines.is_empty() {
        String::new()
    } else {
        format!(": {}", lines.join(" | "))
    }
}

pub fn stop(adb: &Adb) -> Result<()> {
    let out = adb.root_ok(&stop_lines(), "ending ikernel")?;
    let n = out.lines().find_map(|l| l.strip_prefix("@@ENDED ")).unwrap_or("0").trim().to_string();
    if let Some(left) = out.lines().find_map(|l| l.strip_prefix("@@LEFT ")) {
        bail!("{n} processes were in {CGROUP}; still there after 5 s: {left}");
    }
    println!("ikernel stopped: {n} processes ended");
    Ok(())
}

pub fn status_script() -> String {
    let mut s = format!("I={IK_DIR}; CG={CGROUP}\n");
    s += "for f in bin/ikernel bin/ikernel-ref bin/fwprep gpu/bin/gpu-host; do if [ -f \"$I/$f\" ]; then echo \"@@FILE $f $(sha256sum < \"$I/$f\" | cut -c1-16)\"; else echo \"@@FILE $f missing\"; fi; done\n";
    s += "if [ -e \"$I/root/sbin/launchd\" ]; then echo '@@ROOT made'; elif [ -d \"$I/root\" ]; then echo '@@ROOT partial'; else echo '@@ROOT none'; fi\n";
    s += "[ ! -f \"$I/prepare.pid\" ] || { p=$(cat \"$I/prepare.pid\"); if [ -n \"$p\" ] && [ -d /proc/$p ]; then echo \"@@PREPARE running $p\"; else echo \"@@PREPARE $(tail -n 1 \"$I/logs/prepare-root.log\" 2>/dev/null)\"; fi; }\n";
    s += "echo \"@@PROCS $(grep -c . \"$CG/cgroup.procs\" 2>/dev/null || echo 0)\"\n";
    s += "echo \"@@FREE $(df -k /data | tail -n 1 | awk '{print $4}')\"\n";
    s
}

pub fn status(adb: &Adb) -> Result<()> {
    let out = adb.root_ok(&status_script(), "the ikernel status")?;
    for line in out.lines() {
        let Some((tag, rest)) = line.strip_prefix("@@").and_then(|l| l.split_once(' ')) else { continue };
        match tag {
            "FILE" => println!("staged: {rest}"),
            "ROOT" => println!("root: {rest} ({IK_DIR}/root)"),
            "PREPARE" => println!("prepare-root: {rest}"),
            "PROCS" => println!("running: {rest} processes in {CGROUP}"),
            "FREE" => {
                let gb = rest.trim().parse::<u64>().map(|k| format!("{:.1} GB", k as f64 / 1e6)).unwrap_or(rest.into());
                println!("free on /data: {gb}");
            }
            _ => {}
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- prepare-root

/// Where the IPSW comes from.
#[derive(Debug, PartialEq)]
pub enum Ipsw {
    Url(String),
    OnPhone(String),
}

pub fn parse_ipsw(given: Option<&str>) -> Result<Ipsw> {
    match given {
        None => Ok(Ipsw::Url(IPSW_URL.to_string())),
        Some(u) if u.starts_with("https://") => {
            if u.bytes().any(|b| b == b'\'' || b.is_ascii_whitespace() || b.is_ascii_control()) {
                bail!("--ipsw: the URL has a quote or a space");
            }
            Ok(Ipsw::Url(u.to_string()))
        }
        Some(p) if p.starts_with('/') => {
            word(p, "--ipsw")?;
            Ok(Ipsw::OnPhone(p.to_string()))
        }
        Some(other) => bail!(
            "--ipsw {other}: an https URL or the absolute path of an IPSW on the phone (a file on this computer: adb push it to /data/local/tmp first; the phone downloads the default by itself)"
        ),
    }
}

/// The detached script that makes the root (written to ikernel/prepare-root.sh, its output logs/prepare-root.log):
/// the members downloaded (resumable), `fwprep install`, the downloaded members removed. Ends with `@@DONE` or
/// `@@FAILED step`.
pub fn prepare_root_script(ipsw: &Ipsw, rust: bool) -> String {
    let ik = flavor(!rust);
    let mut s = format!("I={IK_DIR}; IK=$I/bin/{ik}; FW=$I/fw; T={PHONE_TOOL}\n");
    s += "fail() { echo \"@@FAILED $1\"; rm -f \"$I/prepare.pid\"; exit 1; }\n";
    s += "echo \"@@STEP start $(date '+%Y-%m-%d %H:%M:%S')\"\n";
    match ipsw {
        Ipsw::Url(url) => {
            s += "echo '@@STEP download (three IPSW members, resumable: run prepare-root again after a stop)'\n";
            s += &format!(
                "\"$T\" remotezip get '{url}' \"$FW\" -j 8 {} || fail download\n",
                IPSW_MEMBERS.iter().map(|m| format!("'{m}'")).collect::<Vec<_>>().join(" ")
            );
            s += &format!("echo '@@STEP install' && \"$I/bin/fwprep\" install -firmware \"$FW\" -root \"$I/root\" -ikernel \"$IK\" -device {IPSW_DEVICE} || fail install\n");
        }
        Ipsw::OnPhone(path) => {
            s += &format!("echo '@@STEP install (local IPSW {path})' && \"$I/bin/fwprep\" install -local-ipsw -firmware \"$FW\" -root \"$I/root\" -ikernel \"$IK\" -device {IPSW_DEVICE} < '{path}' || fail install\n");
        }
    }
    s += "rm -rf \"$FW\"\n";
    s += "[ -e \"$I/root/sbin/launchd\" ] || fail 'check: no sbin/launchd in the root'\n";
    s += "rm -f \"$I/prepare.pid\"; echo \"@@DONE $(date '+%Y-%m-%d %H:%M:%S')\"\n";
    s
}

/// Root's script that checks and starts the detached preparation.
pub fn prepare_start_script(script: &str, min_free_gb: u64, force: bool, url: bool) -> String {
    let mut s = format!("I={IK_DIR}\n");
    s += busy_check().as_str();
    s += "[ -x \"$I/bin/fwprep\" ] || { echo '@@REFUSED no bin/fwprep: phone ikernel stage DIR first (a build with fwprep)'; exit 3; }\n";
    if url {
        s += &format!(
            "[ -x {PHONE_TOOL} ] || {{ echo '@@REFUSED no {PHONE_TOOL}: stage a OneiOS runtime (phone stage runtime DIR); its oneios-tool downloads the IPSW members'; exit 3; }}\n"
        );
    }
    s += "if [ -f \"$I/prepare.pid\" ]; then p=$(cat \"$I/prepare.pid\"); if [ -n \"$p\" ] && [ -d /proc/$p ]; then echo \"@@REFUSED a root preparation is running (pid $p): phone ikernel log --file prepare --follow\"; exit 3; fi; fi\n";
    if !force {
        s += "[ ! -e \"$I/root/sbin/launchd\" ] || { echo '@@REFUSED the root is made already (--force makes it again)'; exit 3; }\n";
    }
    // before a removal: a refusal leaves the root as it was (with --force its own space is not counted)
    s += &format!(
        "free=$(df -k /data | tail -n 1 | awk '{{print $4}}'); [ -n \"$free\" ] && [ \"$free\" -ge {} ] || {{ echo \"@@REFUSED /data has $free KB free, less than {min_free_gb} GB (--min-free-gb)\"; exit 3; }}\n",
        min_free_gb * 1_000_000
    );
    s += "mkdir -p \"$I/logs\"\n";
    s += "cat > \"$I/prepare-root.sh\" <<'ONEIOS_PREPARE'\n";
    s += script;
    s += "ONEIOS_PREPARE\n";
    s += "[ ! -f \"$I/logs/prepare-root.log\" ] || mv -f \"$I/logs/prepare-root.log\" \"$I/logs/prepare-root.prev.log\"\n";
    s += &format!(
        "({} setsid sh \"$I/prepare-root.sh\" > \"$I/logs/prepare-root.log\" 2>&1 < /dev/null & echo $! > \"$I/prepare.pid\")\n",
        crate::adb::BUSYBOX
    );
    if force {
        s += "rm -rf \"$I/root\"\n";
    }
    s += "echo \"@@STARTED $(cat \"$I/prepare.pid\")\"\n";
    s
}

pub fn prepare_root(adb: &Adb, ipsw: Option<&str>, rust: bool, min_free_gb: u64, force: bool) -> Result<()> {
    let ipsw = parse_ipsw(ipsw)?;
    adb.refuse_in_session()?;
    let script = prepare_root_script(&ipsw, rust);
    let r = adb.root(&prepare_start_script(&script, min_free_gb, force, matches!(ipsw, Ipsw::Url(_))))?;
    let out = format!("{}{}", r.out, r.err);
    if let Some(why) = refused(&out) {
        bail!("{why}");
    }
    let pid = out
        .lines()
        .find_map(|l| l.strip_prefix("@@STARTED "))
        .ok_or_else(|| anyhow!("the preparation did not start (status {}): {}", r.status, last_lines(&out, 4)))?;
    println!("prepare-root started on the phone (pid {}):", pid.trim());
    match &ipsw {
        Ipsw::Url(u) => {
            println!("  download of {} members of {u} into {IK_DIR}/fw, then fwprep install", IPSW_MEMBERS.len())
        }
        Ipsw::OnPhone(p) => println!("  fwprep install from {p}"),
    }
    println!("  into {IK_DIR}/root (about 24 GB; the members are removed after)");
    println!("follow: oneios-tool phone ikernel log --file prepare --follow   (ends with @@DONE or @@FAILED)");
    Ok(())
}

// ---------------------------------------------------------------- diff

/// The text of a log as compared: CRs gone, and unless `raw` hexadecimal numbers of 5 digits or more as 0x#
/// (addresses differ between two runs of the same program).
pub fn normalize(log: &str, raw: bool) -> Vec<String> {
    let hex = regex::Regex::new(r"0x[0-9a-fA-F]{5,}").expect("a valid pattern");
    log.lines()
        .map(|l| l.trim_end_matches('\r'))
        .map(|l| if raw { l.to_string() } else { hex.replace_all(l, "0x#").into_owned() })
        .collect()
}

/// Line differences (an LCS walk): `-` the reference's line, `+` the port's. Empty when the two are the same.
pub fn line_diff(a: &[String], b: &[String]) -> Vec<String> {
    let (n, m) = (a.len(), b.len());
    // a band would be faster; logs of a test program are small (thousands of lines)
    if n.saturating_mul(m) > 50_000_000 {
        let mut out = vec![format!("(too long for a line diff: {n} and {m} lines; first difference only)")];
        if let Some(i) = (0..n.min(m)).find(|&i| a[i] != b[i]).or(if n != m { Some(n.min(m)) } else { None }) {
            out.push(format!("@@ line {}", i + 1));
            if let Some(l) = a.get(i) {
                out.push(format!("-{l}"));
            }
            if let Some(l) = b.get(i) {
                out.push(format!("+{l}"));
            }
        }
        return out;
    }
    let mut lcs = vec![0u32; (n + 1) * (m + 1)];
    let at = |i: usize, j: usize| i * (m + 1) + j;
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[at(i, j)] =
                if a[i] == b[j] { lcs[at(i + 1, j + 1)] + 1 } else { lcs[at(i + 1, j)].max(lcs[at(i, j + 1)]) };
        }
    }
    let (mut i, mut j, mut out) = (0, 0, Vec::new());
    while i < n || j < m {
        if i < n && j < m && a[i] == b[j] {
            i += 1;
            j += 1;
        } else if j < m && (i == n || lcs[at(i, j + 1)] >= lcs[at(i + 1, j)]) {
            out.push(format!("+{}", b[j]));
            j += 1;
        } else {
            out.push(format!("-{}", a[i]));
            i += 1;
        }
    }
    out
}

pub fn diff(adb: &Adb, log: &str, timeout: u64, raw: bool, out: Option<&Path>, program: &[String]) -> Result<bool> {
    adb.refuse_in_session()?;
    let mut logs = Vec::new();
    for reference in [true, false] {
        let opts = RunOpts { reference, log: Some(log.to_string()) };
        let ran = run_once(adb, &opts, program, timeout)?;
        eprintln!(
            "phone ikernel diff: {} ended with status {} ({} lines)",
            flavor(reference),
            ran.status,
            ran.log.lines().count()
        );
        logs.push(ran);
    }
    let dir = match out {
        Some(d) => d.to_path_buf(),
        None => {
            let (date, time) = crate::cycle::local_date_time();
            crate::cycle::repo_root()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("out/ikernel-diff")
                .join(format!("{date}-{time}"))
        }
    };
    fs::create_dir_all(&dir).with_context(|| dir.display().to_string())?;
    fs::write(dir.join("ikernel-ref.log"), &logs[0].log)?;
    fs::write(dir.join("ikernel.log"), &logs[1].log)?;
    let (a, b) = (normalize(&logs[0].log, raw), normalize(&logs[1].log, raw));
    let d = line_diff(&a, &b);
    let same_status = logs[0].status == logs[1].status;
    if d.is_empty() && same_status {
        println!("same: {} lines, status {} for both (logs in {})", a.len(), logs[0].status, dir.display());
        return Ok(true);
    }
    for l in &d {
        println!("{l}");
    }
    println!(
        "differ: {} lines only in ikernel-ref, {} only in ikernel; status {} and {} (logs in {})",
        d.iter().filter(|l| l.starts_with('-')).count(),
        d.iter().filter(|l| l.starts_with('+')).count(),
        logs[0].status,
        logs[1].status,
        dir.display()
    );
    Ok(false)
}

// ---------------------------------------------------------------- runtime update & live diag

/// One file to atomically install into `/data/local/tmp/oneios/runtime/<rel>` (or `/data/local/tmp/oneios/ikernel-root/<rel>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateItem {
    pub local: PathBuf,
    pub rel: String,
    pub sha256: String,
    pub mode: &'static str,
    pub in_root: bool,
}

fn sha256_file_local(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| path.display().to_string())?;
    let mut h = Sha256::new();
    h.update(&bytes);
    Ok(format!("{:x}", h.finalize()))
}

fn valid_rel_path(rel: &str, what: &str) -> Result<()> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.split('/').any(|p| p.is_empty() || p == "." || p == "..")
        || !rel.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-/".contains(&b))
    {
        bail!("{what} \"{rel}\" is not a safe relative path");
    }
    Ok(())
}

pub fn collect_update_items(
    gpuhost: Option<&Path>,
    ikernel: Option<&Path>,
    xnuhost: Option<&Path>,
    runtime_files: &[String],
    registry: Option<&Path>,
    bundle: Option<&Path>,
) -> Result<Vec<UpdateItem>> {
    let mut items = Vec::new();
    let mut push_rt = |rel: &str, local: &Path| -> Result<()> {
        valid_rel_path(rel, "runtime file")?;
        let mode = if rel.starts_with("bin/") { "0755" } else { "0644" };
        items.push(UpdateItem {
            local: local.to_path_buf(),
            rel: rel.to_string(),
            sha256: sha256_file_local(local)?,
            mode,
            in_root: false,
        });
        Ok(())
    };
    if let Some(p) = gpuhost {
        push_rt("bin/ikernel-gpuhost", p)?;
    }
    if let Some(p) = ikernel {
        push_rt("bin/ikernel", p)?;
    }
    if let Some(p) = xnuhost {
        push_rt("bin/xnuhost", p)?;
    }
    for spec in runtime_files {
        let (rel, path) =
            spec.split_once('=').ok_or_else(|| anyhow!("--runtime-file \"{spec}\" must be REL=LOCAL_PATH"))?;
        push_rt(rel, Path::new(path))?;
    }
    if let Some(p) = registry {
        items.push(UpdateItem {
            local: p.to_path_buf(),
            rel: "System/Library/Caches/idroid/registry.bin".into(),
            sha256: sha256_file_local(p)?,
            mode: "0644",
            in_root: true,
        });
    }
    if let Some(p) = bundle {
        items.push(UpdateItem {
            local: p.to_path_buf(),
            rel: "System/Library/Extensions/reims-graphics.bundle/reims-graphics".into(),
            sha256: sha256_file_local(p)?,
            mode: "0755",
            in_root: true,
        });
    }
    if items.is_empty() {
        bail!(
            "nothing to update: pass --gpuhost, --ikernel, --xnuhost, --runtime-file REL=PATH, --registry, or --bundle"
        );
    }
    Ok(items)
}

pub fn update_script(items: &[UpdateItem]) -> String {
    let mut s = format!("set -e\nS=/data/local/tmp/oneios\nP={PUSH}-upd\ncd \"$S\"\n");
    if items.iter().any(|i| !i.in_root) {
        s += "if pidof xnuhost >/dev/null 2>&1; then echo '@@REFUSED xnuhost session is open: return to One UI first'; exit 1; fi\n";
        s += "[ -d runtime ] && [ -f runtime.sha256 ] && [ -f runtime.ids ] || { echo '@@REFUSED no staged runtime in /data/local/tmp/oneios'; exit 1; }\n";
    }
    for (idx, item) in items.iter().enumerate() {
        let src = format!("$P/f{idx}");
        let dst =
            if item.in_root { format!("$S/ikernel-root/{}", item.rel) } else { format!("$S/runtime/{}", item.rel) };
        s += &format!(
            "got=$(sha256sum \"{src}\" | cut -d' ' -f1)\n\
             [ \"$got\" = \"{sha}\" ] || {{ echo \"@@MISMATCH {rel}: $got != {sha}\"; exit 1; }}\n\
             mkdir -p \"$(dirname \"{dst}\")\"\n\
             cp \"{src}\" \"{dst}.part\" && chown root:root \"{dst}.part\" && chmod {mode} \"{dst}.part\" && mv -f \"{dst}.part\" \"{dst}\"\n",
            sha = item.sha256,
            rel = item.rel,
            mode = item.mode,
        );
        if !item.in_root {
            s += &format!(
                "id=$(stat -c '%d:%i:%s:%Y' \"{dst}\")\n\
                 awk -v p='{rel}' -v s='{sha}' '$2 == p {{ print s \"  \" p; d = 1; next }} {{ print }} END {{ if (!d) print s \"  \" p }}' runtime.sha256 > runtime.sha256.new && mv -f runtime.sha256.new runtime.sha256\n\
                 awk -v p='{rel}' -v i=\"$id\" '$2 == p {{ print i \" \" p; d = 1; next }} {{ print }} END {{ if (!d) print i \" \" p }}' runtime.ids > runtime.ids.new && mv -f runtime.ids.new runtime.ids\n\
                 echo \"@@UPDATED runtime/{rel} {sha}\"\n",
                rel = item.rel,
                sha = item.sha256,
            );
        } else {
            s += &format!("echo \"@@UPDATED ikernel-root/{rel} {sha}\"\n", rel = item.rel, sha = item.sha256,);
        }
    }
    if items.iter().any(|i| !i.in_root) {
        s += "chmod 0600 runtime.sha256 runtime.ids\n";
    }
    s += "sync; rm -rf \"$P\"\n";
    s
}

pub fn update_staged(adb: &Adb, items: &[UpdateItem]) -> Result<()> {
    let push_dir = format!("{PUSH}-upd");
    adb.shell(&format!("rm -rf {push_dir} && mkdir -p {push_dir}"))?;
    for (idx, item) in items.iter().enumerate() {
        let dest = format!("{push_dir}/f{idx}");
        adb.push(&item.local.display().to_string(), &dest)
            .with_context(|| format!("push {} -> {dest}", item.local.display()))?;
    }
    let script = update_script(items);
    let r = adb.root(&script)?;
    if !r.ok() {
        let _ = adb.shell(&format!("rm -rf {push_dir}"));
        bail!("phone ikernel update failed:\n{}{}", r.out, r.err);
    }
    for line in r.out.lines() {
        if let Some(rest) = line.strip_prefix("@@UPDATED ") {
            println!("updated {rest}");
        }
    }
    Ok(())
}

pub fn diag(adb: &Adb, stacks: bool, save: Option<&Path>) -> Result<()> {
    let sig_script = if stacks {
        "GPID=$(pidof ikernel-gpuhost 2>/dev/null | awk '{print $1}'); \
         if [ -n \"$GPID\" ]; then kill -USR1 \"$GPID\" 2>/dev/null || true; kill -USR2 \"$GPID\" 2>/dev/null || true; echo \"@@GPID $GPID\"; \
         else echo \"@@GPID none\"; fi\n"
    } else {
        "GPID=$(pidof ikernel-gpuhost 2>/dev/null | awk '{print $1}'); \
         if [ -n \"$GPID\" ]; then kill -USR1 \"$GPID\" 2>/dev/null || true; echo \"@@GPID $GPID\"; \
         else echo \"@@GPID none\"; fi\n"
    };
    let sig = adb.root(sig_script)?;
    let gpid = sig.out.lines().find_map(|l| l.strip_prefix("@@GPID ")).unwrap_or("unknown");
    println!("ikernel-gpuhost pid: {gpid}");

    let log_res = adb.root("cat /data/local/tmp/oneios/session/xnuhost.log 2>/dev/null || true\n")?;
    let text = &log_res.out;
    if let Some(path) = save {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| parent.display().to_string())?;
            }
        }
        fs::write(path, text).with_context(|| path.display().to_string())?;
        println!("saved {} lines to {}", text.lines().count(), path.display());
    }

    println!("\n=== scanout / display / framebuffer ===");
    let mut display_lines: Vec<&str> = text
        .lines()
        .filter(|l| {
            l.contains("scanout:")
                || l.contains("framebuffer:")
                || l.contains("first frame")
                || l.contains("window shown")
                || l.contains("frame hint:")
                || l.contains("still in flight")
                || l.contains("answered 5")
                || l.contains("TwoPlaneBlend")
                || l.contains("surface release")
        })
        .collect();
    if display_lines.len() > 30 {
        display_lines = display_lines.split_off(display_lines.len() - 30);
    }
    for l in display_lines {
        println!("{l}");
    }

    println!("\n=== latest gpu-host surfaces & clients ===");
    let summary_lines: Vec<&str> = text
        .lines()
        .filter(|l| {
            l.contains("gpu-host: display:")
                || l.contains("gpu-host: surfaces:")
                || l.contains("gpu-host: client ")
                || l.contains("gpu-host: control ring:")
        })
        .collect();
    for l in summary_lines.iter().rev().take(20).rev() {
        println!("{l}");
    }

    println!("\n=== latest delivery latency (last 10) ===");
    let delivery_lines: Vec<&str> = text.lines().filter(|l| l.contains("gpu-host: delivery")).collect();
    for l in delivery_lines.iter().rev().take(10).rev() {
        println!("{l}");
    }

    if stacks {
        println!("\n=== latest thread stacks (tail) ===");
        let stack_lines: Vec<&str> = text
            .lines()
            .filter(|l| {
                l.contains("gpu-host: thread ")
                    || l.contains("gpu-host:   ")
                        && !l.contains("posted:")
                        && !l.contains("answers:")
                        && !l.contains("queue 0x")
                        && !l.contains("surface ")
            })
            .collect();
        for l in stack_lines.iter().rev().take(120).rev() {
            println!("{l}");
        }
    }
    Ok(())
}

fn pack_evdev_octal(kind: u16, code: u16, value: i32) -> String {
    let mut b = [0u8; 24];
    b[16..18].copy_from_slice(&kind.to_le_bytes());
    b[18..20].copy_from_slice(&code.to_le_bytes());
    b[20..24].copy_from_slice(&value.to_le_bytes());
    let mut out = String::with_capacity(24 * 4);
    for x in b {
        out.push_str(&format!("\\0{x:o}"));
    }
    out
}

pub fn bench(adb: &Adb, seconds: u64, hz: u32, save: Option<&Path>, unlock: bool) -> Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let seconds = seconds.clamp(1, 30);
    let hz = hz.clamp(10, 240);
    let probe = adb.root_ok(
        "for n in /sys/class/input/event*; do \
           if grep -q 'sec_touchscreen' \"$n/device/name\" 2>/dev/null; then \
             echo \"/dev/input/${n##*/}\"; break; \
           fi; \
         done\n",
        "finding touchscreen evdev node",
    )?;
    let dev = probe.trim();
    if !dev.starts_with("/dev/input/event") {
        bail!("touchscreen evdev node not found (got {dev:?})");
    }

    let read_hw = || -> String {
        adb.root(
            "echo \"case=$(cat /sys/class/power_supply/battery/lrp 2>/dev/null) \
             batt=$(cat /sys/class/power_supply/battery/temp 2>/dev/null) \
             min_pwr=$(cat /sys/class/kgsl/kgsl-3d0/min_pwrlevel 2>/dev/null) \
             gpu_clk=$(cat /sys/class/kgsl/kgsl-3d0/clock_mhz 2>/dev/null)MHz \
             gpu_busy=$(cat /sys/class/kgsl/kgsl-3d0/gpu_busy_percentage 2>/dev/null)\"\n",
        )
        .map(|r| r.out.trim().to_string())
        .unwrap_or_default()
    };

    println!("before: {}", read_hw());

    // Stream pre-packed frames into a single mksh loop (zero phone-side forks: only builtin `read` + `print`).
    let remote = format!("su -c 'exec 3>{dev} || exit 2; while IFS= read -r f; do print -nu3 \"$f\"; done; exec 3>&-'");
    let mut child = Command::new("adb")
        .args(["-s", &adb.serial, "shell", &remote])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .context("spawning high-rate evdev injector")?;
    let mut stdin = child.stdin.take().ok_or_else(|| anyhow!("missing injector stdin"))?;

    if unlock {
        let u_down = format!(
            "{}{}{}{}{}{}{}{}\n",
            pack_evdev_octal(3, 47, 0),
            pack_evdev_octal(3, 57, 4241),
            pack_evdev_octal(3, 53, 2048),
            pack_evdev_octal(3, 54, 4080),
            pack_evdev_octal(3, 48, 8),
            pack_evdev_octal(1, 330, 1),
            pack_evdev_octal(1, 325, 1),
            pack_evdev_octal(0, 0, 0),
        );
        stdin.write_all(u_down.as_bytes())?;
        stdin.flush()?;
        for step in 1..=20i32 {
            std::thread::sleep(Duration::from_millis(8));
            let uy = 4080 - step * 180;
            let mv = format!("{}{}\n", pack_evdev_octal(3, 54, uy), pack_evdev_octal(0, 0, 0));
            stdin.write_all(mv.as_bytes())?;
            stdin.flush()?;
        }
        let u_up = format!(
            "{}{}{}{}\n",
            pack_evdev_octal(3, 57, -1),
            pack_evdev_octal(1, 330, 0),
            pack_evdev_octal(1, 325, 0),
            pack_evdev_octal(0, 0, 0),
        );
        stdin.write_all(u_up.as_bytes())?;
        stdin.flush()?;
        std::thread::sleep(Duration::from_millis(900));
    }

    let total_steps = (seconds as usize).saturating_mul(hz as usize);
    let interval = Duration::from_nanos(1_000_000_000 / u64::from(hz));
    let start = Instant::now();
    let y = 2048i32;
    let mut x = 3400i32;
    let mut dir = -36i32;

    // Finger down
    let down = format!(
        "{}{}{}{}{}{}{}{}\n",
        pack_evdev_octal(3, 47, 0),
        pack_evdev_octal(3, 57, 4242),
        pack_evdev_octal(3, 53, x),
        pack_evdev_octal(3, 54, y),
        pack_evdev_octal(3, 48, 8),
        pack_evdev_octal(1, 330, 1),
        pack_evdev_octal(1, 325, 1),
        pack_evdev_octal(0, 0, 0),
    );
    stdin.write_all(down.as_bytes())?;
    stdin.flush()?;

    for step in 1..=total_steps {
        let target = start + interval.saturating_mul(step as u32);
        let now = Instant::now();
        if target > now {
            std::thread::sleep(target - now);
        }
        x += dir;
        if x <= 600 {
            x = 600;
            dir = 36;
        } else if x >= 3500 {
            x = 3500;
            dir = -36;
        }
        let mv = format!("{}{}\n", pack_evdev_octal(3, 53, x), pack_evdev_octal(0, 0, 0));
        stdin.write_all(mv.as_bytes())?;
        stdin.flush()?;
    }

    // Finger up
    let up = format!(
        "{}{}{}{}\n",
        pack_evdev_octal(3, 57, -1),
        pack_evdev_octal(1, 330, 0),
        pack_evdev_octal(1, 325, 0),
        pack_evdev_octal(0, 0, 0),
    );
    stdin.write_all(up.as_bytes())?;
    stdin.flush()?;
    drop(stdin);
    let status = child.wait()?;
    let elapsed_ms = start.elapsed().as_millis();
    if !status.success() {
        bail!("evdev injector exited with {status}");
    }
    println!(
        "injected {total_steps} touch moves in {elapsed_ms} ms ({:.1} Hz)",
        (total_steps as f64) * 1000.0 / (elapsed_ms.max(1) as f64)
    );
    println!("after:  {}", read_hw());

    let log_res = adb.root("cat /data/local/tmp/oneios/session/xnuhost.log 2>/dev/null || true\n")?;
    if let Some(path) = save {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| parent.display().to_string())?;
            }
        }
        fs::write(path, &log_res.out).with_context(|| path.display().to_string())?;
        println!("saved {} lines to {}", log_res.out.lines().count(), path.display());
    }
    println!("\n=== recent scanout FPS & delivery latency ===");
    let lines: Vec<&str> = log_res
        .out
        .lines()
        .filter(|l| {
            l.contains("the scanout: ")
                || l.contains("ikernel: scanout: ")
                || (l.contains("gpu-host: delivery") && l.contains("backboardd"))
        })
        .collect();
    for l in lines.iter().rev().take(24).rev() {
        println!("{l}");
    }
    Ok(())
}

// ---------------------------------------------------------------- the command

pub fn main(serial: Option<&str>, command: Command) -> Result<i32> {
    if let Command::Stage { dir } = &command {
        // the files are read before the phone is asked anything
        stage_files(dir)?;
    }
    let update_items = if let Command::Update { gpuhost, ikernel, xnuhost, runtime_files, registry, bundle } = &command
    {
        Some(collect_update_items(
            gpuhost.as_deref(),
            ikernel.as_deref(),
            xnuhost.as_deref(),
            runtime_files,
            registry.as_deref(),
            bundle.as_deref(),
        )?)
    } else {
        None
    };
    let adb = connect(serial)?;
    match command {
        Command::Stage { dir } => stage(&adb, &dir).map(|_| 0),
        Command::PrepareRoot { ipsw, rust, min_free_gb, force } => {
            prepare_root(&adb, ipsw.as_deref(), rust, min_free_gb, force).map(|_| 0)
        }
        Command::Run { opts, timeout, program } => run(&adb, &opts, &program, timeout),
        Command::Boot { opts, gpu, extra } => boot(&adb, &opts, gpu, &extra).map(|_| 0),
        Command::Stop => stop(&adb).map(|_| 0),
        Command::Status => status(&adb).map(|_| 0),
        Command::Diff { log, timeout, raw, out, program } => {
            diff(&adb, &log, timeout, raw, out.as_deref(), &program).map(|same| if same { 0 } else { 1 })
        }
        Command::Log { file, follow, tail, grep, save } => {
            let name = log_name(&file)?;
            let filter = log::Filter::new(&grep, &[], false, None)?;
            log::log(&adb, &log::Options { file: name.to_string(), tail, follow, save, analyze: false }, filter)
                .map(|_| 0)
        }
        Command::Update { .. } => update_staged(&adb, update_items.as_deref().unwrap()).map(|_| 0),
        Command::Diag { stacks, save } => diag(&adb, stacks, save.as_deref()).map(|_| 0),
        Command::Bench { seconds, hz, save, unlock } => bench(&adb, seconds, hz, save.as_deref(), unlock).map(|_| 0),
        Command::SyncV54 { devicetree, audio_driver, camera_provider, gpsd } => {
            sync_v54(&adb, devicetree.as_deref(), audio_driver.as_deref(), camera_provider.as_deref(), gpsd.as_deref())
                .map(|_| 0)
        }
    }
}

/// Validates optional `--audio-driver` and `--camera-provider` local artifacts for `sync-v54` and builds their
/// root-staged [`UpdateItem`] entries.
pub fn sync_v54_extra_items(
    audio_driver: Option<&Path>,
    camera_provider: Option<&Path>,
    gpsd: Option<&Path>,
) -> Result<Vec<UpdateItem>> {
    let mut items = Vec::new();
    if let Some(dir) = audio_driver {
        let bin = dir.join("iDroidAudio");
        let plist = dir.join("Info.plist");
        if !bin.is_file() || !plist.is_file() {
            bail!("--audio-driver {} must contain both iDroidAudio and Info.plist", dir.display());
        }
        items.push(UpdateItem {
            local: bin,
            rel: "Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/iDroidAudio".into(),
            sha256: String::new(),
            mode: "0755",
            in_root: true,
        });
        items.push(UpdateItem {
            local: plist,
            rel: "Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/Info.plist".into(),
            sha256: String::new(),
            mode: "0644",
            in_root: true,
        });
    }
    if let Some(provider) = camera_provider {
        if !provider.is_file() {
            bail!("--camera-provider {} is not a file", provider.display());
        }
        items.push(UpdateItem {
            local: provider.to_path_buf(),
            rel: "System/Library/MediaCapture/ISP.mediacapture".into(),
            sha256: String::new(),
            mode: "0755",
            in_root: true,
        });
    }
    if let Some(gpsd_bin) = gpsd {
        if !gpsd_bin.is_file() {
            bail!("--gpsd {} is not a file", gpsd_bin.display());
        }
        items.push(UpdateItem {
            local: gpsd_bin.to_path_buf(),
            rel: "usr/libexec/ikernel-gpsd".into(),
            sha256: String::new(),
            mode: "0755",
            in_root: true,
        });
    }
    Ok(items)
}

/// Builds the `IdentityProfile` for `sync-v54` from `/data/local/tmp/oneios/config/xnuhost.conf` (when present)
/// and the host phone's `gsm.version.baseband` property (falling back to `"1.50.01"` when empty).
pub fn load_sync_identity_profile(
    conf_text: Option<&str>,
    host_baseband: Option<&str>,
) -> oneios_fwprep::registry::IdentityProfile {
    let mut profile = conf_text.map(oneios_fwprep::registry::IdentityProfile::from_xnuhost_conf).unwrap_or_default();
    let bb = host_baseband.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("1.50.01");
    profile.baseband_version = Some(bb.to_string());
    profile
}

/// Appends the resolved `IdentityProfile` keys (`serial`, `mlb`, `imei`, `model_number`, `udid`, `baseband_version`,
/// etc.) to `System/Library/Caches/idroid/identity`.
pub fn enrich_identity_file(path: &Path, profile: &oneios_fwprep::registry::IdentityProfile) -> Result<()> {
    let mut text = fs::read_to_string(path).with_context(|| path.display().to_string())?;
    profile.append_identity_lines(0x8150, &mut text);
    fs::write(path, text.as_bytes()).with_context(|| path.display().to_string())
}

/// Root shell cleanup for `sync-v54`: removes any stale `Managed Preferences/mobile/com.apple.springboard.plist`
/// (`SBDontLockEver = true`) left by upstream `fwprep install` so the physical Power Button can lock/wake iOS.
pub fn sync_v54_cleanup_script() -> &'static str {
    "set -e\n\
     R=/data/local/tmp/oneios/ikernel-root\n\
     MP=\"$R/private/var/Managed Preferences/mobile/com.apple.springboard.plist\"\n\
     if [ -f \"$MP\" ]; then rm -f \"$MP\"; echo '@@CLEANED managed-springboard-dont-lock'; fi\n"
}

/// Syncs all hosted OneiOS iPhone18,2 (V54AP, 24B156) patches to `/data/local/tmp/oneios/ikernel-root`:
/// 1. Pulls `/data/local/tmp/oneios/config/xnuhost.conf` (`identity-*`) and host `gsm.version.baseband`, then
///    rebuilds V54AP `registry.bin` (exclaves stripped, sRGB gamut, 256-byte linear display pipe, `AppleARMBacklight`,
///    `AppleSPUHapticsAudioDriver`, OLED/AOD properties, clean `/baseband` IMEI + modem firmware, serial/MLB/model)
///    and enriches `System/Library/Caches/idroid/identity`.
/// 2. Pulls existing preferences, `disabled.plist`, and `System/Library/xpc/launchd.plist`, merges hosted
///    `prefs.toml` (including Always-On Display + `Preferences` watchdog exemptions + clearing `SBDontLockEver`) +
///    `launchd.rs` disables + `ensure_own_jobs()` (`dev.idroid.dns` & `dev.idroid.installd`), and stages them back
///    atomically with SHA-256 verification.
/// 3. Patches `CMCapture.framework/V54/AVCaptureSession.plist` (preserving `.idroid-original`) for 1280x720
///    Back/Front NV12 camera passthrough and seeds `com.apple.camera.plist` JPEG encoding defaults.
/// 4. Optionally stages `Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/{iDroidAudio,Info.plist}` and
///    `System/Library/MediaCapture/ISP.mediacapture`.
/// 5. Applies the verified 24B156 `-[CADisplayMode preferredScale]` @3x patch to `dyld_shared_cache_arm64e.01`
///    (gated on UUID `78b55cff20f43a3981afb6530b7e9789` and exact original/patched words).
pub fn sync_v54(
    adb: &Adb,
    devicetree: Option<&Path>,
    audio_driver: Option<&Path>,
    camera_provider: Option<&Path>,
    gpsd: Option<&Path>,
) -> Result<()> {
    let extra_items = sync_v54_extra_items(audio_driver, camera_provider, gpsd)?;
    let work = std::env::temp_dir().join(format!("oneios-sync-v54-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    let root_tmp = work.join("root");
    let idroid_dir = root_tmp.join("System/Library/Caches/idroid");
    let cs_dir = root_tmp.join("System/Library/CoreServices");
    let xpc_dir = root_tmp.join("System/Library/xpc");
    let libexec_dir = root_tmp.join("usr/libexec");
    let var_dir = root_tmp.join("private/var");
    let prefs_dir = var_dir.join("mobile/Library/Preferences");
    let root_prefs_dir = var_dir.join("root/Library/Preferences");
    let sys_prefs_dir = var_dir.join("preferences");
    let launchd_dir = var_dir.join("db/com.apple.xpc.launchd");
    fs::create_dir_all(&idroid_dir)?;
    fs::create_dir_all(&cs_dir)?;
    fs::create_dir_all(&xpc_dir)?;
    fs::create_dir_all(&libexec_dir)?;
    fs::create_dir_all(&prefs_dir)?;
    fs::create_dir_all(&root_prefs_dir)?;
    fs::create_dir_all(&sys_prefs_dir)?;
    fs::create_dir_all(&launchd_dir)?;

    let pull_dir = format!("{PUSH}-v54pull");
    let pref_files = [
        ".GlobalPreferences.plist",
        "com.apple.springboard.plist",
        "com.apple.frontboard.plist",
        "com.apple.PosterBoard.plist",
        "com.apple.Preferences.plist",
        "com.apple.assistant.support.plist",
        "com.apple.purplebuddy.notbackedup.plist",
    ];
    let v54_cam_rel = "System/Library/PrivateFrameworks/CMCapture.framework/V54/AVCaptureSession.plist";
    let launchd_rel = "System/Library/xpc/launchd.plist";

    let mut pull_script = format!(
        "set -e\nR=/data/local/tmp/oneios/ikernel-root\nP={pull_dir}\n\
         if pidof xnuhost >/dev/null 2>&1; then echo '@@REFUSED xnuhost session is open: return to One UI first'; exit 1; fi\n\
         [ -d \"$R/System/Library/Caches/idroid\" ] || {{ echo '@@REFUSED no ikernel-root on phone'; exit 1; }}\n\
         rm -rf \"$P\" && mkdir -p \"$P\"\n\
         cp /data/local/tmp/oneios/config/xnuhost.conf \"$P/xnuhost.conf\" 2>/dev/null || true\n\
         getprop gsm.version.baseband > \"$P/baseband_version\" 2>/dev/null || true\n\
         cp \"$R/System/Library/CoreServices/SystemVersion.plist\" \"$P/SystemVersion.plist\" 2>/dev/null || true\n\
         cp \"$R/private/var/db/com.apple.xpc.launchd/disabled.plist\" \"$P/disabled.plist\" 2>/dev/null || true\n\
         cp \"$R/private/var/mobile/Library/Preferences/com.apple.camera.plist\" \"$P/com.apple.camera.plist\" 2>/dev/null || true\n\
         cp \"$R/private/var/root/Library/Preferences/.GlobalPreferences.plist\" \"$P/root_GlobalPreferences.plist\" 2>/dev/null || true\n\
         cp \"$R/private/var/preferences/.GlobalPreferences.plist\" \"$P/sys_GlobalPreferences.plist\" 2>/dev/null || true\n\
         LP=\"$R/{launchd_rel}\"\n\
         if [ -f \"$LP\" ]; then\n\
           [ -f \"$LP.oneios-bak\" ] || cp \"$LP\" \"$LP.oneios-bak\"\n\
           cp \"$LP\" \"$P/launchd.plist\"\n\
         fi\n\
         if [ -f \"$R/usr/libexec/idroid-dns\" ]; then\n\
           echo 1 > \"$P/has_idroid_dns\"\n\
         fi\n\
         CAM=\"$R/{v54_cam_rel}\"\n\
         if [ -f \"$CAM\" ]; then\n\
           [ -f \"$CAM.idroid-original\" ] || cp \"$CAM\" \"$CAM.idroid-original\"\n\
           cp \"$CAM.idroid-original\" \"$P/AVCaptureSession.plist\"\n\
         fi\n"
    );
    if devicetree.is_none() {
        pull_script += "cp \"$R/System/Library/Caches/idroid/DeviceTree\" \"$P/DeviceTree\"\n";
    }
    for name in pref_files {
        pull_script +=
            &format!("cp \"$R/private/var/mobile/Library/Preferences/{name}\" \"$P/{name}\" 2>/dev/null || true\n");
    }
    pull_script += "chmod -R 0644 \"$P\"/* 2>/dev/null || true\nchmod 0755 \"$P\"\n";
    let r = adb.root(&pull_script)?;
    if !r.ok() {
        let _ = fs::remove_dir_all(&work);
        bail!("sync-v54 pull failed:\n{}{}", r.out, r.err);
    }

    let dt_path = if let Some(p) = devicetree {
        p.to_path_buf()
    } else {
        let dst = work.join("DeviceTree");
        adb.pull(&format!("{pull_dir}/DeviceTree"), &dst.display().to_string())?;
        dst
    };
    let conf_local = work.join("xnuhost.conf");
    let conf_text = adb
        .pull(&format!("{pull_dir}/xnuhost.conf"), &conf_local.display().to_string())
        .ok()
        .and_then(|_| fs::read_to_string(&conf_local).ok());
    let bb_local = work.join("baseband_version");
    let host_baseband = adb
        .pull(&format!("{pull_dir}/baseband_version"), &bb_local.display().to_string())
        .ok()
        .and_then(|_| fs::read_to_string(&bb_local).ok());
    let profile = load_sync_identity_profile(conf_text.as_deref(), host_baseband.as_deref());

    let _ =
        adb.pull(&format!("{pull_dir}/SystemVersion.plist"), &cs_dir.join("SystemVersion.plist").display().to_string());
    let _ = adb.pull(&format!("{pull_dir}/disabled.plist"), &launchd_dir.join("disabled.plist").display().to_string());
    let _ = adb.pull(
        &format!("{pull_dir}/com.apple.camera.plist"),
        &prefs_dir.join("com.apple.camera.plist").display().to_string(),
    );
    let _ = adb.pull(
        &format!("{pull_dir}/root_GlobalPreferences.plist"),
        &root_prefs_dir.join(".GlobalPreferences.plist").display().to_string(),
    );
    let _ = adb.pull(
        &format!("{pull_dir}/sys_GlobalPreferences.plist"),
        &sys_prefs_dir.join(".GlobalPreferences.plist").display().to_string(),
    );
    let launchd_local = xpc_dir.join("launchd.plist");
    let has_launchd_plist =
        adb.pull(&format!("{pull_dir}/launchd.plist"), &launchd_local.display().to_string()).is_ok()
            && launchd_local.exists();
    let dns_flag = work.join("has_idroid_dns");
    if adb.pull(&format!("{pull_dir}/has_idroid_dns"), &dns_flag.display().to_string()).is_ok() && dns_flag.exists() {
        // Mirror the presence of /usr/libexec/idroid-dns so ensure_own_jobs() registers dev.idroid.dns.
        fs::write(libexec_dir.join("idroid-dns"), b"")?;
    }
    let cam_orig_local = work.join("AVCaptureSession.plist");
    let has_v54_cam =
        adb.pull(&format!("{pull_dir}/AVCaptureSession.plist"), &cam_orig_local.display().to_string()).is_ok()
            && cam_orig_local.exists();
    for name in pref_files {
        let _ = adb.pull(&format!("{pull_dir}/{name}"), &prefs_dir.join(name).display().to_string());
    }
    let _ = adb.shell(&format!("rm -rf {pull_dir}"));

    // 1. Rebuild V54AP registry.bin & identity using oneios-fwprep (including xnuhost.conf identity-* & baseband).
    let dt_raw = fs::read(&dt_path).with_context(|| dt_path.display().to_string())?;
    let payload = oneios_fwprep::registry::im4p_payload(&dt_raw).map_err(|e| anyhow!("im4p: {e}"))?;
    let dt = oneios_fwprep::registry::parse_dt(&payload).map_err(|e| anyhow!("parse_dt: {e}"))?;
    let reg = oneios_fwprep::registry::build_registry_with_identity(&dt, true, &profile);
    let reg_bin = oneios_fwprep::registry::serialize_registry(&oneios_fwprep::registry::node_value(&reg));
    let reg_path = idroid_dir.join("registry.bin");
    fs::write(&reg_path, &reg_bin)?;
    oneios_fwprep::identity::write_identity(&idroid_dir, &dt).map_err(|e| anyhow!("write_identity: {e}"))?;
    enrich_identity_file(&idroid_dir.join("identity"), &profile)?;

    // 2. Merge hosted prefs.toml + Wi-Fi defaults + launchd disables + own launchd jobs + camera defaults.
    oneios_fwprep::data::apply_hosted_ios_prefs(&var_dir).map_err(|e| anyhow!("apply_hosted_ios_prefs: {e}"))?;
    oneios_fwprep::data::seed_wifi_config(&var_dir).map_err(|e| anyhow!("seed_wifi_config: {e}"))?;
    oneios_fwprep::data::disable_daemons(&launchd_dir, false).map_err(|e| anyhow!("disable_daemons: {e}"))?;
    if has_launchd_plist {
        oneios_fwprep::launchd::ensure_own_jobs(&root_tmp).map_err(|e| anyhow!("ensure_own_jobs: {e}"))?;
    }
    oneios_fwprep::camera::default_camera_encoding(&root_tmp).map_err(|e| anyhow!("default_camera_encoding: {e}"))?;

    // 3. Stage all updated files into ikernel-root atomically with SHA-256 verification.
    let mut items = vec![
        UpdateItem {
            local: reg_path,
            rel: "System/Library/Caches/idroid/registry.bin".into(),
            sha256: String::new(),
            mode: "0644",
            in_root: true,
        },
        UpdateItem {
            local: idroid_dir.join("identity"),
            rel: "System/Library/Caches/idroid/identity".into(),
            sha256: String::new(),
            mode: "0644",
            in_root: true,
        },
        UpdateItem {
            local: launchd_dir.join("disabled.plist"),
            rel: "private/var/db/com.apple.xpc.launchd/disabled.plist".into(),
            sha256: String::new(),
            mode: "0644",
            in_root: true,
        },
        UpdateItem {
            local: prefs_dir.join("com.apple.camera.plist"),
            rel: "private/var/mobile/Library/Preferences/com.apple.camera.plist".into(),
            sha256: String::new(),
            mode: "0600",
            in_root: true,
        },
    ];
    if has_launchd_plist {
        items.push(UpdateItem {
            local: launchd_local,
            rel: launchd_rel.into(),
            sha256: String::new(),
            mode: "0644",
            in_root: true,
        });
    }
    for name in pref_files {
        items.push(UpdateItem {
            local: prefs_dir.join(name),
            rel: format!("private/var/mobile/Library/Preferences/{name}"),
            sha256: String::new(),
            mode: "0600",
            in_root: true,
        });
    }
    items.push(UpdateItem {
        local: root_prefs_dir.join(".GlobalPreferences.plist"),
        rel: "private/var/root/Library/Preferences/.GlobalPreferences.plist".into(),
        sha256: String::new(),
        mode: "0644",
        in_root: true,
    });
    items.push(UpdateItem {
        local: sys_prefs_dir.join(".GlobalPreferences.plist"),
        rel: "private/var/preferences/.GlobalPreferences.plist".into(),
        sha256: String::new(),
        mode: "0644",
        in_root: true,
    });
    let sc_dir = var_dir.join("preferences/SystemConfiguration");
    for sc_name in ["com.apple.wifi.plist", "NetworkInterfaces.plist", "preferences.plist"] {
        let local = sc_dir.join(sc_name);
        if local.is_file() {
            items.push(UpdateItem {
                local,
                rel: format!("private/var/preferences/SystemConfiguration/{sc_name}"),
                sha256: String::new(),
                mode: "0644",
                in_root: true,
            });
        }
    }
    let cl_ff = sys_prefs_dir.join("FeatureFlags/Domain/CoreLocation.plist");
    if cl_ff.is_file() {
        items.push(UpdateItem {
            local: cl_ff,
            rel: "private/var/preferences/FeatureFlags/Domain/CoreLocation.plist".into(),
            sha256: String::new(),
            mode: "0644",
            in_root: true,
        });
    }
    if has_v54_cam {
        let source = fs::read(&cam_orig_local)?;
        let mut lenses = std::collections::HashMap::new();
        lenses.insert(
            "Back Camera".to_string(),
            oneios_fwprep::camera::CameraLens {
                width: 1280,
                height: 720,
                pixel_size: Some(0.0014),
                focal_length: Some(6.3),
                lens_f_number: Some(1.7),
                has_auto_focus: Some(true),
            },
        );
        lenses.insert(
            "Front Camera".to_string(),
            oneios_fwprep::camera::CameraLens {
                width: 1280,
                height: 720,
                pixel_size: Some(0.00112),
                focal_length: Some(3.25),
                lens_f_number: Some(2.2),
                has_auto_focus: Some(true),
            },
        );
        let patched = oneios_fwprep::camera::configure_camera_profile(&source, &lenses)
            .map_err(|e| anyhow!("configure_camera_profile(V54): {e}"))?;
        let cam_out = work.join("AVCaptureSession.patched.plist");
        fs::write(&cam_out, &patched)?;
        items.push(UpdateItem {
            local: cam_out,
            rel: v54_cam_rel.into(),
            sha256: String::new(),
            mode: "0644",
            in_root: true,
        });
    }
    items.extend(extra_items);
    for item in &mut items {
        item.sha256 = sha256_file_local(&item.local)?;
    }
    update_staged(adb, &items)?;
    let _ = fs::remove_dir_all(&work);

    // 3b. Clear stale Managed Preferences/mobile/com.apple.springboard.plist (SBDontLockEver = true).
    let cr = adb.root(sync_v54_cleanup_script())?;
    if !cr.ok() {
        bail!("sync-v54 managed-prefs cleanup failed:\n{}{}", cr.out, cr.err);
    }
    for line in cr.out.lines() {
        if line.starts_with("@@CLEANED ") {
            println!("prefs: {line}");
        }
    }

    // 4. Apply 24B156 -[CADisplayMode preferredScale] @3x patch to dyld_shared_cache_arm64e.01 on device
    //    (strictly gated on cache UUID 78b55cff20f43a3981afb6530b7e9789 and original/patched words).
    let patch_script = r#"set -e
C=/data/local/tmp/oneios/ikernel-root/private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld
UUID=$(dd if="$C/dyld_shared_cache_arm64e" bs=1 skip=88 count=16 2>/dev/null | od -An -tx1 | tr -d ' \n')
if [ "$UUID" != "78b55cff20f43a3981afb6530b7e9789" ]; then
    echo "@@CACHE_SKIPPED uuid=$UUID"
    exit 0
fi
SUB="$C/dyld_shared_cache_arm64e.01"
W1=$(dd if="$SUB" bs=1 skip=66705220 count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')
W2=$(dd if="$SUB" bs=1 skip=66705240 count=8 2>/dev/null | od -An -tx1 | tr -d ' \n')
if [ "$W1" = "69008052" ] && [ "$W2" = "680080521f2003d5" ]; then
    echo "@@CACHE_OK already-patched"
    exit 0
fi
if [ "$W1" != "49008052" ] || [ "$W2" != "280080520895889a" ]; then
    echo "@@CACHE_MISMATCH w1=$W1 w2=$W2"
    exit 1
fi
chmod u+w "$SUB"
printf '\151\000\200\122' | dd of="$SUB" bs=1 seek=66705220 count=4 conv=notrunc 2>/dev/null
printf '\150\000\200\122\037\040\003\325' | dd of="$SUB" bs=1 seek=66705240 count=8 conv=notrunc 2>/dev/null
V1=$(dd if="$SUB" bs=1 skip=66705220 count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')
V2=$(dd if="$SUB" bs=1 skip=66705240 count=8 2>/dev/null | od -An -tx1 | tr -d ' \n')
[ "$V1" = "69008052" ] && [ "$V2" = "680080521f2003d5" ] || { echo "@@CACHE_VERIFY_FAIL v1=$V1 v2=$V2"; exit 1; }
sync
echo "@@CACHE_OK patched-3x"
"#;
    let pr = adb.root(patch_script)?;
    if !pr.ok() {
        bail!("24B156 preferredScale @3x cache patch failed:\n{}{}", pr.out, pr.err);
    }
    for line in pr.out.lines() {
        if line.starts_with("@@CACHE_") {
            println!("cache: {line}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_for_the_root_shell() {
        assert_eq!(word("trap,missing", "x").unwrap(), "'trap,missing'");
        assert_eq!(word("--guest-env", "x").unwrap(), "'--guest-env'");
        assert_eq!(word("A=1", "x").unwrap(), "'A=1'");
        for bad in ["", "a b", "a'b", "$(id)", "a;b", "a`b`", "a\nb", "a\"b"] {
            assert!(word(bad, "x").is_err(), "{bad:?}");
        }
        assert!(program_word("/usr/local/bin/hello").is_ok());
        assert!(program_word("hello").is_err());
        assert!(program_word("/usr/../etc/x").is_err());
    }

    #[test]
    fn models_are_prefixes() {
        assert!(model_allowed("SM-S928B", "SM-S928"));
        assert!(model_allowed("SM-S928U1", "SM-S938,SM-S928"));
        assert!(!model_allowed("iPhone", "SM-S928"));
        assert!(!model_allowed("", "SM-S928"));
        assert!(!model_allowed("SM-S918B", "SM-S928"));
    }

    #[test]
    fn log_names() {
        assert_eq!(log_name("boot").unwrap(), "ikernel");
        assert_eq!(log_name("prepare").unwrap(), "ikernel-prepare");
        assert_eq!(log_name("run-ref").unwrap(), "ikernel-run-ref");
        assert!(log_name("../x").is_err());
        for name in ["ikernel", "ikernel-run", "ikernel-run-ref", "ikernel-prepare"] {
            assert!(oneios_common::logs::rel_path_of(name).unwrap().starts_with("ikernel/logs/"));
        }
    }

    #[test]
    fn run_script_quotes_and_cleans_up() {
        let opts = RunOpts { reference: true, log: Some("trap,missing".into()) };
        let s = run_script(&opts, &["/usr/local/bin/hello".into(), "a=1".into()], 30, "run-ref.log").unwrap();
        assert!(s.contains("IK=$I/bin/ikernel-ref"));
        assert!(s.contains("timeout -s KILL 30 sh -c 'echo $$ > /sys/fs/cgroup/oneios_ikernel/cgroup.procs"));
        assert!(s.contains("--root root --panel-port 0 --log 'trap,missing' '/usr/local/bin/hello' 'a=1'"));
        // the cgroup's leftovers end before the log is printed
        assert!(s.find("@@ENDED").unwrap() < s.find("@@LOG").unwrap());
        assert!(!s.contains("/sys/power"));
        assert!(run_script(&opts, &["/bin/x".into(), "$(reboot)".into()], 30, "run.log").is_err());
        let rust = run_script(&RunOpts::default(), &["/bin/x".into()], 1, "run.log").unwrap();
        assert!(rust.contains("IK=$I/bin/ikernel\n") && !rust.contains("--log"));
    }

    #[test]
    fn boot_script_is_detached_and_headless() {
        let s = boot_script(&RunOpts::default(), false, &["--only".into(), "SpringBoard".into()]).unwrap();
        assert!(
            s.contains("--root root --only' 'SpringBoard' /sbin/launchd")
                || s.contains("'--only' 'SpringBoard' /sbin/launchd")
        );
        assert!(s.contains("> logs/boot.log 2>&1 < /dev/null &)"));
        assert!(!s.contains("--gpu "));
        for never in ["stop surfaceflinger", "/sys/power", "reboot", "svc power"] {
            assert!(!s.contains(never), "{never}");
        }
        let g = boot_script(&RunOpts { reference: true, log: None }, true, &[]).unwrap();
        assert!(g.contains("--gpu @oneios-ikernel-gpu --gpu-not cameracaptured"));
        assert!(g.contains("gpu-host -v @oneios-ikernel-gpu"));
        assert!(boot_script(&RunOpts::default(), false, &["a;b".into()]).is_err());
    }

    #[test]
    fn run_output_parses() {
        let ran = parse_run("@@SWAP off\n@@ENDED 2\n@@LOG\nhello\nworld\n@@STATUS 0\n").unwrap();
        assert_eq!(ran.log, "hello\nworld\n");
        assert_eq!(ran.status, 0);
        assert_eq!(ran.swap.as_deref(), Some("off"));
        assert_eq!(parse_run("@@LOG\n@@STATUS 137\n").unwrap().status, 137);
        assert!(parse_run("@@REFUSED ikernel is running\n").unwrap_err().to_string().contains("running"));
        assert!(parse_run("nothing\n").is_err());
    }

    #[test]
    fn ipsw_sources() {
        assert_eq!(parse_ipsw(None).unwrap(), Ipsw::Url(IPSW_URL.into()));
        assert_eq!(parse_ipsw(Some("/sdcard/x.ipsw")).unwrap(), Ipsw::OnPhone("/sdcard/x.ipsw".into()));
        assert!(parse_ipsw(Some("x.ipsw")).is_err());
        assert!(parse_ipsw(Some("https://a/b c")).is_err());
        assert!(parse_ipsw(Some("/sdcard/a b")).is_err());
        let s = prepare_root_script(&Ipsw::Url(IPSW_URL.into()), false);
        assert!(s.contains("remotezip get '") && s.contains("'141-10327-223.dmg.aea'"));
        assert!(s.contains("IK=$I/bin/ikernel-ref"));
        assert!(s.contains("install -firmware \"$FW\" -root \"$I/root\" -ikernel \"$IK\" -device iPhone14,7"));
        let l = prepare_root_script(&Ipsw::OnPhone("/sdcard/x.ipsw".into()), true);
        assert!(l.contains("-local-ipsw") && l.contains("< '/sdcard/x.ipsw'") && l.contains("IK=$I/bin/ikernel;"));
        let start = prepare_start_script(&s, 40, false, true);
        assert!(start.contains("-ge 40000000"));
        assert!(start.contains("the root is made already"));
        assert!(prepare_start_script(&s, 40, true, true).contains("rm -rf \"$I/root\""));
    }

    #[test]
    fn diff_lines() {
        let a: Vec<String> = ["a", "b", "c"].map(String::from).to_vec();
        let b: Vec<String> = ["a", "x", "c", "d"].map(String::from).to_vec();
        assert_eq!(line_diff(&a, &b), ["+x", "-b", "+d"]);
        assert!(line_diff(&a, &a).is_empty());
        assert_eq!(normalize("at 0x1000abcd pid 5\r\nsmall 0x10", false), ["at 0x# pid 5", "small 0x10"]);
        assert_eq!(normalize("at 0x1000abcd", true), ["at 0x1000abcd"]);
    }

    #[test]
    fn stage_files_needs_an_ikernel_and_checks_names() {
        let dir = std::env::temp_dir().join(format!("oneios-ikernel-stage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::create_dir_all(dir.join("cache")).unwrap();
        fs::write(dir.join("cache/big"), b"not staged").unwrap();
        assert!(stage_files(&dir).is_err());
        fs::write(dir.join("bin/ikernel-ref"), b"ref").unwrap();
        fs::create_dir_all(dir.join("guest/usr/local/bin")).unwrap();
        fs::write(dir.join("guest/usr/local/bin/hello"), b"hi").unwrap();
        let files = stage_files(&dir).unwrap();
        let rels: Vec<&str> = files.iter().map(|f| f.rel.as_str()).collect();
        assert_eq!(rels, ["bin/ikernel-ref", "guest/usr/local/bin/hello"]);
        assert!(files[0].exec);
        let s = stage_script(&files);
        assert!(s.contains(&files[0].sha256) && s.contains("@@STAGED 2"));
        fs::write(dir.join("guest/usr/local/bin/a b"), b"x").unwrap();
        assert!(stage_files(&dir).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn update_items_and_script_refresh_sha_and_ids() {
        let dir = std::env::temp_dir().join(format!("oneios-ikernel-upd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let gh = dir.join("ikernel-gpuhost");
        let reg = dir.join("registry.bin");
        fs::write(&gh, b"fake-gpuhost").unwrap();
        fs::write(&reg, b"fake-reg").unwrap();
        let items = collect_update_items(Some(&gh), None, None, &[], Some(&reg), None).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].rel, "bin/ikernel-gpuhost");
        assert_eq!(items[0].mode, "0755");
        assert!(!items[0].in_root);
        assert_eq!(items[1].rel, "System/Library/Caches/idroid/registry.bin");
        assert!(items[1].in_root);
        let script = update_script(&items);
        assert!(script.contains("runtime.sha256") && script.contains("runtime.ids"));
        assert!(script.contains("ikernel-root/System/Library/Caches/idroid/registry.bin"));
        assert!(collect_update_items(None, None, None, &["../bad=x".into()], None, None).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sync_v54_cli_and_extra_items_stage_audio_and_camera_provider() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(subcommand)]
            cmd: Command,
        }
        let parsed = Cli::try_parse_from([
            "ikernel",
            "sync-v54",
            "--devicetree",
            "/tmp/dt.im4p",
            "--audio-driver",
            "/tmp/audio.driver",
            "--camera-provider",
            "/tmp/ISP.mediacapture",
            "--gpsd",
            "/tmp/ikernel-gpsd",
        ])
        .unwrap();
        match parsed.cmd {
            Command::SyncV54 { devicetree, audio_driver, camera_provider, gpsd } => {
                assert_eq!(devicetree.as_deref(), Some(Path::new("/tmp/dt.im4p")));
                assert_eq!(audio_driver.as_deref(), Some(Path::new("/tmp/audio.driver")));
                assert_eq!(camera_provider.as_deref(), Some(Path::new("/tmp/ISP.mediacapture")));
                assert_eq!(gpsd.as_deref(), Some(Path::new("/tmp/ikernel-gpsd")));
            }
            _ => panic!("expected SyncV54"),
        }

        let dir = std::env::temp_dir().join(format!("oneios-sync-v54-extras-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let drv = dir.join("iDroidAudio.driver");
        fs::create_dir_all(&drv).unwrap();
        fs::write(drv.join("iDroidAudio"), b"bin").unwrap();
        fs::write(drv.join("Info.plist"), b"plist").unwrap();
        let cam = dir.join("ISP.mediacapture");
        fs::write(&cam, b"isp").unwrap();
        let gpsd_bin = dir.join("ikernel-gpsd");
        fs::write(&gpsd_bin, b"gpsd").unwrap();

        let items = sync_v54_extra_items(Some(&drv), Some(&cam), Some(&gpsd_bin)).unwrap();
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].rel, "Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/iDroidAudio");
        assert_eq!(items[0].mode, "0755");
        assert_eq!(items[1].rel, "Library/Audio/Plug-Ins/HAL/iDroidAudio.driver/Info.plist");
        assert_eq!(items[1].mode, "0644");
        assert_eq!(items[2].rel, "System/Library/MediaCapture/ISP.mediacapture");
        assert_eq!(items[2].mode, "0755");
        assert_eq!(items[3].rel, "usr/libexec/ikernel-gpsd");
        assert_eq!(items[3].mode, "0755");
        assert!(items.iter().all(|i| i.in_root));

        assert!(sync_v54_extra_items(None, Some(&dir.join("missing")), None).is_err());
        assert!(sync_v54_extra_items(None, None, Some(&dir.join("missing"))).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sync_v54_identity_profile_enriches_identity_and_clears_dont_lock_ever() {
        let conf = "\
identity-serial=BCDFGH2345
identity-mlb=BCDFGHJKLMNPQRSTV
identity-imei=352099001761481
identity-model=MXYZ3HN/A
identity-ecid=0x1A2B3C4D5E6F
identity-udid-version=2
";
        let profile = load_sync_identity_profile(Some(conf), Some("S928BXXS6EZJ1\n"));
        assert_eq!(profile.serial.as_deref(), Some("BCDFGH2345"));
        assert_eq!(profile.imei.as_deref(), Some("352099001761481"));
        assert_eq!(profile.baseband_version.as_deref(), Some("S928BXXS6EZJ1"));

        let fallback = load_sync_identity_profile(None, Some("   \n"));
        assert_eq!(fallback.baseband_version.as_deref(), Some("1.50.01"));

        let dir = std::env::temp_dir().join(format!("oneios-sync-v54-id-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let id_path = dir.join("identity");
        fs::write(&id_path, "machine=iPhone18,2\nboard=V54AP\n").unwrap();
        enrich_identity_file(&id_path, &profile).unwrap();
        let out = fs::read_to_string(&id_path).unwrap();
        assert!(out.contains("machine=iPhone18,2\n"));
        assert!(out.contains("serial=BCDFGH2345\n"));
        assert!(out.contains("imei=352099001761481\n"));
        assert!(out.contains("mlb=BCDFGHJKLMNPQRSTV\n"));
        assert!(out.contains("model_number=MXYZ3HN/A\n"));
        assert!(out.contains("udid=00008150-00001A2B3C4D5E6F\n"));
        assert!(out.contains("baseband_version=S928BXXS6EZJ1\n"));
        fs::remove_dir_all(&dir).unwrap();

        let cleanup = sync_v54_cleanup_script();
        assert!(cleanup.contains("Managed Preferences/mobile/com.apple.springboard.plist"));
        assert!(!cleanup.contains("/sys/power"));
    }
}
