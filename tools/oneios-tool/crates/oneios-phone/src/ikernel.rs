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

// ---------------------------------------------------------------- the command

pub fn main(serial: Option<&str>, command: Command) -> Result<i32> {
    if let Command::Stage { dir } = &command {
        // the files are read before the phone is asked anything
        stage_files(dir)?;
    }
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
    }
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
}
