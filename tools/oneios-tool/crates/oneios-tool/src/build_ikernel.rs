// SPDX-License-Identifier: MIT

//! `oneios-tool build ikernel [TARGET...]`: everything the native runtime's bring-up runs on the phone
//! (docs/native-runtime.md, docs/building.md "ikernel"), into one folder (default `out/ikernel`) that
//! `oneios-tool phone ikernel stage` pushes:
//!
//! | target | what | output |
//! |---|---|---|
//! | `ref` | iDroid's C++ ikernel at the pinned commit (the gitlink of `external/ikernel-oneios`), NDK CMake + Ninja | `bin/ikernel-ref` |
//! | `rust` | the Rust port, `runtime/ikernel` (its own workspace), cargo for aarch64-linux-android | `bin/ikernel` |
//! | `fwprep` | iDroid's fwprep (Go with cgo), for Android and for this computer | `bin/fwprep`, `host/fwprep` |
//! | `guest` | iDroid's iOS-side programs (guest/dns, guest/audio, guest/installer, tests/guest, tests/abi) with OneiOS's iOS toolchain, signed | `guest/` (laid out as in the iOS root) |
//! | `gpu` | reims-vgpu + metal2vulkan (+ libadrenotools and Mesa's Turnip) at gpu/sources.lock with iDroid's gpu/patches; gpu-host, its library, the Metal bundle | `gpu/`, `guest/System/Library/Extensions/reims-graphics.bundle` |
//! | `gpuhost` | the Rust port of gpu-host, `runtime/ikernel-gpuhost` | `gpu/bin/ikernel-gpuhost` |
//!
//! `all` (the default) is every target; `--skip T` leaves one out. The pinned source is read with `git archive`
//! from the submodule's object store (its working copy, which other work may have on another branch, is not
//! used) into `out/ikernel-cache/src/<commit>`; the build caches are in `out/ikernel-cache`. Every step uses all
//! CPUs (`JOBS` / `--jobs` limit them) and prints the common progress records. The Rust port is being written:
//! a target whose crate is not there yet is skipped with a line saying so, and `--rust-optional` (what
//! `build all` passes) reports a port that does not compile without failing the run.

use clap::{Args as ClapArgs, ValueEnum};
use oneios_common::job;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

const TARGET: &str = "aarch64-linux-android";
pub(crate) const SUBMODULE: &str = "external/ikernel-oneios";
/// The NDK API levels iDroid builds with: ikernel (scripts/build.sh) and fwprep (scripts/build-fwprep.sh).
const IKERNEL_API: &str = "33";
const FWPREP_API: &str = "29";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, ValueEnum)]
pub enum Target {
    All,
    Ref,
    Rust,
    Fwprep,
    Guest,
    Gpu,
    Gpuhost,
}

/// Every target in build order (all of them independent).
const EVERY: [Target; 6] = [Target::Ref, Target::Rust, Target::Fwprep, Target::Guest, Target::Gpu, Target::Gpuhost];

#[derive(ClapArgs, Debug, Default)]
pub struct Args {
    /// What to build: all (default), ref, rust, fwprep, guest, gpu, gpuhost
    #[arg(value_enum)]
    targets: Vec<Target>,
    /// Leave a target out (repeatable)
    #[arg(long, value_enum)]
    skip: Vec<Target>,
    /// The output folder (default: out/ikernel)
    #[arg(long, value_name = "DIR")]
    out: Option<PathBuf>,
    /// An iDroid source tree to build instead of the pinned commit (e.g. a checkout with local changes)
    #[arg(long, value_name = "DIR")]
    src: Option<PathBuf>,
    /// A Rust port (ikernel, gpuhost) that does not compile is reported, not a failure of the run
    #[arg(long)]
    rust_optional: bool,
}

/// The targets to build, each once, in order.
pub fn plan(targets: &[Target], skip: &[Target]) -> Result<Vec<Target>> {
    if skip.contains(&Target::All) {
        return Err("--skip all leaves nothing to build".into());
    }
    let wanted: Vec<Target> = if targets.is_empty() || targets.contains(&Target::All) {
        EVERY.to_vec()
    } else {
        EVERY.iter().copied().filter(|t| targets.contains(t)).collect()
    };
    let out: Vec<Target> = wanted.into_iter().filter(|t| !skip.contains(t)).collect();
    if out.is_empty() {
        return Err("nothing to build (every target named is skipped)".into());
    }
    Ok(out)
}

fn name(t: Target) -> &'static str {
    match t {
        Target::All => "all",
        Target::Ref => "ref",
        Target::Rust => "rust",
        Target::Fwprep => "fwprep",
        Target::Guest => "guest",
        Target::Gpu => "gpu",
        Target::Gpuhost => "gpuhost",
    }
}

/// How a target ended.
#[derive(Debug)]
pub enum Outcome {
    Built(Vec<PathBuf>),
    Skipped(String),
    Failed(String),
}

/// What every step shares: the checkout, the output and cache folders, the job count.
pub(crate) struct Ctx {
    pub root: PathBuf,
    pub out: PathBuf,
    pub cache: PathBuf,
    pub jobs: usize,
    pub src_override: Option<PathBuf>,
    source: Mutex<Option<PathBuf>>,
}

pub(crate) type Result<T> = std::result::Result<T, String>;

fn jobs() -> Result<usize> {
    if job::jobs_given() {
        return Ok(job::jobs());
    }
    match std::env::var("JOBS") {
        Ok(value) => value
            .parse::<usize>()
            .ok()
            .filter(|jobs| *jobs > 0)
            .ok_or_else(|| "JOBS must be a positive integer".to_string()),
        Err(_) => Ok(std::thread::available_parallelism().map_or(1, usize::from)),
    }
}

/// The commit the checkout pins iDroid at: the gitlink of `external/ikernel-oneios` in HEAD (the working copy's
/// own branch does not count).
pub(crate) fn pinned_commit(root: &Path) -> Result<String> {
    let out = Command::new("git")
        .current_dir(root)
        .args(["rev-parse", &format!("HEAD:{SUBMODULE}")])
        .output()
        .map_err(|e| format!("git: {e}"))?;
    let commit = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || commit.len() != 40 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("this checkout has no gitlink {SUBMODULE} in HEAD"));
    }
    Ok(commit)
}

/// Whether the submodule's object store has the pinned commit (what `build all` checks before it starts).
pub(crate) fn check_source(root: &Path) -> Result<String> {
    let commit = pinned_commit(root)?;
    let ok = Command::new("git")
        .arg("-C")
        .arg(root.join(SUBMODULE))
        .args(["cat-file", "-e", &format!("{commit}^{{commit}}")])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        return Err(format!(
            "the submodule {SUBMODULE} does not have the pinned iDroid commit {}: git submodule update --init --checkout -- {SUBMODULE} (or build all --no-ikernel)",
            &commit[..12]
        ));
    }
    Ok(commit)
}

impl Ctx {
    /// iDroid's source: `--src`, or the pinned commit unpacked once into the cache.
    pub(crate) fn source(&self) -> Result<PathBuf> {
        let mut held = self.source.lock().unwrap();
        if let Some(dir) = held.as_ref() {
            return Ok(dir.clone());
        }
        let dir = match &self.src_override {
            Some(dir) => {
                if !dir.join("CMakeLists.txt").is_file() || !dir.join("kernel").is_dir() {
                    return Err(format!(
                        "--src {}: not an iDroid source tree (no CMakeLists.txt, kernel/)",
                        dir.display()
                    ));
                }
                std::path::absolute(dir).map_err(|e| e.to_string())?
            }
            None => {
                let commit = check_source(&self.root)?;
                let dir = self.cache.join("src").join(&commit[..12]);
                if !dir.join(".oneios-complete").is_file() {
                    job::step(&format!("unpack iDroid {}", &commit[..12]));
                    let tmp = dir.with_extension("tmp");
                    let _ = fs::remove_dir_all(&tmp);
                    fs::create_dir_all(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
                    let mut archive = Command::new("git")
                        .arg("-C")
                        .arg(self.root.join(SUBMODULE))
                        .args(["archive", "--format=tar", &commit])
                        .stdout(Stdio::piped())
                        .spawn()
                        .map_err(|e| format!("git archive: {e}"))?;
                    let untar = Command::new("tar")
                        .arg("-x")
                        .arg("-C")
                        .arg(&tmp)
                        .stdin(archive.stdout.take().expect("piped"))
                        .status()
                        .map_err(|e| format!("tar: {e}"))?;
                    let archived = archive.wait().map_err(|e| e.to_string())?;
                    if !archived.success() || !untar.success() {
                        return Err(format!("unpacking iDroid {commit} failed (git archive {archived}, tar {untar})"));
                    }
                    fs::write(tmp.join(".oneios-complete"), format!("{commit}\n")).map_err(|e| e.to_string())?;
                    let _ = fs::remove_dir_all(&dir);
                    fs::rename(&tmp, &dir).map_err(|e| e.to_string())?;
                }
                dir
            }
        };
        *held = Some(dir.clone());
        Ok(dir)
    }
}

/// Runs a command with its output in `log`, both streams; `progress` reads each line of either. On failure the
/// log's last 40 lines are printed and the error names the log.
pub(crate) fn logged(
    command: &mut Command,
    log: &Path,
    what: &str,
    progress: impl Fn(&str) + Send + Sync,
) -> Result<()> {
    if let Some(dir) = log.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let file = Arc::new(Mutex::new(File::create(log).map_err(|e| format!("{}: {e}", log.display()))?));
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{what}: could not start {}: {e}", command.get_program().to_string_lossy()))?;
    let (stdout, stderr) = (child.stdout.take().expect("piped"), child.stderr.take().expect("piped"));
    std::thread::scope(|scope| {
        let pump = |stream: Box<dyn Read + Send>| {
            let file = file.clone();
            let progress = &progress;
            scope.spawn(move || {
                for line in BufReader::new(stream).lines().map_while(io::Result::ok) {
                    let _ = writeln!(file.lock().unwrap(), "{line}");
                    progress(&line);
                }
            });
        };
        pump(Box::new(stdout));
        pump(Box::new(stderr));
    });
    let status = child.wait().map_err(|e| format!("{what}: {e}"))?;
    if !status.success() {
        let text = fs::read_to_string(log).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        for line in &lines[lines.len().saturating_sub(40)..] {
            eprintln!("  {line}");
        }
        return Err(format!("{what} failed ({status}); the whole output: {}", log.display()));
    }
    Ok(())
}

/// A progress reader for Ninja's `[N/M]` lines.
pub(crate) fn ninja_progress(step: &str) -> impl Fn(&str) + Send + Sync {
    let progress = job::Progress::new(step, "edges", 0);
    move |line: &str| {
        if let Some((done, total)) = ninja_counts(line) {
            progress.set_total(total);
            progress.set(done);
        }
    }
}

pub(crate) fn ninja_counts(line: &str) -> Option<(u64, u64)> {
    let inner = line.strip_prefix('[')?.split(']').next()?;
    let (done, total) = inner.split_once('/')?;
    Some((done.trim().parse().ok()?, total.trim().parse().ok()?))
}

/// A progress reader for cargo's `Compiling` lines (no total: cargo does not say one).
pub(crate) fn cargo_progress(step: &str) -> impl Fn(&str) + Send + Sync {
    let progress = job::Progress::new(step, "crates", 0);
    move |line: &str| {
        if line.trim_start().starts_with("Compiling ") {
            progress.add(1);
        }
    }
}

/// Reject non-ELF, wrong target and shared-library outputs even if a stale artifact or a misconfigured linker
/// placed one at the build's output path.
pub(crate) fn android_executable(header: &[u8; 64]) -> bool {
    header.get(..7) == Some(b"\x7fELF\x02\x01\x01")
        && matches!(u16::from_le_bytes([header[16], header[17]]), 2 | 3)
        && u16::from_le_bytes([header[18], header[19]]) == 183
        && header[24..32] != [0; 8]
}

/// Copy a built ARM64 executable into place whole (a temporary name, then a rename), 0755.
pub(crate) fn stage(source: &Path, destination: &Path) -> Result<()> {
    let fail = |e: io::Error| format!("{}: {e}", source.display());
    let mut binary = File::open(source).map_err(fail)?;
    let mut header = [0; 64];
    binary.read_exact(&mut header).map_err(fail)?;
    if !android_executable(&header) {
        return Err(format!("{} is not an ARM64 ELF executable", source.display()));
    }
    copy_into_place(source, destination, 0o755)
}

pub(crate) fn copy_into_place(source: &Path, destination: &Path, mode: u32) -> Result<()> {
    let fail = |e: io::Error| format!("{} -> {}: {e}", source.display(), destination.display());
    if let Some(dir) = destination.parent() {
        fs::create_dir_all(dir).map_err(fail)?;
    }
    let name = destination.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let temp_path = destination.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&temp_path);
    let mut output = OpenOptions::new().write(true).create_new(true).mode(mode).open(&temp_path).map_err(fail)?;
    let temp = job::temp(temp_path);
    let mut input = File::open(source).map_err(fail)?;
    io::copy(&mut input, &mut output).map_err(fail)?;
    output.set_permissions(fs::Permissions::from_mode(mode)).map_err(fail)?;
    fs::rename(temp.path(), destination).map_err(fail)?;
    temp.keep();
    Ok(())
}

/// The NDK (OneiOS's pinned one, `build_runtime::android_ndk`) and its clang for an API level.
pub(crate) fn ndk_clang(api: &str, cxx: bool) -> Result<(PathBuf, PathBuf)> {
    let (ndk, tools) = crate::build_runtime::android_ndk().map_err(|e| e.to_string())?;
    let clang = tools.join(format!("aarch64-linux-android{api}-clang{}", if cxx { "++" } else { "" }));
    if !clang.is_file() {
        return Err(format!("no {} in the NDK", clang.display()));
    }
    Ok((ndk, clang))
}

// ---------------------------------------------------------------- ref: the C++ reference

fn build_ref(ctx: &Ctx) -> Result<Vec<PathBuf>> {
    let src = ctx.source()?;
    let (ndk, _) = ndk_clang(IKERNEL_API, true)?;
    let build = ctx.cache.join("ref-build");
    job::step("configure ikernel-ref (CMake)");
    logged(
        Command::new("cmake")
            .arg("-S")
            .arg(&src)
            .arg("-B")
            .arg(&build)
            .args(["-G", "Ninja", "-DCMAKE_BUILD_TYPE=RelWithDebInfo"])
            .arg(format!("-DCMAKE_TOOLCHAIN_FILE={}", ndk.join("build/cmake/android.toolchain.cmake").display()))
            .args(["-DANDROID_ABI=arm64-v8a", &format!("-DANDROID_PLATFORM=android-{IKERNEL_API}")]),
        &ctx.cache.join("logs/ref-configure.log"),
        "cmake (ikernel-ref)",
        |_| {},
    )?;
    job::step("compile ikernel-ref (Ninja)");
    logged(
        Command::new("cmake").arg("--build").arg(&build).arg("-j").arg(ctx.jobs.to_string()),
        &ctx.cache.join("logs/ref-build.log"),
        "ninja (ikernel-ref)",
        ninja_progress("compile ikernel-ref"),
    )?;
    let dest = ctx.out.join("bin/ikernel-ref");
    stage(&build.join("ikernel"), &dest)?;
    Ok(vec![dest])
}

// ---------------------------------------------------------------- rust: the Rust port

/// The cargo environment of an Android ARM64 build with OneiOS's NDK: linker, C compiler and archiver.
pub(crate) fn android_cargo_env(command: &mut Command) -> Result<()> {
    let (_, tools) = crate::build_runtime::android_ndk().map_err(|e| e.to_string())?;
    let clang = tools.join("aarch64-linux-android30-clang");
    command
        .env("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER", &clang)
        .env("CC_aarch64_linux_android", &clang)
        .env("CXX_aarch64_linux_android", tools.join("aarch64-linux-android30-clang++"))
        .env("AR_aarch64_linux_android", tools.join("llvm-ar"));
    Ok(())
}

/// One Rust crate of `runtime/` with its own workspace, built for Android; `bin` staged at `dest`.
/// `Ok(None)`: the crate is not there yet.
fn build_port(ctx: &Ctx, dir: &str, bin: &str, dest: &Path) -> Result<Option<PathBuf>> {
    let manifest = ctx.root.join(dir).join("Cargo.toml");
    if !manifest.is_file() {
        return Ok(None);
    }
    let target_dir = ctx.cache.join("cargo").join(bin);
    let mut command = Command::new("cargo");
    command
        .current_dir(ctx.root.join(dir))
        .args(["build", "--release", "--keep-going", "--target", TARGET])
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--target-dir")
        .arg(&target_dir)
        .arg("--jobs")
        .arg(ctx.jobs.to_string());
    if ctx.root.join(dir).join("Cargo.lock").is_file() {
        command.arg("--locked");
    }
    android_cargo_env(&mut command)?;
    job::step(&format!("compile {bin} (Rust, {dir})"));
    let log = ctx.cache.join(format!("logs/{bin}-cargo.log"));
    if let Err(error) = logged(&mut command, &log, &format!("cargo ({dir})"), cargo_progress(&format!("compile {bin}")))
    {
        let text = fs::read_to_string(&log).unwrap_or_default();
        let errors = text.lines().filter(|l| l.starts_with("error")).count();
        return Err(format!("{error} ({errors} error lines; the port is being written: what exists was built)"));
    }
    let built = target_dir.join(TARGET).join("release").join(bin);
    if !built.is_file() {
        return Err(format!("cargo built {dir} but no binary {bin} (a [[bin]] named {bin}, or src/main.rs)"));
    }
    stage(&built, dest)?;
    Ok(Some(dest.to_path_buf()))
}

fn build_rust(ctx: &Ctx) -> Result<Outcome> {
    let dest = ctx.out.join("bin/ikernel");
    Ok(match build_port(ctx, "runtime/ikernel", "ikernel", &dest)? {
        Some(path) => Outcome::Built(vec![path]),
        None => Outcome::Skipped("runtime/ikernel/Cargo.toml is not there yet (the port is being written)".into()),
    })
}

fn build_gpuhost(ctx: &Ctx) -> Result<Outcome> {
    let dest = ctx.out.join("gpu/bin/ikernel-gpuhost");
    Ok(match build_port(ctx, "runtime/ikernel-gpuhost", "ikernel-gpuhost", &dest)? {
        Some(path) => Outcome::Built(vec![path]),
        None => {
            Outcome::Skipped("runtime/ikernel-gpuhost/Cargo.toml is not there yet (the port is being written)".into())
        }
    })
}

// ---------------------------------------------------------------- fwprep (Go)

fn build_fwprep(ctx: &Ctx) -> Result<Vec<PathBuf>> {
    let src = ctx.source()?.join("tools/fwprep");
    let (_, clang) = ndk_clang(FWPREP_API, false)?;
    let go_env = |command: &mut Command| {
        command
            .current_dir(&src)
            .env("CGO_ENABLED", "1")
            .env("GOFLAGS", "-trimpath")
            .env("GOCACHE", ctx.cache.join("go/build"))
            .env("GOMODCACHE", ctx.cache.join("go/mod"))
            .env("GOMAXPROCS", ctx.jobs.to_string());
    };
    let android = ctx.cache.join("fwprep/android/fwprep");
    let host = ctx.out.join("host/fwprep");
    job::step("compile fwprep for Android (Go)");
    let mut command = Command::new("go");
    go_env(&mut command);
    command
        .env("GOOS", "android")
        .env("GOARCH", "arm64")
        .env("CC", &clang)
        .args(["build", "-p", &ctx.jobs.to_string(), "-ldflags=-s -w", "-o"])
        .arg(&android)
        .arg(".");
    logged(&mut command, &ctx.cache.join("logs/fwprep-android.log"), "go build (fwprep, Android)", |_| {})?;
    stage(&android, &ctx.out.join("bin/fwprep"))?;
    job::step("compile fwprep for this computer (Go)");
    let mut command = Command::new("go");
    go_env(&mut command);
    command
        .env_remove("GOOS")
        .env_remove("GOARCH")
        .args(["build", "-p", &ctx.jobs.to_string(), "-o"])
        .arg(&host)
        .arg(".");
    logged(&mut command, &ctx.cache.join("logs/fwprep-host.log"), "go build (fwprep, host)", |_| {})?;
    Ok(vec![ctx.out.join("bin/fwprep"), host])
}

// ---------------------------------------------------------------- the command

fn build_one(ctx: &Ctx, target: Target) -> Outcome {
    let result = match target {
        Target::Ref => build_ref(ctx).map(Outcome::Built),
        Target::Rust => build_rust(ctx),
        Target::Fwprep => build_fwprep(ctx).map(Outcome::Built),
        Target::Guest => crate::build_ikernel_guest::build(ctx).map(Outcome::Built),
        Target::Gpu => crate::build_ikernel_gpu::build(ctx).map(Outcome::Built),
        Target::Gpuhost => build_gpuhost(ctx),
        Target::All => unreachable!("all is expanded by plan"),
    };
    result.unwrap_or_else(Outcome::Failed)
}

/// Whether the run fails: a target that failed, unless it is a Rust port and `--rust-optional` was given.
pub fn failed(outcomes: &[(Target, Outcome)], rust_optional: bool) -> bool {
    outcomes.iter().any(|(t, o)| {
        matches!(o, Outcome::Failed(_)) && !(rust_optional && matches!(t, Target::Rust | Target::Gpuhost))
    })
}

pub fn main(args: Args, root: &Path) -> i32 {
    let targets = match plan(&args.targets, &args.skip) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("build ikernel: {e}");
            return 2;
        }
    };
    let jobs = match jobs() {
        Ok(j) => j,
        Err(e) => {
            eprintln!("build ikernel: {e}");
            return 2;
        }
    };
    let out = std::path::absolute(args.out.unwrap_or_else(|| root.join("out/ikernel"))).unwrap_or_default();
    let ctx = Ctx {
        root: root.to_path_buf(),
        out,
        cache: root.join("out/ikernel-cache"),
        jobs,
        src_override: args.src,
        source: Mutex::new(None),
    };
    let mut outcomes = Vec::new();
    for target in targets {
        let _prefix = job::step_prefix(name(target));
        let outcome = build_one(&ctx, target);
        match &outcome {
            Outcome::Built(paths) => {
                for p in paths {
                    println!("build ikernel: {}: {}", name(target), p.display());
                }
            }
            Outcome::Skipped(why) => println!("build ikernel: {}: skipped: {why}", name(target)),
            Outcome::Failed(why) => eprintln!("build ikernel: {}: FAILED: {why}", name(target)),
        }
        outcomes.push((target, outcome));
    }
    let summary: Vec<String> = outcomes
        .iter()
        .map(|(t, o)| {
            format!(
                "{} {}",
                name(*t),
                match o {
                    Outcome::Built(_) => "built",
                    Outcome::Skipped(_) => "skipped",
                    Outcome::Failed(_) => "FAILED",
                }
            )
        })
        .collect();
    println!("build ikernel: {} (in {})", summary.join(", "), ctx.out.display());
    if failed(&outcomes, args.rust_optional) {
        1
    } else {
        if outcomes.iter().any(|(_, o)| matches!(o, Outcome::Failed(_))) {
            eprintln!("build ikernel: a Rust port did not compile (--rust-optional: not a failure of this run)");
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans() {
        assert_eq!(plan(&[], &[]).unwrap(), EVERY.to_vec());
        assert_eq!(plan(&[Target::All], &[Target::Gpu]).unwrap().len(), 5);
        assert_eq!(plan(&[Target::Fwprep, Target::Ref, Target::Ref], &[]).unwrap(), [Target::Ref, Target::Fwprep]);
        assert!(plan(&[Target::Ref], &[Target::Ref]).is_err());
        assert!(plan(&[], &[Target::All]).is_err());
    }

    #[test]
    fn args_parse() {
        use clap::Parser;
        #[derive(Parser)]
        struct T {
            #[command(flatten)]
            a: Args,
        }
        let t = T::try_parse_from(["x", "ref", "rust", "--skip", "gpu", "--out", "o", "--rust-optional"]).unwrap();
        assert_eq!(t.a.targets, [Target::Ref, Target::Rust]);
        assert_eq!(t.a.skip, [Target::Gpu]);
        assert_eq!(t.a.out.as_deref(), Some(Path::new("o")));
        assert!(t.a.rust_optional);
        assert!(T::try_parse_from(["x", "kernel"]).is_err());
    }

    #[test]
    fn failure_policy() {
        let rust_failed = vec![(Target::Ref, Outcome::Built(vec![])), (Target::Rust, Outcome::Failed("x".into()))];
        assert!(failed(&rust_failed, false));
        assert!(!failed(&rust_failed, true));
        let ref_failed = vec![(Target::Ref, Outcome::Failed("x".into()))];
        assert!(failed(&ref_failed, true));
        assert!(!failed(&[(Target::Gpu, Outcome::Skipped("x".into()))], false));
    }

    #[test]
    fn ninja_lines() {
        assert_eq!(ninja_counts("[34/37] Building CXX object x.o"), Some((34, 37)));
        assert_eq!(ninja_counts("FAILED: x"), None);
        assert_eq!(ninja_counts("[x/37]"), None);
    }

    #[test]
    fn artifact_check_accepts_only_arm64_elf_executables() {
        let mut header = [0; 64];
        header[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        header[16..18].copy_from_slice(&3u16.to_le_bytes());
        header[18..20].copy_from_slice(&183u16.to_le_bytes());
        assert!(!android_executable(&header), "ET_DYN without an entry is a shared library");
        header[24] = 1;
        assert!(android_executable(&header));
        header[18] = 62;
        assert!(!android_executable(&header));
    }

    #[test]
    fn staging_preserves_existing_binary_on_validation_failure() {
        let dir = std::env::temp_dir().join(format!("oneios-ikernel-stage-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let dir = job::temp(dir);
        let source = dir.path().join("source");
        let output = dir.path().join("ikernel");
        fs::write(&output, b"previous").unwrap();
        fs::write(&source, [0; 64]).unwrap();
        assert!(stage(&source, &output).is_err());
        assert_eq!(fs::read(&output).unwrap(), b"previous");
        let mut header = [0; 64];
        header[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        header[16..18].copy_from_slice(&2u16.to_le_bytes());
        header[18..20].copy_from_slice(&183u16.to_le_bytes());
        header[24] = 1;
        fs::write(&source, header).unwrap();
        stage(&source, &output).unwrap();
        assert_eq!(fs::read(&output).unwrap(), header);
        assert_eq!(output.metadata().unwrap().permissions().mode() & 0o777, 0o755);
    }

    #[test]
    fn logged_keeps_both_streams_and_fails_with_the_log() {
        let dir = std::env::temp_dir().join(format!("oneios-ikernel-logged-{}", std::process::id()));
        let log = dir.join("x.log");
        let seen = Mutex::new(0);
        logged(Command::new("sh").args(["-c", "echo out; echo err >&2"]), &log, "t", |_| *seen.lock().unwrap() += 1)
            .unwrap();
        let text = fs::read_to_string(&log).unwrap();
        assert!(text.contains("out") && text.contains("err"));
        assert_eq!(*seen.lock().unwrap(), 2);
        let e = logged(Command::new("sh").args(["-c", "exit 3"]), &log, "t", |_| {}).unwrap_err();
        assert!(e.contains("x.log"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
