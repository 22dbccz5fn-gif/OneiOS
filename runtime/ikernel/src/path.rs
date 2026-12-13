// SPDX-License-Identifier: GPL-3.0-or-later

//! kernel/path.h, kernel/path.cpp. Guest paths: the guest's "/" is the rootfs directory on the host. Symbolic links
//! are resolved here, component by component, so that absolute link targets stay inside the
//! root (the firmware has many: /var -> private/var, /System/Cryptexes/OS -> ...).

use core::ffi::{c_int, CStr};
use std::ffi::CString;

use crate::darwin;
use crate::global::{cbuf, cstrlen, find, Global};
use crate::sys::{errno, set_errno};

pub const kMax: usize = 4096;

static g_root: Global<[u8; kMax]> = Global::new([0; kMax]);
static g_shm: Global<[u8; kMax + 32]> = Global::new([0; kMax + 32]);
static g_root_len: Global<usize> = Global::new(0);
static g_cwd: Global<[u8; kMax]> = Global::new({
    let mut c = [0u8; kMax];
    c[0] = b'/';
    c
});

fn root_bytes() -> &'static [u8] {
    // SAFETY: the root is set once at start-up (set_root), before any guest code runs.
    unsafe { &(&*g_root.get())[..*g_root_len.get()] }
}

// Appends component c to the guest path buffer p (length *len).
fn append(p: &mut [u8; kMax], len: &mut usize, c: &[u8]) -> bool {
    let n = c.len();
    if *len + 1 + n + 1 > kMax {
        return false;
    }
    if *len == 0 || p[*len - 1] != b'/' {
        p[*len] = b'/';
        *len += 1;
    }
    p[*len..*len + n].copy_from_slice(c);
    *len += n;
    p[*len] = 0;
    true
}

fn pop(p: &mut [u8; kMax], len: &mut usize) {
    while *len > 1 && p[*len - 1] != b'/' {
        *len -= 1;
    }
    if *len > 1 {
        *len -= 1;
    }
    p[*len] = 0;
}

// guest: a C string's bytes (no NUL).
fn to_host(guest: &[u8], host: &mut [u8; kMax]) -> bool {
    let root = root_bytes();
    let n = guest.len();
    if root.len() + n + 1 > kMax {
        return false;
    }
    host[..root.len()].copy_from_slice(root);
    host[root.len()..root.len() + n].copy_from_slice(guest);
    host[root.len() + n] = 0;
    true
}

fn lstat_mode(path: &[u8]) -> Option<libc::mode_t> {
    // SAFETY: path is NUL-terminated (a to_host result); st is a local.
    unsafe {
        let mut st: libc::stat = core::mem::zeroed();
        if libc::lstat(path.as_ptr().cast(), &mut st) != 0 {
            return None;
        }
        Some(st.st_mode & libc::S_IFMT)
    }
}

pub fn set_root(r_in: &CStr) {
    // Absolute: host paths read back from /proc/self/fd are matched against it.
    let mut abs = [0u8; kMax];
    // SAFETY: realpath writes at most PATH_MAX (4096) bytes into abs.
    let ok = unsafe { !libc::realpath(r_in.as_ptr(), abs.as_mut_ptr().cast()).is_null() };
    let r: &[u8] = if ok { cbuf(&abs).to_bytes() } else { r_in.to_bytes() };
    let mut len = r.len();
    while len > 1 && r[len - 1] == b'/' {
        len -= 1;
    }
    // SAFETY: start-up, before any other thread runs.
    unsafe {
        let root = &mut *g_root.get();
        root[..len].copy_from_slice(&r[..len]);
        root[len] = 0;
        *g_root_len.get() = len;
        let shm = &mut *g_shm.get();
        if shm[0] == 0 {
            libc::snprintf(shm.as_mut_ptr().cast(), shm.len(), c"%s/../.ikernel-shm".as_ptr(), root.as_ptr());
        }
    }
}

pub fn root() -> &'static CStr {
    // SAFETY: set once at start-up.
    cbuf(unsafe { &*g_root.get() })
}

pub fn root_len() -> usize {
    // SAFETY: set once at start-up.
    unsafe { *g_root_len.get() }
}

/// The host directory of this boot's shared memory files (POSIX shared memory and
/// semaphores, IOSurfaces, memory entries): .ikernel-shm beside the root, where the guest
/// cannot list or clean it. A boot empties it. set_shm_parent puts it in another directory
/// (--scratch), so that a program can run beside a system booted on the same root.
pub fn set_shm_parent(dir: &CStr) {
    let mut abs = [0u8; kMax];
    // SAFETY: realpath writes at most PATH_MAX bytes into abs; start-up, before other threads.
    unsafe {
        let d = if libc::realpath(dir.as_ptr(), abs.as_mut_ptr().cast()).is_null() {
            dir.as_ptr()
        } else {
            abs.as_ptr().cast()
        };
        let shm = &mut *g_shm.get();
        libc::snprintf(shm.as_mut_ptr().cast(), shm.len(), c"%s/.ikernel-shm".as_ptr(), d);
    }
}

pub fn shm_dir() -> &'static CStr {
    // SAFETY: set once at start-up.
    cbuf(unsafe { &*g_shm.get() })
}

/// The guest's working directory (a resolved guest path).
pub fn cwd() -> &'static CStr {
    // SAFETY: as the C++ returns its g_cwd: changed only by chdir.
    cbuf(unsafe { &*g_cwd.get() })
}

/// Changes the working directory; returns 0 or a Darwin errno.
pub fn chdir(guest: &CStr) -> c_int {
    let mut host = [0u8; kMax];
    let mut resolved = [0u8; kMax];
    let e = resolve(guest, true, &mut host, Some(&mut resolved), None);
    if e != 0 {
        return e;
    }
    // SAFETY: host is NUL-terminated by resolve; st is a local.
    let mode = unsafe {
        let mut st: libc::stat = core::mem::zeroed();
        if libc::stat(host.as_ptr().cast(), &mut st) != 0 {
            return darwin::err(errno());
        }
        st.st_mode & libc::S_IFMT
    };
    if mode != libc::S_IFDIR {
        return darwin::ENOTDIR_;
    }
    let n = cstrlen(&resolved);
    // SAFETY: as the C++'s strcpy into g_cwd.
    unsafe { (&mut *g_cwd.get())[..=n].copy_from_slice(&resolved[..=n]) };
    0
}

/// Resolves a guest path (relative to cwd or base_guest if given) to a host path.
/// follow_last: resolve a symbolic link in the last component. Returns 0 or a Darwin
/// errno (ELOOP, ENAMETOOLONG). A missing component is not an error here: the host call
/// on the result reports it.
pub fn resolve(
    guest: &CStr,
    follow_last: bool,
    host_out: &mut [u8; kMax],
    guest_out: Option<&mut [u8; kMax]>,
    base: Option<&CStr>,
) -> c_int {
    // pending: the rest of the path still to walk; out: the resolved guest prefix.
    let mut pending = [0u8; kMax];
    let mut out = [0u8; kMax];
    let mut link = [0u8; kMax];
    let mut tmp = [0u8; kMax];
    let g = guest.to_bytes();
    let plen = g.len();
    if plen >= kMax {
        return darwin::ENAMETOOLONG_;
    }
    if plen == 0 {
        return darwin::ENOENT_;
    }
    pending[..plen].copy_from_slice(g);
    pending[plen] = 0;
    let mut olen;
    if g[0] == b'/' {
        out[0] = b'/';
        out[1] = 0;
        olen = 1;
    } else {
        let b = match base {
            Some(b) => b.to_bytes(),
            None => cwd().to_bytes(),
        };
        olen = b.len();
        out[..olen].copy_from_slice(b);
        out[olen] = 0;
    }
    let mut links = 0;
    // Darwin's /.nofollow/ prefix (XNU vfs_lookup.c) forbids traversing symlinks.
    // A rename can still address a final symlink itself, as follow_last is false.
    const PREFIX: &[u8] = b"/.nofollow/";
    let nofollow = g.starts_with(PREFIX);
    let mut pos = if nofollow { PREFIX.len() } else { 0 };
    loop {
        while pending[pos] == b'/' {
            pos += 1;
        }
        if pending[pos] == 0 {
            break;
        }
        let mut end = pos;
        while pending[end] != 0 && pending[end] != b'/' {
            end += 1;
        }
        let n = end - pos;
        let mut last = true;
        let mut k = end;
        while pending[k] != 0 {
            if pending[k] != b'/' {
                last = false;
                break;
            }
            k += 1;
        }
        // "." and ".." are entries of a directory: what they follow has to be one. A file
        // before them is ENOTDIR, as XNU's namei answers, and one that is not there ENOENT.
        if (n == 1 && pending[pos] == b'.') || (n == 2 && pending[pos] == b'.' && pending[pos + 1] == b'.') {
            if !to_host(&out[..olen], &mut tmp) {
                return darwin::ENAMETOOLONG_;
            }
            match lstat_mode(&tmp) {
                None => return darwin::err(errno()),
                Some(m) if m != libc::S_IFDIR => return darwin::ENOTDIR_,
                Some(_) => {}
            }
            if n == 2 {
                pop(&mut out, &mut olen);
            }
            pos = end;
            continue;
        }
        let saved = olen;
        let mut comp = [0u8; kMax];
        comp[..n].copy_from_slice(&pending[pos..end]);
        if !append(&mut out, &mut olen, &comp[..n]) {
            return darwin::ENAMETOOLONG_;
        }
        pos = end;
        if last && !follow_last {
            break;
        }
        if !to_host(&out[..olen], &mut tmp) {
            return darwin::ENAMETOOLONG_;
        }
        if lstat_mode(&tmp) != Some(libc::S_IFLNK) {
            continue;
        }
        if nofollow {
            return darwin::ELOOP_;
        }
        links += 1;
        if links > 32 {
            return darwin::ELOOP_;
        }
        // SAFETY: tmp is NUL-terminated; readlink writes at most link.len() - 1 bytes.
        let ln = unsafe { libc::readlink(tmp.as_ptr().cast(), link.as_mut_ptr().cast(), link.len() - 1) };
        if ln <= 0 {
            continue;
        }
        let ln = ln as usize;
        link[ln] = 0;
        // New pending = link target + rest of the old pending.
        let rest = cstrlen(&pending[pos..]);
        if ln + rest + 1 >= kMax {
            return darwin::ENAMETOOLONG_;
        }
        pending.copy_within(pos..pos + rest + 1, ln);
        pending[..ln].copy_from_slice(&link[..ln]);
        pos = 0;
        if link[0] == b'/' {
            out[0] = b'/';
            out[1] = 0;
            olen = 1;
        } else {
            olen = saved;
            out[olen] = 0;
            if olen == 0 {
                out[0] = b'/';
                out[1] = 0;
                olen = 1;
            }
        }
    }
    if let Some(go) = guest_out {
        go[..=olen].copy_from_slice(&out[..=olen]);
    }
    // Device nodes are the host's (null, zero, random, urandom, tty, ...).
    if out.starts_with(b"/dev/") && olen < kMax {
        host_out[..=olen].copy_from_slice(&out[..=olen]);
        return 0;
    }
    if !to_host(&out[..olen], host_out) {
        return darwin::ENAMETOOLONG_;
    }
    ilog!(kPath, "path %s -> %s", guest.as_ptr(), host_out.as_ptr());
    0
}

fn network_cache_link(src: &[u8], dst: &[u8]) -> bool {
    let Some(cache) = find(src, b"/NetworkCache/") else { return false };
    let Some(blobs) = find(&src[cache..], b"/Blobs/").map(|b| cache + b) else { return false };
    // strncmp(src, dst, blobs - src): dst has src's first `blobs` bytes.
    if dst.len() < blobs || src[..blobs] != dst[..blobs] {
        return false;
    }
    let record = &dst[blobs..];
    record.starts_with(b"/Records/") && record.ends_with(b"-blob")
}

fn c(s: &[u8]) -> CString {
    // The bytes come from C strings (no NUL inside).
    CString::new(s).unwrap_or_default()
}

// WebKit counts each immutable body once via Blobs and deletes it when only
// that name remains. Android can deny hard links, so give the hash and records
// aliases to one file outside WebKit's non-recursive scan of Blobs.
fn publish_blob(fd: c_int, src: &CStr, dst: &CStr) -> c_int {
    let mut body: Vec<u8> = src.to_bytes().to_vec();
    let mut links: u32 = 1;
    // SAFETY: plain system calls on NUL-terminated paths and a 4-byte xattr value.
    unsafe {
        if find(&body, b"/Blobs/.idroid/").is_some() {
            if libc::fgetxattr(fd, darwin::kBlobLinks.as_ptr(), (&raw mut links).cast(), 4) != 4 {
                return libc::EIO;
            }
        } else {
            let mut st: libc::stat = core::mem::zeroed();
            if libc::fstat(fd, &mut st) != 0 {
                return errno();
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_nlink != 1 {
                return libc::EACCES;
            }
            let cut = body.iter().rposition(|&b| b == b'/').map_or(0, |p| p + 1);
            let parent = body[..cut].to_vec();
            let mut dir = parent.clone();
            dir.extend_from_slice(b".idroid");
            let mut target = b".idroid/".to_vec();
            target.extend_from_slice(st.st_ino.to_string().as_bytes());
            body = parent;
            body.extend_from_slice(&target);
            let (dir, target, body_c) = (c(&dir), c(&target), c(&body));
            if libc::mkdir(dir.as_ptr(), 0o700) != 0 && errno() != libc::EEXIST {
                return errno();
            }
            if libc::lstat(dir.as_ptr(), &mut st) != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                return libc::ENOTDIR;
            }
            if libc::fsetxattr(fd, darwin::kBlobLinks.as_ptr(), (&raw mut links).cast(), 4, 0) != 0 {
                return errno();
            }
            // Exchange the file and its alias without a window where the hash is missing.
            if libc::symlink(target.as_ptr(), body_c.as_ptr()) != 0 {
                return errno();
            }
            if libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                src.as_ptr(),
                libc::AT_FDCWD,
                body_c.as_ptr(),
                2, /*RENAME_EXCHANGE*/
            ) != 0
            {
                let error = errno();
                libc::unlink(body_c.as_ptr());
                return error;
            }
        }
        let alias = c(&body[root_len().min(body.len())..]);
        if libc::symlink(alias.as_ptr(), dst.as_ptr()) != 0 {
            return errno();
        }
        links += 1;
        if libc::fsetxattr(fd, darwin::kBlobLinks.as_ptr(), (&raw mut links).cast(), 4, 0) == 0 {
            return 0;
        }
        let error = errno();
        libc::unlink(dst.as_ptr());
        error
    }
}

/// Resolved host paths. After link fails, return the Linux errno or zero for
/// a shared NetworkCache body.
pub fn link_fallback(src: &CStr, dst: &CStr, error: c_int) -> c_int {
    if error != libc::EACCES && error != libc::EPERM {
        return error;
    }
    if !src.to_bytes().starts_with(root_bytes()) || !network_cache_link(src.to_bytes(), dst.to_bytes()) {
        return error;
    }
    // SAFETY: plain system calls on NUL-terminated paths.
    unsafe {
        let mut st: libc::stat = core::mem::zeroed();
        if libc::lstat(dst.as_ptr(), &mut st) == 0 {
            return libc::EEXIST;
        }
        let fd = libc::open(src.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW);
        if fd < 0 {
            return errno();
        }
        let error = if libc::flock(fd, libc::LOCK_EX) != 0 { errno() } else { publish_blob(fd, src, dst) };
        libc::close(fd);
        error
    }
}

/// unlink_file follows unlink(2)'s return convention.
pub fn unlink_file(name: &CStr) -> c_int {
    let nb = name.to_bytes();
    let rl = root_len();
    // SAFETY (each block below): plain system calls on NUL-terminated paths.
    if find(nb, b"/NetworkCache/").is_none()
        || !nb.starts_with(root_bytes())
        || (find(nb, b"/Blobs/").is_none() && !nb.ends_with(b"-blob"))
    {
        return unsafe { libc::unlink(name.as_ptr()) };
    }
    let mut body = [0u8; kMax];
    let rest = CStr::from_bytes_with_nul(&name.to_bytes_with_nul()[rl..]).unwrap_or(c"");
    if resolve(rest, true, &mut body, None, None) != 0 || cbuf(&body) == name {
        return unsafe { libc::unlink(name.as_ptr()) };
    }
    let bb = cbuf(&body).to_bytes();
    let backing = find(bb, b"/Blobs/.idroid/");
    match backing {
        Some(b) if nb.len() >= b && bb[..b] == nb[..b] => {}
        _ => return unsafe { libc::unlink(name.as_ptr()) },
    }
    unsafe {
        let fd =
            libc::open(body.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
        if fd < 0 {
            return if errno() == libc::ENOENT { libc::unlink(name.as_ptr()) } else { -1 };
        }
        let mut links: u32 = 0;
        let mut error = 0;
        if libc::flock(fd, libc::LOCK_EX) != 0 {
            error = errno();
        } else if libc::fgetxattr(fd, darwin::kBlobLinks.as_ptr(), (&raw mut links).cast(), 4) != 4 || links == 0 {
            error = if libc::unlink(name.as_ptr()) != 0 { errno() } else { 0 };
        } else {
            links -= 1;
            if libc::fsetxattr(fd, darwin::kBlobLinks.as_ptr(), (&raw mut links).cast(), 4, 0) != 0 {
                error = errno();
            } else if libc::unlink(name.as_ptr()) != 0 {
                error = errno();
                links += 1;
                libc::fsetxattr(fd, darwin::kBlobLinks.as_ptr(), (&raw mut links).cast(), 4, 0);
            } else if links == 0 && libc::unlink(body.as_ptr().cast()) != 0 {
                error = errno();
            }
        }
        libc::close(fd);
        if error == 0 {
            return 0;
        }
        set_errno(error);
        -1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// One root for every test of this module (the root is process-wide, set once as at start-up).
    fn test_root() -> &'static std::path::Path {
        static ROOT: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
        ROOT.get_or_init(|| {
            let base = std::env::temp_dir().join(format!("ikernel-path-test-{}", std::process::id()));
            let root = base.join("root");
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(root.join("private/var/mobile")).unwrap();
            std::fs::create_dir_all(root.join("System/Cryptexes/OS/usr/lib")).unwrap();
            std::fs::write(root.join("private/var/file"), b"x").unwrap();
            symlink("private/var", root.join("var")).unwrap();
            symlink("/System/Cryptexes/OS/usr", root.join("System/os-usr")).unwrap();
            symlink("../file", root.join("private/var/mobile/up")).unwrap();
            symlink("loop2", root.join("loop1")).unwrap();
            symlink("loop1", root.join("loop2")).unwrap();
            let c = CString::new(format!("{}/", root.display())).unwrap();
            set_root(&c);
            root
        })
    }

    fn host(guest: &str, follow: bool) -> (c_int, String, String) {
        let root = test_root();
        let mut h = [0u8; kMax];
        let mut g = [0u8; kMax];
        let e = resolve(&CString::new(guest).unwrap(), follow, &mut h, Some(&mut g), None);
        let rel = cbuf(&h).to_str().unwrap().strip_prefix(root.to_str().unwrap()).unwrap_or("?").to_string();
        (e, rel, cbuf(&g).to_str().unwrap().to_string())
    }

    #[test]
    fn root_is_absolute_without_trailing_slash() {
        let root = test_root();
        assert_eq!(root.to_str().unwrap().as_bytes(), root_bytes());
        assert_eq!(root_len(), root.to_str().unwrap().len());
        assert!(shm_dir().to_str().unwrap().ends_with("/root/../.ikernel-shm"));
    }

    #[test]
    fn links_resolve_inside_the_root() {
        assert_eq!(host("/var/mobile", true), (0, "/private/var/mobile".into(), "/private/var/mobile".into()));
        assert_eq!(host("/System/os-usr/lib", true).1, "/System/Cryptexes/OS/usr/lib");
        assert_eq!(host("/var/mobile/up", true).1, "/private/var/file");
        // The last component is a link that is not followed.
        assert_eq!(host("/var/mobile/up", false).1, "/private/var/mobile/up");
        assert_eq!(host("/var", false).1, "/var");
    }

    #[test]
    fn nofollow_prefix_forbids_traversing_symlinks() {
        assert_eq!(
            host("/.nofollow/private/var/file", false),
            (0, "/private/var/file".into(), "/private/var/file".into())
        );
        assert_eq!(
            host("/.nofollow//private/var/file", true),
            (0, "/private/var/file".into(), "/private/var/file".into())
        );
        assert_eq!(host("/.nofollow/var/file", false).0, darwin::ELOOP_);
        assert_eq!(host("/.nofollow/var", true).0, darwin::ELOOP_);
        assert_eq!(host("/.nofollow/var", false), (0, "/var".into(), "/var".into()));
        assert_eq!(host("/.nofollow-other", true), (0, "/.nofollow-other".into(), "/.nofollow-other".into()));
    }

    #[test]
    fn dots_and_errors() {
        assert_eq!(host("/private/./var/../var/mobile/..", true).1, "/private/var");
        assert_eq!(host("/private/var/file/.", true).0, darwin::ENOTDIR_);
        assert_eq!(host("/loop1", true).0, darwin::ELOOP_);
        assert_eq!(host("", true).0, darwin::ENOENT_);
        let long = "a".repeat(kMax);
        assert_eq!(host(&long, true).0, darwin::ENAMETOOLONG_);
        // A missing component is not an error here.
        assert_eq!(host("/nope/x", true), (0, "/nope/x".into(), "/nope/x".into()));
    }

    #[test]
    fn device_nodes_are_the_hosts() {
        let mut h = [0u8; kMax];
        test_root();
        assert_eq!(resolve(c"/dev/null", true, &mut h, None, None), 0);
        assert_eq!(cbuf(&h), c"/dev/null");
    }

    #[test]
    fn relative_to_base_and_chdir() {
        test_root();
        let mut h = [0u8; kMax];
        let mut g = [0u8; kMax];
        assert_eq!(resolve(c"mobile", true, &mut h, Some(&mut g), Some(c"/private/var")), 0);
        assert_eq!(cbuf(&g), c"/private/var/mobile");
        assert_eq!(chdir(c"/var"), 0);
        assert_eq!(cwd(), c"/private/var");
        assert_eq!(resolve(c"mobile/..", true, &mut h, Some(&mut g), None), 0);
        assert_eq!(cbuf(&g), c"/private/var");
        assert_eq!(chdir(c"/private/var/file"), darwin::ENOTDIR_);
        assert_eq!(chdir(c"/"), 0);
    }

    #[test]
    fn network_cache_names() {
        assert!(network_cache_link(b"/r/NetworkCache/v/Blobs/abc", b"/r/NetworkCache/v/Records/x/y-blob"));
        assert!(!network_cache_link(b"/r/NetworkCache/v/Blobs/abc", b"/r/NetworkCache/v/Records/x/y"));
        assert!(!network_cache_link(b"/r/NetworkCache/v/abc", b"/r/NetworkCache/v/Records/x-blob"));
        assert!(!network_cache_link(b"/r/NetworkCache/v/Blobs/abc", b"/s/NetworkCache/v/Records/x-blob"));
    }
}
