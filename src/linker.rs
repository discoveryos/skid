//! linker.rs — the zero-copy environment materializer.
//!
//! Turns a resolution into `./env/` **without copying a single byte**:
//!
//! 1. **Plan** — stream each resolved package's `.skdp` out of the archive
//!    CAS, hash every file, and insert it into the file CAS (deduplicated
//!    across packages and projects).
//! 2. **Stage** — build the whole tree in `.staging-<pid>-<nanos>` on the
//!    *same filesystem* as the destination.
//! 3. **Link** — `reflink` (FICLONE / clonefile) when available, hardlink
//!    with read-only permissions otherwise.
//! 4. **Commit** — `rename()` the staging directory into place atomically;
//!    an interrupted install leaves the previous environment fully intact.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

use crate::archive::Archive;
use crate::store::Store;
use crate::sys::{reflink_or_hardlink, LinkMethod};

#[derive(Debug, Clone)]
pub struct PlanEntry {
    /// Path inside the environment, e.g. `serde-1.0.100/src/lib.rs`.
    pub env_rel: String,
    /// Permission bits from the archive entry.
    pub mode: u32,
    /// SHA-256 of the *unpacked* content (CAS key).
    pub hash: String,
    /// Unpacked size in bytes.
    pub size: u64,
    /// Should also be exposed as `env/bin/<name>`.
    pub exe_name: Option<String>,
}

#[derive(Debug, Default)]
pub struct Plan {
    pub entries: Vec<PlanEntry>,
    pub archives: BTreeSet<String>,
}

#[derive(Debug, Default)]
pub struct MaterializeReport {
    pub files: usize,
    pub bytes: u64,
    pub method: Option<LinkMethod>,
    pub dest: PathBuf,
}

/// Build the materialization plan for one package: stream entries out of
/// the archive, hash them, and populate the file CAS (idempotent).
///
/// Accepts any container skid understands (`.skdp`, `.tar`, `.tar.gz`,
/// `.tar.bz2`), resolves relative symlinks to files inside the same archive
/// and picks the executables that belong on `PATH`.
pub fn plan_package(
    store: &Store,
    archive_path: &Path,
    pkg_name: &str,
    pkg_version: &str,
    archive_sha: &str,
) -> io::Result<Vec<PlanEntry>> {
    let arch = Archive::open(archive_path)?;
    let items = arch.items()?;
    let prefix = format!("{pkg_name}-{pkg_version}");

    // --- regular files ---------------------------------------------------
    let mut out: Vec<PlanEntry> = Vec::with_capacity(items.len());
    let mut by_path: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for it in items.iter().filter(|i| i.link.is_none()) {
        let data = arch.read(it)?;
        let digest = crate::codec::sha256_hex(&data);
        store.insert_file_bytes(&digest, &data, it.mode)?;
        by_path.insert(it.path.clone(), out.len());
        out.push(PlanEntry {
            // prefix is applied once the redundant archive top level is known
            env_rel: it.path.clone(),
            mode: it.mode,
            hash: digest,
            size: it.size,
            exe_name: None,
        });
    }

    // --- links: materialize the target's content when it is in the archive
    let mut link_of: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for it in items.iter().filter_map(|i| i.link.as_ref().map(|t| (i.path.clone(), t.clone()))) {
        link_of.insert(it.0, it.1);
    }
    for it in items.iter().filter(|i| i.link.is_some()) {
        let target = it.link.as_deref().unwrap_or_default();
        let mut cur = it.path.clone();
        let mut dst = target.to_string();
        let mut hops = 0;
        let resolved = loop {
            if hops > 64 {
                break None; // link chain loop
            }
            hops += 1;
            let full = resolve_path(&parent_of(&cur), &dst);
            if let Some(&idx) = by_path.get(&full) {
                break Some(idx);
            }
            match link_of.get(&full) {
                Some(next) => {
                    cur = full;
                    dst = next.clone();
                }
                None => break None,
            }
        };
        if let Some(idx) = resolved {
            out.push(PlanEntry {
                env_rel: it.path.clone(),
                mode: out[idx].mode,
                hash: out[idx].hash.clone(),
                size: out[idx].size,
                exe_name: None,
            });
        }
    }

    // --- layout: drop the archive's own top directory ---------------------
    // A release tarball unpacks to `htop-3.3.0/…`; the package already
    // lives in `/opt/skid/htop-3.3.0/`, so keeping it would only nest.
    let paths: Vec<String> = out.iter().map(|e| e.env_rel.clone()).collect();
    let strip = common_top(&paths);
    for e in out.iter_mut() {
        let rel = match &strip {
            Some(top) => e.env_rel.strip_prefix(top).unwrap_or(&e.env_rel).to_string(),
            None => e.env_rel.clone(),
        };
        e.env_rel = format!("{prefix}/{rel}");
    }

    // --- executables that belong on PATH ---------------------------------
    let mut bin_cands: Vec<(usize, String)> = Vec::new();
    let mut root_cands: Vec<(usize, String)> = Vec::new();
    for (i, rel) in paths.iter().enumerate() {
        if out[i].mode & 0o111 == 0 {
            continue;
        }
        let view = match &strip {
            // `strip` keeps its trailing slash, so no further trimming
            Some(top) => rel.strip_prefix(top).unwrap_or(rel),
            None => rel,
        };
        match exe_view(view) {
            Some(Exe::Dir(name)) => bin_cands.push((i, name)),
            Some(Exe::Root(name)) => root_cands.push((i, name)),
            None => {}
        }
    }
    // Prefer a real `bin/`/`sbin/` tree; otherwise a lone top-level binary
    // (release tarballs that ship `htop-3.3.0/htop`).
    let chosen: Vec<(usize, String)> = if !bin_cands.is_empty() {
        bin_cands
    } else if root_cands.len() == 1 {
        root_cands
    } else {
        Vec::new()
    };
    for (i, name) in chosen {
        out[i].exe_name = Some(name);
    }

    let _ = archive_sha;
    Ok(out)
}

fn parent_of(path: &str) -> String {
    match path.rfind('/') {
        Some(i) => path[..i].to_string(),
        None => String::new(),
    }
}

/// Resolve `target` as seen from `base` ("" = archive root). Absolute targets
/// are reinterpreted as archive-root-relative, which is what a package tree
/// rooted at `/` means inside `/opt/skid/<pkg>-<ver>`.
fn resolve_path(base: &str, target: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if !target.starts_with('/') {
        for p in base.split('/') {
            match p {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
    }
    for p in target.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

/// Directories that must not be stripped as a redundant archive top level.
const SYSTEM_TOPS: &[&str] = &[
    "bin", "sbin", "lib", "lib32", "lib64", "libexec", "usr", "etc", "share", "include", "var",
    "run", "boot", "dev", "proc", "sys", "tmp", "home", "opt", "root", "man", "doc", "src", "mnt",
    "media", "srv", "data", "pkg",
];

/// The single leading directory shared by every member, if it looks like a
/// release directory (`htop-3.3.0/...`) rather than a system root.
fn common_top(paths: &[String]) -> Option<String> {
    let mut first: Option<String> = None;
    for p in paths {
        let top = p.split('/').next()?;
        if !p.contains('/') {
            return None;
        }
        match &first {
            None => first = Some(top.to_string()),
            Some(f) if f == top => {}
            Some(_) => return None,
        }
    }
    let top = first?;
    if SYSTEM_TOPS.contains(&top.as_str()) {
        None
    } else {
        Some(format!("{top}/"))
    }
}

enum Exe {
    /// Inside `bin/` or `sbin/` (any depth): expose the file name.
    Dir(String),
    /// A lone executable at the top of the archive.
    Root(String),
}

/// Build scaffolding that ships executable in source tarballs but must never
/// reach `PATH`: `configure` is not a program anyone wants in `/usr/local/bin`.
pub(crate) const BUILD_SCRIPTS: &[&str] = &[
    "configure",
    "autogen.sh",
    "config.guess",
    "config.sub",
    "configure.ac",
    "install-sh",
    "missing",
    "depcomp",
    "compile",
    "libtool",
    "ltmain.sh",
    "mkinstalldirs",
    "py-compile",
    "test-driver",
    "ar-lib",
    "meson",
    "bootstrap",
    "buildconf",
];

fn exe_view(view: &str) -> Option<Exe> {
    if !view.contains('/') {
        if BUILD_SCRIPTS.contains(&view) {
            return None;
        }
        return Some(Exe::Root(view.to_string()));
    }
    let mut it = view.rsplit('/');
    let file = it.next()?;
    let parent = it.next()?;
    if parent == "bin" || parent == "sbin" {
        if BUILD_SCRIPTS.contains(&file) {
            return None;
        }
        Some(Exe::Dir(file.to_string()))
    } else {
        None
    }
}

/// Link one CAS file into the staging tree with the cheapest safe method.
fn link_file(store: &Store, hash: &str, dst: &Path, desired_mode: u32) -> io::Result<LinkMethod> {
    let src = store.file_path_for(hash);
    let method = reflink_or_hardlink(&src, dst)?;
    match method {
        LinkMethod::Reflink | LinkMethod::Copy => {
            // CoW clone (or private copy): safe to chmod to the archive mode.
            crate::sys::set_mode(dst, desired_mode & 0o7777)?;
        }
        LinkMethod::Hardlink => {
            // Shared inode: never chmod here — that would mutate the CAS.
            // The CAS stores 0444/0555; if the archive's executable bit
            // disagrees we must break the link and copy instead.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let cas_mode = std::fs::metadata(&src)?.permissions().mode();
                if (cas_mode & 0o111) != (desired_mode & 0o111) {
                    std::fs::remove_file(dst)?;
                    crate::sys::copy_file(&src, dst)?;
                    crate::sys::set_mode(dst, desired_mode & 0o7777)?;
                }
            }
        }
    }
    Ok(method)
}

/// Materialize `entries` into `dest` atomically.
///
/// Returns the report; on any error the live `dest` is left untouched.
pub fn materialize(
    store: &Store,
    dest: &Path,
    entries: &[PlanEntry],
    meta_body: &str,
    progress: Option<&dyn Fn(usize, usize, u64)>,
) -> io::Result<MaterializeReport> {
    materialize_with(store, dest, entries, meta_body, progress, false)
}

/// [`materialize`], with a say about what is already at `dest`.
///
/// `preserve` keeps every top-level entry `dest` already holds and brings
/// in only the new ones, instead of swapping the directory out. A system
/// prefix needs exactly that: it is home to *every* installed package
/// while one transaction touches only some of them, so replacing it would
/// delete the rest — along with their build output, which is what makes an
/// interrupted compile impossible to resume.
pub fn materialize_with(
    store: &Store,
    dest: &Path,
    entries: &[PlanEntry],
    meta_body: &str,
    progress: Option<&dyn Fn(usize, usize, u64)>,
    preserve: bool,
) -> io::Result<MaterializeReport> {
    let parent = dest.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging = parent.join(format!(".staging-{}-{}", std::process::id(), nonce));
    if staging.exists() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    std::fs::create_dir_all(&staging)?;

    let result = build_tree(store, &staging, entries, meta_body, progress);
    if let Err(e) = result {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(e);
    }

    // --- two-phase atomic commit ----------------------------------------
    let report = MaterializeReport {
        files: entries.len(),
        bytes: entries.iter().map(|e| e.size).sum(),
        method: None,
        dest: dest.to_path_buf(),
    };

    if preserve && dest.exists() {
        merge_new(dest, &staging)?;
        return Ok(report);
    }
    if dest.exists() {
        // rename() cannot replace a non-empty directory, so swap via trash.
        let trash = parent.join(format!(".trash-{}-{}", std::process::id(), nonce));
        let _ = std::fs::remove_dir_all(&trash);
        std::fs::rename(dest, &trash)?;
        match std::fs::rename(&staging, dest) {
            Ok(()) => {
                let _ = std::fs::remove_dir_all(&trash);
            }
            Err(e) => {
                // roll back: put the old environment back
                let _ = std::fs::rename(&trash, dest);
                let _ = std::fs::remove_dir_all(&staging);
                return Err(e);
            }
        }
    } else {
        std::fs::rename(&staging, dest)?;
    }

    Ok(report)
}

fn build_tree(
    store: &Store,
    staging: &Path,
    entries: &[PlanEntry],
    meta_body: &str,
    progress: Option<&dyn Fn(usize, usize, u64)>,
) -> io::Result<()> {
    let mut hashes: BTreeSet<String> = BTreeSet::new();
    let mut last_method = None;
    let mut bin_seen: BTreeSet<String> = BTreeSet::new();
    let total = entries.len();
    let mut done_bytes: u64 = 0;

    for (i, e) in entries.iter().enumerate() {
        let target = staging.join(&e.env_rel);
        if let Some(dir) = target.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let method = link_file(store, &e.hash, &target, e.mode)?;
        last_method = Some(method);
        hashes.insert(e.hash.clone());

        if let Some(exe) = &e.exe_name {
            if bin_seen.insert(exe.clone()) {
                let bin_dir = staging.join("bin");
                std::fs::create_dir_all(&bin_dir)?;
                let link = bin_dir.join(exe);
                if !link.exists() {
                    let method = link_file(store, &e.hash, &link, e.mode)?;
                    last_method = Some(method);
                }
            }
        }

        done_bytes += e.size;
        if let Some(f) = progress {
            f(i + 1, total, done_bytes);
        }
    }

    // Environment metadata (used by `skid doctor` / `sync`).
    let mut meta = String::new();
    meta.push_str("skid-env v1\n");
    meta.push_str(meta_body);
    meta.push_str(&format!("files = {}\n", entries.len()));
    std::fs::write(staging.join(".skid-env"), meta)?;

    let _ = last_method;
    Ok(())
}

/// Move everything *new* out of `staging` into `dest` and leave the rest
/// alone. An entry `dest` already has wins: it may be an installed
/// package, a half-compiled one, or the tree a resumed build is working
/// in. Returns how many entries were added.
fn merge_new(dest: &Path, staging: &Path) -> io::Result<usize> {
    let mut added = 0usize;
    for entry in std::fs::read_dir(staging)? {
        let entry = entry?;
        let from = entry.path();
        let target = dest.join(entry.file_name());
        if target.exists() {
            let _ = if from.is_dir() {
                std::fs::remove_dir_all(&from)
            } else {
                std::fs::remove_file(&from)
            };
        } else {
            std::fs::rename(&from, &target)?;
            added += 1;
        }
    }
    let _ = std::fs::remove_dir_all(staging);
    Ok(added)
}

/// Detect which link method a filesystem uses (for diagnostics).
pub fn probe_method(dir: &Path) -> LinkMethod {
    let probe_a = dir.join(".skid-probe-src");
    let probe_b = dir.join(".skid-probe-dst");
    if std::fs::write(&probe_a, b"skid").is_err() {
        return LinkMethod::Copy;
    }
    let m = reflink_or_hardlink(&probe_a, &probe_b).unwrap_or(LinkMethod::Copy);
    let _ = std::fs::remove_file(&probe_a);
    let _ = std::fs::remove_file(&probe_b);
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::skdp::pack_skdp;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("link-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn make_pkg(dir: &Path, name: &str, version: &str, files: &[(&str, &str)]) -> PathBuf {
        let src = dir.join(format!("{name}-src"));
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("pkg.toml"),
            format!("[package]\nname=\"{name}\"\nversion=\"{version}\"\n"),
        )
        .unwrap();
        for (rel, content) in files {
            let p = src.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(p, content).unwrap();
        }
        let arc = dir.join(format!("{name}-{version}.skdp"));
        pack_skdp(&src, &arc).unwrap();
        arc
    }

    #[test]
    fn materialize_preserving_keeps_every_other_package() {
        let d = tmpdir("preserve");
        let store = Store::open(&d.join("cache")).unwrap();

        let a1 = make_pkg(&d, "alpha", "1.0.0", &[("bin/alpha", "#!/bin/sh\necho a\n")]);
        let b1 = make_pkg(&d, "beta", "2.0.0", &[("bin/beta", "#!/bin/sh\necho b\n")]);
        let dest = d.join("prefix");

        let mut plan = Vec::new();
        plan.extend(plan_package(&store, &a1, "alpha", "1.0.0", "x").unwrap());
        materialize_with(&store, &dest, &plan, "root = \"demo\"\n", None, true).unwrap();

        // stand in for the recipe's output
        std::fs::write(dest.join("alpha-1.0.0/Makefile"), b"all:").unwrap();

        // a transaction that never mentions alpha
        let mut plan2 = Vec::new();
        plan2.extend(plan_package(&store, &b1, "beta", "2.0.0", "y").unwrap());
        materialize_with(&store, &dest, &plan2, "root = \"demo\"\n", None, true).unwrap();

        assert!(dest.join("beta-2.0.0/bin/beta").is_file(), "the new package landed");
        assert_eq!(
            std::fs::read_to_string(dest.join("alpha-1.0.0/Makefile")).unwrap(),
            "all:",
            "the untouched package — and its build output — survived"
        );

        // without preserve the old semantics still swap everything out
        materialize_with(&store, &dest, &plan2, "root = \"demo\"\n", None, false).unwrap();
        assert!(!dest.join("alpha-1.0.0").exists(), "swap mode still replaces");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn materialize_creates_env_and_dedups() {
        let d = tmpdir("mat");
        let store = Store::open(&d.join("cache")).unwrap();

        let a1 = make_pkg(&d, "alpha", "1.0.0", &[("lib/a.txt", "shared bytes"), ("bin/alpha", "#!/bin/sh\necho a\n")]);
        let a2 = make_pkg(&d, "beta", "2.0.0", &[("lib/b.txt", "shared bytes"), ("lib/c.txt", "unique")]);
        // make alpha's bin executable
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let src = d.join("alpha-src/bin/alpha");
            std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o755)).unwrap();
            pack_skdp(&d.join("alpha-src"), &a1).unwrap();
        }

        let mut plan = Vec::new();
        plan.extend(plan_package(&store, &a1, "alpha", "1.0.0", "x").unwrap());
        plan.extend(plan_package(&store, &a2, "beta", "2.0.0", "y").unwrap());

        // "shared bytes" exists in both packages but is stored once
        let shared: Vec<&PlanEntry> =
            plan.iter().filter(|e| e.size == 12).collect();
        assert_eq!(shared.len(), 2);
        assert_eq!(shared[0].hash, shared[1].hash, "same content => same hash");
        assert!(store.has_file(&shared[0].hash));

        let dest = d.join("env");
        let rep = materialize(&store, &dest, &plan, "root = \"demo\"\n", None).unwrap();
        assert_eq!(rep.files, 6); // (pkg.toml + 2 files) alpha, (pkg.toml + 2 files) beta

        assert_eq!(
            std::fs::read_to_string(dest.join("alpha-1.0.0/lib/a.txt")).unwrap(),
            "shared bytes"
        );
        assert_eq!(
            std::fs::read_to_string(dest.join("beta-2.0.0/lib/b.txt")).unwrap(),
            "shared bytes"
        );
        assert_eq!(
            std::fs::read_to_string(dest.join("beta-2.0.0/lib/c.txt")).unwrap(),
            "unique"
        );
        assert!(dest.join("bin/alpha").is_file(), "exe exposed via env/bin");
        assert!(dest.join(".skid-env").is_file());

        // Re-materialize over the top: atomic swap must work
        let seen = std::cell::RefCell::new(Vec::new());
        let on_progress = |d: usize, t: usize, b: u64| seen.borrow_mut().push((d, t, b));
        let rep2 = materialize(&store, &dest, &plan, "root = \"demo\"\n", Some(&on_progress))
            .unwrap();
        assert_eq!(rep2.files, 6);
        let ticks = seen.borrow().clone();
        assert_eq!(ticks.len(), 6, "one tick per file: {ticks:?}");
        assert_eq!(ticks.last().unwrap().0, 6, "last tick is the final file");
        assert_eq!(ticks.last().unwrap().1, 6, "total reported");
        assert!(ticks.last().unwrap().2 > 0, "bytes reported");
        assert!(
            ticks.windows(2).all(|w| w[0].0 < w[1].0),
            "progress is monotonic: {ticks:?}"
        );
        assert!(dest.join("alpha-1.0.0/lib/a.txt").is_file());
        // no staging dirs left behind
        let leftovers: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".staging-"))
            .collect();
        assert!(leftovers.is_empty(), "staging must be cleaned up");

        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn plan_is_idempotent_and_content_addressed() {
        let d = tmpdir("plan");
        let store = Store::open(&d.join("cache")).unwrap();
        let a = make_pkg(&d, "gamma", "0.1.0", &[("x.txt", "hello")]);
        let p1 = plan_package(&store, &a, "gamma", "0.1.0", "x").unwrap();
        let p2 = plan_package(&store, &a, "gamma", "0.1.0", "x").unwrap();
        assert_eq!(p1.len(), 2); // pkg.toml + x.txt
        assert_eq!(p1[0].hash, p2[0].hash);
        assert!(p1.iter().any(|e| e.env_rel == "gamma-0.1.0/x.txt"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Pack a directory as `.tar.gz`, optionally marking executables and
    /// adding symbolic links.
    fn make_tar(dir: &Path, tag: &str, files: &[(&str, &str)], exes: &[&str], links: &[(&str, &str)]) -> PathBuf {
        let src = dir.join(format!("{tag}-src"));
        let _ = std::fs::remove_dir_all(&src);
        std::fs::create_dir_all(&src).unwrap();
        for (rel, content) in files {
            let p = src.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(p, content).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for rel in exes {
                std::fs::set_permissions(src.join(rel), std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        for (rel, target) in links {
            let p = src.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, p).unwrap();
        }
        let arc = dir.join(format!("{tag}.tar.gz"));
        crate::tar::pack_tar(&src, &arc).unwrap();
        arc
    }

    #[test]
    fn plan_unpacks_tarball_layout_and_resolves_symlinks() {
        let d = tmpdir("tarplan");
        let store = Store::open(&d.join("cache")).unwrap();
        let arc = make_tar(
            &d,
            "htop",
            &[
                ("htop-3.3.0/htop", "#!/bin/sh\necho htop\n"),
                ("htop-3.3.0/README", "not executable"),
                ("htop-3.3.0/lib/libfoo.so.1.2.3", "ELF bytes"),
            ],
            &["htop-3.3.0/htop"],
            &[("htop-3.3.0/lib/libfoo.so.1", "libfoo.so.1.2.3")],
        );

        let plan = plan_package(&store, &arc, "htop", "3.3.0", "x").unwrap();

        // the archive's own top directory is not nested inside the prefix
        assert!(
            !plan.iter().any(|e| e.env_rel.contains("htop-3.3.0/htop-3.3.0")),
            "{:#?}",
            plan
        );
        let exe = plan.iter().find(|e| e.env_rel == "htop-3.3.0/htop").expect("exe entry");
        assert_eq!(exe.exe_name.as_deref(), Some("htop"));

        // a `.so` symlink materializes as its target's content
        let link = plan
            .iter()
            .find(|e| e.env_rel == "htop-3.3.0/lib/libfoo.so.1")
            .expect("symlink entry");
        let target = plan
            .iter()
            .find(|e| e.env_rel == "htop-3.3.0/lib/libfoo.so.1.2.3")
            .expect("target entry");
        assert_eq!(link.hash, target.hash, "symlink reuses the target's CAS object");
        assert_eq!(link.size, target.size);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn plan_prefers_bin_over_a_top_level_binary() {
        let d = tmpdir("tarbin");
        let store = Store::open(&d.join("cache")).unwrap();
        let arc = make_tar(
            &d,
            "tool",
            &[("tool-1.0/bin/tool", "x"), ("tool-1.0/setup", "y")],
            &["tool-1.0/bin/tool", "tool-1.0/setup"],
            &[],
        );
        let plan = plan_package(&store, &arc, "tool", "1.0", "x").unwrap();
        let bin = plan.iter().find(|e| e.env_rel == "tool-1.0/bin/tool").unwrap();
        assert_eq!(bin.exe_name.as_deref(), Some("tool"));
        let setup = plan.iter().find(|e| e.env_rel == "tool-1.0/setup").unwrap();
        assert_eq!(setup.exe_name, None, "a real bin/ tree wins over setup");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn plan_reads_bz2_tarballs() {
        let d = tmpdir("tarbz2");
        let store = Store::open(&d.join("cache")).unwrap();
        let arc = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/demo.tar.bz2");
        let plan = plan_package(&store, &arc, "demo", "1.0", "x").unwrap();
        let exe = plan.iter().find(|e| e.env_rel == "demo-1.0/bin/demo").expect("member");
        assert_eq!(exe.exe_name.as_deref(), Some("demo"));
        let readme = plan.iter().find(|e| e.env_rel == "demo-1.0/README").expect("member");
        assert_eq!(readme.mode & 0o111, 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn plan_reads_xz_tarballs() {
        // same payload as demo.tar.bz2, packed by the xz CLI — sniffing,
        // LZMA2 decoding and tar parsing all have to line up
        let d = tmpdir("tarxz");
        let store = Store::open(&d.join("cache")).unwrap();
        let arc = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/demo.tar.xz");
        let plan = plan_package(&store, &arc, "demo", "1.0", "x").unwrap();
        let exe = plan.iter().find(|e| e.env_rel == "demo-1.0/bin/demo").expect("member");
        assert_eq!(exe.exe_name.as_deref(), Some("demo"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
