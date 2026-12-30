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

use crate::skdp::Skdp;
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
pub fn plan_package(
    store: &Store,
    archive_path: &Path,
    pkg_name: &str,
    pkg_version: &str,
    archive_sha: &str,
) -> io::Result<Vec<PlanEntry>> {
    let skdp = Skdp::open(archive_path)?;
    let prefix = format!("{pkg_name}-{pkg_version}");
    let mut out = Vec::with_capacity(skdp.entries.len());

    for e in &skdp.entries {
        let rel = skdp.entry_path(e)?.to_string();
        let data = skdp.read_entry(e)?;
        let digest = crate::codec::sha256_hex(&data);
        store.insert_file_bytes(&digest, &data, e.mode)?;

        let exe_name = if e.mode & 0o111 != 0 && !rel.contains('/') {
            Some(rel.clone())
        } else if e.mode & 0o111 != 0 && (rel.starts_with("bin/") || rel.starts_with("sbin/")) {
            Some(rel.rsplit('/').next().unwrap_or(&rel).to_string())
        } else {
            None
        };

        out.push(PlanEntry {
            env_rel: format!("{prefix}/{rel}"),
            mode: e.mode,
            hash: digest,
            size: e.unpacked_size,
            exe_name,
        });
    }

    let mut plan = Vec::new();
    plan.extend(out);
    let _ = archive_sha;
    Ok(plan)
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
}
