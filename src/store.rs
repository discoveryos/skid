//! store.rs — the global content-addressed store (`pkg-store`).
//!
//! Layout (default root `~/.cache/skid`, override with `$SKID_CACHE`):
//!
//! ```text
//! cas/
//!   archives/sha256/<xx>/<hash>       whole .skdp archives (0444)
//!   files/sha256/<xx>/<hash>          individual extracted files (0444/0555)
//!   refs/<env-id>.txt                 which envs reference which hashes
//!   global.lock                       RAII flock guard for the whole store
//! tmp/                                staging area for atomic inserts
//! ```
//!
//! Deduplication happens at two levels: an archive is stored once no matter
//! how many projects install it, and *individual extracted files* are keyed
//! by SHA-256 so two library versions sharing 90% of their bytes store those
//! bytes once.
//!
//! Garbage collection uses the reference files written at materialization
//! time (reflink-based clones keep `st_nlink == 1`, so link counting alone
//! would be wrong on CoW filesystems — hence explicit refs).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::codec::{hex, sha256, sha256_hex};
use crate::sys::FileLock;

#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

#[derive(Debug, Default, Clone)]
pub struct GcReport {
    pub archives_freed: usize,
    pub files_freed: usize,
    pub bytes_freed: u64,
    pub staging_freed: usize,
}

impl Store {
    /// `$SKID_CACHE` or `~/.cache/skid`.
    pub fn open_default() -> io::Result<Store> {
        if let Some(p) = std::env::var_os("SKID_CACHE") {
            return Store::open(Path::new(&p));
        }
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("USERPROFILE").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("."));
        Store::open(&home.join(".cache").join("skid"))
    }

    pub fn open(root: &Path) -> io::Result<Store> {
        std::fs::create_dir_all(root.join("cas").join("archives").join("sha256"))?;
        std::fs::create_dir_all(root.join("cas").join("files").join("sha256"))?;
        std::fs::create_dir_all(root.join("cas").join("refs"))?;
        std::fs::create_dir_all(root.join("tmp"))?;
        // touch the lock file
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join("cas").join("global.lock"))?;
        Ok(Store { root: root.to_path_buf() })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    // -- locking ---------------------------------------------------------

    pub fn lock_shared(&self) -> io::Result<FileLock<'static>> {
        // Leak the handle: the store lock lives for the process lifetime
        // (install is short-lived; keeping it simple beats a lifetime knot).
        let f = Box::leak(Box::new(std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.join("cas").join("global.lock"))?));
        FileLock::acquire(f, false, true)
    }

    pub fn lock_exclusive(&self) -> io::Result<FileLock<'static>> {
        let f = Box::leak(Box::new(std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.join("cas").join("global.lock"))?));
        FileLock::acquire(f, true, true)
    }

    // -- archive-level CAS ------------------------------------------------

    fn archive_path(&self, sha_hex: &str) -> PathBuf {
        self.root
            .join("cas")
            .join("archives")
            .join("sha256")
            .join(&sha_hex[..2.min(sha_hex.len())])
            .join(sha_hex)
    }

    pub fn has_archive(&self, sha_hex: &str) -> bool {
        sha_hex.len() == 64 && self.archive_path(sha_hex).is_file()
    }

    pub fn archive_path_for(&self, sha_hex: &str) -> PathBuf {
        self.archive_path(sha_hex)
    }

    /// Move (or copy, across devices) `src` into the archive CAS under
    /// `sha_hex`, verifying the digest first. Atomic: temp file + rename.
    pub fn insert_archive(&self, sha_hex: &str, src: &Path) -> io::Result<PathBuf> {
        let digest = crate::codec::sha256_file(src)?;
        if hex(&digest) != sha_hex {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "checksum mismatch: expected {sha_hex}, got {}",
                    hex(&digest)
                ),
            ));
        }
        let dest = self.archive_path(sha_hex);
        if dest.is_file() {
            let _ = std::fs::remove_file(src);
            return Ok(dest);
        }
        let tmp = self
            .root
            .join("tmp")
            .join(format!("arch-{}-{}", std::process::id(), sha_hex));
        match std::fs::rename(src, &tmp) {
            Ok(()) => {}
            Err(_) => {
                std::fs::copy(src, &tmp)?;
                let _ = std::fs::remove_file(src);
            }
        }
        std::fs::create_dir_all(dest.parent().unwrap())?;
        match std::fs::rename(&tmp, &dest) {
            Ok(()) => {}
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                if dest.is_file() {
                    return Ok(dest); // raced with another process: fine
                }
                return Err(e);
            }
        }
        // Read-only shared cache: a project can never corrupt the CAS.
        crate::sys::set_mode(&dest, 0o444)?;
        Ok(dest)
    }

    /// Read an archive out of the CAS (verify unless `trusted`).
    pub fn read_archive(&self, sha_hex: &str) -> io::Result<Vec<u8>> {
        let p = self.archive_path(sha_hex);
        let mut f = std::fs::File::open(&p)?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        if crate::codec::hex(&sha256(&buf)) != sha_hex {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("archive {sha_hex} corrupted in store"),
            ));
        }
        Ok(buf)
    }

    // -- file-level CAS ---------------------------------------------------

    fn file_path(&self, sha_hex: &str) -> PathBuf {
        self.root
            .join("cas")
            .join("files")
            .join("sha256")
            .join(&sha_hex[..2.min(sha_hex.len())])
            .join(sha_hex)
    }

    pub fn has_file(&self, sha_hex: &str) -> bool {
        sha_hex.len() == 64 && self.file_path(sha_hex).is_file()
    }

    pub fn file_path_for(&self, sha_hex: &str) -> PathBuf {
        self.file_path(sha_hex)
    }

    /// Store raw file content (already read) under its SHA-256.
    /// Returns the digest hex. Idempotent.
    pub fn insert_file_bytes(&self, sha_hex: &str, data: &[u8], mode: u32) -> io::Result<String> {
        if self.has_file(sha_hex) {
            return Ok(sha_hex.to_string());
        }
        let tmp = self.root.join("tmp").join(format!(
            "file-{}-{}-{}",
            std::process::id(),
            sha_hex,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(data)?;
        }
        let exec = mode & 0o111 != 0;
        crate::sys::set_mode(&tmp, if exec { 0o555 } else { 0o444 })?;
        let dest = self.file_path(sha_hex);
        std::fs::create_dir_all(dest.parent().unwrap())?;
        if let Err(e) = std::fs::rename(&tmp, &dest) {
            let _ = std::fs::remove_file(&tmp);
            if !dest.is_file() {
                return Err(e);
            }
        }
        Ok(sha_hex.to_string())
    }

    /// Insert content from a reader, computing the digest on the fly.
    pub fn insert_file_stream(
        &self,
        mut src: impl Read,
        mode: u32,
    ) -> io::Result<(String, u64)> {
        let mut buf = Vec::new();
        src.read_to_end(&mut buf)?;
        let digest = sha256_hex(&buf);
        let len = buf.len() as u64;
        self.insert_file_bytes(&digest, &buf, mode)?;
        Ok((digest, len))
    }

    // -- reference tracking ----------------------------------------------

    fn env_ref_path(&self, env_dir: &Path) -> PathBuf {
        let key = crate::codec::fnv1a64(env_dir.to_string_lossy().as_bytes());
        self.root
            .join("cas")
            .join("refs")
            .join(format!("{key:016x}.ref"))
    }

    /// Record which hashes an environment references (called after a
    /// successful materialization commit).
    pub fn register_env(&self, env_dir: &Path, hashes: &BTreeSet<String>) -> io::Result<()> {
        let path = self.env_ref_path(env_dir);
        let mut body = String::new();
        body.push_str(&env_dir.to_string_lossy());
        body.push('\n');
        for h in hashes {
            body.push_str(h);
            body.push('\n');
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    pub fn deregister_env(&self, env_dir: &Path) -> io::Result<()> {
        let _ = std::fs::remove_file(self.env_ref_path(env_dir));
        Ok(())
    }

    /// All hashes referenced by any registered environment.
    pub fn referenced_hashes(&self) -> io::Result<BTreeSet<String>> {
        let mut out = BTreeSet::new();
        let refs_dir = self.root.join("cas").join("refs");
        for entry in std::fs::read_dir(&refs_dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let text = std::fs::read_to_string(entry.path())?;
            for line in text.lines().skip(1) {
                let line = line.trim();
                if line.len() == 64 {
                    out.insert(line.to_string());
                }
            }
        }
        Ok(out)
    }

    // -- garbage collection ------------------------------------------------

    /// Remove unreferenced archives/files and stale staging directories.
    pub fn gc(&self, dry_run: bool) -> io::Result<GcReport> {
        let keep = self.referenced_hashes()?;
        let mut report = GcReport::default();

        for (kind, counter) in [("archives", 0usize), ("files", 1usize)] {
            let dir = self.root.join("cas").join(kind).join("sha256");
            let mut buckets: Vec<PathBuf> = Vec::new();
            let mut stack = vec![dir];
            while let Some(d) = stack.pop() {
                if let Ok(rd) = std::fs::read_dir(&d) {
                    for e in rd.flatten() {
                        let p = e.path();
                        if p.is_dir() {
                            stack.push(p);
                        } else {
                            buckets.push(p);
                        }
                    }
                }
            }
            for file in buckets {
                let name = match file.file_name().and_then(|n| n.to_str()) {
                    Some(n) if n.len() == 64 => n.to_string(),
                    _ => continue,
                };
                if keep.contains(&name) {
                    continue;
                }
                let size = file.metadata().map(|m| m.len()).unwrap_or(0);
                if dry_run {
                    if counter == 0 {
                        report.archives_freed += 1;
                    } else {
                        report.files_freed += 1;
                    }
                    report.bytes_freed += size;
                    continue;
                }
                if std::fs::remove_file(&file).is_ok() {
                    if counter == 0 {
                        report.archives_freed += 1;
                    } else {
                        report.files_freed += 1;
                    }
                    report.bytes_freed += size;
                }
                // prune empty bucket dirs
                if let Some(parent) = file.parent() {
                    if std::fs::read_dir(parent)
                        .map(|mut rd| rd.next().is_none())
                        .unwrap_or(false)
                    {
                        let _ = std::fs::remove_dir(parent);
                    }
                }
            }
        }

        // Stale temp files (crashed installs).
        let tmp_dir = self.root.join("tmp");
        if let Ok(rd) = std::fs::read_dir(&tmp_dir) {
            for e in rd.flatten() {
                let p = e.path();
                let stale = p
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .map(|d| d.as_secs() > 3600)
                    .unwrap_or(false);
                if stale {
                    if !dry_run {
                        let _ = if p.is_dir() {
                            std::fs::remove_dir_all(&p)
                        } else {
                            std::fs::remove_file(&p)
                        };
                    }
                    report.staging_freed += 1;
                }
            }
        }

        Ok(report)
    }

    /// Human-readable size summary for `skid doctor`.
    pub fn usage(&self) -> io::Result<(usize, u64)> {
        let mut count = 0usize;
        let mut bytes = 0u64;
        let mut stack = vec![self.root.join("cas")];
        while let Some(d) = stack.pop() {
            if let Ok(rd) = std::fs::read_dir(&d) {
                for e in rd.flatten() {
                    let p = e.path();
                    match e.file_type() {
                        Ok(t) if t.is_dir() => stack.push(p),
                        Ok(_) => {
                            count += 1;
                            bytes += p.metadata().map(|m| m.len()).unwrap_or(0);
                        }
                        Err(_) => {}
                    }
                }
            }
        }
        Ok((count, bytes))
    }

    /// Map of env-dir -> referenced hashes (for diagnostics).
    pub fn all_refs(&self) -> io::Result<BTreeMap<PathBuf, Vec<String>>> {
        let mut out = BTreeMap::new();
        let refs_dir = self.root.join("cas").join("refs");
        for entry in std::fs::read_dir(&refs_dir)? {
            let entry = entry?;
            let text = std::fs::read_to_string(entry.path())?;
            let mut lines = text.lines();
            let env = match lines.next() {
                Some(l) => PathBuf::from(l),
                None => continue,
            };
            let hashes = lines
                .map(str::trim)
                .filter(|l| l.len() == 64)
                .map(str::to_string)
                .collect();
            out.insert(env, hashes);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_store(tag: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("skid-store-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Store::open(&dir).unwrap()
    }

    #[test]
    fn archive_insert_and_verify() {
        let s = fresh_store("arch");
        let src = s.root().join("incoming.skdp");
        std::fs::write(&src, b"pretend this is an archive").unwrap();
        let digest = sha256_hex(b"pretend this is an archive");

        let p = s.insert_archive(&digest, &src).unwrap();
        assert!(p.is_file());
        assert!(s.has_archive(&digest));
        assert_eq!(s.read_archive(&digest).unwrap(), b"pretend this is an archive");

        // corrupt copy must be rejected
        let bad = s.root().join("bad.skdp");
        std::fs::write(&bad, b"corrupt").unwrap();
        let wrong = sha256_hex(b"other");
        assert!(s.insert_archive(&wrong, &bad).is_err());

        let _ = std::fs::remove_dir_all(s.root());
    }

    #[test]
    fn file_dedup_is_idempotent() {
        let s = fresh_store("file");
        let d1 = s.insert_file_bytes(&sha256_hex(b"shared"), b"shared", 0o644).unwrap();
        let d2 = s.insert_file_bytes(&sha256_hex(b"shared"), b"shared", 0o644).unwrap();
        assert_eq!(d1, d2);
        let (d3, len) =
            s.insert_file_stream(&b"shared"[..], 0o644).unwrap();
        assert_eq!(d3, d1);
        assert_eq!(len, 6);
        let _ = std::fs::remove_dir_all(s.root());
    }

    #[test]
    fn gc_prunes_unreferenced_keeps_referenced() {
        let s = fresh_store("gc");
        let a = sha256_hex(b"keep me");
        let b = sha256_hex(b"drop me");
        s.insert_file_bytes(&a, b"keep me", 0o444).unwrap();
        s.insert_file_bytes(&b, b"drop me", 0o444).unwrap();

        let env = s.root().join("env1");
        std::fs::create_dir_all(&env).unwrap();
        let mut set = BTreeSet::new();
        set.insert(a.clone());
        s.register_env(&env, &set).unwrap();

        let report = s.gc(false).unwrap();
        assert_eq!(report.files_freed, 1);
        assert!(s.has_file(&a), "referenced file must survive gc");
        assert!(!s.has_file(&b), "unreferenced file must be pruned");

        // deregister -> now everything is garbage
        s.deregister_env(&env).unwrap();
        let report = s.gc(false).unwrap();
        assert_eq!(report.files_freed, 1);
        assert!(!s.has_file(&a));
        let _ = std::fs::remove_dir_all(s.root());
    }

    #[test]
    fn store_lock_is_exclusive() {
        let s = fresh_store("lock");
        let _l = s.lock_exclusive().unwrap();
        // second non-blocking exclusive attempt via a fresh open of the same file
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(s.root().join("cas").join("global.lock"))
            .unwrap();
        assert!(FileLock::acquire(&f, true, false).is_err());
        drop(_l);
        let _ = FileLock::acquire(&f, true, false).unwrap();
        let _ = std::fs::remove_dir_all(s.root());
    }
}
