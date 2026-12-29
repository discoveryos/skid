//! skdp.rs — the `.skdp` archive format: creator, reader and parallel
//! extractor. Zero external crates (no tar, no flate2, no zip).
//!
//! On-disk layout (all integers little-endian):
//!
//! ```text
//! 1. Header (64 bytes)
//!    magic[4]="SKDP" | version u16=1 | flags u16 | entry_count u32
//!    string_table_off u64 | string_table_len u64
//!    data_blob_off u64   | archive_checksum u64 (FNV-1a64 of stored blobs)
//!    meta_off u64 | meta_len u64 (embedded pkg.toml; 0 = none) | reserved u32
//! 2. Central file table (entry_count * 40 bytes)
//!    path_off u32 | path_len u32 | mode u32 | flags u32
//!    data_off u64 | unpacked_size u64 | stored_size u64
//! 3. String table (concatenated UTF-8 relative paths)
//! 4. Embedded manifest blob (optional pkg.toml bytes)
//! 5. Data blobs (contiguous; per-entry raw or deflate-compressed)
//! ```
//!
//! Properties: deterministic (lexicographic path sort), path-traversal safe
//! (`../` and absolute paths rejected), parallel multi-threaded extraction,
//! per-entry compression that is skipped for incompressible data, and an
//! embedded manifest so `skid install ./pkg.skdp` can read dependencies in
//! microseconds without unpacking a single file.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::thread;

use crate::codec::{compress_if_better, inflate, Fnv1a64};

pub const MAGIC: [u8; 4] = *b"SKDP";
pub const VERSION: u16 = 1;
pub const HEADER_SIZE: usize = 64;
pub const ENTRY_SIZE: usize = 40;

/// Header flag: an embedded manifest blob is present.
pub const HDR_HAS_META: u16 = 1 << 0;
/// Entry flag: `data` is deflate-compressed (RFC 1951).
pub const ENTRY_COMPRESSED: u32 = 1 << 0;

#[derive(Debug, Clone, Copy, Default)]
pub struct Entry {
    pub path_off: u32,
    pub path_len: u32,
    pub mode: u32,
    pub flags: u32,
    pub data_off: u64,
    pub unpacked_size: u64,
    pub stored_size: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Header {
    pub version: u16,
    pub flags: u16,
    pub entry_count: u32,
    pub string_table_off: u64,
    pub string_table_len: u64,
    pub data_blob_off: u64,
    pub archive_checksum: u64,
    pub meta_off: u64,
    pub meta_len: u64,
}

// ===========================================================================
// Reader
// ===========================================================================

pub struct Skdp {
    file: File,
    pub header: Header,
    pub entries: Vec<Entry>,
    strings: Vec<u8>,
    path: PathBuf,
}

impl Skdp {
    pub fn open(path: &Path) -> io::Result<Skdp> {
        let mut file = File::open(path)?;
        let mut hdr = [0u8; HEADER_SIZE];
        file.read_exact(&mut hdr).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display()))
        })?;

        if hdr[0..4] != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: not a .skdp archive (bad magic)", path.display()),
            ));
        }
        let version = u16::from_le_bytes(hdr[4..6].try_into().unwrap());
        if version != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: unsupported .skdp version {version}", path.display()),
            ));
        }
        let flags = u16::from_le_bytes(hdr[6..8].try_into().unwrap());
        let entry_count = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
        let rd64 = |a: usize| u64::from_le_bytes(hdr[a..a + 8].try_into().unwrap());
        let header = Header {
            version,
            flags,
            entry_count: entry_count as u32,
            string_table_off: rd64(12),
            string_table_len: rd64(20),
            data_blob_off: rd64(28),
            archive_checksum: rd64(36),
            meta_off: rd64(44),
            meta_len: rd64(52),
        };

        // Bounds sanity (cheap, header-only).
        let file_len = file.metadata()?.len();
        if header.string_table_off + header.string_table_len > file_len
            || header.data_blob_off > file_len
            || entry_count as u128 * ENTRY_SIZE as u128
                > file_len.saturating_sub(HEADER_SIZE as u64) as u128
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: truncated .skdp archive", path.display()),
            ));
        }

        // Central file table
        let mut table_buf = vec![0u8; entry_count * ENTRY_SIZE];
        file.read_exact(&mut table_buf)?;
        let mut entries = Vec::with_capacity(entry_count);
        for chunk in table_buf.chunks_exact(ENTRY_SIZE) {
            let rd32 = |a: usize| u32::from_le_bytes(chunk[a..a + 4].try_into().unwrap());
            let rd64 = |a: usize| u64::from_le_bytes(chunk[a..a + 8].try_into().unwrap());
            entries.push(Entry {
                path_off: rd32(0),
                path_len: rd32(4),
                mode: rd32(8),
                flags: rd32(12),
                data_off: rd64(16),
                unpacked_size: rd64(24),
                stored_size: rd64(32),
            });
        }

        // String table
        file.seek(SeekFrom::Start(header.string_table_off))?;
        let mut strings = vec![0u8; header.string_table_len as usize];
        file.read_exact(&mut strings)?;

        Ok(Skdp { file, header, entries, strings, path: path.to_path_buf() })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn entry_path(&self, e: &Entry) -> io::Result<&str> {
        let start = e.path_off as usize;
        let end = start + e.path_len as usize;
        if end > self.strings.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad path offset"));
        }
        std::str::from_utf8(&self.strings[start..end])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 path"))
    }

    /// The embedded `pkg.toml` bytes, if the archive carries them.
    /// Reads only the header + a few hundred bytes: sub-millisecond.
    pub fn read_manifest(&self) -> io::Result<Option<Vec<u8>>> {
        if self.header.flags & HDR_HAS_META == 0 || self.header.meta_len == 0 {
            return Ok(None);
        }
        let mut f = self.file.try_clone()?;
        f.seek(SeekFrom::Start(self.header.meta_off))?;
        let mut buf = vec![0u8; self.header.meta_len as usize];
        f.read_exact(&mut buf)?;
        Ok(Some(buf))
    }

    /// Read one entry's payload, transparently decompressing it.
    pub fn read_entry(&self, e: &Entry) -> io::Result<Vec<u8>> {
        let mut f = self.file.try_clone()?;
        let start = self.header.data_blob_off + e.data_off;
        f.seek(SeekFrom::Start(start))?;
        let mut buf = vec![0u8; e.stored_size as usize];
        f.read_exact(&mut buf)?;
        if e.flags & ENTRY_COMPRESSED != 0 {
            let mut out = Vec::new();
            inflate(&buf, &mut out)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
            if out.len() as u64 != e.unpacked_size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "decompressed size mismatch",
                ));
            }
            Ok(out)
        } else {
            Ok(buf)
        }
    }

    /// Verify the FNV-1a checksum over every stored blob (streaming).
    pub fn verify_checksum(&self) -> io::Result<bool> {
        let mut f = self.file.try_clone()?;
        let mut h = Fnv1a64::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut remaining = self.entries.iter().map(|e| e.stored_size).sum::<u64>();
        // Blobs are contiguous from data_blob_off; hash exactly that span.
        f.seek(SeekFrom::Start(self.header.data_blob_off))?;
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            let n = f.read(&mut buf[..want])?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            remaining -= n as u64;
        }
        Ok(h.finish() == self.header.archive_checksum)
    }

    /// Extract every entry into `dest` (parents created first to avoid
    /// mkdir races), then write files in parallel across CPU cores.
    pub fn extract_all(&self, dest: &Path) -> io::Result<()> {
        // Phase 1: resolve paths + create parent directories sequentially.
        let mut jobs: Vec<(PathBuf, Entry)> = Vec::with_capacity(self.entries.len());
        for e in &self.entries {
            let rel = self.entry_path(e)?;
            let target = safe_join(dest, rel)?;
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            jobs.push((target, *e));
        }

        // Phase 2: parallel write.
        let num_workers = thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        let chunk = (jobs.len() + num_workers - 1) / num_workers.max(1);
        let archive_path = self.path.clone();

        thread::scope(|s| -> io::Result<()> {
            let mut handles = Vec::new();
            for part in jobs.chunks(chunk.max(1)) {
                let part: &[(PathBuf, Entry)] = part;
                let ap = archive_path.clone();
                handles.push(s.spawn(move || -> io::Result<()> {
                    let skdp = Skdp::open(&ap)?;
                    for (target, e) in part {
                        let data = skdp.read_entry(e)?;
                        let mut out = File::create(target)?;
                        out.write_all(&data)?;
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            fs::set_permissions(
                                target,
                                fs::Permissions::from_mode(e.mode & 0o7777),
                            )?;
                        }
                    }
                    Ok(())
                }));
            }
            for h in handles {
                h.join().unwrap()?;
            }
            Ok(())
        })
    }

    /// Flat list of `(relative_path, mode, unpacked_size)` — used by the
    /// installer to build a materialization plan without extracting.
    pub fn listing(&self) -> io::Result<Vec<(String, u32, u64)>> {
        let mut out = Vec::with_capacity(self.entries.len());
        for e in &self.entries {
            out.push((self.entry_path(e)?.to_string(), e.mode, e.unpacked_size));
        }
        Ok(out)
    }
}

// ===========================================================================
// Creator
// ===========================================================================

/// Recursively collect files with an explicit stack (no recursion depth
/// limits, no walkdir crate). Relative paths use `/` separators.
fn collect_files(root: &Path, out: &mut Vec<(String, PathBuf)>) -> io::Result<()> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in rd {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                let norm = rel
                    .components()
                    .filter_map(|c| match c {
                        Component::Normal(p) => Some(p.to_string_lossy().into_owned()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("/");
                out.push((norm, path));
            }
            // symlinks are skipped: archives store regular files only
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(())
}

/// Pack `src_dir` into a deterministic `.skdp` archive at `out_file`.
///
/// If `src_dir/pkg.toml` exists it is embedded as the manifest blob so
/// consumers can read dependencies without unpacking anything.
pub fn pack_skdp(src_dir: &Path, out_file: &Path) -> io::Result<()> {
    let mut files = Vec::new();
    collect_files(src_dir, &mut files)?;

    // Embedded manifest (optional)
    let meta_path = src_dir.join("pkg.toml");
    let meta: Option<Vec<u8>> = fs::read(&meta_path).ok();

    let mut string_table = Vec::new();
    let mut entries: Vec<Entry> = Vec::with_capacity(files.len());
    let mut path_offs: Vec<(u32, u32)> = Vec::with_capacity(files.len());
    for (rel, _) in &files {
        let off = string_table.len() as u32;
        string_table.extend_from_slice(rel.as_bytes());
        path_offs.push((off, rel.len() as u32));
    }

    let table_bytes = entries_capacity_bytes(files.len());
    let string_table_off = (HEADER_SIZE + table_bytes) as u64;
    let string_table_len = string_table.len() as u64;
    let meta_off = string_table_off + string_table_len;
    let meta_len = meta.as_ref().map(|m| m.len() as u64).unwrap_or(0);
    let data_blob_off = meta_off + meta_len;

    if let Some(parent) = out_file.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = File::create(out_file)?;

    // 1. placeholder header
    f.write_all(&[0u8; HEADER_SIZE])?;
    // 2. placeholder table (filled in after streaming, sizes are known then)
    f.write_all(&vec![0u8; table_bytes])?;
    // 3. string table
    f.write_all(&string_table)?;
    // 4. embedded manifest
    if let Some(m) = &meta {
        f.write_all(m)?;
    }

    // 5. stream blobs, compressing when it helps, recording real sizes
    let mut checksum = Fnv1a64::new();
    let mut current_off: u64 = 0;
    for (i, (_, full_path)) in files.iter().enumerate() {
        let raw = fs::read(full_path)?;
        let mode = file_mode(full_path);
        let (stored, compressed) = compress_if_better(&raw);
        checksum.update(&stored);

        let (poff, plen) = path_offs[i];
        entries.push(Entry {
            path_off: poff,
            path_len: plen,
            mode,
            flags: if compressed { ENTRY_COMPRESSED } else { 0 },
            data_off: current_off,
            unpacked_size: raw.len() as u64,
            stored_size: stored.len() as u64,
        });
        f.write_all(&stored)?;
        current_off += stored.len() as u64;
    }

    // 6. patch the central file table
    f.seek(SeekFrom::Start(HEADER_SIZE as u64))?;
    let mut row = [0u8; ENTRY_SIZE];
    for e in &entries {
        row[0..4].copy_from_slice(&e.path_off.to_le_bytes());
        row[4..8].copy_from_slice(&e.path_len.to_le_bytes());
        row[8..12].copy_from_slice(&e.mode.to_le_bytes());
        row[12..16].copy_from_slice(&e.flags.to_le_bytes());
        row[16..24].copy_from_slice(&e.data_off.to_le_bytes());
        row[24..32].copy_from_slice(&e.unpacked_size.to_le_bytes());
        row[32..40].copy_from_slice(&e.stored_size.to_le_bytes());
        f.write_all(&row)?;
    }

    // 7. patch the header
    let mut hdr = [0u8; HEADER_SIZE];
    hdr[0..4].copy_from_slice(&MAGIC);
    hdr[4..6].copy_from_slice(&VERSION.to_le_bytes());
    let hflags = if meta.is_some() { HDR_HAS_META } else { 0 };
    hdr[6..8].copy_from_slice(&hflags.to_le_bytes());
    hdr[8..12].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    hdr[12..20].copy_from_slice(&string_table_off.to_le_bytes());
    hdr[20..28].copy_from_slice(&string_table_len.to_le_bytes());
    hdr[28..36].copy_from_slice(&data_blob_off.to_le_bytes());
    hdr[36..44].copy_from_slice(&checksum.finish().to_le_bytes());
    hdr[44..52].copy_from_slice(&meta_off.to_le_bytes());
    hdr[52..60].copy_from_slice(&meta_len.to_le_bytes());
    hdr[60..64].copy_from_slice(&0u32.to_le_bytes());
    f.seek(SeekFrom::Start(0))?;
    f.write_all(&hdr)?;
    f.flush()?;
    Ok(())
}

fn entries_capacity_bytes(n: usize) -> usize {
    n * ENTRY_SIZE
}

#[cfg(unix)]
fn file_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o7777)
        .unwrap_or(0o644)
}

#[cfg(not(unix))]
fn file_mode(_path: &Path) -> u32 {
    0o644
}

/// Validate that an archive path cannot escape `dest_dir`.
pub fn safe_join(dest_dir: &Path, rel: &str) -> io::Result<PathBuf> {
    if rel.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "empty path in archive"));
    }
    let mut out = dest_dir.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(part) => out.push(part),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsafe path in .skdp archive: {rel}"),
                ))
            }
        }
    }
    Ok(out)
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("skdp-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn pack_unpack_roundtrip() {
        let d = tmpdir("rt");
        let src = d.join("src");
        fs::create_dir_all(src.join("bin")).unwrap();
        fs::create_dir_all(src.join("share/data")).unwrap();
        fs::write(src.join("pkg.toml"), "[package]\nname=\"x\"\nversion=\"1.0.0\"\n").unwrap();
        fs::write(src.join("bin/tool"), "#!/bin/sh\necho skid\n").unwrap();
        let big = "compressible content ".repeat(5000);
        fs::write(src.join("share/data/blob.txt"), &big).unwrap();
        // genuinely incompressible: fixed-seed xorshift stream
        let mut noise = Vec::with_capacity(10_000);
        let mut st: u32 = 0x9e37_79b9;
        for _ in 0..10_000u32 {
            st ^= st << 13;
            st ^= st >> 17;
            st ^= st << 5;
            noise.push((st & 0xff) as u8);
        }
        fs::write(src.join("share/data/raw.bin"), &noise).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(src.join("bin/tool"), fs::Permissions::from_mode(0o755)).unwrap();
        }

        let archive = d.join("out.skdp");
        pack_skdp(&src, &archive).unwrap();

        let a = Skdp::open(&archive).unwrap();
        assert_eq!(a.entries.len(), 4);
        assert!(a.verify_checksum().unwrap(), "checksum must verify");

        // embedded manifest readable without extraction
        let meta = a.read_manifest().unwrap().expect("embedded pkg.toml");
        assert!(String::from_utf8(meta).unwrap().contains("name=\"x\""));

        // deterministic: packing twice yields identical bytes
        let archive2 = d.join("out2.skdp");
        pack_skdp(&src, &archive2).unwrap();
        assert_eq!(fs::read(&archive).unwrap(), fs::read(&archive2).unwrap());

        // compression kicked in for the repetitive file
        let blob = a.entries.iter().find(|e| a.entry_path(e).unwrap().ends_with("blob.txt")).unwrap();
        assert!(blob.flags & ENTRY_COMPRESSED != 0, "repetitive file should compress");
        let raw = a.entries.iter().find(|e| a.entry_path(e).unwrap().ends_with("raw.bin")).unwrap();
        assert!(raw.flags & ENTRY_COMPRESSED == 0, "incompressible file stays stored");
        assert_eq!(raw.stored_size, raw.unpacked_size);

        // extract and compare
        let dest = d.join("dest");
        a.extract_all(&dest).unwrap();
        assert_eq!(
            fs::read_to_string(dest.join("share/data/blob.txt")).unwrap(),
            big
        );
        assert_eq!(
            fs::read(dest.join("share/data/raw.bin")).unwrap(),
            noise
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dest.join("bin/tool")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "executable bit preserved");
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn rejects_path_traversal() {
        assert!(safe_join(Path::new("/tmp/x"), "../etc/passwd").is_err());
        assert!(safe_join(Path::new("/tmp/x"), "/etc/passwd").is_err());
        assert!(safe_join(Path::new("/tmp/x"), "a/../../b").is_err());
        assert!(safe_join(Path::new("/tmp/x"), "a/b/c.txt").is_ok());
    }

    #[test]
    fn rejects_non_skdp_files() {
        let d = tmpdir("bad");
        let p = d.join("junk.skdp");
        fs::write(&p, b"this is not an archive at all, really not").unwrap();
        assert!(Skdp::open(&p).is_err());
        let p2 = d.join("short.skdp");
        fs::write(&p2, b"SK").unwrap();
        assert!(Skdp::open(&p2).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn listing_matches_entries() {
        let d = tmpdir("list");
        let src = d.join("s");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), "aaa").unwrap();
        fs::write(src.join("b.txt"), "bbb").unwrap();
        let arc = d.join("a.skdp");
        pack_skdp(&src, &arc).unwrap();
        let a = Skdp::open(&arc).unwrap();
        let list = a.listing().unwrap();
        // just a.txt + b.txt (no pkg.toml in this fixture)
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].0, "a.txt");
        assert_eq!(list[1].0, "b.txt");
        assert_eq!(list[0].1 & 0o111, 0, "regular file has no exec bits");
        assert!(list[0].1 & 0o400 != 0, "owner read bit present");
        let _ = fs::remove_dir_all(&d);
    }
}
