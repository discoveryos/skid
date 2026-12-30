//! Archive dispatch: `.skdp`, `.tar`, `.tar.gz`, `.tar.bz2` and `.tar.xz`.
//!
//! Manifest releases point at upstream tarballs, so the linker must not care
//! which container a package arrives in. The format is sniffed from the
//! bytes (magic first, never the file name), decompressed in memory and then
//! handed over as a uniform member list.

use std::io;
use std::path::Path;

use crate::skdp::Skdp;
use crate::tar::{Kind, Tar};

/// One member of an archive, in the shape the linker needs.
#[derive(Debug, Clone)]
pub struct Item {
    /// Position inside the archive; opaque to callers.
    pub idx: usize,
    /// Path inside the archive, without a leading `./`.
    pub path: String,
    /// Permission bits.
    pub mode: u32,
    /// Unpacked size in bytes.
    pub size: u64,
    /// Target when the member is a symbolic or hard link.
    pub link: Option<String>,
}

pub enum Archive {
    Skdp(Skdp),
    Tar(Tar),
}

impl Archive {
    /// Open any container skid understands, sniffing the real format.
    pub fn open(path: &Path) -> io::Result<Archive> {
        let raw = std::fs::read(path)?;
        if raw.starts_with(b"SKDP") {
            return Ok(Archive::Skdp(Skdp::open(path)?));
        }
        let plain: Vec<u8> = if raw.starts_with(&[0x1f, 0x8b]) {
            crate::codec::gzip_decompress(&raw)?
        } else if crate::bzip2::is_bzip2(&raw) {
            crate::bzip2::decompress(&raw)?
        } else if crate::xz::is_xz(&raw) {
            crate::xz::decompress(&raw)?
        } else {
            raw
        };
        if !crate::tar::is_tar(&plain) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{}: unsupported archive format (expected .skdp, .tar, .tar.gz, .tar.bz2 or .tar.xz)",
                    path.display()
                ),
            ));
        }
        Ok(Archive::Tar(Tar::parse(plain)?))
    }

    /// Members of the archive. Directories and unrepresentable special files
    /// are already filtered out.
    pub fn items(&self) -> io::Result<Vec<Item>> {
        match self {
            Archive::Skdp(s) => {
                let mut out = Vec::with_capacity(s.entries.len());
                for (idx, e) in s.entries.iter().enumerate() {
                    out.push(Item {
                        idx,
                        path: s.entry_path(e)?.to_string(),
                        mode: e.mode,
                        size: e.unpacked_size,
                        link: None,
                    });
                }
                Ok(out)
            }
            Archive::Tar(t) => Ok(t
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| !matches!(e.kind, Kind::Dir))
                .map(|(idx, e)| Item {
                    idx,
                    path: e.path.clone(),
                    mode: e.mode,
                    size: e.size,
                    link: match &e.kind {
                        Kind::Symlink(target) | Kind::Hardlink(target) => Some(target.clone()),
                        _ => None,
                    },
                })
                .collect()),
        }
    }

    /// Payload bytes of a member produced by [`Archive::items`].
    pub fn read(&self, item: &Item) -> io::Result<Vec<u8>> {
        match self {
            Archive::Skdp(s) => s.read_entry(&s.entries[item.idx]),
            Archive::Tar(t) => t.read_to_vec(&t.entries[item.idx]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("skid-arch-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn opens_tar_gz_and_plain_tar() {
        let root = tmpdir("sniff");
        fs::write(root.join("f.txt"), b"payload").unwrap();
        let tar = root.join("a.tar");
        let targz = root.join("a.tar.gz");
        crate::tar::pack_tar(&root, &tar).unwrap();
        crate::tar::pack_tar(&root, &targz).unwrap();

        for path in [tar, targz] {
            let arch = Archive::open(&path).unwrap();
            let items = arch.items().unwrap();
            let f = items.iter().find(|i| i.path == "f.txt").expect("member");
            assert_eq!(arch.read(f).unwrap(), b"payload");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn opens_skdp() {
        let root = tmpdir("sniff-skdp");
        fs::write(root.join("g.txt"), b"skdp payload").unwrap();
        let out = root.join("a.skdp");
        crate::skdp::pack_skdp(&root, &out).unwrap();
        let arch = Archive::open(&out).unwrap();
        let items = arch.items().unwrap();
        let g = items.iter().find(|i| i.path == "g.txt").expect("member");
        assert_eq!(arch.read(g).unwrap(), b"skdp payload");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unknown_format_is_reported() {
        let root = tmpdir("sniff-bad");
        let p = root.join("junk.bin");
        fs::write(&p, b"this is definitely not an archive at all").unwrap();
        let err = match Archive::open(&p) {
            Err(e) => e,
            Ok(_) => panic!("junk must not open"),
        };
        assert!(err.to_string().contains("unsupported archive format"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sniffs_by_magic_not_extension() {
        let root = tmpdir("sniff-magic");
        fs::write(root.join("f.txt"), b"magic").unwrap();
        // gzipped bytes behind a .tar name
        let plain = root.join("real.tar");
        crate::tar::pack_tar(&root, &plain).unwrap();
        let tar_bytes = fs::read(&plain).unwrap();
        let misnamed = root.join("lies.tar");
        fs::write(&misnamed, crate::codec::gzip_compress(&tar_bytes)).unwrap();
        let arch = Archive::open(&misnamed).unwrap();
        let items = arch.items().unwrap();
        assert!(items.iter().any(|i| i.path == "f.txt"));
        let _ = fs::remove_dir_all(&root);
    }
}
