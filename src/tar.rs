//! ustar / GNU / pax tar reader and writer — zero external dependencies.
//!
//! Release tarballs in the manifests index are ordinary `.tar`, `.tar.gz` and
//! `.tar.bz2` files, so skid has to read them itself. Only what an unpacker
//! needs is implemented: regular files, directories, symlinks, GNU long names
//! and pax `path` overrides. Device nodes and FIFOs are skipped.

use std::io::{self, Write};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    /// Target of a symbolic link, as stored (may be relative or absolute).
    Symlink(String),
    /// Hard link to another member of the same archive.
    Hardlink(String),
}

#[derive(Debug, Clone)]
pub struct Entry {
    /// Path inside the archive, without a leading `./`.
    pub path: String,
    pub mode: u32,
    pub size: u64,
    /// Byte offset of the payload in the *uncompressed* stream.
    pub offset: usize,
    pub kind: Kind,
}

impl Entry {
    pub fn is_file(&self) -> bool {
        matches!(self.kind, Kind::File)
    }
}

/// An uncompressed tar stream with its member table.
pub struct Tar {
    data: Vec<u8>,
    pub entries: Vec<Entry>,
}

/// Cheap sniff used by the archive dispatcher.
pub fn is_tar(data: &[u8]) -> bool {
    data.len() >= 512 && &data[257..262] == b"ustar"
}

impl Tar {
    pub fn parse(data: Vec<u8>) -> io::Result<Tar> {
        let mut entries = Vec::new();
        let mut pos = 0usize;
        // GNU long-name / long-link payloads and pax overrides apply to the
        // *next* real member only.
        let mut long_name: Option<String> = None;
        let mut long_link: Option<String> = None;
        let mut pax_path: Option<String> = None;
        let mut pax_link: Option<String> = None;
        let mut pax_size: Option<u64> = None;

        while pos + 512 <= data.len() {
            let hdr = &data[pos..pos + 512];
            if hdr.iter().all(|&b| b == 0) {
                break; // end-of-archive marker
            }
            verify_checksum(hdr, pos)?;
            let raw_size = parse_size(&hdr[124..136])?;
            let typeflag = hdr[156];
            let payload = pos + 512;
            let padded = (raw_size as usize).div_ceil(512) * 512;
            if payload + padded > data.len() {
                return Err(truncated(pos));
            }
            let slice = &data[payload..payload + raw_size as usize];

            match typeflag {
                b'L' => long_name = Some(c_string(slice)),
                b'K' => long_link = Some(c_string(slice)),
                b'x' | b'X' | b'g' => parse_pax(slice, &mut pax_path, &mut pax_link, &mut pax_size),
                b'0' | b'\0' | b'7' => {
                    let path = pax_path
                        .take()
                        .or_else(|| long_name.take())
                        .unwrap_or_else(|| header_path(hdr));
                    let size = pax_size.take().unwrap_or(raw_size);
                    entries.push(Entry {
                        path: clean(&path),
                        mode: parse_octal(&hdr[100..108]).unwrap_or(0o644) as u32,
                        size,
                        offset: payload,
                        kind: Kind::File,
                    });
                }
                b'5' => {
                    let path = pax_path.take().or_else(|| long_name.take()).unwrap_or_else(|| header_path(hdr));
                    entries.push(Entry {
                        path: clean(&path),
                        mode: parse_octal(&hdr[100..108]).unwrap_or(0o755) as u32,
                        size: 0,
                        offset: payload,
                        kind: Kind::Dir,
                    });
                }
                b'1' | b'2' => {
                    let path = pax_path.take().or_else(|| long_name.take()).unwrap_or_else(|| header_path(hdr));
                    let link = pax_link
                        .take()
                        .or_else(|| long_link.take())
                        .unwrap_or_else(|| c_string(&hdr[157..257]));
                    let kind = if typeflag == b'1' { Kind::Hardlink(link) } else { Kind::Symlink(link) };
                    entries.push(Entry {
                        path: clean(&path),
                        mode: parse_octal(&hdr[100..108]).unwrap_or(0o777) as u32,
                        size: 0,
                        offset: payload,
                        kind,
                    });
                }
                // pax extended headers for the next member are handled above;
                // anything else (devices, FIFOs) is not installable.
                _ => {}
            }
            pos = payload + padded;
        }

        if entries.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "not a tar archive (no members)"));
        }
        Ok(Tar { data, entries })
    }

    /// Payload bytes of a member.
    pub fn read(&self, e: &Entry) -> io::Result<&[u8]> {
        let end = e
            .offset
            .checked_add(e.size as usize)
            .filter(|&n| n <= self.data.len())
            .ok_or_else(|| truncated(e.offset))?;
        Ok(&self.data[e.offset..end])
    }

    /// Owned copy of a member's payload.
    pub fn read_to_vec(&self, e: &Entry) -> io::Result<Vec<u8>> {
        Ok(self.read(e)?.to_vec())
    }
}

fn truncated(at: usize) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("tar archive truncated at byte {at}"))
}

// ---------------------------------------------------------------------------
// Header decoding
// ---------------------------------------------------------------------------

fn header_path(hdr: &[u8]) -> String {
    let name = c_string(&hdr[0..100]);
    let prefix = c_string(&hdr[345..500]);
    if prefix.is_empty() || name.starts_with('/') {
        name
    } else {
        format!("{prefix}/{name}")
    }
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_octal(bytes: &[u8]) -> Option<u64> {
    let mut v: u64 = 0;
    let mut seen = false;
    for &b in bytes {
        match b {
            b'0'..=b'7' => {
                v = v.checked_mul(8)? + (b - b'0') as u64;
                seen = true;
            }
            b' ' | b'\0' => {
                if seen {
                    break;
                }
            }
            _ => return None,
        }
    }
    Some(v)
}

/// GNU base-256 encoding (high bit set) for sizes beyond 8 GiB.
fn parse_size(bytes: &[u8]) -> io::Result<u64> {
    if bytes[0] & 0x80 != 0 {
        let mut v = (bytes[0] & 0x7f) as u64;
        for &b in &bytes[1..] {
            v = (v << 8) | b as u64;
        }
        return Ok(v);
    }
    parse_octal(bytes).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad tar size field"))
}

fn verify_checksum(hdr: &[u8], at: usize) -> io::Result<()> {
    let stored = parse_octal(&hdr[148..156]).unwrap_or(u64::MAX);
    let mut unsigned = 0u64;
    let mut signed = 0i64;
    for (i, &b) in hdr.iter().enumerate() {
        let b = if (148..156).contains(&i) { b' ' } else { b };
        unsigned += b as u64;
        signed += b as i8 as i64;
    }
    if stored == unsigned || stored as i64 == signed {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("tar header checksum mismatch at byte {at}"),
    ))
}

fn parse_pax(slice: &[u8], path: &mut Option<String>, link: &mut Option<String>, size: &mut Option<u64>) {
    let text = String::from_utf8_lossy(slice);
    let mut rest = text.as_ref();
    while let Some(sp) = rest.find(' ') {
        let len: usize = rest[..sp].parse().unwrap_or(0);
        if len <= sp + 1 || len > rest.len() {
            break;
        }
        let record = &rest[sp + 1..len.min(rest.len())];
        let record = record.strip_suffix('\n').unwrap_or(record);
        if let Some(v) = record.strip_prefix("path=") {
            *path = Some(v.to_string());
        } else if let Some(v) = record.strip_prefix("linkpath=") {
            *link = Some(v.to_string());
        } else if let Some(v) = record.strip_prefix("size=") {
            *size = v.parse().ok();
        }
        rest = &rest[len.min(rest.len())..];
    }
}

/// Strip a leading `./` and any trailing slash from a member path.
fn clean(path: &str) -> String {
    let p = path.trim_start_matches("./");
    let p = if p.len() > 1 { p.trim_end_matches('/') } else { p };
    p.to_string()
}

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

/// Pack `src_dir` into `out_file`. The format follows the extension:
/// `.tar`, `.tar.gz`/`.tgz`, otherwise plain ustar.
pub fn pack_tar(src_dir: &Path, out_file: &Path) -> io::Result<()> {
    let mut files = Vec::new();
    collect(src_dir, "", &mut files)?;
    files.sort_by(|a, b| a.rel.cmp(&b.rel));

    let mut buf: Vec<u8> = Vec::new();
    for src in &files {
        let rel = &src.rel;
        if let Some(target) = &src.link {
            let hdr = make_header(rel, 0o777, 0, mtime_of(&src.meta), b'2', target)?;
            buf.extend_from_slice(&hdr);
            continue;
        }
        let meta = &src.meta;
        let is_dir = meta.is_dir();
        let name = if is_dir && !rel.ends_with('/') {
            format!("{rel}/")
        } else {
            rel.clone()
        };
        let hdr = make_header(
            &name,
            mode_of(meta),
            if is_dir { 0 } else { meta.len() },
            mtime_of(meta),
            if is_dir { b'5' } else { b'0' },
            "",
        )?;
        buf.extend_from_slice(&hdr);
        if !is_dir {
            let bytes = std::fs::read(src_dir.join(rel))?;
            buf.extend_from_slice(&bytes);
            buf.resize(buf.len().div_ceil(512) * 512, 0);
        }
    }
    buf.resize(buf.len() + 1024, 0); // two empty blocks terminate the archive

    let ext = out_file
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let payload = if ext == "gz" || ext == "tgz" {
        crate::codec::gzip_compress(&buf)
    } else {
        buf
    };

    let mut f = std::fs::File::create(out_file)?;
    f.write_all(&payload)?;
    f.flush()
}

/// One thing to pack: a directory, a regular file, or a symbolic link.
struct Source {
    rel: String,
    meta: std::fs::Metadata,
    /// Target of a symbolic link (None for everything else).
    link: Option<String>,
}

fn collect(dir: &Path, prefix: &str, out: &mut Vec<Source>) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let rel = if prefix.is_empty() { name.to_string() } else { format!("{prefix}/{name}") };
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            let target = std::fs::read_link(&entry.path())?;
            out.push(Source {
                rel,
                meta: entry.metadata()?,
                link: Some(target.to_string_lossy().into_owned()),
            });
        } else if ft.is_dir() {
            let meta = entry.metadata()?;
            out.push(Source { rel: rel.clone(), meta, link: None });
            collect(&entry.path(), &rel, out)?;
        } else if ft.is_file() {
            out.push(Source { rel, meta: entry.metadata()?, link: None });
        }
        // device nodes, sockets and FIFOs are not package content
    }
    Ok(())
}

#[cfg(unix)]
fn mtime_of(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.mtime().max(0) as u64
}

#[cfg(not(unix))]
fn mtime_of(_: &std::fs::Metadata) -> u64 {
    0
}

#[cfg(unix)]
fn mode_of(meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn mode_of(_: &std::fs::Metadata) -> u32 {
    0o644
}

fn make_header(
    name: &str,
    mode: u32,
    size: u64,
    mtime: u64,
    typeflag: u8,
    linkname: &str,
) -> io::Result<[u8; 512]> {
    let mut hdr = [0u8; 512];

    // Split `prefix/name` when the plain name does not fit in 100 bytes.
    let (prefix, short) = if name.len() <= 100 {
        ("", name)
    } else {
        let split = name
            .rfind('/')
            .filter(|&i| i <= 155 && name.len() - i - 1 <= 100)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, format!("path too long for ustar: {name}"))
            })?;
        (&name[..split], &name[split + 1..])
    };

    hdr[0..short.len()].copy_from_slice(short.as_bytes());
    write_octal(&mut hdr[100..108], mode as u64, 7)?;
    write_octal(&mut hdr[108..116], 0, 7)?; // uid
    write_octal(&mut hdr[116..124], 0, 7)?; // gid
    write_octal(&mut hdr[124..136], size, 11)?;
    write_octal(&mut hdr[136..148], mtime, 11)?;
    hdr[148..156].fill(b' '); // checksum is computed over spaces
    hdr[156] = typeflag;
    let link = linkname.as_bytes();
    let n = link.len().min(100);
    hdr[157..157 + n].copy_from_slice(&link[..n]);
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    if !prefix.is_empty() {
        hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }

    let mut sum: u64 = 0;
    for &b in hdr.iter() {
        sum += b as u64;
    }
    write_octal(&mut hdr[148..156], sum, 6)?;
    hdr[154] = b'\0';
    hdr[155] = b' ';
    Ok(hdr)
}

/// Octal with leading zeros, NUL (or space) terminated, `width` digits + NUL.
fn write_octal(dst: &mut [u8], value: u64, width: usize) -> io::Result<()> {
    let text = format!("{value:0width$o}");
    if text.len() > width {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "tar field overflow"));
    }
    dst[..width].copy_from_slice(text.as_bytes());
    dst[width] = 0;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("skid-tar-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn roundtrip_files_dirs_and_modes() {
        let root = tmpdir("roundtrip");
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::write(root.join("bin/tool"), b"#!/bin/sh\necho hi\n").unwrap();
        fs::write(root.join("README"), b"hello tar\n").unwrap();
        let mut perm = fs::metadata(root.join("bin/tool")).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        perm.set_mode(0o755);
        fs::set_permissions(root.join("bin/tool"), perm).unwrap();

        let out = root.join("out.tar");
        pack_tar(&root, &out).unwrap();
        let tar = Tar::parse(fs::read(&out).unwrap()).unwrap();

        let paths: Vec<&str> = tar.entries.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains(&"bin"));
        assert!(paths.contains(&"bin/tool"));
        assert!(paths.contains(&"README"));

        let tool = tar.entries.iter().find(|e| e.path == "bin/tool").unwrap();
        assert_eq!(tool.mode & 0o777, 0o755);
        assert_eq!(tar.read(tool).unwrap(), b"#!/bin/sh\necho hi\n");

        let readme = tar.entries.iter().find(|e| e.path == "README").unwrap();
        assert_eq!(tar.read(readme).unwrap(), b"hello tar\n");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn gzip_roundtrip() {
        let root = tmpdir("gz");
        fs::write(root.join("data.bin"), vec![7u8; 5000]).unwrap();
        let out = root.join("out.tar.gz");
        pack_tar(&root, &out).unwrap();
        let bytes = fs::read(&out).unwrap();
        assert_eq!(&bytes[..2], &[0x1f, 0x8b]);
        let plain = crate::codec::gzip_decompress(&bytes).unwrap();
        let tar = Tar::parse(plain).unwrap();
        let e = tar.entries.iter().find(|e| e.path == "data.bin").unwrap();
        assert_eq!(tar.read(e).unwrap().len(), 5000);
        let _ = fs::remove_dir_all(&root);
    }

    /// Hand-built header, so the GNU long-name and symlink paths are covered
    /// without shelling out to the system `tar`.
    fn raw_header(name: &str, size: u64, typeflag: u8, link: &str) -> Vec<u8> {
        let mut hdr = vec![0u8; 512];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        write_octal(&mut hdr[100..108], 0o644, 7).unwrap();
        write_octal(&mut hdr[124..136], size, 11).unwrap();
        write_octal(&mut hdr[136..148], 0, 11).unwrap();
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        hdr[157..157 + link.len()].copy_from_slice(link.as_bytes());
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u64 = hdr.iter().map(|&b| b as u64).sum();
        write_octal(&mut hdr[148..156], sum, 6).unwrap();
        hdr[154] = 0;
        hdr[155] = b' ';
        hdr
    }

    fn pad(mut buf: Vec<u8>, payload: &[u8]) -> Vec<u8> {
        buf.extend_from_slice(payload);
        buf.resize(buf.len().div_ceil(512) * 512, 0);
        buf
    }

    #[test]
    fn reads_gnu_long_names_and_symlinks() {
        let long = format!("{}/{}", "deep".repeat(20), "executable-with-a-very-long-name");
        let mut buf = Vec::new();
        // GNU long-name record for the member that follows
        buf = pad(buf, &raw_header("././@LongLink", long.len() as u64, b'L', ""));
        buf = pad(buf, long.as_bytes());
        buf = pad(buf, &raw_header("unused", 4, b'0', ""));
        buf = pad(buf, b"data");
        buf = pad(buf, &raw_header("lib/libx.so", 0, b'2', "libx.so.1"));
        buf.resize(buf.len() + 1024, 0);

        let tar = Tar::parse(buf).unwrap();
        assert_eq!(tar.entries.len(), 2);
        assert_eq!(tar.entries[0].path, long);
        assert_eq!(tar.entries[0].size, 4);
        assert_eq!(tar.read(&tar.entries[0]).unwrap(), b"data");
        assert_eq!(tar.entries[1].kind, Kind::Symlink("libx.so.1".into()));
    }

    #[test]
    fn rejects_garbage() {
        assert!(!is_tar(b"SKDP\x01\0"));
        let err = match Tar::parse(vec![0u8; 512]) {
            Err(e) => e,
            Ok(_) => panic!("all-zero block is not a tar archive"),
        };
        assert!(err.to_string().contains("no members"));
        let mut bad = raw_header("x", 0, b'0', "");
        bad[0] = b'Q'; // corrupt the name without fixing the checksum
        let mut buf = pad(Vec::new(), &bad);
        buf.resize(buf.len() + 1024, 0);
        assert!(Tar::parse(buf).is_err());
    }
}
