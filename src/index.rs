//! index.rs — the binary registry index (`pkg-index`).
//!
//! Two halves:
//!
//! * [`IndexBuilder`] — compiles thousands of JSON metadata files (parsed
//!   once, by `skid index build`) into one deterministic, flat binary blob:
//!   `header | PkgRec[] | CandRec[] | DepRec[] | string pool`.
//! * [`IndexView`] — a zero-copy reader over that blob. It mmaps the file
//!   and hands out `&[PkgRec]` / `&[CandRec]` / `&[DepRec]` slices *directly*
//!   into the OS page cache: no deserialization, no heap allocation, lookups
//!   by binary search over interned names.
//!
//! All offsets are relative `u32`s — never raw pointers — so the file is
//! relocatable across processes, machines and ASLR runs.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use crate::manifest::{DepKind, Manifest};
use crate::semver::Version;
use crate::sys::Mmap;

// ===========================================================================
// On-disk format
// ===========================================================================

pub const MAGIC: [u8; 8] = *b"SKIDIDX1";
pub const FORMAT_VERSION: u32 = 2;
pub const HEADER_SIZE: usize = 56;
pub const PKG_SIZE: usize = 16;
pub const CAND_SIZE: usize = 64;
pub const DEP_SIZE: usize = 32;

/// Sentinel for "this dependency's package id could not be resolved".
pub const NO_PKG: u32 = u32::MAX;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct IndexHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub pkg_count: u32,
    pub cand_count: u32,
    pub dep_count: u32,
    pub string_pool_off: u32,
    pub string_pool_len: u32,
    pub pkgs_off: u32,
    pub cands_off: u32,
    pub deps_off: u32,
    pub total_len: u32,
    pub checksum: u64, // FNV-1a64 over every byte after the header
}

/// One package (name) with a contiguous candidate (version) range.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PkgRec {
    pub name_off: u32,
    pub name_len: u32,
    pub cand_off: u32,
    pub cand_count: u32,
}

/// Candidate flags.
pub const CAND_YANKED: u32 = 1 << 0;
pub const CAND_PRERELEASE: u32 = 1 << 1;

/// One concrete version of a package.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CandRec {
    pub pkg: u32,
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub flags: u32,
    pub dep_off: u32,
    pub dep_count: u32,
    pub url_off: u32,
    pub url_len: u32,
    pub cksum_off: u32, // 64 hex chars in the string pool
    pub pre_off: u32,
    pub pre_len: u32,
    pub feat_off: u32,
    pub feat_len: u32,
    /// Version components past the third, as a dotted string in the pool:
    /// alsa-lib is `1.2.16.1`, and that extra `.1` has to survive the trip
    /// through the index or the package installs under the wrong version.
    pub extra_off: u32,
    pub extra_len: u32,
}

/// Dependency flags.
pub const DEP_OPTIONAL: u32 = 1 << 0;
pub const DEP_DEV: u32 = 1 << 1;
pub const DEP_BUILD: u32 = 1 << 2;
pub const DEP_NO_DEFAULT_FEATURES: u32 = 1 << 3;

/// One edge: "candidate X requires package Y at requirement R under marker M".
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DepRec {
    pub pkg: u32,
    pub req_off: u32,
    pub req_len: u32,
    pub flags: u32,
    pub marker_off: u32,
    pub marker_len: u32,
    pub feat_off: u32,
    pub feat_len: u32,
}

// ===========================================================================
// Builder
// ===========================================================================

/// A dependency edge as supplied by registry metadata / a manifest.
#[derive(Debug, Clone)]
pub struct DepInput {
    pub name: String,
    pub req: String,
    pub optional: bool,
    pub kind: DepKind,
    pub marker: String,
    pub features: String,
    pub default_features: bool,
}

/// One version of a package, as supplied by registry metadata.
#[derive(Debug, Clone)]
pub struct CandInput {
    pub version: String,
    pub deps: Vec<DepInput>,
    pub url: String,
    pub cksum: String,
    pub yanked: bool,
    /// feature name -> members
    pub features: Vec<(String, Vec<String>)>,
}

/// Deterministic builder: identical inputs always produce byte-identical
/// index files (sorted package names, sorted versions, interned strings).
#[derive(Default)]
pub struct IndexBuilder {
    pkgs: BTreeMap<String, Vec<CandInput>>,
}

impl IndexBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_package(&mut self, name: &str, cand: CandInput) {
        self.pkgs.entry(name.to_string()).or_default().push(cand);
    }

    /// Register a package that exists only as a dependency target (so the
    /// solver can report "no versions available" instead of "unknown").
    pub fn ensure_package(&mut self, name: &str) {
        self.pkgs.entry(name.to_string()).or_default();
    }

    /// Convenience for tests / local packages: lift a parsed manifest into a
    /// single candidate.
    pub fn add_manifest(&mut self, m: &Manifest, url: &str, cksum: &str) {
        let deps = m
            .deps
            .iter()
            .map(|d| DepInput {
                name: d.name.clone(),
                req: d.req.clone(),
                optional: d.optional,
                kind: d.kind,
                marker: crate::semver::marker_debug_string(&d.marker),
                features: d.features.join(","),
                default_features: d.default_features,
            })
            .collect();
        self.add_package(
            &m.name,
            CandInput {
                version: m.version.clone(),
                deps,
                url: url.to_string(),
                cksum: cksum.to_string(),
                yanked: false,
                features: m.features.clone(),
            },
        );
    }

    /// Compile into the final binary blob.
    pub fn build(&mut self) -> Result<Vec<u8>, String> {
        // 1. Make sure every dependency *target* has a package record.
        let dep_targets: Vec<String> = self
            .pkgs
            .values()
            .flatten()
            .flat_map(|c| c.deps.iter().map(|d| d.name.clone()))
            .collect();
        for t in dep_targets {
            self.pkgs.entry(t).or_default();
        }

        // 2. Sort package names (binary-searchable) and assign ids.
        let names: Vec<String> = self.pkgs.keys().cloned().collect();
        let pkg_id: HashMap<&str, u32> = names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.as_str(), i as u32))
            .collect();

        // 3. Intern strings.
        let mut pool = String::new();
        let mut interned: HashMap<String, (u32, u32)> = HashMap::new();
        let intern = |s: &str, pool: &mut String, map: &mut HashMap<String, (u32, u32)>| -> (u32, u32) {
            if let Some(&pos) = map.get(s) {
                return pos;
            }
            let off = pool.len() as u32;
            pool.push_str(s);
            let len = s.len() as u32;
            map.insert(s.to_string(), (off, len));
            (off, len)
        };

        // 4. Lay out packages + candidates.
        let mut pkg_recs: Vec<PkgRec> = Vec::with_capacity(names.len());
        let mut cand_recs: Vec<CandRec> = Vec::new();
        let mut dep_recs: Vec<DepRec> = Vec::new();

        for name in &names {
            let cands = &self.pkgs[name];
            let first = cand_recs.len() as u32;

            // Sort versions ascending (solver scans in reverse for newest).
            let mut ordered: Vec<&CandInput> = cands.iter().collect();
            ordered.sort_by(|a, b| {
                let va = Version::parse(&a.version).unwrap_or_else(|_| Version::new(0, 0, 0));
                let vb = Version::parse(&b.version).unwrap_or_else(|_| Version::new(0, 0, 0));
                va.cmp(&vb).then_with(|| a.version.cmp(&b.version))
            });

            for c in ordered {
                let v = Version::parse(&c.version)
                    .map_err(|e| format!("{name}: bad version '{}': {e}", c.version))?;
                let (url_off, url_len) = intern(&c.url, &mut pool, &mut interned);
                let (ck_off, _) = intern(&c.cksum, &mut pool, &mut interned);
                let (pre_off, pre_len) = intern(&v.pre, &mut pool, &mut interned);
                let extra_str = v
                    .extra
                    .iter()
                    .map(|n| n.to_string())
                    .collect::<Vec<_>>()
                    .join(".");
                let (extra_off, extra_len) = intern(&extra_str, &mut pool, &mut interned);

                let feat_blob = encode_features(&c.features);
                let (feat_off, feat_len) = intern(&feat_blob, &mut pool, &mut interned);

                let dep_first = dep_recs.len() as u32;
                // Deterministic edge order: sorted by (name, req, marker).
                let mut deps: Vec<&DepInput> = c.deps.iter().collect();
                deps.sort_by(|a, b| {
                    (&a.name, &a.req, &a.marker).cmp(&(&b.name, &b.req, &b.marker))
                });
                for d in deps {
                    let target = *pkg_id
                        .get(d.name.as_str())
                        .ok_or_else(|| format!("{name}: unresolved dep {}", d.name))?;
                    let (req_off, req_len) = intern(&d.req, &mut pool, &mut interned);
                    let (mark_off, mark_len) = intern(&d.marker, &mut pool, &mut interned);
                    let (feat_off, feat_len) = intern(&d.features, &mut pool, &mut interned);
                    let mut flags = 0u32;
                    if d.optional {
                        flags |= DEP_OPTIONAL;
                    }
                    match d.kind {
                        DepKind::Normal => {}
                        DepKind::Dev => flags |= DEP_DEV,
                        DepKind::Build => flags |= DEP_BUILD,
                    }
                    if !d.default_features {
                        flags |= DEP_NO_DEFAULT_FEATURES;
                    }
                    dep_recs.push(DepRec {
                        pkg: target,
                        req_off,
                        req_len,
                        flags,
                        marker_off: mark_off,
                        marker_len: mark_len,
                        feat_off,
                        feat_len,
                    });
                }
                let dep_count = dep_recs.len() as u32 - dep_first;

                let mut flags = 0u32;
                if c.yanked {
                    flags |= CAND_YANKED;
                }
                if v.is_prerelease() {
                    flags |= CAND_PRERELEASE;
                }
                cand_recs.push(CandRec {
                    pkg: pkg_id[name.as_str()],
                    major: v.major,
                    minor: v.minor,
                    patch: v.patch,
                    flags,
                    dep_off: dep_first,
                    dep_count,
                    url_off,
                    url_len,
                    cksum_off: ck_off,
                    pre_off,
                    pre_len,
                    feat_off,
                    feat_len,
                    extra_off,
                    extra_len,
                });
            }

            let (name_off, name_len) = intern(name, &mut pool, &mut interned);
            pkg_recs.push(PkgRec {
                name_off,
                name_len,
                cand_off: first,
                cand_count: cand_recs.len() as u32 - first,
            });
        }

        // 5. Serialize with 4-byte-aligned section boundaries.
        let pkgs_off = HEADER_SIZE as u32;
        let cands_off = pkgs_off + (pkg_recs.len() * PKG_SIZE) as u32;
        let deps_off = cands_off + (cand_recs.len() * CAND_SIZE) as u32;
        let str_off = deps_off + (dep_recs.len() * DEP_SIZE) as u32;
        let str_len = pool.len() as u32;
        let total = str_off + str_len;

        let mut out = vec![0u8; total as usize];
        // pkgs
        for (i, r) in pkg_recs.iter().enumerate() {
            let off = pkgs_off as usize + i * PKG_SIZE;
            write_pkg(&mut out[off..off + PKG_SIZE], r);
        }
        for (i, r) in cand_recs.iter().enumerate() {
            let off = cands_off as usize + i * CAND_SIZE;
            write_cand(&mut out[off..off + CAND_SIZE], r);
        }
        for (i, r) in dep_recs.iter().enumerate() {
            let off = deps_off as usize + i * DEP_SIZE;
            write_dep(&mut out[off..off + DEP_SIZE], r);
        }
        out[str_off as usize..].copy_from_slice(pool.as_bytes());

        let checksum = crate::codec::fnv1a64(&out[HEADER_SIZE..]);
        let hdr = IndexHeader {
            magic: MAGIC,
            version: FORMAT_VERSION,
            pkg_count: pkg_recs.len() as u32,
            cand_count: cand_recs.len() as u32,
            dep_count: dep_recs.len() as u32,
            string_pool_off: str_off,
            string_pool_len: str_len,
            pkgs_off,
            cands_off,
            deps_off,
            total_len: total,
            checksum,
        };
        write_header(&mut out, &hdr);
        Ok(out)
    }

    pub fn write_to(&mut self, path: &Path) -> Result<usize, String> {
        let bytes = self.build()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        // Write to a temp sibling and rename: readers never see a torn file.
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, &bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
        Ok(bytes.len())
    }
}

/// `feat|a,b;feat2|c` — deterministic feature blob stored in the pool.
fn encode_features(features: &[(String, Vec<String>)]) -> String {
    let mut sorted: Vec<(&String, &Vec<String>)> = features.iter().map(|(k, v)| (k, v)).collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut out = String::new();
    for (name, members) in sorted {
        if !out.is_empty() {
            out.push(';');
        }
        out.push_str(name);
        out.push('|');
        let mut m: Vec<&String> = members.iter().collect();
        m.sort();
        out.push_str(&m.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(","));
    }
    out
}

fn write_header(out: &mut [u8], h: &IndexHeader) {
    out[0..8].copy_from_slice(&h.magic);
    out[8..12].copy_from_slice(&h.version.to_le_bytes());
    out[12..16].copy_from_slice(&h.pkg_count.to_le_bytes());
    out[16..20].copy_from_slice(&h.cand_count.to_le_bytes());
    out[20..24].copy_from_slice(&h.dep_count.to_le_bytes());
    out[24..28].copy_from_slice(&h.string_pool_off.to_le_bytes());
    out[28..32].copy_from_slice(&h.string_pool_len.to_le_bytes());
    out[32..36].copy_from_slice(&h.pkgs_off.to_le_bytes());
    out[36..40].copy_from_slice(&h.cands_off.to_le_bytes());
    out[40..44].copy_from_slice(&h.deps_off.to_le_bytes());
    out[44..48].copy_from_slice(&h.total_len.to_le_bytes());
    out[48..56].copy_from_slice(&h.checksum.to_le_bytes());
}

fn read_header(out: &[u8]) -> IndexHeader {
    let rd = |a: usize, b: usize| -> u32 { u32::from_le_bytes(out[a..b].try_into().unwrap()) };
    IndexHeader {
        magic: out[0..8].try_into().unwrap(),
        version: rd(8, 12),
        pkg_count: rd(12, 16),
        cand_count: rd(16, 20),
        dep_count: rd(20, 24),
        string_pool_off: rd(24, 28),
        string_pool_len: rd(28, 32),
        pkgs_off: rd(32, 36),
        cands_off: rd(36, 40),
        deps_off: rd(40, 44),
        total_len: rd(44, 48),
        checksum: u64::from_le_bytes(out[48..56].try_into().unwrap()),
    }
}

fn write_pkg(out: &mut [u8], r: &PkgRec) {
    out[0..4].copy_from_slice(&r.name_off.to_le_bytes());
    out[4..8].copy_from_slice(&r.name_len.to_le_bytes());
    out[8..12].copy_from_slice(&r.cand_off.to_le_bytes());
    out[12..16].copy_from_slice(&r.cand_count.to_le_bytes());
}

fn write_cand(out: &mut [u8], r: &CandRec) {
    out[0..4].copy_from_slice(&r.pkg.to_le_bytes());
    out[4..8].copy_from_slice(&r.major.to_le_bytes());
    out[8..12].copy_from_slice(&r.minor.to_le_bytes());
    out[12..16].copy_from_slice(&r.patch.to_le_bytes());
    out[16..20].copy_from_slice(&r.flags.to_le_bytes());
    out[20..24].copy_from_slice(&r.dep_off.to_le_bytes());
    out[24..28].copy_from_slice(&r.dep_count.to_le_bytes());
    out[28..32].copy_from_slice(&r.url_off.to_le_bytes());
    out[32..36].copy_from_slice(&r.url_len.to_le_bytes());
    out[36..40].copy_from_slice(&r.cksum_off.to_le_bytes());
    out[40..44].copy_from_slice(&r.pre_off.to_le_bytes());
    out[44..48].copy_from_slice(&r.pre_len.to_le_bytes());
    out[48..52].copy_from_slice(&r.feat_off.to_le_bytes());
    out[52..56].copy_from_slice(&r.feat_len.to_le_bytes());
    out[56..60].copy_from_slice(&r.extra_off.to_le_bytes());
    out[60..64].copy_from_slice(&r.extra_len.to_le_bytes());
}

fn write_dep(out: &mut [u8], r: &DepRec) {
    out[0..4].copy_from_slice(&r.pkg.to_le_bytes());
    out[4..8].copy_from_slice(&r.req_off.to_le_bytes());
    out[8..12].copy_from_slice(&r.req_len.to_le_bytes());
    out[12..16].copy_from_slice(&r.flags.to_le_bytes());
    out[16..20].copy_from_slice(&r.marker_off.to_le_bytes());
    out[20..24].copy_from_slice(&r.marker_len.to_le_bytes());
    out[24..28].copy_from_slice(&r.feat_off.to_le_bytes());
    out[28..32].copy_from_slice(&r.feat_len.to_le_bytes());
}

// ===========================================================================
// Registry compilation (JSON -> binary index)
// ===========================================================================

/// Walk `root` iteratively (explicit stack, no recursion) collecting every
/// `*.json` file. Lives here so the index builder can use it without a
/// `walkdir` crate.
pub fn walk_files(root: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in rd {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            let path = entry.path();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Compile a directory of per-package JSON metadata files into an index.
///
/// Accepted layout: any nesting (`serde.json`, `se/rd/serde.json`,
/// `se/rd/serde/index.json`, …) — every `*.json` file is parsed.
/// `base_url` is used for versions that don't carry an explicit `url`.
pub fn build_from_registry(reg_dir: &Path, base_url: &str) -> Result<Vec<u8>, String> {
    let files = walk_files(reg_dir).map_err(|e| format!("walk {}: {e}", reg_dir.display()))?;
    // Only `*.json` metadata files participate; archives and other blobs
    // may live in the same tree without breaking the build.
    let files: Vec<PathBuf> = files
        .into_iter()
        .filter(|p| p.extension().map(|e| e == "json").unwrap_or(false))
        .collect();
    if files.is_empty() {
        return Err(format!("no *.json metadata found under {}", reg_dir.display()));
    }
    let mut b = IndexBuilder::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();

    for (fi, f) in files.iter().enumerate() {
        let text = std::fs::read_to_string(f)
            .map_err(|e| format!("read {}: {e}", f.display()))?;
        let doc = crate::json::Json::parse(&text)
            .map_err(|e| format!("{}: {e}", f.display()))?;
        let name = doc
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("{}: missing 'name'", f.display()))?
            .to_string();
        let versions = doc
            .get("versions")
            .and_then(|v| v.as_arr())
            .ok_or_else(|| format!("{}: missing 'versions'", f.display()))?;

        for v in versions {
            let vers = v
                .get("vers")
                .and_then(|x| x.as_str())
                .ok_or_else(|| format!("{}: version without 'vers'", f.display()))?
                .to_string();
            Version::parse(&vers)
                .map_err(|e| format!("{}: bad version '{vers}': {e}", f.display()))?;

            let key = format!("{name}@{vers}");
            if let Some(prev) = seen.get(&key) {
                return Err(format!(
                    "duplicate package {key} in {} and {}",
                    files[*prev].display(),
                    f.display()
                ));
            }
            seen.insert(key, fi);

            let cksum = v
                .get("cksum")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            if !cksum.is_empty() && crate::codec::from_hex(&cksum).map(|b| b.len()) != Some(32) {
                return Err(format!("{name}@{vers}: cksum must be 64 hex chars"));
            }
            let url = match v.get("url").and_then(|x| x.as_str()) {
                Some(u) if !u.is_empty() => u.to_string(),
                _ => {
                    if base_url.is_empty() {
                        String::new()
                    } else {
                        format!(
                            "{}/{}-{}.skdp",
                            base_url.trim_end_matches('/'),
                            name,
                            vers
                        )
                    }
                }
            };

            let mut deps = Vec::new();
            if let Some(arr) = v.get("deps").and_then(|x| x.as_arr()) {
                for d in arr {
                    let dname = d
                        .get("name")
                        .and_then(|x| x.as_str())
                        .ok_or_else(|| format!("{name}@{vers}: dep without name"))?
                        .to_string();
                    let req = d.get("req").and_then(|x| x.as_str()).unwrap_or("*").to_string();
                    let kind = match d.get("kind").and_then(|x| x.as_str()).unwrap_or("normal") {
                        "dev" => DepKind::Dev,
                        "build" => DepKind::Build,
                        _ => DepKind::Normal,
                    };
                    let marker = d
                        .get("target")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let features = match d.get("features").and_then(|x| x.as_arr()) {
                        Some(arr) => arr
                            .iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect::<Vec<_>>()
                            .join(","),
                        None => String::new(),
                    };
                    let default_features = d
                        .get("default_features")
                        .and_then(|x| x.as_bool())
                        .unwrap_or(true);
                    deps.push(DepInput {
                        name: dname,
                        req,
                        optional: d.get("optional").and_then(|x| x.as_bool()).unwrap_or(false),
                        kind,
                        marker,
                        features,
                        default_features,
                    });
                }
            }

            let mut features = Vec::new();
            if let Some(crate::json::Json::Obj(entries)) = v.get("features") {
                for (fname, val) in entries {
                    let members = match val {
                        crate::json::Json::Arr(arr) => arr
                            .iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect(),
                        _ => Vec::new(),
                    };
                    features.push((fname.clone(), members));
                }
            }

            b.add_package(
                &name,
                CandInput {
                    version: vers,
                    deps,
                    url,
                    cksum,
                    yanked: v.get("yanked").and_then(|x| x.as_bool()).unwrap_or(false),
                    features,
                },
            );
        }
    }

    b.build()
}

// ===========================================================================
// Zero-copy reader
// ===========================================================================

pub struct IndexView {
    _mmap: Option<Mmap>,
    /// Backing store for in-memory indexes (kept 8-byte aligned).
    _owned: Option<Vec<u64>>,
    base: *const u8,
    hdr: IndexHeader,
}

unsafe impl Send for IndexView {}
unsafe impl Sync for IndexView {}

impl IndexView {
    /// mmap an index file and validate its header (O(1) — nothing beyond the
    /// first 56 bytes is touched).
    pub fn open(path: &Path) -> Result<IndexView, String> {
        let mmap = Mmap::map_path(path).map_err(|e| format!("map {}: {e}", path.display()))?;
        let base = mmap.as_ptr();
        let bytes = unsafe { mmap.as_slice() };
        let hdr = parse_and_check(bytes)?;
        Ok(IndexView { _mmap: Some(mmap), _owned: None, base, hdr })
    }

    /// Wrap an in-memory index (used by tests and local resolution).
    /// Copies into an 8-byte-aligned `Vec<u64>` buffer so the `IndexHeader`
    /// / record slice casts are always sound.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<IndexView, String> {
        let hdr = parse_and_check(&bytes)?;
        let len = bytes.len();
        let mut aligned: Vec<u64> = vec![0u64; (len + 7) / 8];
        let dst =
            unsafe { std::slice::from_raw_parts_mut(aligned.as_mut_ptr() as *mut u8, len) };
        dst.copy_from_slice(&bytes);
        Ok(IndexView { _mmap: None, _owned: Some(aligned), base: dst.as_ptr(), hdr })
    }

    // -- header -----------------------------------------------------------

    pub fn pkg_count(&self) -> u32 {
        self.hdr.pkg_count
    }
    pub fn cand_count(&self) -> u32 {
        self.hdr.cand_count
    }
    pub fn dep_count(&self) -> u32 {
        self.hdr.dep_count
    }
    pub fn header(&self) -> &IndexHeader {
        &self.hdr
    }

    // -- raw slices (bounds validated once at open) -----------------------

    #[inline]
    fn pkgs_raw(&self) -> &[PkgRec] {
        unsafe { self.slice(self.hdr.pkgs_off as usize, self.hdr.pkg_count as usize) }
    }

    #[inline]
    fn cands_raw(&self) -> &[CandRec] {
        unsafe { self.slice(self.hdr.cands_off as usize, self.hdr.cand_count as usize) }
    }

    #[inline]
    fn deps_raw(&self) -> &[DepRec] {
        unsafe { self.slice(self.hdr.deps_off as usize, self.hdr.dep_count as usize) }
    }

    /// # Safety
    /// `off + count * size_of::<T>()` must be in range and 4-byte aligned —
    /// guaranteed by [`parse_and_check`] at construction.
    #[inline]
    unsafe fn slice<T: Copy>(&self, off: usize, count: usize) -> &[T] {
        std::slice::from_raw_parts((self.base.add(off)) as *const T, count)
    }

    #[inline]
    fn pool(&self) -> &[u8] {
        let off = self.hdr.string_pool_off as usize;
        let len = self.hdr.string_pool_len as usize;
        unsafe { std::slice::from_raw_parts(self.base.add(off), len) }
    }

    /// Interned string lookup. Out-of-range offsets return `""` rather than
    /// panicking — the header was already validated, so this can only happen
    /// on a deliberately corrupted file.
    #[inline]
    pub fn str_at(&self, off: u32, len: u32) -> &str {
        let pool = self.pool();
        let start = off as usize;
        let end = start.saturating_add(len as usize);
        if end > pool.len() {
            return "";
        }
        std::str::from_utf8(&pool[start..end]).unwrap_or("")
    }

    // -- package API ------------------------------------------------------

    pub fn pkgs(&self) -> &[PkgRec] {
        self.pkgs_raw()
    }

    pub fn cands(&self) -> &[CandRec] {
        self.cands_raw()
    }

    pub fn deps(&self) -> &[DepRec] {
        self.deps_raw()
    }

    pub fn pkg_name(&self, id: u32) -> &str {
        match self.pkgs_raw().get(id as usize) {
            Some(p) => self.str_at(p.name_off, p.name_len),
            None => "",
        }
    }

    /// Binary search over the sorted package table — zero-copy O(log n).
    pub fn find_pkg(&self, name: &str) -> Option<u32> {
        let pkgs = self.pkgs_raw();
        let mut lo = 0usize;
        let mut hi = pkgs.len();
        while lo < hi {
            let mid = (lo + hi) / 2;
            let n = self.str_at(pkgs[mid].name_off, pkgs[mid].name_len);
            match n.cmp(name) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid as u32),
            }
        }
        None
    }

    pub fn cand_range(&self, pkg: u32) -> &[CandRec] {
        let pkgs = self.pkgs_raw();
        match pkgs.get(pkg as usize) {
            Some(p) => {
                let start = p.cand_off as usize;
                let end = start + p.cand_count as usize;
                let cands = self.cands_raw();
                if end <= cands.len() {
                    &cands[start..end]
                } else {
                    &[]
                }
            }
            None => &[],
        }
    }

    /// Candidates in *descending* version order (newest first) — the order
    /// the solver wants.
    pub fn cand_newest_first(&self, pkg: u32) -> impl Iterator<Item = &CandRec> {
        self.cand_range(pkg).iter().rev()
    }

    pub fn cand_deps(&self, c: &CandRec) -> &[DepRec] {
        let deps = self.deps_raw();
        let start = c.dep_off as usize;
        let end = start + c.dep_count as usize;
        if end <= deps.len() {
            &deps[start..end]
        } else {
            &[]
        }
    }

    pub fn cand_url(&self, c: &CandRec) -> &str {
        self.str_at(c.url_off, c.url_len)
    }

    pub fn cand_cksum(&self, c: &CandRec) -> &str {
        self.str_at(c.cksum_off, 64)
    }

    pub fn cand_version(&self, c: &CandRec) -> Version {
        Version {
            major: c.major,
            minor: c.minor,
            patch: c.patch,
            pre: self.str_at(c.pre_off, c.pre_len).to_string(),
            build: String::new(),
            extra: self
                .str_at(c.extra_off, c.extra_len)
                .split('.')
                .filter(|t| !t.is_empty())
                .filter_map(|t| t.parse().ok())
                .collect(),
        }
    }

    pub fn cand_version_str(&self, c: &CandRec) -> String {
        self.cand_version(c).to_string()
    }

    pub fn cand_features(&self, c: &CandRec) -> &str {
        self.str_at(c.feat_off, c.feat_len)
    }

    pub fn dep_req(&self, d: &DepRec) -> &str {
        self.str_at(d.req_off, d.req_len)
    }

    pub fn dep_marker(&self, d: &DepRec) -> &str {
        self.str_at(d.marker_off, d.marker_len)
    }

    pub fn dep_features(&self, d: &DepRec) -> &str {
        self.str_at(d.feat_off, d.feat_len)
    }

    pub fn dep_is_optional(&self, d: &DepRec) -> bool {
        d.flags & DEP_OPTIONAL != 0
    }

    pub fn dep_is_dev(&self, d: &DepRec) -> bool {
        d.flags & DEP_DEV != 0
    }

    pub fn dep_is_build(&self, d: &DepRec) -> bool {
        d.flags & DEP_BUILD != 0
    }

    pub fn dep_no_default_features(&self, d: &DepRec) -> bool {
        d.flags & DEP_NO_DEFAULT_FEATURES != 0
    }

    /// Full structural validation (walks every record). Used by
    /// `skid doctor` / tests — normal startup only checks the header.
    pub fn validate_full(&self) -> Result<(), String> {
        let pkgs = self.pkgs_raw();
        for (i, p) in pkgs.iter().enumerate() {
            let end = p.cand_off as usize + p.cand_count as usize;
            if end > self.hdr.cand_count as usize {
                return Err(format!("pkg {i}: candidate range out of bounds"));
            }
        }
        for (i, c) in self.cands_raw().iter().enumerate() {
            if c.pkg >= self.hdr.pkg_count {
                return Err(format!("cand {i}: bad pkg id"));
            }
            let end = c.dep_off as usize + c.dep_count as usize;
            if end > self.hdr.dep_count as usize {
                return Err(format!("cand {i}: dep range out of bounds"));
            }
        }
        for (i, d) in self.deps_raw().iter().enumerate() {
            if d.pkg >= self.hdr.pkg_count {
                return Err(format!("dep {i}: bad pkg id"));
            }
        }
        if std::env::var_os("SKID_INDEX_VERIFY").is_some() {
            let body = unsafe {
                std::slice::from_raw_parts(
                    self.base.add(HEADER_SIZE),
                    self.hdr.total_len as usize - HEADER_SIZE,
                )
            };
            let want = crate::codec::fnv1a64(body);
            if want != self.hdr.checksum {
                return Err(format!(
                    "index checksum mismatch (got {want:016x}, want {:016x})",
                    self.hdr.checksum
                ));
            }
        }
        Ok(())
    }
}

fn parse_and_check(bytes: &[u8]) -> Result<IndexHeader, String> {
    if bytes.len() < HEADER_SIZE {
        return Err(format!("index too small ({} bytes)", bytes.len()));
    }
    let hdr = read_header(bytes);
    if hdr.magic != MAGIC {
        return Err("bad index magic".into());
    }
    if hdr.version != FORMAT_VERSION {
        return Err(format!("unsupported index version {}", hdr.version));
    }
    let total = bytes.len();
    if hdr.total_len as usize != total {
        return Err(format!(
            "index length mismatch (header says {}, file is {})",
            hdr.total_len, total
        ));
    }
    let check_section = |off: u32, count: usize, size: usize, what: &str| -> Result<(), String> {
        let need = (count as u128) * (size as u128);
        let end = off as u128 + need;
        if off as usize % 4 != 0 {
            return Err(format!("{what}: misaligned offset {off}"));
        }
        if end > total as u128 {
            return Err(format!("{what}: section out of bounds"));
        }
        Ok(())
    };
    check_section(hdr.pkgs_off, hdr.pkg_count as usize, PKG_SIZE, "pkgs")?;
    check_section(hdr.cands_off, hdr.cand_count as usize, CAND_SIZE, "cands")?;
    check_section(hdr.deps_off, hdr.dep_count as usize, DEP_SIZE, "deps")?;
    let str_end = hdr.string_pool_off as u64 + hdr.string_pool_len as u64;
    if str_end > total as u64 {
        return Err("string pool out of bounds".into());
    }
    if (hdr.pkgs_off as usize) < HEADER_SIZE {
        return Err("pkgs overlap header".into());
    }
    Ok(hdr)
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_builder() -> IndexBuilder {
        let mut b = IndexBuilder::new();
        b.add_package(
            "serde",
            CandInput {
                version: "1.0.100".into(),
                deps: vec![DepInput {
                    name: "itoa".into(),
                    req: "^1.0".into(),
                    optional: false,
                    kind: DepKind::Normal,
                    marker: String::new(),
                    features: String::new(),
                    default_features: true,
                }],
                url: "http://x/serde-1.0.100.skdp".into(),
                cksum: "a".repeat(64),
                yanked: false,
                features: vec![("default".into(), vec!["std".into()])],
            },
        );
        b.add_package(
            "serde",
            CandInput {
                version: "1.0.99".into(),
                deps: vec![],
                url: "http://x/serde-1.0.99.skdp".into(),
                cksum: "b".repeat(64),
                yanked: true,
                features: vec![],
            },
        );
        b.add_package(
            "itoa",
            CandInput {
                version: "1.0.11".into(),
                deps: vec![],
                url: "http://x/itoa-1.0.11.skdp".into(),
                cksum: "c".repeat(64),
                yanked: false,
                features: vec![],
            },
        );
        b
    }

    #[test]
    fn four_component_versions_round_trip() {
        let mut b = IndexBuilder::new();
        b.add_package(
            "alsa",
            CandInput {
                version: "1.2.16.1".into(),
                deps: vec![],
                url: "http://x/alsa-lib-1.2.16.1.tar.xz".into(),
                cksum: String::new(),
                yanked: false,
                features: vec![],
            },
        );
        let view = IndexView::from_bytes(b.build().unwrap()).unwrap();
        let id = view.find_pkg("alsa").expect("present");
        let c = view.cand_newest_first(id).next().expect("one candidate");
        assert_eq!(view.cand_version_str(c), "1.2.16.1");
    }

    #[test]
    fn build_and_read_roundtrip() {
        let bytes = sample_builder().build().unwrap();
        let view = IndexView::from_bytes(bytes).unwrap();
        view.validate_full().unwrap();

        assert_eq!(view.pkg_count(), 2);
        let id = view.find_pkg("serde").expect("serde present");
        assert_eq!(view.pkg_name(id), "serde");
        assert!(view.find_pkg("nope").is_none());

        let cands = view.cand_range(id);
        assert_eq!(cands.len(), 2);
        // ascending on disk
        assert_eq!(view.cand_version_str(&cands[0]), "1.0.99");
        assert_eq!(view.cand_version_str(&cands[1]), "1.0.100");

        let newest = view.cand_newest_first(id).next().unwrap();
        assert_eq!(view.cand_cksum(newest), "a".repeat(64));
        assert_eq!(view.cand_url(newest), "http://x/serde-1.0.100.skdp");
        assert_eq!(view.cand_features(newest), "default|std");

        let deps = view.cand_deps(newest);
        assert_eq!(deps.len(), 1);
        assert_eq!(view.dep_req(&deps[0]), "^1.0");
        let target = view.pkg_name(deps[0].pkg);
        assert_eq!(target, "itoa");
    }

    #[test]
    fn deterministic_output() {
        let a = sample_builder().build().unwrap();
        let b = sample_builder().build().unwrap();
        assert_eq!(a, b, "index build must be byte-for-byte deterministic");
    }

    #[test]
    fn header_is_validated() {
        let mut bytes = sample_builder().build().unwrap();
        bytes[0] = b'X';
        assert!(IndexView::from_bytes(bytes).is_err());

        let mut bytes = sample_builder().build().unwrap();
        bytes[44..48].copy_from_slice(&999u32.to_le_bytes()); // total_len
        assert!(IndexView::from_bytes(bytes).is_err());

        let mut bytes = sample_builder().build().unwrap();
        bytes.truncate(20);
        assert!(IndexView::from_bytes(bytes).is_err());
    }

    #[test]
    fn build_from_registry_json_dir() {
        let dir = std::env::temp_dir().join(format!("skid-idx-{}", std::process::id()));
        let sparse = dir.join("se/rd");
        std::fs::create_dir_all(&sparse).unwrap();
        std::fs::create_dir_all(dir.join("it/it")).unwrap();
        std::fs::write(
            dir.join("it/it/itoa.json"),
            format!(
                r#"{{"name":"itoa","versions":[{{"vers":"1.0.11","deps":[],"cksum":"{}","yanked":false}}]}}"#,
                "c".repeat(64)
            ),
        )
        .unwrap();
        std::fs::write(
            sparse.join("serde.json"),
            format!(
                r#"{{"name":"serde","versions":[{{"vers":"1.0.100",
                "deps":[{{"name":"itoa","req":"^1.0"}}],
                "cksum":"{}","features":{{"default":["std"]}}}}]}}"#,
                "d".repeat(64)
            ),
        )
        .unwrap();

        let bytes = build_from_registry(&dir, "http://reg").unwrap();
        let view = IndexView::from_bytes(bytes).unwrap();
        view.validate_full().unwrap();
        let id = view.find_pkg("serde").unwrap();
        let c = view.cand_newest_first(id).next().unwrap();
        assert_eq!(view.cand_url(c), "http://reg/serde-1.0.100.skdp");
        assert_eq!(view.cand_cksum(c), "d".repeat(64));
        assert_eq!(view.cand_features(c), "default|std");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mmap_open_matches_memory() {
        let dir = std::env::temp_dir().join(format!("skid-idx2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("index.bin");
        let mut b = sample_builder();
        b.write_to(&path).unwrap();

        let view = IndexView::open(&path).unwrap();
        view.validate_full().unwrap();
        assert!(view.find_pkg("itoa").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
