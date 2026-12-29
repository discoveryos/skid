//! lockfile.rs — `pkg.lock`, the machine-generated half of the manifest /
//! lockfile split.
//!
//! Properties:
//! * **Deterministic** — packages sorted by name, deps sorted, stable field
//!   order: byte-for-byte identical output for identical inputs.
//! * **Exact** — resolved version, direct download URL and SHA-256 for every
//!   direct *and transitive* package, so repeat installs never touch the
//!   registry API.
//! * **Pre-flattened** — every package lists its resolved dependency edges
//!   (`name@version`), so `--offline --locked` verification needs zero
//!   solver work: the graph is already in the file.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::Path;

use crate::index::IndexView;
use crate::solver::Resolution;

pub const LOCK_VERSION: u32 = 1;

#[derive(Debug, Clone)]
pub struct LockedPkg {
    pub name: String,
    pub version: String,
    pub url: String,
    pub sha256: String,
    /// Resolved edges: `name@version` (sorted, deduplicated).
    pub deps: Vec<String>,
    pub features: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Lockfile {
    pub root: String,
    pub root_version: String,
    pub packages: Vec<LockedPkg>,
}

#[derive(Debug)]
pub struct LockError(pub String);

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "lockfile error: {}", self.0)
    }
}

impl std::error::Error for LockError {}

impl From<io::Error> for LockError {
    fn from(e: io::Error) -> Self {
        LockError(e.to_string())
    }
}

impl Lockfile {
    /// Build a lockfile from a resolution (deterministic ordering).
    pub fn from_resolution(
        index: &IndexView,
        root_name: &str,
        root_version: &str,
        res: &Resolution,
    ) -> Lockfile {
        // name -> "name@version" for every resolved package
        let by_id: BTreeMap<u32, String> = res
            .packages
            .iter()
            .map(|p| {
                (
                    p.pkg,
                    format!("{}@{}", p.name, p.version),
                )
            })
            .collect();

        let mut packages = Vec::with_capacity(res.packages.len());
        for p in &res.packages {
            let cand = &index.cand_range(p.pkg)[p.cand];
            let mut deps: Vec<String> = index
                .cand_deps(cand)
                .iter()
                .filter(|d| {
                    // only edges that actually made it into the resolution
                    by_id.contains_key(&d.pkg)
                })
                .filter_map(|d| by_id.get(&d.pkg).cloned())
                .collect();
            deps.sort();
            deps.dedup();
            packages.push(LockedPkg {
                name: p.name.clone(),
                version: p.version.clone(),
                url: p.url.clone(),
                sha256: p.cksum.clone(),
                deps,
                features: p.features.clone(),
            });
        }
        packages.sort_by(|a, b| a.name.cmp(&b.name));
        Lockfile {
            root: root_name.to_string(),
            root_version: root_version.to_string(),
            packages,
        }
    }

    /// Serialize deterministically.
    pub fn to_string(&self) -> String {
        let mut out = String::new();
        out.push_str("# skid lockfile v1 — machine-generated, do not edit\n");
        out.push_str(&format!("version = {}\n", LOCK_VERSION));
        out.push_str(&format!("root = \"{}\"\n", self.root));
        out.push_str(&format!("root_version = \"{}\"\n", self.root_version));
        for p in &self.packages {
            out.push_str("\n[[package]]\n");
            out.push_str(&format!("name = \"{}\"\n", p.name));
            out.push_str(&format!("version = \"{}\"\n", p.version));
            out.push_str(&format!("url = \"{}\"\n", p.url));
            out.push_str(&format!("sha256 = \"{}\"\n", p.sha256));
            out.push_str(&format!("features = [{}]\n", join_quoted(&p.features)));
            out.push_str(&format!("deps = [{}]\n", join_quoted(&p.deps)));
        }
        out
    }

    pub fn write(&self, path: &Path) -> io::Result<()> {
        let text = self.to_string();
        if let Ok(old) = std::fs::read_to_string(path) {
            if old == text {
                return Ok(()); // unchanged: don't touch mtime
            }
        }
        let tmp = path.with_extension("lock.tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, path)
    }

    /// Parse a lockfile back (used by `--locked` / offline installs).
    pub fn read(path: &Path) -> Result<Lockfile, LockError> {
        let text = std::fs::read_to_string(path)?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Lockfile, LockError> {
        let mut root = String::new();
        let mut root_version = String::new();
        let mut version = 0u32;
        let mut packages: Vec<LockedPkg> = Vec::new();
        let mut cur: Option<LockedPkg> = None;

        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "[[package]]" {
                if let Some(p) = cur.take() {
                    packages.push(p);
                }
                cur = Some(LockedPkg {
                    name: String::new(),
                    version: String::new(),
                    url: String::new(),
                    sha256: String::new(),
                    deps: Vec::new(),
                    features: Vec::new(),
                });
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| LockError(format!("line {}: expected 'key = value'", lineno + 1)))?;
            let key = key.trim();
            let value = value.trim();

            match cur.as_mut() {
                Some(p) => match key {
                    "name" => p.name = unquote(value),
                    "version" => p.version = unquote(value),
                    "url" => p.url = unquote(value),
                    "sha256" => p.sha256 = unquote(value),
                    "deps" => p.deps = parse_list(value),
                    "features" => p.features = parse_list(value),
                    _ => {} // forward compatible: ignore unknown keys
                },
                None => match key {
                    "version" => {
                        version = value
                            .parse()
                            .map_err(|_| LockError(format!("line {}: bad version", lineno + 1)))?
                    }
                    "root" => root = unquote(value),
                    "root_version" => root_version = unquote(value),
                    _ => {}
                },
            }
        }
        if let Some(p) = cur.take() {
            packages.push(p);
        }
        if version != LOCK_VERSION {
            return Err(LockError(format!(
                "unsupported lockfile version {version} (expected {LOCK_VERSION})"
            )));
        }
        if root.is_empty() {
            return Err(LockError("missing root".into()));
        }
        packages.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Lockfile { root, root_version, packages })
    }

    /// Compare against a fresh resolution: returns the list of differences
    /// (empty = lockfile is up to date).
    pub fn diff(&self, res: &Resolution) -> Vec<String> {
        let mut out = Vec::new();
        let have: BTreeMap<&str, &str> =
            self.packages.iter().map(|p| (p.name.as_str(), p.version.as_str())).collect();
        let want: BTreeMap<&str, &str> =
            res.packages.iter().map(|p| (p.name.as_str(), p.version.as_str())).collect();
        for (name, ver) in &want {
            match have.get(name) {
                Some(h) if *h == *ver => {}
                Some(h) => out.push(format!("{name}: locked {h}, resolved {ver}")),
                None => out.push(format!("{name}@{ver}: not in lockfile")),
            }
        }
        for (name, ver) in &have {
            if !want.contains_key(name) {
                out.push(format!("{name}@{ver}: in lockfile but not required"));
            }
        }
        out
    }

    /// Total archive bytes needed for an offline install.
    pub fn total_bytes_estimate(&self) -> u64 {
        self.packages.len() as u64 * 4096 // coarse; real sizes come from CAS
    }
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn parse_list(s: &str) -> Vec<String> {
    let s = s.trim();
    if !(s.starts_with('[') && s.ends_with(']')) {
        return Vec::new();
    }
    let inner = &s[1..s.len() - 1];
    inner
        .split(',')
        .map(|x| unquote(x.trim()))
        .filter(|x| !x.is_empty())
        .collect()
}

fn join_quoted(items: &[String]) -> String {
    items
        .iter()
        .map(|s| format!("\"{}\"", s.replace('"', "\\\"")))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::{CandInput, DepInput, IndexBuilder};
    use crate::manifest::{DepKind, Manifest};
    use crate::solver::{solve, SolveOptions};

    fn sample() -> (IndexView, Manifest) {
        let mut b = IndexBuilder::new();
        let dep = |n: &str, r: &str| DepInput {
            name: n.into(),
            req: r.into(),
            optional: false,
            kind: DepKind::Normal,
            marker: String::new(),
            features: String::new(),
            default_features: true,
        };
        b.add_package(
            "app",
            CandInput {
                version: "1.0.0".into(),
                deps: vec![dep("lib", "^1")],
                url: "http://r/app.skdp".into(),
                cksum: "a".repeat(64),
                yanked: false,
                features: vec![],
            },
        );
        b.add_package(
            "lib",
            CandInput {
                version: "1.4.0".into(),
                deps: vec![dep("base", "~0.5")],
                url: "http://r/lib.skdp".into(),
                cksum: "b".repeat(64),
                yanked: false,
                features: vec![],
            },
        );
        b.add_package(
            "base",
            CandInput {
                version: "0.5.2".into(),
                deps: vec![],
                url: "http://r/base.skdp".into(),
                cksum: "c".repeat(64),
                yanked: false,
                features: vec![],
            },
        );
        let view = IndexView::from_bytes(b.build().unwrap()).unwrap();
        let m = Manifest::parse(
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n[dependencies]\napp=\"^1\"\n",
        )
        .unwrap();
        (view, m)
    }

    #[test]
    fn roundtrip_and_determinism() {
        let (idx, m) = sample();
        let res = solve(&idx, &m, &SolveOptions::default()).unwrap();
        let lock = Lockfile::from_resolution(&idx, "demo", "0.1.0", &res);

        let text = lock.to_string();
        let again = Lockfile::from_resolution(&idx, "demo", "0.1.0", &res).to_string();
        assert_eq!(text, again, "lockfile must be deterministic");

        let parsed = Lockfile::parse(&text).unwrap();
        assert_eq!(parsed.root, "demo");
        assert_eq!(parsed.packages.len(), 3);
        let lib = parsed.packages.iter().find(|p| p.name == "lib").unwrap();
        assert_eq!(lib.version, "1.4.0");
        assert_eq!(lib.sha256, "b".repeat(64));
        // pre-flattened edge: lib -> base@0.5.2
        assert_eq!(lib.deps, vec!["base@0.5.2".to_string()]);
        // sorted by name
        let names: Vec<&str> = parsed.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["app", "base", "lib"]);
    }

    #[test]
    fn diff_detects_drift() {
        let (idx, m) = sample();
        let res = solve(&idx, &m, &SolveOptions::default()).unwrap();
        let lock = Lockfile::from_resolution(&idx, "demo", "0.1.0", &res);
        assert!(lock.diff(&res).is_empty());

        let mut modified = lock.clone();
        modified.packages.retain(|p| p.name != "base");
        let d = modified.diff(&res);
        assert_eq!(d.len(), 1);
        assert!(d[0].contains("base@0.5.2"));
    }

    #[test]
    fn rejects_wrong_version() {
        let err = Lockfile::parse("version = 99\nroot = \"x\"\n").unwrap_err();
        assert!(err.0.contains("unsupported"));
    }
}
