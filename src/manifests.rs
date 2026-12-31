//! manifests.rs — the winget-style manifests repository.
//!
//! Layout (one folder per package, arranged A–Z by first letter):
//!
//! ```text
//! manifests/
//!   A/alpha/
//!     src.skoml      source link + build dependencies (compilers, languages)
//!     release.skoml  prebuilt release template + the executable for PATH
//!     build.skoml    how to rebuild for this arch / libc
//!   B/beta/
//!     …
//! ```
//!
//! [`build_index`] folds the three `.skoml` files of every package into the
//! binary `SKIDIDX1` index. [`search`] answers "which package is that?" the
//! way `apt search` does.

use std::path::{Path, PathBuf};

use crate::index::{CandInput, DepInput, IndexBuilder};
use crate::manifest::DepKind;
use crate::skoml::Skoml;

/// A package as described by its manifest folder.
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub dir: PathBuf,
    /// The three files folded together.
    pub skoml: Skoml,
}

/// The letter folder a package name lives under: `alpha` → `A`.
pub fn letter(name: &str) -> String {
    match name.chars().next() {
        Some(c) if c.is_ascii_alphabetic() => c.to_ascii_uppercase().to_string(),
        _ => "#".to_string(),
    }
}

/// Every package directory under `root`, sorted A–Z then by name.
///
/// `root` may be the repository root (containing `manifests/`) or the
/// `manifests/` directory itself.
pub fn walk(root: &Path) -> Result<Vec<Entry>, String> {
    let base = if root.join("manifests").is_dir() {
        root.join("manifests")
    } else {
        root.to_path_buf()
    };
    if !base.is_dir() {
        return Err(format!("manifests directory {} not found", base.display()));
    }

    let mut entries = Vec::new();
    let mut letters: Vec<PathBuf> = std::fs::read_dir(&base)
        .map_err(|e| format!("read {}: {e}", base.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    letters.sort();

    for letter_dir in letters {
        let mut pkgs: Vec<PathBuf> = std::fs::read_dir(&letter_dir)
            .map_err(|e| format!("read {}: {e}", letter_dir.display()))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        pkgs.sort();

        for dir in pkgs {
            let name = dir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let mut s = Skoml::default();
            let mut found = false;
            // Fold order: src identifies, release supplies the download,
            // build supplies the recipe.
            for file in ["src.skoml", "release.skoml", "build.skoml"] {
                let p = dir.join(file);
                if !p.is_file() {
                    continue;
                }
                let text = std::fs::read_to_string(&p)
                    .map_err(|e| format!("read {}: {e}", p.display()))?;
                let doc = Skoml::parse(&text, file).map_err(|e| e.to_string())?;
                s.merge(doc);
                found = true;
            }
            if !found {
                continue; // not a package folder (e.g. a stray directory)
            }
            if s.name.is_none() {
                s.name = Some(name.clone());
            }
            entries.push(Entry { name, dir, skoml: s });
        }
    }
    Ok(entries)
}

/// Fold every manifest into a binary index.
///
/// `base_url` is prepended to bare `{name}-{version}.skdp` release names when
/// a manifest does not give an absolute URL.
pub fn build_index(root: &Path, base_url: &str) -> Result<Vec<u8>, String> {
    let entries = walk(root)?;
    if entries.is_empty() {
        return Err(format!(
            "no package manifests found under {} (expected manifests/<letter>/<pkg>/*.skoml)",
            root.display()
        ));
    }

    let mut b = IndexBuilder::new();
    for e in &entries {
        let s = &e.skoml;
        let name = s
            .name
            .clone()
            .unwrap_or_else(|| e.name.clone());
        let version = s
            .version
            .clone()
            .ok_or_else(|| format!("{}: no `version is …` line", e.dir.display()))?;

        // Expand placeholders ({version} {name} {arch} {libc} …) then decide
        // how to reach the artifact.
        let rel = match &s.release {
            Some(r) => s.expand(r, crate::skoml::arch(), crate::skoml::libc(), "/opt/skid"),
            None => String::new(),
        };
        let url = if rel.is_empty() {
            if base_url.is_empty() {
                String::new()
            } else {
                format!("{}/{}-{version}.skdp", base_url.trim_end_matches('/'), name)
            }
        } else if rel.contains("://") || rel.starts_with('/') {
            rel
        } else if !base_url.is_empty() && !rel.contains('{') {
            format!("{}/{}", base_url.trim_end_matches('/'), rel)
        } else {
            // Relative path: ship the artifact inside the manifests repo and
            // resolve it against the checkout, so `git clone` + install works.
            root.join(&rel)
                .canonicalize()
                .unwrap_or_else(|_| root.join(&rel))
                .to_string_lossy()
                .into_owned()
        };

        let deps = s
            .depends
            .iter()
            .map(|(n, r)| DepInput {
                name: n.clone(),
                req: r.clone(),
                optional: false,
                kind: DepKind::Normal,
                marker: String::new(),
                features: String::new(),
                default_features: true,
            })
            .collect();

        b.add_package(
            &name,
            CandInput {
                version,
                deps,
                url,
                // Absent for most manifests; when `sha256 is …` is present
                // the fetch verifies the archive against it.
                cksum: s.sha256.clone().unwrap_or_default(),
                yanked: false,
                features: Vec::new(),
            },
        );
    }
    b.build()
}

/// Case-insensitive substring search over package names and descriptions —
/// the `apt search` of skid.
pub fn search(root: &Path, term: &str) -> Result<Vec<Entry>, String> {
    let term = term.to_ascii_lowercase();
    Ok(walk(root)?
        .into_iter()
        .filter(|e| {
            e.name.to_ascii_lowercase().contains(&term)
                || e
                    .skoml
                    .source
                    .as_deref()
                    .map(|s| s.to_ascii_lowercase().contains(&term))
                    .unwrap_or(false)
        })
        .collect())
}

/// Look up one package by exact name.
pub fn find(root: &Path, name: &str) -> Result<Option<Entry>, String> {
    Ok(walk(root)?
        .into_iter()
        .find(|e| e.name.eq_ignore_ascii_case(name)))
}

/// Where the manifests repo is cloned. `--manifests` > `$SKID_MANIFESTS` >
/// `<store>/manifests`.
pub fn repo_dir(flag: &Option<PathBuf>, store_root: &Path) -> PathBuf {
    if let Some(p) = flag {
        return p.clone();
    }
    if let Some(p) = std::env::var_os("SKID_MANIFESTS") {
        return PathBuf::from(p);
    }
    store_root.join("manifests")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scaffold(root: &Path) {
        // A/alpha: full three-file package
        let a = root.join("manifests/A/alpha");
        fs::create_dir_all(&a).unwrap();
        fs::write(
            a.join("src.skoml"),
            "package is alpha\nversion is 1.0.0\nthe source lives at https://github.com/x/alpha\ndepends on beta ^1.0\nrequires gcc\n",
        )
        .unwrap();
        fs::write(
            a.join("release.skoml"),
            "release is https://dl/{name}-{version}-{arch}-{libc}.tar.gz\nmain executable is bin/alpha\n",
        )
        .unwrap();
        fs::write(a.join("build.skoml"), "build with make\n").unwrap();

        // B/beta: minimal, name inferred from the folder
        let b = root.join("manifests/B/beta");
        fs::create_dir_all(&b).unwrap();
        fs::write(b.join("src.skoml"), "version is 1.2.0\n").unwrap();
    }

    #[test]
    fn walks_a_to_z() {
        let d = std::env::temp_dir().join(format!("skid-mf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        scaffold(&d);
        let e = walk(&d).unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].name, "alpha"); // A before B
        assert_eq!(e[1].name, "beta");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn folds_three_files() {
        let d = std::env::temp_dir().join(format!("skid-mf2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        scaffold(&d);
        let e = find(&d, "ALPHA").unwrap().unwrap();
        assert_eq!(e.skoml.version.as_deref(), Some("1.0.0"));
        assert!(e.skoml.release.is_some());
        assert_eq!(e.skoml.build, vec!["make"]);
        assert_eq!(e.skoml.requires, vec!["gcc"]);
        assert_eq!(e.skoml.depends.len(), 1);
        // name inferred from folder when the file omits it
        let beta = find(&d, "beta").unwrap().unwrap();
        assert_eq!(beta.skoml.name.as_deref(), Some("beta"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn builds_index() {
        let d = std::env::temp_dir().join(format!("skid-mf3-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        scaffold(&d);
        let bytes = build_index(&d, "").unwrap();
        assert!(bytes.len() > 56);
        let idx = crate::index::IndexView::from_bytes(bytes).unwrap();
        assert_eq!(idx.header().pkg_count, 2);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn sha256_reaches_the_index() {
        let d = std::env::temp_dir().join(format!("skid-mf6-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        scaffold(&d);
        let hash = "a".repeat(64);
        fs::write(
            d.join("manifests/A/alpha/release.skoml"),
            format!(
                "release is https://dl/alpha-1.0.0.tar.gz\nsha256 is {hash}\nmain executable is bin/alpha\n"
            ),
        )
        .unwrap();
        let idx = crate::index::IndexView::from_bytes(build_index(&d, "").unwrap()).unwrap();
        let id = idx.find_pkg("alpha").expect("alpha present");
        let c = idx.cand_newest_first(id).next().expect("one candidate");
        assert_eq!(idx.cand_cksum(c), hash, "the checksum must survive the index");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn search_finds_by_substring() {
        let d = std::env::temp_dir().join(format!("skid-mf4-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        scaffold(&d);
        let hits = search(&d, "ALP").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "alpha");
        assert!(search(&d, "zzz").unwrap().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn letter_folders_for_non_alpha() {
        assert_eq!(letter("alpha"), "A");
        assert_eq!(letter("_weird"), "#");
        assert_eq!(letter("2fast"), "#");
    }

    #[test]
    fn accepts_repo_root_or_manifests_dir() {
        let d = std::env::temp_dir().join(format!("skid-mf5-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        scaffold(&d);
        assert_eq!(walk(&d).unwrap().len(), 2); // repo root
        assert_eq!(walk(&d.join("manifests")).unwrap().len(), 2); // manifests dir
        let _ = fs::remove_dir_all(&d);
    }
}
