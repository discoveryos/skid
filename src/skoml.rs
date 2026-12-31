//! skoml.rs — `.skoml`, an English-like manifest dialect.
//!
//! A `.skoml` file reads like prose, one statement per line:
//!
//! ```text
//! package is alpha
//! version is 1.0.0
//! the source lives at https://github.com/acme/alpha
//! the release is https://acme.dev/dl/alpha-{version}-{arch}-{libc}.tar.gz
//! the main executable is bin/alpha
//! depends on beta ^1.0
//! requires gcc
//! requires make
//! build with ./configure --prefix={prefix}
//! ```
//!
//! Three files describe a package in the manifests repo:
//!
//! * `src.skoml`     — where the source lives, and what it needs to build
//!                      (compilers, languages, code generators).
//! * `release.skoml` — a prebuilt release template plus the executable that
//!                      must end up on `PATH`.
//! * `build.skoml`   — how to rebuild from source for this architecture and
//!                      libc (glibc/musl), when no prebuilt fits.
//!
//! Placeholders are substituted at install time:
//! `{version}` `{arch}` `{libc}` `{prefix}` `{jobs}` `{name}`.

use std::fmt;

/// One parsed `.skoml` document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Skoml {
    pub name: Option<String>,
    pub version: Option<String>,
    /// Where the source is checked out (github / gitlab / codeberg).
    pub source: Option<String>,
    /// Prebuilt download URL template.
    pub release: Option<String>,
    /// SHA-256 of the release archive, 64 hex digits. When present the
    /// download is verified against it before anything is unpacked.
    pub sha256: Option<String>,
    /// Executable that belongs on `PATH`, relative to the package root.
    pub main_exe: Option<String>,
    /// Path the build produces (defaults to `main_exe`).
    pub build_exe: Option<String>,
    /// Runtime dependencies: `(name, requirement)`.
    pub depends: Vec<(String, String)>,
    /// Build dependencies — compilers, languages, code generators.
    pub requires: Vec<String>,
    /// Build commands, run in order from the source root.
    pub build: Vec<String>,
    /// SPDX licence identifier.
    pub license: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkomlError {
    pub file: String,
    pub line: usize,
    pub msg: String,
}

impl fmt::Display for SkomlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}: {}", self.file, self.line, self.msg)
    }
}

impl Skoml {
    /// Parse one `.skoml` document. `file` is used only for error messages.
    pub fn parse(text: &str, file: &str) -> Result<Skoml, SkomlError> {
        let mut s = Skoml::default();
        for (i, raw) in text.lines().enumerate() {
            let ln = i + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let err = |msg: String| SkomlError { file: file.to_string(), line: ln, msg };

            // "X is Y" — the workhorse form.
            if let Some((key, val)) = split_is(line) {
                let val = val.trim();
                if val.is_empty() {
                    return Err(err(format!("'{key} is' needs a value")));
                }
                match canonical(&key).as_str() {
                    "package" | "name" => s.name = Some(val.to_string()),
                    "version" => s.version = Some(val.to_string()),
                    "source" | "source lives at" | "repository" => {
                        s.source = Some(val.to_string())
                    }
                    "release" | "release is" | "release template" => {
                        s.release = Some(val.to_string())
                    }
                    "sha256" | "checksum" | "sha256 is" => {
                        let v = val.to_ascii_lowercase();
                        if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Err(err(format!(
                                "sha256 must be 64 hex digits, got '{}'",
                                val
                            )));
                        }
                        s.sha256 = Some(v);
                    }
                    "main executable" | "executable" | "binary" => {
                        s.main_exe = Some(val.to_string())
                    }
                    "build produces" | "build output" => s.build_exe = Some(val.to_string()),
                    "license" | "licence" => s.license = Some(val.to_string()),
                    _ => return Err(err(format!("unknown statement '{key} is {val}'"))),
                }
                continue;
            }

            // "the source lives at <url>" (no `is`).
            if let Some(url) = line
                .strip_prefix("the source lives at ")
                .or_else(|| line.strip_prefix("source lives at "))
            {
                s.source = Some(url.trim().to_string());
                continue;
            }

            // "the build produces <path>" / "build output is <path>"
            if let Some(p) = line
                .strip_prefix("the build produces ")
                .or_else(|| line.strip_prefix("build produces "))
            {
                s.build_exe = Some(p.trim().to_string());
                continue;
            }

            // "depends on <name> [req]"
            if let Some(rest) = line
                .strip_prefix("depends on ")
                .or_else(|| line.strip_prefix("requires package "))
            {
                let mut it = rest.split_whitespace();
                let name = match it.next() {
                    Some(n) => n.to_string(),
                    None => return Err(err("depends on needs a package name".into())),
                };
                let req = it.next().unwrap_or("*").to_string();
                s.depends.push((name, req));
                continue;
            }

            // "requires <tool>" — build dependency (compiler / language).
            if let Some(rest) = line.strip_prefix("requires ").or_else(|| line.strip_prefix("needs ")) {
                for tool in rest.split_whitespace() {
                    s.requires.push(tool.to_string());
                }
                continue;
            }

            // "build with <command>"
            if let Some(cmd) = line
                .strip_prefix("build with ")
                .or_else(|| line.strip_prefix("run "))
            {
                let cmd = cmd.trim();
                if cmd.is_empty() {
                    return Err(err("build with needs a command".into()));
                }
                s.build.push(cmd.to_string());
                continue;
            }

            return Err(err(format!("unrecognised line: {line}")));
        }
        Ok(s)
    }

    /// Merge another document on top of this one (later files win for
    /// scalars; lists are appended). Used to fold `src` + `release` + `build`.
    pub fn merge(&mut self, other: Skoml) {
        if other.name.is_some() {
            self.name = other.name;
        }
        if other.version.is_some() {
            self.version = other.version;
        }
        if other.source.is_some() {
            self.source = other.source;
        }
        if other.release.is_some() {
            self.release = other.release;
        }
        if other.sha256.is_some() {
            self.sha256 = other.sha256;
        }
        if other.main_exe.is_some() {
            self.main_exe = other.main_exe;
        }
        if other.build_exe.is_some() {
            self.build_exe = other.build_exe;
        }
        if other.license.is_some() {
            self.license = other.license;
        }
        self.depends.extend(other.depends);
        self.requires.extend(other.requires);
        self.build.extend(other.build);
    }

    /// Substitute `{placeholder}`s in a URL or command template.
    pub fn expand(&self, template: &str, arch: &str, libc: &str, prefix: &str) -> String {
        let jobs = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .to_string();
        let mut out = template.to_string();
        for (k, v) in [
            ("{version}", self.version.as_deref().unwrap_or("0")),
            ("{name}", self.name.as_deref().unwrap_or("")),
            ("{arch}", arch),
            ("{libc}", libc),
            ("{prefix}", prefix),
            ("{jobs}", jobs.as_str()),
        ] {
            out = out.replace(k, v);
        }
        out
    }
}

/// Split `key is value` at the first ` is ` (or leading `is `).
fn split_is(line: &str) -> Option<(String, &str)> {
    if let Some(rest) = line.strip_prefix("is ") {
        return Some(("value".into(), rest));
    }
    line.find(" is ").map(|i| {
        (
            line[..i].trim().to_string(),
            &line[i + 4..],
        )
    })
}

/// Lower-case and drop a leading article so `The Package Is x` == `package is x`.
fn canonical(key: &str) -> String {
    let k = key.trim().to_ascii_lowercase();
    let k = k
        .strip_prefix("the ")
        .or_else(|| k.strip_prefix("a "))
        .unwrap_or(&k);
    k.to_string()
}

/// Current architecture as release templates spell it.
pub fn arch() -> &'static str {
    std::env::consts::ARCH
}

/// Detect the C library: `musl` or `glibc`.
pub fn libc() -> &'static str {
    // musl systems ship /lib/ld-musl-<arch>.so.1 as their dynamic loader.
    if let Ok(rd) = std::fs::read_dir("/lib") {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with("ld-musl-") {
                return "musl";
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir("/lib64") {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with("ld-musl-") {
                return "musl";
            }
        }
    }
    "glibc"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_prose() {
        let s = Skoml::parse(
            "package is alpha\nversion is 1.0.0\nthe source lives at https://x/y\n",
            "src.skoml",
        )
        .unwrap();
        assert_eq!(s.name.as_deref(), Some("alpha"));
        assert_eq!(s.version.as_deref(), Some("1.0.0"));
        assert_eq!(s.source.as_deref(), Some("https://x/y"));
    }

    #[test]
    fn parses_release_and_exe() {
        let s = Skoml::parse(
            "release is https://dl/{name}-{version}-{arch}-{libc}.tar.gz\nmain executable is bin/alpha\n",
            "release.skoml",
        )
        .unwrap();
        assert!(s.release.unwrap().contains("{libc}"));
        assert_eq!(s.main_exe.as_deref(), Some("bin/alpha"));
    }

    #[test]
    fn parses_build_deps_and_commands() {
        let s = Skoml::parse(
            "requires gcc\nrequires make cargo\nbuild with ./configure --prefix={prefix}\nbuild with make -j{jobs}\n",
            "build.skoml",
        )
        .unwrap();
        assert_eq!(s.requires, vec!["gcc", "make", "cargo"]);
        assert_eq!(s.build.len(), 2);
        assert!(s.build[0].contains("{prefix}"));
    }

    #[test]
    fn parses_runtime_deps() {
        let s = Skoml::parse("depends on beta ^1.0\ndepends on gamma\n", "src.skoml").unwrap();
        assert_eq!(s.depends, vec![("beta".into(), "^1.0".into()), ("gamma".into(), "*".into())]);
    }

    #[test]
    fn merges_three_files() {
        let mut all = Skoml::parse("package is alpha\nversion is 1.0.0\n", "src.skoml").unwrap();
        all.merge(Skoml::parse("release is https://x/a.tar.gz\n", "r.skoml").unwrap());
        all.merge(Skoml::parse("requires gcc\nbuild with make\n", "b.skoml").unwrap());
        assert_eq!(all.name.as_deref(), Some("alpha"));
        assert!(all.release.is_some());
        assert_eq!(all.requires, vec!["gcc"]);
        assert_eq!(all.build, vec!["make"]);
    }

    #[test]
    fn sha256_is_recorded_and_checked() {
        let s = Skoml::parse(
            "package is a\nversion is 1.0.0\nsha256 is \
             0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
            "release.skoml",
        )
        .unwrap();
        assert_eq!(
            s.sha256.as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );

        let bad = Skoml::parse("sha256 is deadbeef\n", "release.skoml").unwrap_err();
        assert!(bad.to_string().contains("64 hex digits"), "{bad}");
        let bad = Skoml::parse("sha256 is zzzz\n", "release.skoml").unwrap_err();
        assert!(bad.to_string().contains("64 hex digits"), "{bad}");
    }

    #[test]
    fn expands_placeholders() {
        let s = Skoml::parse("package is a\nversion is 2.0.0\n", "x").unwrap();
        let url = s.expand("https://x/{name}-{version}-{arch}-{libc}", "aarch64", "glibc", "/opt/skid");
        assert_eq!(url, "https://x/a-2.0.0-aarch64-glibc");
    }

    #[test]
    fn comments_and_blank_lines_ignored() {
        let s = Skoml::parse("# a comment\n\npackage is z\n", "x").unwrap();
        assert_eq!(s.name.as_deref(), Some("z"));
    }

    #[test]
    fn errors_carry_file_and_line() {
        let e = Skoml::parse("package is a\nnonsense line\n", "src.skoml").unwrap_err();
        assert_eq!(e.file, "src.skoml");
        assert_eq!(e.line, 2);
        assert!(e.to_string().contains("nonsense"));
    }

    #[test]
    fn unknown_statement_is_rejected() {
        assert!(Skoml::parse("frobnicate the widget\n", "x").is_err());
    }
}
