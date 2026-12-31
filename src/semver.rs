//! semver.rs — version parsing, requirement ranges (`^`, `~`, comparisons,
//! hyphen ranges, `x` wildcards, `||` unions) and platform markers
//! (`os = "linux"`, target triples) used by the solver.

use std::cmp::Ordering;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemError(pub String);

impl fmt::Display for SemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "version error: {}", self.0)
    }
}

impl std::error::Error for SemError {}

// ===========================================================================
// Version
// ===========================================================================

#[derive(Debug, Clone)]
pub struct Version {
    /// u32, not u16: noto-fonts is versioned `20201206`. A date is a
    /// version, and a package the parser refuses is a package the whole
    /// index refuses to build.
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub pre: String,
    pub build: String,
    /// Components past the third. Real projects ship them — alsa-lib is
    /// `1.2.16.1`, not `1.2` — so they are kept and compared, rather
    /// than the version being rejected outright.
    pub extra: Vec<u32>,
}

/// Build metadata is ignored for equality (SemVer 2.0 §10).
impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Version {}

impl Version {
    pub fn new(major: u32, minor: u32, patch: u32) -> Self {
        Version { major, minor, patch, pre: String::new(), build: String::new(), extra: Vec::new() }
    }

    pub fn parse(s: &str) -> Result<Version, SemError> {
        let s = s.trim();
        let (core, build) = match s.split_once('+') {
            Some((c, b)) => (c, b),
            None => (s, ""),
        };
        let (core, pre) = match core.split_once('-') {
            Some((c, p)) => (c, p),
            None => (core, ""),
        };
        let mut it = core.split('.');
        let mut next = |what: &str| -> Result<u32, SemError> {
            let t = it
                .next()
                .ok_or_else(|| SemError(format!("missing {what} in '{s}'")))?;
            t.parse::<u32>()
                .map_err(|_| SemError(format!("bad number '{t}' in '{s}'")))
        };
        let major = next("major")?;
        let minor = next("minor").unwrap_or(0);
        let patch = next("patch").unwrap_or(0);
        let mut extra = Vec::new();
        for t in it {
            extra.push(
                t.parse::<u32>()
                    .map_err(|_| SemError(format!("bad number '{t}' in '{s}'")))?,
            );
        }
        Ok(Version {
            major,
            minor,
            patch,
            pre: pre.to_string(),
            build: build.to_string(),
            extra,
        })
    }

    /// Parse a *partial* version used inside ranges: "1", "1.2", "1.2.3",
    /// "1.2.x", "1.*", "1.0.0-beta". Returns (version, specificity) where
    /// specificity is the number of numeric components specified (0..=3).
    pub fn parse_partial(s: &str) -> Result<(Version, u8), SemError> {
        let s = s.trim().trim_start_matches('v');
        if s.is_empty() || s == "*" {
            return Ok((Version::new(0, 0, 0), 0));
        }
        let core = s.split(['-', '+']).next().unwrap_or(s);
        let mut parts = core.split('.');
        let mut nums = [0u32; 3];
        let mut spec = 0u8;
        for (i, p) in parts.by_ref().enumerate() {
            if i >= 3 {
                break;
            }
            if p == "x" || p == "X" || p == "*" {
                break;
            }
            if p.is_empty() {
                break;
            }
            nums[i] = p
                .parse::<u32>()
                .map_err(|_| SemError(format!("bad version component '{p}'")))?;
            spec = i as u8 + 1;
        }
        if spec == 0 {
            return Ok((Version::new(0, 0, 0), 0));
        }
        // Carry pre-release / build metadata through (e.g. ">=1.0.0-alpha").
        let (core2, pre, build) = match s.split_once('-') {
            Some((c, p)) => match p.split_once('+') {
                Some((p, b)) => (c, p, b),
                None => (c, p, ""),
            },
            None => match s.split_once('+') {
                Some((c, b)) => (c, "", b),
                None => (s, "", ""),
            },
        };
        let _ = core2;
        Ok((
            Version {
                major: nums[0],
                minor: nums[1],
                patch: nums[2],
                pre: pre.to_string(),
                build: build.to_string(),
                extra: Vec::new(),
            },
            spec,
        ))
    }

    pub fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }
}

/// SemVer 2.0 precedence: numeric triple, then pre-release (empty sorts
/// *after* any pre-release), build metadata ignored.
impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then(self.minor.cmp(&other.minor))
            .then(self.patch.cmp(&other.patch))
            .then_with(|| cmp_extra(&self.extra, &other.extra))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => cmp_prerelease(&self.pre, &other.pre),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Missing components count as zero, so `1.2.16` < `1.2.16.1`.
fn cmp_extra(a: &[u32], b: &[u32]) -> Ordering {
    for i in 0..a.len().max(b.len()) {
        let ord = a.get(i).copied().unwrap_or(0).cmp(&b.get(i).copied().unwrap_or(0));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

fn cmp_prerelease(a: &str, b: &str) -> Ordering {
    let mut ai = a.split('.');
    let mut bi = b.split('.');
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
                    (Ok(xn), Ok(yn)) => xn.cmp(&yn),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => x.cmp(y),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        for c in &self.extra {
            write!(f, ".{c}")?;
        }
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre)?;
        }
        if !self.build.is_empty() {
            write!(f, "+{}", self.build)?;
        }
        Ok(())
    }
}

// ===========================================================================
// Requirement ranges
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cmp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
}

#[derive(Debug, Clone)]
struct Comparator {
    op: Cmp,
    ver: Version,
}

#[derive(Debug, Clone)]
pub struct Range {
    /// Disjunction of conjunctions: `clauses[0] || clauses[1] || …`
    clauses: Vec<Vec<Comparator>>,
    /// True for `*` / empty requirements.
    any: bool,
}

impl Range {
    pub fn any() -> Range {
        Range { clauses: Vec::new(), any: true }
    }

    pub fn is_any(&self) -> bool {
        self.any
    }

    pub fn parse(s: &str) -> Result<Range, SemError> {
        let s = s.trim();
        if s.is_empty() || s == "*" {
            return Ok(Range::any());
        }
        let mut clauses = Vec::new();
        for alt in s.split("||") {
            clauses.push(parse_clause(alt.trim())?);
        }
        Ok(Range { clauses, any: false })
    }

    pub fn matches(&self, v: &Version) -> bool {
        if self.any {
            // `*` never selects pre-releases (matches cargo semantics).
            return !v.is_prerelease();
        }
        // Pre-releases only match if some comparator explicitly names a
        // pre-release with the same [major, minor, patch] triple.
        let pre_ok = self.clauses.iter().any(|cl| {
            cl.iter()
                .any(|c| c.ver.is_prerelease() && same_triple(&c.ver, v))
        });
        if v.is_prerelease() && !pre_ok {
            return false;
        }
        self.clauses.iter().any(|cl| cl.iter().all(|c| eval(c, v)))
    }

    /// Lower/upper bounds if representable (used for diagnostics).
    pub fn describe(&self) -> String {
        if self.any {
            return "*".into();
        }
        let mut parts = Vec::new();
        for cl in &self.clauses {
            let s: Vec<String> = cl
                .iter()
                .map(|c| {
                    let op = match c.op {
                        Cmp::Lt => "<",
                        Cmp::Le => "<=",
                        Cmp::Gt => ">",
                        Cmp::Ge => ">=",
                        Cmp::Eq => "=",
                    };
                    format!("{op}{}", c.ver)
                })
                .collect();
            parts.push(s.join(" "));
        }
        parts.join(" || ")
    }
}

fn same_triple(a: &Version, b: &Version) -> bool {
    a.major == b.major && a.minor == b.minor && a.patch == b.patch
}

fn eval(c: &Comparator, v: &Version) -> bool {
    let ord = v.cmp(&c.ver);
    match c.op {
        Cmp::Lt => ord == Ordering::Less,
        Cmp::Le => ord != Ordering::Greater,
        Cmp::Gt => ord == Ordering::Greater,
        Cmp::Ge => ord != Ordering::Less,
        Cmp::Eq => ord == Ordering::Equal,
    }
}

fn parse_clause(text: &str) -> Result<Vec<Comparator>, SemError> {
    // Hyphen range: "1.2.3 - 1.5.0"
    if let Some((lo, hi)) = text.split_once(" - ") {
        let (lv, lspec) = Version::parse_partial(lo)?;
        let _ = lspec;
        let (hv, hspec) = Version::parse_partial(hi)?;
        let mut out = vec![Comparator { op: Cmp::Ge, ver: lv }];
        // upper bound inclusive when the hi version is fully specified
        out.push(Comparator {
            op: if hspec == 3 { Cmp::Le } else { Cmp::Lt },
            ver: if hspec == 3 {
                hv
            } else {
                Version::new(hv.major, hv.minor + if hspec == 1 { 1 } else { 0 }, 0)
            },
        });
        return Ok(out);
    }

    let mut out = Vec::new();
    for tok in text.split(|c: char| c.is_whitespace() || c == ',') {
        if tok.is_empty() {
            continue;
        }
        out.extend(parse_token(tok)?);
    }
    if out.is_empty() {
        return Err(SemError(format!("empty requirement '{text}'")));
    }
    Ok(out)
}

fn parse_token(tok: &str) -> Result<Vec<Comparator>, SemError> {
    if tok == "*" {
        return Ok(Vec::new());
    }

    let (op_str, rest) = if let Some(r) = tok.strip_prefix(">=") {
        (Cmp::Ge, r)
    } else if let Some(r) = tok.strip_prefix("<=") {
        (Cmp::Le, r)
    } else if let Some(r) = tok.strip_prefix('>') {
        (Cmp::Gt, r)
    } else if let Some(r) = tok.strip_prefix('<') {
        (Cmp::Lt, r)
    } else if let Some(r) = tok.strip_prefix('=') {
        (Cmp::Eq, r)
    } else if let Some(r) = tok.strip_prefix('^') {
        return caret(r);
    } else if let Some(r) = tok.strip_prefix('~') {
        return tilde(r);
    } else {
        // bare version: X-ranges (1.2.x) stay ranges, otherwise caret
        if tok.split('.').any(|p| p == "x" || p == "X" || p == "*") {
            return x_range(tok);
        }
        (Cmp::Ge, tok)
    };

    // `>=1.2` style: partial versions need expansion (npm X-range rules).
    let bare = tok.starts_with('>') || tok.starts_with('<') || tok.starts_with('=');
    if bare {
        let (v, spec) = Version::parse_partial(rest)?;
        if spec == 0 {
            return Ok(vec![]);
        }
        // Upper bound for a partial version: 1 => 2.0.0, 1.2 => 1.3.0
        let upper = |v: &Version, spec: u8| -> Version {
            match spec {
                1 => Version::new(v.major + 1, 0, 0),
                _ => Version::new(v.major, v.minor + 1, 0),
            }
        };
        let cmps = match op_str {
            Cmp::Ge => vec![Comparator { op: Cmp::Ge, ver: v }],
            // >1.2 => >=1.3.0 (npm); >1.2.3 => >1.2.3
            Cmp::Gt => {
                if spec == 3 {
                    vec![Comparator { op: Cmp::Gt, ver: v }]
                } else {
                    let u = upper(&v, spec);
                    vec![Comparator { op: Cmp::Ge, ver: u }]
                }
            }
            // <2.0 => <2.0.0
            Cmp::Lt => vec![Comparator { op: Cmp::Lt, ver: v }],
            // <=1.2 => <1.3.0 (npm); <=1.2.3 => <=1.2.3
            Cmp::Le => {
                if spec == 3 {
                    vec![Comparator { op: Cmp::Le, ver: v }]
                } else {
                    let u = upper(&v, spec);
                    vec![Comparator { op: Cmp::Lt, ver: u }]
                }
            }
            // =1.2 => >=1.2.0 <1.3.0 ; =1.2.3 => ==1.2.3
            Cmp::Eq => {
                if spec == 3 {
                    vec![Comparator { op: Cmp::Eq, ver: v }]
                } else {
                    let u = upper(&v, spec);
                    vec![
                        Comparator { op: Cmp::Ge, ver: v },
                        Comparator { op: Cmp::Lt, ver: u },
                    ]
                }
            }
        };
        return Ok(cmps);
    }

    // ^ / ~ already stripped above; here: bare version = caret.
    caret(rest)
}

/// `^1.2.3` — compatible-with: the leftmost non-zero component bounds the
/// upper end (`^1.2.3 => <2.0.0`, `^0.2.3 => <0.3.0`, `^0.0.3 => <0.0.4`).
fn caret(rest: &str) -> Result<Vec<Comparator>, SemError> {
    let (v, spec) = Version::parse_partial(rest)?;
    if spec == 0 {
        return Ok(vec![]);
    }
    let lo = v.clone();
    let hi = if v.major > 0 {
        Version::new(v.major + 1, 0, 0)
    } else if spec >= 2 && v.minor > 0 {
        Version::new(0, v.minor + 1, 0)
    } else if spec >= 3 {
        Version::new(0, 0, v.patch + 1)
    } else if spec == 2 {
        // ^0.0 => >=0.0.0 <0.1.0
        Version::new(0, 1, 0)
    } else {
        // ^0 => >=0.0.0 <1.0.0
        Version::new(1, 0, 0)
    };
    Ok(vec![Comparator { op: Cmp::Ge, ver: lo }, Comparator { op: Cmp::Lt, ver: hi }])
}

/// `1.2.x` / `1.x` / `1.*` — inclusive of the partial, exclusive of the
/// next component (`1.2.x => >=1.2.0 <1.3.0`).
fn x_range(tok: &str) -> Result<Vec<Comparator>, SemError> {
    let (v, spec) = Version::parse_partial(tok)?;
    if spec == 0 {
        return Ok(vec![]);
    }
    let lo = v.clone();
    let hi = if spec == 1 {
        Version::new(v.major + 1, 0, 0)
    } else {
        Version::new(v.major, v.minor + 1, 0)
    };
    Ok(vec![Comparator { op: Cmp::Ge, ver: lo }, Comparator { op: Cmp::Lt, ver: hi }])
}

fn tilde(rest: &str) -> Result<Vec<Comparator>, SemError> {
    let (v, spec) = Version::parse_partial(rest)?;
    let lo = v.clone();
    let hi = match spec {
        0 => return Ok(vec![]),
        1 => Version::new(v.major + 1, 0, 0),
        _ => Version::new(v.major, v.minor + 1, 0),
    };
    Ok(vec![Comparator { op: Cmp::Ge, ver: lo }, Comparator { op: Cmp::Lt, ver: hi }])
}

// ===========================================================================
// Platform markers
// ===========================================================================

/// The machine we are resolving for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    pub os: String,
    pub arch: String,
    pub libc: String,
}

impl Platform {
    /// Detect from the compilation target at build time.
    pub fn host() -> Platform {
        let os = if cfg!(target_os = "linux") {
            "linux"
        } else if cfg!(target_os = "macos") {
            "macos"
        } else if cfg!(target_os = "windows") {
            "windows"
        } else if cfg!(target_os = "freebsd") {
            "freebsd"
        } else {
            "unknown"
        };
        let arch = if cfg!(target_arch = "x86_64") {
            "x86_64"
        } else if cfg!(target_arch = "aarch64") {
            "aarch64"
        } else if cfg!(target_arch = "x86") {
            "x86"
        } else if cfg!(target_arch = "arm") {
            "arm"
        } else {
            "unknown"
        };
        let libc = if cfg!(target_env = "musl") {
            "musl"
        } else if cfg!(target_os = "linux") {
            "glibc"
        } else if cfg!(target_os = "windows") {
            "msvc"
        } else if cfg!(target_os = "macos") {
            "libsystem"
        } else {
            "unknown"
        };
        Platform { os: os.into(), arch: arch.into(), libc: libc.into() }
    }

    /// Parse an explicit `--target x86_64-unknown-linux-gnu` triple.
    pub fn from_triple(triple: &str) -> Platform {
        let arch = triple.split('-').next().unwrap_or("unknown").to_string();
        let os = if triple.contains("linux") {
            "linux"
        } else if triple.contains("darwin") || triple.contains("macos") {
            "macos"
        } else if triple.contains("windows") {
            "windows"
        } else if triple.contains("freebsd") {
            "freebsd"
        } else {
            "unknown"
        };
        let libc = if triple.contains("musl") {
            "musl"
        } else if triple.contains("gnu") {
            "glibc"
        } else if triple.contains("msvc") {
            "msvc"
        } else if triple.contains("darwin") {
            "libsystem"
        } else {
            "unknown"
        };
        Platform { os: os.into(), arch, libc: libc.into() }
    }
}

impl std::fmt::Display for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}-{}-{}", self.arch, self.os, self.libc)
    }
}

/// A dependency platform marker: comma-separated predicates that must all
/// hold. Empty marker = unconditional dependency.
///
/// Grammar accepted:
///   os = "linux" | os != "macos" | arch = "aarch64" | libc = "musl"
///   cfg(os = "linux")                  (wrapper is accepted and ignored)
///   x86_64-unknown-linux-gnu           (target triple shorthand)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Marker {
    preds: Vec<(String, bool, String)>, // (key, negated, value)
}

impl Marker {
    pub fn none() -> Marker {
        Marker { preds: Vec::new() }
    }

    pub fn is_none(&self) -> bool {
        self.preds.is_empty()
    }

    pub fn parse(s: &str) -> Result<Marker, SemError> {
        let s = s.trim();
        if s.is_empty() {
            return Ok(Marker::none());
        }
        // target-triple shorthand
        if s.contains('-') && !s.contains('=') {
            let p = Platform::from_triple(s);
            return Ok(Marker {
                preds: vec![
                    ("os".into(), false, p.os),
                    ("arch".into(), false, p.arch),
                ],
            });
        }
        let mut body = s;
        if let Some(inner) = body.strip_prefix("cfg(") {
            body = inner.strip_suffix(')').unwrap_or(inner);
        }
        let mut preds = Vec::new();
        for part in body.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (key, rest, negated_op) = if let Some((k, r)) = part.split_once("!=") {
                (k, r, true)
            } else if let Some((k, r)) = part.split_once('=') {
                (k, r, false)
            } else {
                return Err(SemError(format!("bad marker predicate '{part}'")));
            };
            let key = key.trim().to_string();
            let rest = rest.trim();
            let (negated, val) = if negated_op {
                (true, rest)
            } else if let Some(v) = rest.strip_prefix('!') {
                (true, v)
            } else {
                (false, rest)
            };
            let val = val.trim().trim_matches('"').to_string();
            if key != "os" && key != "arch" && key != "libc" {
                return Err(SemError(format!("unknown marker key '{key}'")));
            }
            preds.push((key, negated, val));
        }
        Ok(Marker { preds })
    }

    /// Conjunction of two markers (`a AND b`).
    pub fn combine(a: Marker, b: Marker) -> Marker {
        if a.is_none() {
            return b;
        }
        if b.is_none() {
            return a;
        }
        Marker { preds: a.preds.into_iter().chain(b.preds).collect() }
    }

    pub fn matches(&self, p: &Platform) -> bool {
        self.preds.iter().all(|(key, negated, val)| {
            let actual = match key.as_str() {
                "os" => &p.os,
                "arch" => &p.arch,
                _ => &p.libc,
            };
            let eq = actual == val;
            if *negated {
                !eq
            } else {
                eq
            }
        })
    }
}

impl std::fmt::Display for Marker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let parts: Vec<String> = self
            .preds
            .iter()
            .map(|(k, neg, v)| {
                if *neg {
                    format!("{k} != \"{v}\"")
                } else {
                    format!("{k} = \"{v}\"")
                }
            })
            .collect();
        f.write_str(&parts.join(", "))
    }
}

/// Textual round-trip form of a marker (used when lifting manifests into
/// the binary index).
pub fn marker_debug_string(m: &Marker) -> String {
    m.to_string()
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn parse_and_order_versions() {
        assert!(v("1.2.3") < v("1.2.4"));
        assert!(v("1.2.3") < v("1.10.0"));
        assert!(v("1.0.0-alpha") < v("1.0.0"));
        assert!(v("1.0.0-alpha.1") < v("1.0.0-alpha.beta"));
        assert!(v("1.0.0-rc.1") < v("1.0.0"));
        assert_eq!(v("1.2.3+build"), v("1.2.3"));
    }

    #[test]
    fn four_component_versions_parse_and_order() {
        // alsa-lib ships 1.2.16.1, and a version the parser refuses is a
        // package the whole index refuses to build.
        assert_eq!(v("1.2.16.1").to_string(), "1.2.16.1");
        assert!(v("1.2.16") < v("1.2.16.1"));
        assert!(v("1.2.16.2") > v("1.2.16.1"));
        assert!(v("1.2.16.1") < v("1.2.17"));
        assert!(Version::parse("x.y.z").is_err(), "a letter is still an error");
        // A date is a version too: noto-fonts ships `20201206`.
        assert_eq!(v("20201206").major, 20201206);
        assert!(v("20201206") > v("2.7"));
    }

    #[test]
    fn caret_ranges() {
        let r = Range::parse("^1.2.3").unwrap();
        assert!(r.matches(&v("1.2.3")));
        assert!(r.matches(&v("1.9.9")));
        assert!(!r.matches(&v("2.0.0")));
        assert!(!r.matches(&v("1.2.2")));

        let r = Range::parse("^0.2.3").unwrap();
        assert!(r.matches(&v("0.2.9")));
        assert!(!r.matches(&v("0.3.0")));

        let r = Range::parse("^0.0.3").unwrap();
        assert!(r.matches(&v("0.0.3")));
        assert!(!r.matches(&v("0.0.4")));
    }

    #[test]
    fn tilde_and_comparisons() {
        let r = Range::parse("~1.2.3").unwrap();
        assert!(r.matches(&v("1.2.9")));
        assert!(!r.matches(&v("1.3.0")));

        let r = Range::parse(">=1.0 <2.0").unwrap();
        assert!(r.matches(&v("1.5.0")));
        assert!(!r.matches(&v("2.0.0")));
        assert!(!r.matches(&v("0.9.0")));

        let r = Range::parse(">=1.0, <2.0").unwrap();
        assert!(r.matches(&v("1.0.0")));

        let r = Range::parse("1.2.x").unwrap();
        assert!(r.matches(&v("1.2.99")));
        assert!(!r.matches(&v("1.3.0")));

        let r = Range::parse("1.2.3 - 1.5.0").unwrap();
        assert!(r.matches(&v("1.4.0")));
        assert!(r.matches(&v("1.5.0")));
        assert!(!r.matches(&v("1.5.1")));
    }

    #[test]
    fn unions_and_star() {
        let r = Range::parse("^1.0 || ^2.0").unwrap();
        assert!(r.matches(&v("1.5.0")));
        assert!(r.matches(&v("2.5.0")));
        assert!(!r.matches(&v("3.0.0")));

        let r = Range::parse("*").unwrap();
        assert!(r.matches(&v("9.9.9")));
        assert!(!r.matches(&v("1.0.0-beta")), "star excludes pre-releases");
    }

    #[test]
    fn prerelease_matching() {
        let r = Range::parse(">=1.0.0-alpha <2.0.0").unwrap();
        // same [major, minor, patch] as the comparator's pre-release: allowed
        assert!(r.matches(&v("1.0.0-beta")));
        assert!(r.matches(&v("1.0.0-rc")));
        // different triple: pre-releases never sneak in
        assert!(!r.matches(&v("1.1.0-rc")));
        assert!(r.matches(&v("1.0.0")));
    }

    #[test]
    fn markers() {
        let m = Marker::parse("os = \"linux\"").unwrap();
        assert!(m.matches(&Platform::host()) == (Platform::host().os == "linux"));

        let m = Marker::parse("os != \"windows\", arch = \"aarch64\"").unwrap();
        let p = Platform { os: "linux".into(), arch: "aarch64".into(), libc: "glibc".into() };
        assert!(m.matches(&p));
        let p2 = Platform { os: "windows".into(), arch: "aarch64".into(), libc: "msvc".into() };
        assert!(!m.matches(&p2));

        let m = Marker::parse("x86_64-unknown-linux-gnu").unwrap();
        let p = Platform { os: "linux".into(), arch: "x86_64".into(), libc: "glibc".into() };
        assert!(m.matches(&p));
        let p2 = Platform { os: "macos".into(), arch: "x86_64".into(), libc: "libsystem".into() };
        assert!(!m.matches(&p2));

        assert!(Marker::parse("").unwrap().is_none());
        assert!(Marker::parse("cfg(os = \"macos\")").unwrap().matches(&Platform {
            os: "macos".into(),
            arch: "aarch64".into(),
            libc: "libsystem".into()
        }));
    }

    #[test]
    fn platform_triple_roundtrip() {
        let p = Platform::from_triple("aarch64-unknown-linux-musl");
        assert_eq!(p.arch, "aarch64");
        assert_eq!(p.os, "linux");
        assert_eq!(p.libc, "musl");
    }
}
