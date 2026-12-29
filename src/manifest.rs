//! manifest.rs — `pkg.toml` parsing.
//!
//! Contains a minimal, allocation-conscious TOML 1.0 subset reader written
//! from scratch (no `toml` crate): tables, dotted keys, quoted keys (needed
//! for `[target.'cfg(os = "linux")'.dependencies]`), arrays, inline tables,
//! strings, integers, floats and booleans.
//!
//! On top of it sits the typed [`Manifest`] — the human-written, declarative
//! half of skid's manifest/lockfile split.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use crate::semver::{Marker, SemError};

// ===========================================================================
// Errors
// ===========================================================================

#[derive(Debug)]
pub struct TomlError {
    pub msg: String,
    pub line: usize,
}

impl fmt::Display for TomlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pkg.toml:{}: {}", self.line, self.msg)
    }
}

impl std::error::Error for TomlError {}

// ===========================================================================
// Generic mini-TOML value model
// ===========================================================================

#[derive(Debug, Clone)]
pub enum Value {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Array(Vec<Value>),
    Table(Table),
}

/// Order-preserving table.
#[derive(Debug, Clone, Default)]
pub struct Table {
    entries: Vec<(String, Value)>,
}

impl Table {
    fn get(&self, key: &str) -> Option<&Value> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        self.entries.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn get_str(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(Value::Str(s)) => Some(s),
            _ => None,
        }
    }

    fn insert(&mut self, key: String, val: Value) {
        if let Some(slot) = self.entries.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = val;
        } else {
            self.entries.push((key, val));
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &Value)> {
        self.entries.iter().map(|(k, v)| (k, v))
    }
}

// ===========================================================================
// Parser
// ===========================================================================

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    line: usize,
}

type PResult<T> = Result<T, TomlError>;

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Parser { b: s.as_bytes(), i: 0, line: 1 }
    }

    fn err<T>(&self, msg: impl Into<String>) -> PResult<T> {
        Err(TomlError { msg: msg.into(), line: self.line })
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    #[inline]
    fn peek_at(&self, off: usize) -> Option<u8> {
        self.b.get(self.i + off).copied()
    }

    #[inline]
    fn bump(&mut self) {
        if self.peek() == Some(b'\n') {
            self.line += 1;
        }
        self.i += 1;
    }

    fn eof(&self) -> bool {
        self.i >= self.b.len()
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(b' ') | Some(b'\t')) {
            self.i += 1;
        }
    }

    /// Whitespace, newlines and `#` comments between statements.
    fn skip_trivia(&mut self) {
        loop {
            match self.peek() {
                Some(b' ') | Some(b'\t') | Some(b'\r') => self.i += 1,
                Some(b'\n') => self.bump(),
                Some(b'#') => {
                    while !self.eof() && self.peek() != Some(b'\n') {
                        self.i += 1;
                    }
                }
                _ => break,
            }
        }
    }

    /// Consume the rest of the line after a statement (comment allowed).
    fn end_of_statement(&mut self) -> PResult<()> {
        self.skip_inline_ws();
        match self.peek() {
            None => Ok(()),
            Some(b'#') => {
                while !self.eof() && self.peek() != Some(b'\n') {
                    self.i += 1;
                }
                Ok(())
            }
            Some(b'\n') => {
                self.bump();
                Ok(())
            }
            Some(b'\r') if self.peek_at(1) == Some(b'\n') => {
                self.i += 2;
                self.line += 1;
                Ok(())
            }
            Some(c) => self.err(format!("unexpected '{}'", c as char)),
        }
    }

    fn parse_document(&mut self) -> PResult<Table> {
        let mut root = Table::default();
        let mut cur_path: Vec<String> = Vec::new();

        loop {
            self.skip_trivia();
            if self.eof() {
                break;
            }
            if self.peek() == Some(b'[') {
                self.bump();
                let is_array = self.peek() == Some(b'[');
                if is_array {
                    self.bump();
                }
                let path = self.parse_key_path()?;
                self.skip_inline_ws();
                if self.peek() != Some(b']') {
                    return self.err("expected ']' closing table header");
                }
                self.bump();
                if is_array {
                    if self.peek() != Some(b']') {
                        return self.err("expected ']]' closing array-of-tables header");
                    }
                    self.bump();
                }
                self.end_of_statement()?;

                if is_array {
                    ensure_array_table(&mut root, &path)?;
                } else {
                    ensure_table(&mut root, &path)?;
                }
                cur_path = path;
            } else {
                let key_path = self.parse_key_path()?;
                self.skip_inline_ws();
                if self.peek() != Some(b'=') {
                    return self.err("expected '=' after key");
                }
                self.bump();
                self.skip_inline_ws();
                let val = self.parse_value()?;
                self.end_of_statement()?;

                let mut full = cur_path.clone();
                full.extend(key_path);
                insert_path(&mut root, &full, val)?;
            }
        }
        Ok(root)
    }

    /// `bare`, `"quoted"` or `'literal'` segments separated by dots.
    fn parse_key_path(&mut self) -> PResult<Vec<String>> {
        let mut out = Vec::new();
        loop {
            self.skip_inline_ws();
            let seg = match self.peek() {
                Some(b'"') | Some(b'\'') => self.parse_string()?,
                Some(c) if is_bare_key(c) => {
                    let start = self.i;
                    while matches!(self.peek(), Some(c) if is_bare_key(c)) {
                        self.i += 1;
                    }
                    String::from_utf8_lossy(&self.b[start..self.i]).into_owned()
                }
                Some(c) => return self.err(format!("invalid key character '{}'", c as char)),
                None => return self.err("unexpected end of file in key"),
            };
            out.push(seg);
            self.skip_inline_ws();
            if self.peek() == Some(b'.') {
                self.bump();
                continue;
            }
            break;
        }
        Ok(out)
    }

    fn parse_string(&mut self) -> PResult<String> {
        let quote = self.peek().unwrap();
        // triple-quoted (multiline) strings
        if self.peek_at(1) == Some(quote) && self.peek_at(2) == Some(quote) {
            self.i += 3;
            let start = self.i;
            while !(self.peek() == Some(quote)
                && self.peek_at(1) == Some(quote)
                && self.peek_at(2) == Some(quote))
            {
                if self.eof() {
                    return self.err("unterminated multiline string");
                }
                self.bump();
            }
            let s = String::from_utf8_lossy(&self.b[start..self.i]).into_owned();
            self.i += 3;
            return Ok(s.trim_start_matches('\n').to_string());
        }

        self.bump(); // opening quote
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return self.err("unterminated string"),
                Some(c) if c == quote => {
                    self.bump();
                    return Ok(out);
                }
                Some(b'\\') if quote == b'"' => {
                    self.bump();
                    let esc = self.peek().ok_or(TomlError {
                        msg: "unterminated escape".into(),
                        line: self.line,
                    })?;
                    self.bump();
                    match esc {
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'0' => out.push('\0'),
                        b'u' | b'U' => {
                            let width = if esc == b'u' { 4 } else { 8 };
                            let mut cp = 0u32;
                            for _ in 0..width {
                                let h = self.peek().ok_or(TomlError {
                                    msg: "bad unicode escape".into(),
                                    line: self.line,
                                })?;
                                self.bump();
                                cp = (cp << 4)
                                    | (h as char)
                                        .to_digit(16)
                                        .ok_or(TomlError {
                                            msg: "bad unicode escape".into(),
                                            line: self.line,
                                        })?;
                            }
                            out.push(
                                char::from_u32(cp).ok_or(TomlError {
                                    msg: "invalid unicode scalar".into(),
                                    line: self.line,
                                })?,
                            );
                        }
                        other => {
                            return self.err(format!("unknown escape '\\{}'", other as char))
                        }
                    }
                }
                Some(_) => {
                    // copy one UTF-8 scalar
                    let ch = std::str::from_utf8(&self.b[self.i..])
                        .ok()
                        .and_then(|s| s.chars().next())
                        .ok_or(TomlError {
                            msg: "invalid UTF-8 in string".into(),
                            line: self.line,
                        })?;
                    out.push(ch);
                    self.i += ch.len_utf8();
                }
            }
        }
    }

    fn parse_value(&mut self) -> PResult<Value> {
        match self.peek() {
            Some(b'"') | Some(b'\'') => Ok(Value::Str(self.parse_string()?)),
            Some(b'[') => {
                self.bump();
                let mut arr = Vec::new();
                loop {
                    self.skip_trivia();
                    if self.peek() == Some(b']') {
                        self.bump();
                        break;
                    }
                    if self.eof() {
                        return self.err("unterminated array");
                    }
                    arr.push(self.parse_value()?);
                    self.skip_trivia();
                    if self.peek() == Some(b',') {
                        self.bump();
                        continue;
                    }
                    self.skip_trivia();
                    if self.peek() == Some(b']') {
                        self.bump();
                        break;
                    }
                    return self.err("expected ',' or ']' in array");
                }
                Ok(Value::Array(arr))
            }
            Some(b'{') => {
                self.bump();
                let mut t = Table::default();
                loop {
                    self.skip_inline_ws();
                    if self.peek() == Some(b'}') {
                        self.bump();
                        break;
                    }
                    if self.eof() {
                        return self.err("unterminated inline table");
                    }
                    let key = self.parse_key_path()?;
                    self.skip_inline_ws();
                    if self.peek() != Some(b'=') {
                        return self.err("expected '=' in inline table");
                    }
                    self.bump();
                    self.skip_inline_ws();
                    let val = self.parse_value()?;
                    insert_path(&mut t, &key, val)?;
                    self.skip_inline_ws();
                    if self.peek() == Some(b',') {
                        self.bump();
                        continue;
                    }
                    if self.peek() == Some(b'}') {
                        self.bump();
                        break;
                    }
                    return self.err("expected ',' or '}' in inline table");
                }
                Ok(Value::Table(t))
            }
            _ => {
                let start = self.i;
                while let Some(c) = self.peek() {
                    match c {
                        b',' | b']' | b'}' | b'\n' | b'#' => break,
                        b'\r' if self.peek_at(1) == Some(b'\n') => break,
                        _ => {
                            self.i += 1;
                        }
                    }
                }
                let raw = String::from_utf8_lossy(&self.b[start..self.i]).trim().to_string();
                if raw.is_empty() {
                    return self.err("expected a value");
                }
                parse_scalar(&raw).ok_or(TomlError {
                    msg: format!("cannot parse value '{raw}'"),
                    line: self.line,
                })
            }
        }
    }
}

fn is_bare_key(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

fn parse_scalar(raw: &str) -> Option<Value> {
    match raw {
        "true" => return Some(Value::Bool(true)),
        "false" => return Some(Value::Bool(false)),
        _ => {}
    }
    let cleaned = raw.replace('_', "");
    if let Ok(n) = cleaned.parse::<i64>() {
        return Some(Value::Int(n));
    }
    if cleaned.contains('.') || cleaned.contains('e') || cleaned.contains('E') {
        if let Ok(f) = cleaned.parse::<f64>() {
            return Some(Value::Float(f));
        }
    }
    // bare (unquoted) string — tolerated for hand-written manifests
    Some(Value::Str(raw.to_string()))
}

fn ensure_table<'t>(root: &'t mut Table, path: &[String]) -> PResult<&'t mut Table> {
    let mut cur = root;
    for seg in path {
        let needs = !matches!(cur.get(seg), Some(Value::Table(_)));
        if needs {
            cur.insert(seg.clone(), Value::Table(Table::default()));
        }
        cur = match cur.get_mut(seg) {
            Some(Value::Table(t)) => t,
            _ => return Err(TomlError { msg: format!("'{seg}' is not a table"), line: 0 }),
        };
    }
    Ok(cur)
}

fn ensure_array_table(root: &mut Table, path: &[String]) -> PResult<()> {
    let (last, parents) = path.split_last().ok_or(TomlError {
        msg: "empty array-of-tables header".into(),
        line: 0,
    })?;
    let parent = ensure_table(root, parents)?;
    let needs = !matches!(parent.get(last), Some(Value::Array(_)));
    if needs {
        parent.insert(last.clone(), Value::Array(Vec::new()));
    }
    match parent.get_mut(last) {
        Some(Value::Array(arr)) => {
            arr.push(Value::Table(Table::default()));
            Ok(())
        }
        _ => Err(TomlError { msg: format!("'{last}' is not an array of tables"), line: 0 }),
    }
}

/// Walk/create `path` inside `root` (arrays resolve to their last table
/// element, i.e. the table currently being filled) and insert `val`.
fn insert_path(root: &mut Table, path: &[String], val: Value) -> PResult<()> {
    let (last, parents) = path.split_last().ok_or(TomlError {
        msg: "empty key path".into(),
        line: 0,
    })?;
    let cur = ensure_table(root, parents)?;
    cur.insert(last.clone(), val);
    Ok(())
}

/// Fetch a nested table by dotted path (`["target", "cfg(...)", "deps"]`),
/// resolving array-of-tables to their last element.
fn walk<'t>(root: &'t Table, path: &[&str]) -> Option<&'t Table> {
    let mut cur = root;
    for seg in path {
        match cur.get(seg)? {
            Value::Table(t) => cur = t,
            Value::Array(arr) => match arr.last()? {
                Value::Table(t) => cur = t,
                _ => return None,
            },
            _ => return None,
        }
    }
    Some(cur)
}

// ===========================================================================
// Typed manifest
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepKind {
    Normal,
    Dev,
    Build,
}

#[derive(Debug, Clone)]
pub struct DepSpec {
    pub name: String,
    /// Version requirement text (parsed by the solver on demand).
    pub req: String,
    pub optional: bool,
    pub features: Vec<String>,
    pub default_features: bool,
    pub kind: DepKind,
    pub marker: Marker,
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub name: String,
    pub version: String,
    pub description: Option<String>,
    pub license: Option<String>,
    pub deps: Vec<DepSpec>,
    /// feature name -> members (other features or `dep:` names)
    pub features: Vec<(String, Vec<String>)>,
    /// Default registry base URL (`[skid] registry = ...`).
    pub registry: Option<String>,
    /// Optional index override (`[skid] index = ...`).
    pub index: Option<String>,
}

#[derive(Debug)]
pub struct ManifestError(pub String);

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "manifest error: {}", self.0)
    }
}

impl std::error::Error for ManifestError {}

impl From<TomlError> for ManifestError {
    fn from(e: TomlError) -> Self {
        ManifestError(e.to_string())
    }
}

impl From<SemError> for ManifestError {
    fn from(e: SemError) -> Self {
        ManifestError(e.to_string())
    }
}

impl Manifest {
    pub fn parse(text: &str) -> Result<Manifest, ManifestError> {
        let root = Parser::new(text).parse_document()?;

        let pkg = walk(&root, &["package"]).ok_or_else(|| ManifestError("missing [package]".into()))?;
        let name = pkg
            .get_str("name")
            .ok_or_else(|| ManifestError("missing package.name".into()))?
            .to_string();
        let version = pkg
            .get_str("version")
            .ok_or_else(|| ManifestError("missing package.version".into()))?
            .to_string();
        // validate early so bad versions fail at parse time
        crate::semver::Version::parse(&version)
            .map_err(|e| ManifestError(format!("package.version: {e}")))?;

        let mut deps = Vec::new();
        for (table, kind) in [
            ("dependencies", DepKind::Normal),
            ("dev-dependencies", DepKind::Dev),
            ("build-dependencies", DepKind::Build),
        ] {
            if let Some(t) = walk(&root, &[table]) {
                collect_deps(t, None, kind, &mut deps)?;
            }
        }
        // [target.'cfg(...)'.dependencies]
        if let Some(targets) = walk(&root, &["target"]) {
            for (cfg_expr, t) in targets.iter() {
                let marker = if cfg_expr.starts_with("cfg(") || cfg_expr.contains('=') {
                    Marker::parse(cfg_expr)?
                } else {
                    Marker::parse(&format!("cfg({cfg_expr})"))?
                };
                for (table, kind) in [("dependencies", DepKind::Normal), ("dev-dependencies", DepKind::Dev)] {
                    match t {
                        Value::Table(dt) => {
                            if let Some(sub) = walk(dt, &[table]) {
                                collect_deps(sub, Some(marker.clone()), kind, &mut deps)?;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        let mut features = Vec::new();
        if let Some(ft) = walk(&root, &["features"]) {
            for (fname, val) in ft.iter() {
                let members = match val {
                    Value::Array(arr) => arr
                        .iter()
                        .filter_map(|v| match v {
                            Value::Str(s) => Some(s.clone()),
                            _ => None,
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                features.push((fname.clone(), members));
            }
        }

        let (registry, index) = match walk(&root, &["skid"]) {
            Some(s) => (s.get_str("registry").map(str::to_string), s.get_str("index").map(str::to_string)),
            None => (None, None),
        };

        Ok(Manifest {
            name,
            version,
            description: pkg.get_str("description").map(str::to_string),
            license: pkg.get_str("license").map(str::to_string),
            deps,
            features,
            registry,
            index,
        })
    }

    pub fn load(path: &Path) -> Result<Manifest, ManifestError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ManifestError(format!("cannot read {}: {e}", path.display())))?;
        Manifest::parse(&text)
    }

    /// Direct dependencies considered by the resolver for this package.
    pub fn deps_of_kind(&self, kind: DepKind) -> impl Iterator<Item = &DepSpec> {
        self.deps.iter().filter(move |d| d.kind == kind)
    }

    /// Expand a set of requested feature names into the full enabled set
    /// (following feature -> feature edges, and recording `dep:` members).
    pub fn expand_features(&self, requested: &[String]) -> BTreeSet<String> {
        let mut enabled = BTreeSet::new();
        let mut stack: Vec<String> = requested.to_vec();
        while let Some(f) = stack.pop() {
            if !enabled.insert(f.clone()) {
                continue;
            }
            if let Some((_, members)) = self.features.iter().find(|(n, _)| *n == f) {
                for m in members {
                    stack.push(m.clone());
                }
            }
        }
        enabled
    }

    /// The `default` feature list, if defined.
    pub fn default_features(&self) -> Vec<String> {
        self.features
            .iter()
            .find(|(n, _)| n == "default")
            .map(|(_, m)| m.clone())
            .unwrap_or_default()
    }
}

fn collect_deps(
    table: &Table,
    marker: Option<Marker>,
    kind: DepKind,
    out: &mut Vec<DepSpec>,
) -> Result<(), ManifestError> {
    for (name, val) in table.iter() {
        let dep = match val {
            Value::Str(req) => DepSpec {
                name: name.clone(),
                req: req.clone(),
                optional: false,
                features: Vec::new(),
                default_features: true,
                kind,
                marker: marker.clone().unwrap_or_else(Marker::none),
            },
            Value::Table(t) => {
                if t.get("path").is_some() {
                    return Err(ManifestError(format!(
                        "dependency '{name}': path dependencies are not supported (use a registry)"
                    )));
                }
                if t.get("git").is_some() {
                    return Err(ManifestError(format!(
                        "dependency '{name}': git dependencies are not supported"
                    )));
                }
                let req = t
                    .get_str("version")
                    .unwrap_or("*")
                    .to_string();
                let features = match t.get("features") {
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(|v| match v {
                            Value::Str(s) => Some(s.clone()),
                            _ => None,
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                let default_features = match t.get("default-features") {
                    Some(Value::Bool(b)) => !*b,
                    _ => true,
                };
                let inline_marker = t.get_str("target").map(Marker::parse).transpose()?;
                let m = match (marker.clone(), inline_marker) {
                    (Some(a), Some(b)) => combine_markers(a, b),
                    (Some(a), None) => a,
                    (None, Some(b)) => b,
                    (None, None) => Marker::none(),
                };
                DepSpec {
                    name: name.clone(),
                    req,
                    optional: matches!(t.get("optional"), Some(Value::Bool(true))),
                    features,
                    default_features,
                    kind,
                    marker: m,
                }
            }
            _ => {
                return Err(ManifestError(format!(
                    "dependency '{name}': expected string or table"
                )))
            }
        };
        out.push(dep);
    }
    Ok(())
}

fn combine_markers(a: Marker, b: Marker) -> Marker {
    Marker::combine(a, b)
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
# skid demo manifest
[package]
name = "demo"
version = "0.1.0"
description = "A demo package \"with quotes\""
license = "MIT"

[dependencies]
serde = "^1.0"
itoa = { version = "1.0", optional = true, features = ["std"] }
bytes = ">=1.0, <2.0"

[target.'cfg(os = "linux")'.dependencies]
libc = "0.2"

[dev-dependencies]
tempfile = "~3.0"

[features]
default = ["fast"]
fast = ["itoa"]
extra = []

[skid]
registry = "http://127.0.0.1:8000"
index = "/tmp/index.bin"
"#;

    #[test]
    fn parses_full_manifest() {
        let m = Manifest::parse(SAMPLE).unwrap();
        assert_eq!(m.name, "demo");
        assert_eq!(m.version, "0.1.0");
        assert_eq!(m.description.as_deref(), Some("A demo package \"with quotes\""));
        assert_eq!(m.registry.as_deref(), Some("http://127.0.0.1:8000"));
        assert_eq!(m.index.as_deref(), Some("/tmp/index.bin"));

        assert_eq!(m.deps.len(), 5); // serde, itoa, bytes, libc, tempfile
        let serde = m.deps.iter().find(|d| d.name == "serde").unwrap();
        assert_eq!(serde.req, "^1.0");
        assert_eq!(serde.kind, DepKind::Normal);

        let itoa = m.deps.iter().find(|d| d.name == "itoa").unwrap();
        assert!(itoa.optional);
        assert_eq!(itoa.features, vec!["std".to_string()]);

        let libc = m.deps.iter().find(|d| d.name == "libc").unwrap();
        assert_eq!(libc.marker.matches(&crate::semver::Platform::host()), {
            crate::semver::Platform::host().os == "linux"
        });

        let tf = m.deps.iter().find(|d| d.name == "tempfile").unwrap();
        assert_eq!(tf.kind, DepKind::Dev);

        assert_eq!(m.features.len(), 3);
    }

    #[test]
    fn rejects_path_and_git_deps() {
        let e = Manifest::parse("[package]\nname='x'\nversion='1.0.0'\n[dependencies]\ny = { path = \"../y\" }\n")
            .unwrap_err();
        assert!(e.0.contains("path dependencies"));
        let e = Manifest::parse("[package]\nname='x'\nversion='1.0.0'\n[dependencies]\ny = { git = \"x\" }\n")
            .unwrap_err();
        assert!(e.0.contains("git dependencies"));
    }

    #[test]
    fn rejects_bad_version() {
        let e = Manifest::parse("[package]\nname='x'\nversion='not-a-version'\n").unwrap_err();
        assert!(e.0.contains("version"));
    }

    #[test]
    fn feature_expansion() {
        let m = Manifest::parse(SAMPLE).unwrap();
        let set = m.expand_features(&["default".into()]);
        assert!(set.contains("default"));
        assert!(set.contains("fast"));
        assert!(set.contains("itoa"));
        assert!(!set.contains("extra"));
    }

    #[test]
    fn dotted_and_quoted_keys() {
        let m = Manifest::parse(
            "[package]\nname = 'a'\nversion = '1.0.0'\n[dependencies]\n'weird name' = \"^1\"\nother.sub = \"1\"\n",
        )
        .unwrap();
        assert!(m.deps.iter().any(|d| d.name == "weird name"));
    }

    #[test]
    fn multiline_strings_and_arrays() {
        let m = Manifest::parse(
            "[package]\nname = 'a'\nversion = '1.0.0'\ndescription = \"\"\"\nline1\nline2\"\"\"\n[features]\ndefault = [\n  \"x\",\n  \"y\", # trailing comment\n]\n",
        )
        .unwrap();
        assert_eq!(m.description.as_deref(), Some("line1\nline2"));
        assert_eq!(m.features[0].1, vec!["x".to_string(), "y".to_string()]);
    }
}
