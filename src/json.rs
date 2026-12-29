//! json.rs — a tiny recursive-descent JSON reader for registry metadata.
//!
//! The registry's *source* format is JSON (one file per package), but skid
//! never parses it at install time: `skid index build` walks the registry
//! once, parses each file here, and compiles everything into the mmap-able
//! binary index (`index.rs`). Subsequent runs do zero JSON parsing.

use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

#[derive(Debug)]
pub struct JsonError(pub String);

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "json error: {}", self.0)
    }
}

impl Json {
    pub fn parse(s: &str) -> Result<Json, JsonError> {
        let mut p = Jp { b: s.as_bytes(), i: 0, depth: 0 };
        p.skip_ws();
        let v = p.value()?;
        p.skip_ws();
        if p.i != p.b.len() {
            return Err(JsonError(format!("trailing data at byte {}", p.i)));
        }
        Ok(v)
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Num(n) if *n >= 0.0 => Some(*n as u64),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }

    /// Convenience: string or null.
    pub fn str_or_none(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
}

struct Jp<'a> {
    b: &'a [u8],
    i: usize,
    depth: u32,
}

const MAX_DEPTH: u32 = 128;

impl<'a> Jp<'a> {
    fn err<T>(&self, msg: impl Into<String>) -> Result<T, JsonError> {
        Err(JsonError(format!("byte {}: {}", self.i, msg.into())))
    }

    fn skip_ws(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n')) {
            self.i += 1;
        }
    }

    fn value(&mut self) -> Result<Json, JsonError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return self.err("nesting too deep");
        }
        let out = self.value_inner();
        self.depth -= 1;
        out
    }

    fn value_inner(&mut self) -> Result<Json, JsonError> {
        match self.b.get(self.i) {
            None => self.err("unexpected end of input"),
            Some(b'{') => {
                self.i += 1;
                let mut entries = Vec::new();
                self.skip_ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(Json::Obj(entries));
                }
                loop {
                    self.skip_ws();
                    let key = self.string()?;
                    self.skip_ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return self.err("expected ':'");
                    }
                    self.i += 1;
                    self.skip_ws();
                    let val = self.value()?;
                    entries.push((key, val));
                    self.skip_ws();
                    match self.b.get(self.i) {
                        Some(b',') => {
                            self.i += 1;
                        }
                        Some(b'}') => {
                            self.i += 1;
                            break;
                        }
                        _ => return self.err("expected ',' or '}'"),
                    }
                }
                Ok(Json::Obj(entries))
            }
            Some(b'[') => {
                self.i += 1;
                let mut arr = Vec::new();
                self.skip_ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(Json::Arr(arr));
                }
                loop {
                    self.skip_ws();
                    arr.push(self.value()?);
                    self.skip_ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            break;
                        }
                        _ => return self.err("expected ',' or ']'"),
                    }
                }
                Ok(Json::Arr(arr))
            }
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') if self.starts_with(b"true") => {
                self.i += 4;
                Ok(Json::Bool(true))
            }
            Some(b'f') if self.starts_with(b"false") => {
                self.i += 5;
                Ok(Json::Bool(false))
            }
            Some(b'n') if self.starts_with(b"null") => {
                self.i += 4;
                Ok(Json::Null)
            }
            Some(_) => {
                let start = self.i;
                while matches!(self.b.get(self.i), Some(c)
                    if c.is_ascii_digit() || *c == b'-' || *c == b'+' || *c == b'.'
                        || *c == b'e' || *c == b'E')
                {
                    self.i += 1;
                }
                let text = std::str::from_utf8(&self.b[start..self.i])
                    .map_err(|_| JsonError("bad number".into()))?;
                text.parse::<f64>()
                    .map(Json::Num)
                    .map_err(|_| JsonError(format!("bad number '{text}'")))
            }
        }
    }

    fn starts_with(&self, pat: &[u8]) -> bool {
        self.b.len() >= self.i + pat.len() && &self.b[self.i..self.i + pat.len()] == pat
    }

    fn string(&mut self) -> Result<String, JsonError> {
        if self.b.get(self.i) != Some(&b'"') {
            return self.err("expected string");
        }
        self.i += 1;
        let mut out = String::new();
        loop {
            match self.b.get(self.i) {
                None => return self.err("unterminated string"),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let esc = *self.b.get(self.i).ok_or_else(|| JsonError("bad escape".into()))?;
                    self.i += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let cp = self.hex4()?;
                            // surrogate pairs
                            if (0xD800..0xDC00).contains(&cp) {
                                if self.b.get(self.i) == Some(&b'\\')
                                    && self.b.get(self.i + 1) == Some(&b'u')
                                {
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    let c = 0x1_0000
                                        + ((cp - 0xD800) << 10)
                                        + (lo - 0xDC00);
                                    out.push(char::from_u32(c).unwrap_or('\u{fffd}'));
                                    continue;
                                }
                            }
                            out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                        }
                        other => return self.err(format!("bad escape '\\{}'", other as char)),
                    }
                }
                Some(_) => {
                    let ch = std::str::from_utf8(&self.b[self.i..])
                        .ok()
                        .and_then(|s| s.chars().next())
                        .ok_or_else(|| JsonError("invalid UTF-8".into()))?;
                    out.push(ch);
                    self.i += ch.len_utf8();
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        if self.i + 4 > self.b.len() {
            return self.err("truncated \\u escape");
        }
        let text = std::str::from_utf8(&self.b[self.i..self.i + 4])
            .map_err(|_| JsonError("bad \\u escape".into()))?;
        self.i += 4;
        u32::from_str_radix(text, 16).map_err(|_| JsonError(format!("bad \\u escape '{text}'")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_registry_like_document() {
        let doc = r#"{
            "name": "serde",
            "versions": [
                {"vers": "1.0.100", "deps": [{"name": "itoa", "req": "^1.0", "optional": false}],
                 "cksum": "ab12", "yanked": false, "features": {"default": ["std"]}},
                {"vers": "1.0.99", "deps": [], "cksum": "cd34", "yanked": true}
            ]
        }"#;
        let v = Json::parse(doc).unwrap();
        assert_eq!(v.get("name").unwrap().as_str(), Some("serde"));
        let vers = v.get("versions").unwrap().as_arr().unwrap();
        assert_eq!(vers.len(), 2);
        assert_eq!(vers[0].get("vers").unwrap().as_str(), Some("1.0.100"));
        assert_eq!(vers[1].get("yanked").unwrap().as_bool(), Some(true));
        assert!(vers[1].get("features").map_or(true, |v| v.is_null()));
    }

    #[test]
    fn strings_and_escapes() {
        let v = Json::parse(r#""line\nbreak A 😀""#).unwrap();
        assert_eq!(v.as_str().unwrap(), "line\nbreak A 😀");
    }

    #[test]
    fn errors_are_reported() {
        assert!(Json::parse("{\"a\": }").is_err());
        assert!(Json::parse("[1,2").is_err());
        assert!(Json::parse("tru").is_err());
    }
}
