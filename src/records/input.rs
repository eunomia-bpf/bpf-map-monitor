use anyhow::{ensure, Context, Result};
use serde_json::{Map, Value};
use std::{io::Read, os::unix::fs::MetadataExt, path::Path};

pub const MIB: usize = 1024 * 1024;
pub const MAX_BYTES: usize = 32 * MIB + 128 * 1024;

// Hold every parent by fd. Opening and then checking the leaf prevents both
// symlink races and a FIFO blocking the UI before it can reject the file.
pub fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let name = path.file_name().context("choose a recording filename")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    let (dir, leaf) = crate::storage::recording_parent(&parent.join(name))?;
    let file = crate::storage::open_at(&dir, &leaf, libc::O_RDONLY | libc::O_NONBLOCK)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= limit as u64,
        "recording must be a regular file within the size limit"
    );
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MIB));
    (&file).take(limit as u64 + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() <= limit, "recording exceeds size limit");
    let end = file.metadata()?;
    ensure!(
        meta.len() == buf.len() as u64
            && end.len() == meta.len()
            && (
                meta.mtime(),
                meta.mtime_nsec(),
                meta.ctime(),
                meta.ctime_nsec()
            ) == (end.mtime(), end.mtime_nsec(), end.ctime(), end.ctime_nsec()),
        "recording changed while reading; retry"
    );
    Ok(buf)
}

struct Parser<'a> {
    data: &'a [u8],
    cursor: usize,
    nodes: usize,
}
#[derive(Debug)]
pub struct Syntax(&'static str);
impl std::fmt::Display for Syntax {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Syntax {}
impl Parser<'_> {
    fn byte(&self) -> Option<u8> {
        self.data.get(self.cursor).copied()
    }
    fn spaces(&mut self) {
        while matches!(self.byte(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.cursor += 1
        }
    }
    fn take(&mut self, c: u8) -> bool {
        if self.byte() == Some(c) {
            self.cursor += 1;
            true
        } else {
            false
        }
    }
    fn quoted(&mut self) -> Result<String> {
        let start = self.cursor;
        if !self.take(b'"') {
            return Err(Syntax("expected a JSON string").into());
        }
        while let Some(c) = self.byte() {
            self.cursor += 1;
            if c == b'\\' {
                if self.byte().is_none() {
                    break;
                }
                self.cursor += 1
            } else if c == b'"' {
                return Ok(serde_json::from_slice(&self.data[start..self.cursor])?);
            }
        }
        Err(Syntax("unterminated JSON string").into())
    }
    fn node(&mut self, depth: usize) -> Result<Value> {
        self.spaces();
        self.nodes += 1;
        ensure!(self.nodes <= 2_000_000, "JSON object/node limit exceeded");
        let c = self.byte().ok_or(Syntax("unexpected end of JSON input"))?;
        if c == b'{' || c == b'[' {
            ensure!(depth < 32, "JSON nesting limit exceeded");
            self.cursor += 1;
            self.spaces();
            let mut map = Map::new();
            let mut seq = Vec::new();
            let end = if c == b'{' { b'}' } else { b']' };
            if !self.take(end) {
                loop {
                    if c == b'{' {
                        self.nodes += 1;
                        let key = self.quoted()?;
                        self.spaces();
                        if !self.take(b':') {
                            return Err(Syntax("expected ':' after JSON field").into());
                        }
                        ensure!(!map.contains_key(&key), "duplicate JSON object key");
                        map.insert(key, self.node(depth + 1)?);
                    } else {
                        seq.push(self.node(depth + 1)?)
                    }
                    self.spaces();
                    if self.take(end) {
                        break;
                    }
                    if !self.take(b',') {
                        return Err(Syntax("expected a comma or closing delimiter").into());
                    }
                    self.spaces()
                }
            }
            return Ok(if c == b'{' {
                Value::Object(map)
            } else {
                Value::Array(seq)
            });
        }
        if c == b'"' {
            return Ok(self.quoted()?.into());
        }
        let start = self.cursor;
        while self
            .byte()
            .is_some_and(|c| !matches!(c, b',' | b']' | b'}' | b' ' | b'\n' | b'\r' | b'\t'))
        {
            self.cursor += 1
        }
        let raw = &self.data[start..self.cursor];
        match raw {
            b"true" => Ok(true.into()),
            b"false" => Ok(false.into()),
            b"null" => Ok(Value::Null),
            v if c == b'-' || c.is_ascii_digit() => {
                ensure!(v.len() <= 128, "JSON numeric token limit exceeded");
                let number: serde_json::Number = serde_json::from_slice(v)?;
                if v.iter().any(|b| matches!(*b, b'.' | b'e' | b'E')) {
                    ensure!(
                        number.as_f64().is_some_and(f64::is_finite),
                        "non-finite JSON number"
                    )
                }
                Ok(number.into())
            }
            _ => Err(Syntax("invalid JSON value").into()),
        }
    }
}
pub fn json(input: &[u8]) -> Result<Value> {
    let mut p = Parser {
        cursor: 0,
        data: input,
        nodes: 0,
    };
    let value = p.node(0)?;
    p.spaces();
    if p.cursor != input.len() {
        return Err(Syntax("extra data after JSON value").into());
    }
    Ok(value)
}
// Preserve the original octets as printable escapes when a source emits invalid UTF-8.
pub fn decode_text(mut bytes: &[u8]) -> String {
    let mut text = String::new();
    loop {
        match std::str::from_utf8(bytes) {
            Ok(s) => {
                text.push_str(s);
                return text;
            }
            Err(e) => {
                let split = e.valid_up_to();
                text.push_str(std::str::from_utf8(&bytes[..split]).unwrap());
                let n = e.error_len().unwrap_or(bytes.len() - split);
                for b in &bytes[split..split + n] {
                    use std::fmt::Write;
                    let _ = write!(text, "\\x{b:02x}");
                }
                bytes = &bytes[split + n..]
            }
        }
    }
}
pub fn fields(v: &Value, keys: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)))
}
pub fn string<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().with_context(|| format!("invalid {k}"))
}
pub fn objects(v: &Value) -> Result<&Vec<Value>> {
    v.as_array().context("expected an array")
}
pub fn id(v: &Value) -> bool {
    v.as_u64()
        .is_some_and(|x| x > 0 && u32::try_from(x).is_ok())
}
pub fn hex(v: &Value, n: usize) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == n
            && s.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}
pub fn printable(s: &str) -> bool {
    !s.chars().any(|c| c.is_control())
}
pub fn utc(v: &Value) -> Result<chrono::DateTime<chrono::FixedOffset>> {
    let s = v.as_str().context("invalid UTC observation timestamp")?;
    ensure!(
        s.is_ascii()
            && s.as_bytes().get(10) == Some(&b'T')
            && s.ends_with('Z')
            && (s.len() == 20 || ((22..=27).contains(&s.len()) && s.as_bytes()[19] == b'.')),
        "invalid UTC observation timestamp"
    );
    Ok(chrono::DateTime::parse_from_rfc3339(s)?)
}
pub fn selected(v: &Value, keys: &[&str]) -> Value {
    Value::Object(keys.iter().map(|k| ((*k).into(), v[*k].clone())).collect())
}
