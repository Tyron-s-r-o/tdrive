//! The strict JSON dialect of `shares.md` §6.5, and the canonical writer.
//!
//! Reading: valid UTF-8 without a byte-order mark; one value; nesting depth bounded;
//! integers only as `0|[1-9][0-9]*` within `0 … 2^53 − 1` (no sign, fraction or exponent, so
//! `-0`, `1.0` and `1e3` are refused); strings with valid escapes only and no lone surrogates;
//! duplicate keys in any object refused after unescaping. Whitespace between tokens is
//! accepted. Writing: no insignificant whitespace, keys in the order given, minimal escapes.
//!
//! A dedicated parser rather than `serde_json`: it enforces every rule above in one pass
//! (`serde_json` accepts duplicate map keys and `-0`, and has no depth option), and it keeps the
//! wasm module small.

use crate::ShareError;

/// Largest integer accepted: 2^53 − 1 (exact in a JavaScript number).
pub(crate) const MAX_INT: u64 = (1 << 53) - 1;

/// A parsed JSON value. Objects keep their keys in document order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Int(u64),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    /// The value of `key` in an object.
    pub(crate) fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Self::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

const fn err(what: &'static str) -> ShareError {
    ShareError::Json { what }
}

/// Parses `bytes` as one strict JSON value of nesting depth at most `max_depth` (the top-level
/// array or object is depth 1).
pub(crate) fn parse(bytes: &[u8], max_depth: usize) -> Result<Value, ShareError> {
    let text = std::str::from_utf8(bytes).map_err(|_| err("not valid UTF-8"))?;
    if text.starts_with('\u{feff}') {
        return Err(err("byte-order mark"));
    }
    let mut p = Parser { s: text.as_bytes(), i: 0, max_depth };
    p.ws();
    let value = p.value(0)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(err("data after the value"));
    }
    Ok(value)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    max_depth: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn expect(&mut self, lit: &[u8]) -> Result<(), ShareError> {
        if self.s[self.i..].starts_with(lit) {
            self.i += lit.len();
            Ok(())
        } else {
            Err(err("unexpected token"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, ShareError> {
        match self.peek() {
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            Some(b'"') => self.string().map(Value::Str),
            Some(b't') => self.expect(b"true").map(|()| Value::Bool(true)),
            Some(b'f') => self.expect(b"false").map(|()| Value::Bool(false)),
            Some(b'n') => self.expect(b"null").map(|()| Value::Null),
            Some(b'0'..=b'9') => self.integer().map(Value::Int),
            Some(b'-') => Err(err("negative number")),
            None => Err(err("unexpected end")),
            Some(_) => Err(err("unexpected token")),
        }
    }

    fn integer(&mut self) -> Result<u64, ShareError> {
        let start = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        let digits = &self.s[start..self.i];
        if digits.len() > 1 && digits[0] == b'0' {
            return Err(err("leading zero"));
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(err("not an integer"));
        }
        let mut n: u64 = 0;
        for &d in digits {
            n = n
                .checked_mul(10)
                .and_then(|n| n.checked_add(u64::from(d - b'0')))
                .filter(|&n| n <= MAX_INT)
                .ok_or(err("integer above 2^53 - 1"))?;
        }
        Ok(n)
    }

    fn hex4(&mut self) -> Result<u32, ShareError> {
        let digits = self.s.get(self.i..self.i + 4).ok_or(err("bad escape"))?;
        let mut v = 0u32;
        for &c in digits {
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(err("bad escape")),
            };
            v = (v << 4) | u32::from(d);
        }
        self.i += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, ShareError> {
        self.i += 1; // opening quote
        let mut out = String::new();
        loop {
            let start = self.i;
            while let Some(c) = self.peek() {
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.i += 1;
            }
            // The input is valid UTF-8 and the run stops only at ASCII bytes, so it is a
            // whole sequence of characters.
            out.push_str(
                std::str::from_utf8(&self.s[start..self.i]).map_err(|_| err("not valid UTF-8"))?,
            );
            match self.peek() {
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let c = self.peek().ok_or(err("bad escape"))?;
                    self.i += 1;
                    match c {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let code = match hi {
                                0xd800..=0xdbff => {
                                    if !self.s[self.i..].starts_with(b"\\u") {
                                        return Err(err("lone surrogate"));
                                    }
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if !(0xdc00..=0xdfff).contains(&lo) {
                                        return Err(err("lone surrogate"));
                                    }
                                    0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)
                                }
                                0xdc00..=0xdfff => return Err(err("lone surrogate")),
                                _ => hi,
                            };
                            out.push(char::from_u32(code).ok_or(err("bad escape"))?);
                        }
                        _ => return Err(err("bad escape")),
                    }
                }
                Some(_) => return Err(err("control character in a string")),
                None => return Err(err("unterminated string")),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, ShareError> {
        if depth > self.max_depth {
            return Err(err("nesting too deep"));
        }
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Value::Arr(items));
        }
        loop {
            self.ws();
            items.push(self.value(depth)?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Value::Arr(items));
                }
                _ => return Err(err("expected , or ]")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, ShareError> {
        if depth > self.max_depth {
            return Err(err("nesting too deep"));
        }
        self.i += 1;
        let mut fields: Vec<(String, Value)> = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Value::Obj(fields));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(err("expected a key"));
            }
            let key = self.string()?;
            self.ws();
            if self.peek() != Some(b':') {
                return Err(err("expected :"));
            }
            self.i += 1;
            self.ws();
            let value = self.value(depth)?;
            fields.push((key, value));
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    break;
                }
                _ => return Err(err("expected , or }")),
            }
        }
        let mut keys: Vec<&str> = fields.iter().map(|(k, _)| k.as_str()).collect();
        keys.sort_unstable();
        if keys.windows(2).any(|w| w[0] == w[1]) {
            return Err(err("duplicate key"));
        }
        Ok(Value::Obj(fields))
    }
}

/// The canonical writer: no whitespace, minimal escapes.
#[derive(Debug, Default)]
pub(crate) struct Writer {
    out: String,
    need_comma: Vec<bool>,
    after_key: bool,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn finish(self) -> String {
        self.out
    }

    fn before_value(&mut self) {
        if std::mem::take(&mut self.after_key) {
            return;
        }
        if let Some(need) = self.need_comma.last_mut() {
            if *need {
                self.out.push(',');
            }
            *need = true;
        }
    }

    /// Starts an object (top level, after a key, or as an array element).
    pub(crate) fn begin_obj(&mut self) {
        self.before_value();
        self.out.push('{');
        self.need_comma.push(false);
    }

    pub(crate) fn end_obj(&mut self) {
        self.out.push('}');
        self.need_comma.pop();
    }

    /// Starts an array (top level, after a key, or as an array element).
    pub(crate) fn begin_arr(&mut self) {
        self.before_value();
        self.out.push('[');
        self.need_comma.push(false);
    }

    pub(crate) fn end_arr(&mut self) {
        self.out.push(']');
        self.need_comma.pop();
    }

    /// Starts a member of the current object; the next call writes its value.
    pub(crate) fn key(&mut self, key: &str) {
        if let Some(need) = self.need_comma.last_mut() {
            if *need {
                self.out.push(',');
            }
            *need = true;
        }
        self.string_raw(key);
        self.out.push(':');
        self.after_key = true;
    }

    pub(crate) fn null(&mut self) {
        self.before_value();
        self.out.push_str("null");
    }

    pub(crate) fn int(&mut self, n: u64) {
        self.before_value();
        self.out.push_str(&n.to_string());
    }

    pub(crate) fn string(&mut self, s: &str) {
        self.before_value();
        self.string_raw(s);
    }

    pub(crate) fn opt_string(&mut self, s: Option<&str>) {
        match s {
            Some(s) => self.string(s),
            None => self.null(),
        }
    }

    fn string_raw(&mut self, s: &str) {
        self.out.push('"');
        for c in s.chars() {
            match c {
                '"' => self.out.push_str("\\\""),
                '\\' => self.out.push_str("\\\\"),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                '\u{8}' => self.out.push_str("\\b"),
                '\u{c}' => self.out.push_str("\\f"),
                c if (c as u32) < 0x20 => {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    let n = c as usize;
                    self.out.push_str("\\u00");
                    self.out.push(char::from(HEX[n >> 4]));
                    self.out.push(char::from(HEX[n & 0xf]));
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> Value {
        parse(s.as_bytes(), 8).unwrap()
    }

    fn bad(s: &str) {
        assert!(parse(s.as_bytes(), 8).is_err(), "{s} should be refused");
    }

    #[test]
    fn accepts_strict_json() {
        assert_eq!(ok("0"), Value::Int(0));
        assert_eq!(ok(" { \"a\" : [1, true, null, \"x\"] } "), {
            Value::Obj(vec![(
                "a".into(),
                Value::Arr(vec![
                    Value::Int(1),
                    Value::Bool(true),
                    Value::Null,
                    Value::Str("x".into()),
                ]),
            )])
        });
        assert_eq!(ok("9007199254740991"), Value::Int(MAX_INT));
        assert_eq!(ok("\"\\ud83d\\ude00\\u00e9\\/\""), Value::Str("😀é/".into()));
    }

    #[test]
    fn refuses_everything_else() {
        for s in [
            "-0",
            "-1",
            "1.0",
            "1e3",
            "1E3",
            "01",
            "9007199254740992",
            "\u{feff}{}",
            "{}{}",
            "{\"a\":1,\"a\":2}",
            "{\"a\":1,\"\\u0061\":2}",
            "\"\\ud800\"",
            "\"\\udc00\"",
            "\"\\ud800\\u0041\"",
            "\"\\x\"",
            "\"a\nb\"",
            "\"abc",
            "[1,]",
            "{\"a\":1,}",
            "{,}",
            "[[[[[[[[[1]]]]]]]]]",
            "tru",
            "nul",
            "'a'",
            "NaN",
            "",
        ] {
            bad(s);
        }
        assert!(parse(b"\"\xff\"", 8).is_err());
    }

    #[test]
    fn depth_limit() {
        assert!(parse(b"[[[[[[[[1]]]]]]]]", 8).is_ok());
        assert!(parse(b"[[[[[[[[[1]]]]]]]]]", 8).is_err());
    }

    #[test]
    fn writer_round_trips() {
        let mut w = Writer::new();
        w.begin_obj();
        w.key("a");
        w.int(1);
        w.key("b\"");
        w.string("x\u{1}\n\\é");
        w.key("c");
        w.begin_arr();
        w.null();
        w.int(2);
        w.begin_obj();
        w.end_obj();
        w.end_arr();
        w.end_obj();
        let s = w.finish();
        assert_eq!(s, "{\"a\":1,\"b\\\"\":\"x\\u0001\\n\\\\é\",\"c\":[null,2,{}]}");
        let v = ok(&s);
        assert_eq!(v.get("b\""), Some(&Value::Str("x\u{1}\n\\é".into())));
    }
}
// SPDX-License-Identifier: Apache-2.0
