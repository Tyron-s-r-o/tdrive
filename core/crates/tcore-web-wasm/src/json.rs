// SPDX-License-Identifier: Apache-2.0
//! A minimal JSON writer (no serde in the module): objects, arrays, strings escaped per RFC 8259,
//! integers. Names from the library are untrusted text; every string goes through `escape`.

use std::fmt::Write as _;

/// A JSON text being written. Commas are inserted automatically.
#[derive(Debug, Default)]
pub struct Json {
    out: String,
    first: Vec<bool>,
}

fn escape(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Control characters and the two JavaScript line terminators.
            c if u32::from(c) < 0x20 || c == '\u{2028}' || c == '\u{2029}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

impl Json {
    /// An empty text.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn sep(&mut self) {
        if let Some(first) = self.first.last_mut() {
            if *first {
                *first = false;
            } else {
                self.out.push(',');
            }
        }
    }

    /// `{`.
    pub fn obj_start(&mut self) {
        self.value_prefix();
        self.out.push('{');
        self.first.push(true);
    }

    /// `}`.
    pub fn obj_end(&mut self) {
        self.first.pop();
        self.out.push('}');
    }

    /// `[`.
    pub fn arr_start(&mut self) {
        self.value_prefix();
        self.out.push('[');
        self.first.push(true);
    }

    /// `]`.
    pub fn arr_end(&mut self) {
        self.first.pop();
        self.out.push(']');
    }

    // A value directly after a key needs no separator; one in an array does.
    fn value_prefix(&mut self) {
        if self.out.ends_with(':') {
            return;
        }
        self.sep();
    }

    /// A key; the next call writes its value.
    pub fn key(&mut self, k: &str) {
        self.sep();
        escape(&mut self.out, k);
        self.out.push(':');
    }

    /// A string value in an array.
    pub fn str(&mut self, v: &str) {
        self.value_prefix();
        escape(&mut self.out, v);
    }

    /// `"k":"v"`.
    pub fn key_str(&mut self, k: &str, v: &str) {
        self.key(k);
        escape(&mut self.out, v);
    }

    /// `"k":n`.
    pub fn key_u64(&mut self, k: &str, v: u64) {
        self.key(k);
        let _ = write!(self.out, "{v}");
    }

    /// `"k":n`.
    pub fn key_i64(&mut self, k: &str, v: i64) {
        self.key(k);
        let _ = write!(self.out, "{v}");
    }

    /// `"k":n` or `"k":null`.
    pub fn key_opt_u64(&mut self, k: &str, v: Option<u64>) {
        match v {
            Some(v) => self.key_u64(k, v),
            None => self.key_null(k),
        }
    }

    /// `"k":n` or `"k":null`.
    pub fn key_opt_i64(&mut self, k: &str, v: Option<i64>) {
        match v {
            Some(v) => self.key_i64(k, v),
            None => self.key_null(k),
        }
    }

    /// `"k":true|false`.
    pub fn key_bool(&mut self, k: &str, v: bool) {
        self.key(k);
        self.out.push_str(if v { "true" } else { "false" });
    }

    /// `"k":null`.
    pub fn key_null(&mut self, k: &str) {
        self.key(k);
        self.out.push_str("null");
    }

    /// The text.
    #[must_use]
    pub fn finish(self) -> String {
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_nested_values_and_escapes() {
        let mut j = Json::new();
        j.obj_start();
        j.key_str("a", "x\"y\\\n\u{1}\u{2028}");
        j.key("b");
        j.arr_start();
        j.obj_start();
        j.key_u64("n", 1);
        j.obj_end();
        j.obj_start();
        j.key_null("m");
        j.obj_end();
        j.str("s");
        j.arr_end();
        j.key_bool("c", true);
        j.obj_end();
        assert_eq!(
            j.finish(),
            r#"{"a":"x\"y\\\n\u0001\u2028","b":[{"n":1},{"m":null},"s"],"c":true}"#
        );
    }
}
