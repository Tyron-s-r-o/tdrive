//! The module's state and operations, in safe Rust over slices. `ffi` only turns pointers into
//! slices and calls these.
//!
//! Every operation returns an `i32`: `≥ 0` on success (a handle, a length of the result buffer,
//! or 0), negative on failure ([`ShareError::code`], or `-1` for a bad argument such as an
//! unknown handle). The failure's message is kept for `last_error`. Results (JSON, plaintext,
//! the access token) are copied into one result buffer, which is zeroised whenever it is
//! replaced or cleared.

use std::fmt::Write as _;

use tcore_share::manifest::{
    Manifest, ManifestName, ManifestReader, ObjectEntry, ObjectRef, open_manifest,
    parse_object_entry,
};
use tcore_share::names::{is_inline_mime, sanitize_file_name};
use tcore_share::thumbs::open_thumb;
use tcore_share::{Link, LinkOptions, ShareError, ShareKeys};
use zeroize::Zeroize;

/// Return code for a bad argument (unknown handle, wrong handle type, bad number, invalid
/// UTF-8 where text is required).
pub const BAD_ARGUMENT: i32 = -1;

enum Failure {
    Share(ShareError),
    Argument(&'static str),
}

impl From<ShareError> for Failure {
    fn from(e: ShareError) -> Self {
        Self::Share(e)
    }
}

type R<T> = Result<T, Failure>;

struct ShareHandle {
    keys: ShareKeys,
    manifest: Option<(ManifestName, Manifest)>,
    reader: Option<ManifestReader>,
}

enum Handle {
    Share(Box<ShareHandle>),
    Object(Box<ObjectEntry>),
}

/// All state of the module: handles, the result buffer and the last error message.
pub struct State {
    handles: Vec<Option<Handle>>,
    result: Vec<u8>,
    error: String,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("handles", &self.handles.iter().filter(|h| h.is_some()).count())
            .field("result_len", &self.result.len())
            .finish_non_exhaustive()
    }
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

fn text(bytes: &[u8]) -> R<&str> {
    std::str::from_utf8(bytes).map_err(|_| Failure::Argument("text is not UTF-8"))
}

fn offset(v: f64) -> R<u64> {
    // Offsets come from JavaScript numbers: integers in 0 … 2^53 − 1.
    if v.is_finite() && v >= 0.0 && v.fract() == 0.0 && v <= 9_007_199_254_740_991.0 {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Ok(v as u64)
    } else {
        Err(Failure::Argument("offset is not an integer in 0 … 2^53 − 1"))
    }
}

fn index(v: i32) -> R<u32> {
    u32::try_from(v).map_err(|_| Failure::Argument("negative index"))
}

impl State {
    /// An empty state.
    #[must_use]
    pub const fn new() -> Self {
        Self { handles: Vec::new(), result: Vec::new(), error: String::new() }
    }

    /// The result buffer.
    #[must_use]
    pub fn result(&self) -> &[u8] {
        &self.result
    }

    /// Zeroises and empties the result buffer.
    pub fn clear_result(&mut self) {
        self.result.zeroize();
        self.result.clear();
    }

    /// Puts the last error message into the result buffer; returns its length.
    pub fn last_error(&mut self) -> i32 {
        let message = std::mem::take(&mut self.error);
        let n = self.set_result(message.as_bytes());
        self.error = message;
        n
    }

    fn set_result(&mut self, bytes: &[u8]) -> i32 {
        self.clear_result();
        if let Ok(n) = i32::try_from(bytes.len()) {
            self.result.extend_from_slice(bytes);
            n
        } else {
            self.error = "result too large".into();
            BAD_ARGUMENT
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    fn finish(&mut self, r: R<i32>) -> i32 {
        match r {
            Ok(n) => n,
            Err(Failure::Share(e)) => {
                self.clear_result();
                self.error = format!("{}: {e}", e.name());
                e.code()
            }
            Err(Failure::Argument(what)) => {
                self.clear_result();
                self.error = format!("argument: {what}");
                BAD_ARGUMENT
            }
        }
    }

    fn insert(&mut self, h: Handle) -> R<i32> {
        let slot = if let Some(i) = self.handles.iter().position(Option::is_none) {
            self.handles[i] = Some(h);
            i
        } else {
            self.handles.push(Some(h));
            self.handles.len() - 1
        };
        i32::try_from(slot + 1).map_err(|_| Failure::Argument("too many handles"))
    }

    fn share(&mut self, h: i32) -> R<&mut ShareHandle> {
        let i = usize::try_from(h)
            .ok()
            .and_then(|h| h.checked_sub(1))
            .ok_or(Failure::Argument("handle"))?;
        match self.handles.get_mut(i) {
            Some(Some(Handle::Share(s))) => Ok(s),
            _ => Err(Failure::Argument("not a share handle")),
        }
    }

    fn object(&self, h: i32) -> R<&ObjectEntry> {
        let i = usize::try_from(h)
            .ok()
            .and_then(|h| h.checked_sub(1))
            .ok_or(Failure::Argument("handle"))?;
        match self.handles.get(i) {
            Some(Some(Handle::Object(o))) => Ok(o),
            _ => Err(Failure::Argument("not an object handle")),
        }
    }

    /// Frees a handle (share or object); its keys are zeroised on drop.
    pub fn handle_free(&mut self, h: i32) -> i32 {
        let r = usize::try_from(h)
            .ok()
            .and_then(|h| h.checked_sub(1))
            .and_then(|i| self.handles.get_mut(i))
            .and_then(Option::take)
            .map(|_| 0)
            .ok_or(Failure::Argument("handle"));
        self.finish(r)
    }

    /// Parses a link; result: `{"kind","host","share_id","api_base"}` (never the secret).
    pub fn link_parse(&mut self, link: &[u8], dev: bool) -> i32 {
        let r = (|| {
            let link = Link::parse_with(text(link)?, LinkOptions { allow_http_localhost: dev })
                .map_err(ShareError::Link)?;
            let json = format!(
                r#"{{"kind":"{}","host":"{}","share_id":"{}","api_base":"{}"}}"#,
                link.kind.as_str(),
                link.host,
                link.id.to_base64(),
                link.api_base()
            );
            Ok(self.set_result(json.as_bytes()))
        })();
        self.finish(r)
    }

    /// Parses a link and keeps its keys; returns a share handle.
    pub fn keys_new(&mut self, link: &[u8], dev: bool) -> i32 {
        let r = (|| {
            let link = Link::parse_with(text(link)?, LinkOptions { allow_http_localhost: dev })
                .map_err(ShareError::Link)?;
            self.insert(Handle::Share(Box::new(ShareHandle {
                keys: link.keys(),
                manifest: None,
                reader: None,
            })))
        })();
        self.finish(r)
    }

    /// Result: the access token, 43 base64url characters (for `Authorization: TDShare …`).
    pub fn access_token(&mut self, h: i32) -> i32 {
        let r = (|| {
            let token = self.share(h)?.keys.access_token().to_base64();
            Ok(self.set_result(token.as_bytes()))
        })();
        self.finish(r)
    }

    /// Decrypts, verifies and parses a whole manifest object named `name`; keeps it in the
    /// handle. Result: the exact signed, strictly validated JSON.
    pub fn manifest_open(&mut self, h: i32, name: &[u8], bytes: &[u8]) -> i32 {
        let r = (|| {
            let name = ManifestName::parse(text(name)?)?;
            let share = self.share(h)?;
            let opened = open_manifest(&share.keys, name, bytes)?;
            share.manifest = Some((name, opened.manifest));
            Ok(self.set_result(&opened.json))
        })();
        self.finish(r)
    }

    /// Starts reading manifest `name` in pieces.
    pub fn manifest_begin(&mut self, h: i32, name: &[u8]) -> i32 {
        let r = (|| {
            let name = ManifestName::parse(text(name)?)?;
            let share = self.share(h)?;
            share.reader = Some(ManifestReader::new(&share.keys, name));
            share.manifest = None;
            Ok(0)
        })();
        self.finish(r)
    }

    /// Feeds the next piece; refuses as soon as the limits are passed.
    pub fn manifest_push(&mut self, h: i32, bytes: &[u8]) -> i32 {
        let r = (|| {
            let share = self.share(h)?;
            let reader = share.reader.as_mut().ok_or(Failure::Argument("no manifest_begin"))?;
            if let Err(e) = reader.push(bytes) {
                share.reader = None;
                return Err(e.into());
            }
            Ok(0)
        })();
        self.finish(r)
    }

    /// Ends the pieces; as [`State::manifest_open`].
    pub fn manifest_finish(&mut self, h: i32) -> i32 {
        let r = (|| {
            let share = self.share(h)?;
            let reader = share.reader.take().ok_or(Failure::Argument("no manifest_begin"))?;
            let name = reader.name();
            let opened = reader.finish()?;
            share.manifest = Some((name, opened.manifest));
            Ok(self.set_result(&opened.json))
        })();
        self.finish(r)
    }

    /// Opens the thumbnail of item `item` from its pack entry (the range the manifest names);
    /// result: the JPEG bytes.
    pub fn thumb_open(&mut self, h: i32, item: i32, entry: &[u8]) -> i32 {
        let r = (|| {
            let item = index(item)?;
            let share = self.share(h)?;
            let (name, manifest) =
                share.manifest.as_ref().ok_or(Failure::Argument("no manifest"))?;
            let thumb = manifest
                .items
                .get(item as usize)
                .ok_or(Failure::Argument("item index"))?
                .thumb
                .ok_or(Failure::Argument("item has no thumbnail"))?;
            let plain = open_thumb(&share.keys, &name.object_id, item, &thumb, entry)?;
            Ok(self.set_result(&plain))
        })();
        self.finish(r)
    }

    /// An object handle for object `object_id` (32 hex) of the opened manifest.
    pub fn object_open(&mut self, h: i32, object_id: &[u8]) -> i32 {
        let r = (|| {
            let id = ObjectRef::from_hex(text(object_id)?)?;
            let share = self.share(h)?;
            let (_, manifest) = share.manifest.as_ref().ok_or(Failure::Argument("no manifest"))?;
            let entry =
                manifest.objects.get(&id).ok_or(Failure::Argument("unknown object"))?.clone();
            self.insert(Handle::Object(Box::new(entry)))
        })();
        self.finish(r)
    }

    /// An object handle from one object entry's JSON (as the page passes it to its worker),
    /// checked with the manifest's rules.
    pub fn object_new(&mut self, json: &[u8]) -> i32 {
        let r = (|| {
            let entry = parse_object_entry(json)?;
            self.insert(Handle::Object(Box::new(entry)))
        })();
        self.finish(r)
    }

    /// Checks the 52-byte header of segment `k` against the pins.
    pub fn segment_check(&mut self, o: i32, k: i32, header: &[u8]) -> i32 {
        let r = (|| {
            let k = index(k)?;
            self.object(o)?.check_segment_header(k, header)?;
            Ok(0)
        })();
        self.finish(r)
    }

    /// Checks a whole segment blob (length, header, pinned SHA-256).
    pub fn segment_verify(&mut self, o: i32, k: i32, blob: &[u8]) -> i32 {
        let r = (|| {
            let k = index(k)?;
            self.object(o)?.verify_segment(k, blob)?;
            Ok(0)
        })();
        self.finish(r)
    }

    /// Verifies and decrypts a whole segment blob; result: its plaintext.
    pub fn segment_open(&mut self, o: i32, k: i32, blob: &[u8]) -> i32 {
        let r = (|| {
            let k = index(k)?;
            let plain = self.object(o)?.decrypt_segment(k, blob)?;
            Ok(self.set_result(&plain))
        })();
        self.finish(r)
    }

    /// Decrypts block `block` of segment `k` (random access; header checked against the pins);
    /// result: the block's plaintext.
    pub fn block_decrypt(
        &mut self,
        o: i32,
        k: i32,
        header: &[u8],
        block: i32,
        ciphertext: &[u8],
    ) -> i32 {
        let r = (|| {
            let (k, block) = (index(k)?, index(block)?);
            let plain = self.object(o)?.decrypt_block(k, header, block, ciphertext)?;
            Ok(self.set_result(&plain))
        })();
        self.finish(r)
    }

    /// Result: the blocks to read for plaintext `start .. end`, as JSON
    /// `[{"segment","block","ciphertext_start","ciphertext_end","plaintext_offset","skip","take"}]`.
    pub fn range_plan(&mut self, o: i32, start: f64, end: f64) -> i32 {
        let r = (|| {
            let reads = self.object(o)?.range_plan(offset(start)?, offset(end)?)?;
            let mut json = String::from("[");
            for (i, r) in reads.iter().enumerate() {
                if i > 0 {
                    json.push(',');
                }
                let _ = write!(
                    json,
                    r#"{{"segment":{},"block":{},"ciphertext_start":{},"ciphertext_end":{},"plaintext_offset":{},"skip":{},"take":{}}}"#,
                    r.segment,
                    r.block,
                    r.ciphertext.start,
                    r.ciphertext.end,
                    r.plaintext_offset,
                    r.skip,
                    r.take
                );
            }
            json.push(']');
            Ok(self.set_result(json.as_bytes()))
        })();
        self.finish(r)
    }

    /// Result: `name` made safe as a local file name (§6.6).
    pub fn sanitize_name(&mut self, name: &[u8]) -> i32 {
        let r = (|| {
            let safe = sanitize_file_name(text(name)?);
            Ok(self.set_result(safe.as_bytes()))
        })();
        self.finish(r)
    }

    /// 1 if `mime` may be displayed inline (§6.6), else 0.
    pub fn inline_mime(&mut self, mime: &[u8]) -> i32 {
        let r = text(mime).map(|m| i32::from(is_inline_mime(m)));
        self.finish(r)
    }
}
// SPDX-License-Identifier: Apache-2.0
