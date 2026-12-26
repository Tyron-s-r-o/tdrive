//! The raw C-ABI exports over linear memory. The only `unsafe` code of the crate.
//!
//! Protocol (JavaScript side, `server/share-viewer/wasm/test/vectors.test.mjs`):
//!
//! 1. `alloc(len)` → pointer; copy the input there; pass `(pointer, len)`; `free(pointer, len)`
//!    afterwards (the memory is zeroised before it is released, as it may hold the link).
//! 2. Every operation returns an `i32`: `≥ 0` success (a handle, the length of the result, or
//!    0), negative an error code (`-1` bad argument, otherwise `ShareError::code`).
//! 3. A result is read from `result_ptr()` / `result_len()` (valid until the next call) and
//!    should be cleared with `result_clear()` once copied; `last_error()` puts the message of
//!    the last failure into the result buffer and returns its length.
//! 4. `handle_free(h)` drops a share or object handle and zeroises its keys.
//!
//! The symbols are unmangled only on wasm32, so native builds and tests of the workspace never
//! export `alloc`/`free` names that could clash with the C library's.
#![allow(unsafe_code)]
// Exports are called from JavaScript, where `#[must_use]` means nothing.
#![allow(clippy::must_use_candidate)]

use std::sync::{Mutex, MutexGuard, PoisonError};

use zeroize::Zeroize;

use crate::api::{BAD_ARGUMENT, State};

static STATE: Mutex<State> = Mutex::new(State::new());

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A slice over caller memory. An empty slice for `len == 0`; `None` for a null pointer with a
/// non-zero length.
///
/// # Safety
///
/// `ptr` must point to `len` readable bytes that stay valid and unchanged for `'a`.
unsafe fn input<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees `len` readable bytes at the non-null `ptr` for `'a`; in
    // wasm, linear memory is not shared with another thread during the call.
    Some(unsafe { std::slice::from_raw_parts(ptr, len) })
}

macro_rules! with_input {
    ($ptr:expr, $len:expr, |$s:ident| $body:expr) => {
        // SAFETY: forwarded from the export's contract (`ptr`/`len` describe memory the
        // caller allocated with `alloc` and filled).
        match unsafe { input($ptr, $len) } {
            Some($s) => $body,
            None => BAD_ARGUMENT,
        }
    };
}

/// Allocates `len` zeroed bytes of linear memory for an input; null if `len` is 0.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    Box::into_raw(vec![0u8; len].into_boxed_slice()).cast::<u8>()
}

/// Zeroises and frees memory from [`alloc`].
///
/// # Safety
///
/// `ptr` and `len` must be exactly a pointer returned by `alloc(len)` that was not freed yet.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    // SAFETY: by the contract, `ptr` came from `Box<[u8]>` of length `len` in `alloc` and is
    // freed once.
    let mut boxed = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
    boxed.zeroize();
}

/// Pointer to the result buffer (valid until the next call).
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn result_ptr() -> *const u8 {
    state().result().as_ptr()
}

/// Length of the result buffer.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn result_len() -> usize {
    state().result().len()
}

/// Zeroises and empties the result buffer.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn result_clear() {
    state().clear_result();
}

/// Puts the last error message into the result buffer; returns its length.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn last_error() -> i32 {
    state().last_error()
}

/// Frees a share or object handle.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn handle_free(h: i32) -> i32 {
    state().handle_free(h)
}

/// Parses a link (`dev` ≠ 0 accepts `http://localhost`); result JSON without the secret.
///
/// # Safety
///
/// `ptr`/`len` describe readable memory (see the module documentation).
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn link_parse(ptr: *const u8, len: usize, dev: i32) -> i32 {
    with_input!(ptr, len, |s| state().link_parse(s, dev != 0))
}

/// Parses a link and keeps its keys; returns a share handle.
///
/// # Safety
///
/// As [`link_parse`].
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn keys_new(ptr: *const u8, len: usize, dev: i32) -> i32 {
    with_input!(ptr, len, |s| state().keys_new(s, dev != 0))
}

/// Result: the access token of a share handle.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn access_token(h: i32) -> i32 {
    state().access_token(h)
}

/// Opens a whole manifest object; result: its validated JSON.
///
/// # Safety
///
/// Both pointer/length pairs describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn manifest_open(
    h: i32,
    name_ptr: *const u8,
    name_len: usize,
    ptr: *const u8,
    len: usize,
) -> i32 {
    with_input!(name_ptr, name_len, |name| with_input!(ptr, len, |bytes| state()
        .manifest_open(h, name, bytes)))
}

/// Starts reading a manifest in pieces.
///
/// # Safety
///
/// `name_ptr`/`name_len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn manifest_begin(h: i32, name_ptr: *const u8, name_len: usize) -> i32 {
    with_input!(name_ptr, name_len, |name| state().manifest_begin(h, name))
}

/// Feeds the next piece of a manifest.
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn manifest_push(h: i32, ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |bytes| state().manifest_push(h, bytes))
}

/// Ends a manifest read in pieces; result: its validated JSON.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn manifest_finish(h: i32) -> i32 {
    state().manifest_finish(h)
}

/// Opens item `item`'s thumbnail from its pack entry; result: JPEG bytes.
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn thumb_open(h: i32, item: i32, ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |entry| state().thumb_open(h, item, entry))
}

/// An object handle for an object (32 hex) of the opened manifest.
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn object_open(h: i32, ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |id| state().object_open(h, id))
}

/// An object handle from one object entry's JSON.
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn object_new(ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |json| state().object_new(json))
}

/// Checks segment `k`'s 52-byte header against the pins.
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn segment_check(o: i32, k: i32, ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |header| state().segment_check(o, k, header))
}

/// Checks a whole segment blob.
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn segment_verify(o: i32, k: i32, ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |blob| state().segment_verify(o, k, blob))
}

/// Verifies and decrypts a whole segment blob; result: plaintext.
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn segment_open(o: i32, k: i32, ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |blob| state().segment_open(o, k, blob))
}

/// Decrypts one block; result: its plaintext.
///
/// # Safety
///
/// Both pointer/length pairs describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn block_decrypt(
    o: i32,
    k: i32,
    header_ptr: *const u8,
    header_len: usize,
    block: i32,
    ptr: *const u8,
    len: usize,
) -> i32 {
    with_input!(header_ptr, header_len, |header| with_input!(ptr, len, |ct| state()
        .block_decrypt(o, k, header, block, ct)))
}

/// Result: JSON list of the block reads for plaintext `start .. end`.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn range_plan(o: i32, start: f64, end: f64) -> i32 {
    state().range_plan(o, start, end)
}

/// Result: a sender name made safe as a local file name.
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn sanitize_name(ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |name| state().sanitize_name(name))
}

/// 1 if the media type may be displayed inline, else 0.
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn inline_mime(ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |mime| state().inline_mime(mime))
}

// The viewer never draws randomness: on wasm32, getrandom's custom source fails closed, so any
// accidental use of `OsRandom` is an error rather than an import or a weak source.
#[cfg(target_arch = "wasm32")]
fn no_random(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

#[cfg(target_arch = "wasm32")]
getrandom::register_custom_getrandom!(no_random);
// SPDX-License-Identifier: Apache-2.0
