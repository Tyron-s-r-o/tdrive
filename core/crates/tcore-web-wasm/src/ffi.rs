// SPDX-License-Identifier: Apache-2.0
//! The raw C-ABI exports over linear memory. The only `unsafe` code of the crate.
//!
//! Protocol (the other side is the Worker of the web client):
//!
//! 1. `alloc(len)` → pointer; copy the input there; pass `(pointer, len)`; `free(pointer, len)`
//!    afterwards (the memory is zeroised before it is released, as it may hold key material).
//! 2. Every operation returns an `i32`: `≥ 0` success (a handle, the length of the result, or
//!    0), negative an error code (`api::BAD_ARGUMENT` … `api::HASH`).
//! 3. A result is read from `result_ptr()` / `result_len()` (valid until the next call) and
//!    should be cleared with `result_clear()` once copied; `last_error()` puts the message of
//!    the last failure into the result buffer and returns its length.
//! 4. `handle_free(h)` drops a content handle and zeroises its file key; `lock()` wipes the
//!    master key and everything else.
//! 5. Before a call that draws randomness (`pairing_keys`, `passkey_wrap`) the caller adds
//!    fresh bytes with `entropy_add` (see `entropy`).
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

/// Frees a content handle.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn handle_free(h: i32) -> i32 {
    state().handle_free(h)
}

/// Wipes the master key and all state.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn lock() -> i32 {
    state().lock()
}

/// 1 if a master key is in memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn unlocked() -> i32 {
    state().unlocked()
}

/// Adds random bytes to the entropy pool.
///
/// # Safety
///
/// `ptr`/`len` describe readable memory (see the module documentation).
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn entropy_add(ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |s| state().entropy_add(s))
}

/// Fresh pairing keys; result: the 32-byte public key.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn pairing_keys() -> i32 {
    state().pairing_keys()
}

/// Result: the QR text.
///
/// # Safety
///
/// Every pointer/length pair describes readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn pairing_qr(
    link_ptr: *const u8,
    link_len: usize,
    origin_ptr: *const u8,
    origin_len: usize,
    name_ptr: *const u8,
    name_len: usize,
) -> i32 {
    with_input!(link_ptr, link_len, |link| with_input!(origin_ptr, origin_len, |origin| {
        with_input!(name_ptr, name_len, |name| state().pairing_qr(link, origin, name))
    }))
}

/// Result: the confirmation code.
///
/// # Safety
///
/// Every pointer/length pair describes readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn pairing_code(
    nonce_ptr: *const u8,
    nonce_len: usize,
    origin_ptr: *const u8,
    origin_len: usize,
) -> i32 {
    with_input!(nonce_ptr, nonce_len, |nonce| with_input!(origin_ptr, origin_len, |origin| state()
        .pairing_code(nonce, origin)))
}

/// Opens the grant, checks the identity and unlocks; result: floors and e-mail (JSON).
///
/// # Safety
///
/// Every pointer/length pair describes readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn pairing_finish(
    grant_ptr: *const u8,
    grant_len: usize,
    account_ptr: *const u8,
    account_len: usize,
    pk_ptr: *const u8,
    pk_len: usize,
) -> i32 {
    with_input!(grant_ptr, grant_len, |grant| with_input!(account_ptr, account_len, |account| {
        with_input!(pk_ptr, pk_len, |pk| state().pairing_finish(grant, account, pk))
    }))
}

/// Result: the master key wrapped under a passkey's PRF output.
///
/// # Safety
///
/// Every pointer/length pair describes readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn passkey_wrap(
    prf_ptr: *const u8,
    prf_len: usize,
    cred_ptr: *const u8,
    cred_len: usize,
) -> i32 {
    with_input!(prf_ptr, prf_len, |prf| with_input!(cred_ptr, cred_len, |cred| state()
        .passkey_wrap(prf, cred)))
}

/// Unwraps a passkey blob, checks the identity and unlocks.
///
/// # Safety
///
/// Every pointer/length pair describes readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn passkey_unwrap(
    blob_ptr: *const u8,
    blob_len: usize,
    prf_ptr: *const u8,
    prf_len: usize,
    cred_ptr: *const u8,
    cred_len: usize,
    account_ptr: *const u8,
    account_len: usize,
    pk_ptr: *const u8,
    pk_len: usize,
) -> i32 {
    with_input!(blob_ptr, blob_len, |blob| with_input!(prf_ptr, prf_len, |prf| {
        with_input!(cred_ptr, cred_len, |cred| with_input!(account_ptr, account_len, |account| {
            with_input!(pk_ptr, pk_len, |pk| state().passkey_unwrap(blob, prf, cred, account, pk))
        }))
    }))
}

/// Result: the storage connection without its private key (JSON).
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn storage_open(ptr: *const u8, len: usize, version: f64) -> i32 {
    with_input!(ptr, len, |blob| state().storage_open(blob, version))
}

/// Result: the snapshot's box name (JSON).
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn snapshot_locate(seq: f64, ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |locator| state().snapshot_locate(seq, locator))
}

/// Loads a snapshot (or an empty library); result: JSON status.
///
/// # Safety
///
/// Both pointer/length pairs describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn snapshot_load(
    name_ptr: *const u8,
    name_len: usize,
    ptr: *const u8,
    len: usize,
) -> i32 {
    with_input!(name_ptr, name_len, |name| with_input!(ptr, len, |bytes| state()
        .snapshot_load(name, bytes)))
}

/// Verifies and applies a frame of ops; result: JSON status.
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn ops_apply(ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |frame| state().ops_apply(frame))
}

/// Result: JSON status of the library.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn library_status() -> i32 {
    state().library_status()
}

/// Result: a folder listing (JSON).
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn list_folder(ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |id| state().list_folder(id))
}

/// Result: a page of the photo timeline (JSON).
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn photos(cursor: f64, limit: i32) -> i32 {
    state().photos(cursor, limit)
}

/// Result: details of one item (JSON).
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn item_info(ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |id| state().item_info(id))
}

/// Opens a content object of an item; returns a handle; result: its plan (JSON).
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn plan_open(ptr: *const u8, len: usize, variant: i32) -> i32 {
    with_input!(ptr, len, |id| state().plan_open(id, variant))
}

/// Result: the block reads for plaintext `start .. end` (JSON).
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn range_plan(h: i32, start: f64, end: f64) -> i32 {
    state().range_plan(h, start, end)
}

/// Decrypts one block; result: its plaintext.
///
/// # Safety
///
/// Both pointer/length pairs describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn block_decrypt(
    h: i32,
    k: i32,
    header_ptr: *const u8,
    header_len: usize,
    block: i32,
    ptr: *const u8,
    len: usize,
) -> i32 {
    with_input!(header_ptr, header_len, |header| with_input!(ptr, len, |ct| state()
        .block_decrypt(h, k, header, block, ct)))
}

/// Decrypts consecutive blocks from `first`; result: their plaintext.
///
/// # Safety
///
/// Both pointer/length pairs describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn blocks_decrypt(
    h: i32,
    k: i32,
    header_ptr: *const u8,
    header_len: usize,
    first: i32,
    ptr: *const u8,
    len: usize,
) -> i32 {
    with_input!(header_ptr, header_len, |header| with_input!(ptr, len, |ct| state()
        .blocks_decrypt(h, k, header, first, ct)))
}

/// Verifies and decrypts a whole segment; result: its plaintext.
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn segment_open(h: i32, k: i32, ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |blob| state().segment_open(h, k, blob))
}

/// Decrypts a packed file's entry or a thumbnail blob; result: its plaintext.
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn entry_open(h: i32, ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |bytes| state().entry_open(h, bytes))
}

/// Result: a source in binary form (file key only) for another instance.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub extern "C" fn source_export(h: i32) -> i32 {
    state().source_export(h)
}

/// Imports a source; returns its handle; result: its plan (JSON).
///
/// # Safety
///
/// `ptr`/`len` describe readable memory.
#[cfg_attr(target_arch = "wasm32", unsafe(no_mangle))]
pub unsafe extern "C" fn source_import(ptr: *const u8, len: usize) -> i32 {
    with_input!(ptr, len, |bytes| state().source_import(bytes))
}

// Randomness only from the pool (`entropy`): on wasm32, getrandom's custom source fails
// closed, so any accidental use of `OsRandom` is an error rather than an import or a weak source.
#[cfg(target_arch = "wasm32")]
fn no_random(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

#[cfg(target_arch = "wasm32")]
getrandom::register_custom_getrandom!(no_random);
