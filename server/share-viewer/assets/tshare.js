// SPDX-License-Identifier: AGPL-3.0-or-later
// Thin wrapper over tshare.wasm (core/crates/tcore-share-wasm): raw C-ABI exports, no imports.
// Used by the page and by the Service Worker. The ABI reference is wasm/test/vectors.test.mjs.
//
// Rules: inputs are copied into wasm memory and zeroised by `free`; results are copied out and
// the result buffer cleared at once; handles are freed by the caller (`free`). Nothing here logs.

const enc = new TextEncoder();
const dec = new TextDecoder();
let w = null;

/** Error from the module: `code` is the stable negative number (-1 bad argument, -2 newer
 * version, -3 link, -4 format, -5 share id, -6 weak key, -7 signature, -8 hash, -9 segment,
 * -10 JSON, -11 invalid, -12 too large). */
export class WasmError extends Error {
  constructor(code, op) {
    super(`tshare ${op} failed (${code})`);
    this.code = code;
  }
}

/** Instantiates the module from `/assets/tshare.wasm` (or from bytes, for tests). */
export async function load(url = "/assets/tshare.wasm") {
  if (w) return;
  if (typeof url !== "string") {
    w = (await WebAssembly.instantiate(url, {})).instance.exports;
    return;
  }
  const resp = await fetch(url, { credentials: "omit" });
  if (!resp.ok) throw new Error(`wasm ${resp.status}`);
  let instance;
  if (WebAssembly.instantiateStreaming && (resp.headers.get("content-type") || "").startsWith("application/wasm")) {
    ({ instance } = await WebAssembly.instantiateStreaming(resp, {}));
  } else {
    ({ instance } = await WebAssembly.instantiate(await resp.arrayBuffer(), {}));
  }
  w = instance.exports;
}

function call(name, ...args) {
  const flat = [];
  const allocations = [];
  try {
    for (const a of args) {
      if (typeof a === "number") {
        flat.push(a);
        continue;
      }
      const data = typeof a === "string" ? enc.encode(a) : a;
      const ptr = data.length ? w.alloc(data.length) : 0;
      if (data.length) new Uint8Array(w.memory.buffer, ptr, data.length).set(data);
      allocations.push([ptr, data.length]);
      flat.push(ptr, data.length);
    }
    const rc = w[name](...flat);
    if (rc < 0) throw new WasmError(rc, name);
    return rc;
  } finally {
    for (const [ptr, len] of allocations) if (len) w.free(ptr, len);
  }
}

function result() {
  const out = new Uint8Array(w.memory.buffer, w.result_ptr(), w.result_len()).slice();
  w.result_clear();
  return out;
}

const text = () => dec.decode(result());

/** `{kind, host, share_id, api_base}` of a link (never the secret). */
export function linkParse(link, dev) {
  call("link_parse", link, dev ? 1 : 0);
  return JSON.parse(text());
}
/** A share handle holding the link's keys. */
export const keysNew = (link, dev) => call("keys_new", link, dev ? 1 : 0);
export function accessToken(h) {
  call("access_token", h);
  return text();
}
export const manifestBegin = (h, name) => call("manifest_begin", h, name);
export const manifestPush = (h, bytes) => call("manifest_push", h, bytes);
export function manifestFinish(h) {
  call("manifest_finish", h);
  return text();
}
export function thumbOpen(h, item, entry) {
  call("thumb_open", h, item, entry);
  return result();
}
export const objectOpen = (h, objectId) => call("object_open", h, objectId);
export const objectNew = (entryJson) => call("object_new", entryJson);
export const segmentCheck = (o, k, header) => call("segment_check", o, k, header);
export function segmentOpen(o, k, blob) {
  call("segment_open", o, k, blob);
  return result();
}
export function blockDecrypt(o, k, header, block, ciphertext) {
  call("block_decrypt", o, k, header, block, ciphertext);
  return result();
}
/** `[{segment, block, ciphertext_start, ciphertext_end, plaintext_offset, skip, take}]`. */
export function rangePlan(o, start, end) {
  call("range_plan", o, start, end);
  return JSON.parse(text());
}
export function sanitizeName(name) {
  call("sanitize_name", name);
  return text();
}
export const inlineMime = (mime) => call("inline_mime", mime) === 1;
export function free(h) {
  if (h > 0) {
    try {
      call("handle_free", h);
    } catch {
      /* already freed */
    }
  }
}
