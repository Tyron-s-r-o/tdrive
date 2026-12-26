// SPDX-License-Identifier: AGPL-3.0-or-later
// Download names and the attachment header (page and Service Worker).
//
// A sender's name becomes one safe file name: no path separators, no control characters (CR/LF
// cannot reach a header), no bidirectional or zero-width controls, no leading dots, at most 255
// UTF-8 bytes. The worker answers every download with `Content-Disposition: attachment` and both
// forms of the name (RFC 6266): an ASCII `filename="…"` fallback and `filename*=UTF-8''…`.

import { cutBytes } from "./zip.js";

const UNSAFE = /[\u0000-\u001f\u007f-\u009f/\\:\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/g;
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

/** A safe file name for a download (never empty). */
export function attachmentName(name) {
  let s = String(name ?? "").replace(LONE_SURROGATE, "\ufffd").replace(UNSAFE, "_");
  s = s.replace(/^\.+/, "").replace(/[. ]+$/, "");
  s = cutBytes(s, 255).replace(/[. ]+$/, "");
  return s || "download";
}

/** `Content-Disposition` value that makes the browser save the response as `name`. */
export function contentDisposition(name) {
  const safe = attachmentName(name);
  const ascii = safe
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^\x20-\x7e]|["\\%;/:]/g, "_");
  const utf8 = encodeURIComponent(safe).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return `attachment; filename="${ascii}"; filename*=UTF-8''${utf8}`;
}

/** Content type of a download: the real type only for the inline (§6.6) types. */
export const downloadType = (mime, inline) => (inline ? mime : "application/octet-stream");
