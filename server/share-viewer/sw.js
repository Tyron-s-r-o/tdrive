// SPDX-License-Identifier: AGPL-3.0-or-later
// Share viewer Service Worker (module worker, served as /sw.js, scope /).
//
// Answers only virtual URLs /_v/<handle>: a random 128-bit handle the page registered by
// postMessage together with one object entry (its file key) and the access token. Keys stay in
// this worker's memory only (never a URL, storage or the Cache API):
// - media requests (video, audio) are answered only for the client that registered the handle;
//   when the worker was restarted and forgot it, it asks that client again;
// - downloads are top-level navigations (no frames: CSP frame-src 'none'), which carry no client
//   id, so a download handle is single-use and expires after 60 s.
// Ranges are answered 206 from a pull-based stream that stops when the browser cancels.
// "Download all": a download handle whose record lists several objects (`zip`) is answered with
// one ZIP archive (assets/zip.js) streamed entry by entry, each verified like a single download;
// progress goes to the page that registered it by postMessage, which may cancel it. Nothing is
// cached, nothing is kept after the stream ends.

import * as T from "/assets/tshare.js";
import { fetcher, plainStream, HttpError } from "/assets/objstream.js";
import { zipLayout, zipStream } from "/assets/zip.js";
import { contentDisposition, downloadType } from "/assets/download.js";

const handles = new Map(); // handle → { clientId, rec, download, expires }
const zips = new Map(); // handle → AbortController of a running archive
// Downloads (single files and archives) whose stream is still running. Firefox stops a worker
// 30 s after its last event even while a response streams (24-xx, measured: a download cut at
// 30.4 s), so the page that started one pings the worker while this is not empty; the fetch
// event is also extended until the stream ends.
const running = new Set();
const HANDLE = /^\/_v\/([0-9a-f]{32})(?:\/[^/]*)?$/;
let loaded = null;
const ready = () => (loaded ||= T.load());

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("message", (e) => {
  const d = e.data || {};
  const reply = (v) => e.ports[0] && e.ports[0].postMessage(v);
  if (d.type === "claim") {
    e.waitUntil(self.clients.claim().then(() => reply({ ok: true })));
  } else if (d.type === "register" && e.source && /^[0-9a-f]{32}$/.test(d.handle)) {
    e.waitUntil(sweep());
    handles.set(d.handle, {
      clientId: e.source.id, rec: d.rec, download: !!d.rec.download,
      expires: d.rec.download ? Date.now() + 60000 : Infinity,
    });
    reply({ ok: true });
  } else if (d.type === "release") {
    drop(d.handle);
    reply({ ok: true });
  } else if (d.type === "zip-cancel") {
    drop(d.handle);
    const z = zips.get(d.handle);
    if (z) z.abort();
    reply({ ok: true });
  } else if (d.type === "ping") {
    reply({ ok: true, zip: 1, running: running.size });
  }
});

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (url.origin !== self.location.origin) return;
  const m = HANDLE.exec(url.pathname);
  if (!m) return;
  e.respondWith(answer(e, m[1]).catch(() => plain(500)));
});

/** Marks a download stream as running until the returned function is called (once). */
function track(e, handle) {
  const key = `${handle}:${Math.random()}`;
  running.add(key);
  let end;
  const ended = new Promise((resolve) => (end = resolve));
  try {
    e.waitUntil(ended);
  } catch {
    /* the event is already settled: the page's pings keep the worker */
  }
  return () => {
    running.delete(key);
    end();
  };
}

function drop(handle) {
  const h = handles.get(handle);
  if (!h) return;
  handles.delete(handle);
}

async function sweep() {
  for (const [handle, h] of handles) {
    if (h.expires < Date.now() || !(await self.clients.get(h.clientId))) drop(handle);
  }
}

/** Asks the client that owns `handle` for its record (after a worker restart). */
async function askClient(clientId, handle) {
  const client = clientId && (await self.clients.get(clientId));
  if (!client) return null;
  const ch = new MessageChannel();
  const rec = await new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), 3000);
    ch.port1.onmessage = (ev) => {
      clearTimeout(timer);
      resolve(ev.data);
    };
    client.postMessage({ type: "lookup", handle }, [ch.port2]);
  });
  if (!rec || rec.download) return null;
  const h = { clientId, rec, download: false, expires: Infinity };
  handles.set(handle, h);
  return h;
}

function plain(status, extra = {}) {
  return new Response(null, { status, headers: { "Cache-Control": "no-store", ...extra } });
}

async function answer(e, handle) {
  const nav = e.request.mode === "navigate";
  let h = handles.get(handle);
  if (h && h.download) {
    if (!nav || h.expires < Date.now()) return plain(404);
    handles.delete(handle); // single use
  } else if (h) {
    if (nav || h.clientId !== e.clientId) return plain(404);
  } else {
    if (nav) return plain(404);
    h = await askClient(e.clientId, handle);
    if (!h) return plain(404);
  }
  await ready();
  if (h.rec.zip) return zipAnswer(handle, h, track(e, handle));
  const { rec } = h;
  const entry = rec.entry;
  const size = entry.size;
  // One object handle per response, freed when its stream ends or is cancelled: a release of
  // the media handle must not pull keys from under a stream that is still running.
  const o = T.objectNew(JSON.stringify(entry));
  const free = () => T.free(o);
  const fetchRange = fetcher(rec.shareId, rec.token);
  // Inline types keep their real type; everything else is application/octet-stream (§6.6).
  const type = downloadType(entry.mime, T.inlineMime(entry.mime));
  const headers = {
    "Content-Type": type,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "sandbox; default-src 'none'",
    "Accept-Ranges": "bytes",
  };

  if (h.download) {
    // Always an attachment: the browser saves it, never shows it (archives above all).
    headers["Content-Disposition"] = contentDisposition(rec.filename);
    headers["Content-Length"] = String(size);
    const untrack = track(e, handle);
    const body = plainStream(o, entry, rec.objectId, fetchRange, 0, size, { verify: true, onDone: () => (free(), untrack()) });
    return new Response(body, { status: 200, headers });
  }

  const range = parseRange(e.request.headers.get("Range"), size);
  if (range === false) {
    free();
    return plain(416, { "Content-Range": `bytes */${size}` });
  }
  const [start, end] = range || [0, size];
  if (range) headers["Content-Range"] = `bytes ${start}-${end - 1}/${size}`;
  headers["Content-Length"] = String(end - start);
  const body = plainStream(o, entry, rec.objectId, fetchRange, start, end, { onDone: free });
  return new Response(body, { status: range ? 206 : 200, headers });
}

/** The archive of a "Download all" record: `rec.files` = `[{name, size, date, objectId, entry}]`. */
function zipAnswer(handle, h, untrack) {
  const { rec, clientId } = h;
  const tell = (msg) => self.clients.get(clientId).then((c) => c && c.postMessage({ type: "zip", handle, ...msg }), () => {});
  const layout = zipLayout(rec.files.map((f) => ({ name: f.name, size: f.size, date: f.date })));
  const fetchRange = fetcher(rec.shareId, rec.token);
  const ctrl = new AbortController();
  zips.set(handle, ctrl);
  const progress = { n: 0, done: 0, last: 0 };
  const report = (force) => {
    const now = Date.now();
    if (!force && now - progress.last < 250) return;
    progress.last = now;
    tell({ state: "progress", n: progress.n, done: progress.done });
  };
  const end = () => {
    zips.delete(handle);
    untrack();
  };
  const open = (i) => {
    const f = rec.files[i];
    if (!f.entry || f.entry.size !== f.size) throw new T.WasmError(-11, "zip entry");
    const o = T.objectNew(JSON.stringify(f.entry));
    return plainStream(o, f.entry, f.objectId, fetchRange, 0, f.entry.size, { verify: true, onDone: () => T.free(o) });
  };
  const body = zipStream(layout, open, {
    signal: ctrl.signal,
    onFile: (n) => { progress.n = n; report(true); },
    onBytes: (k) => { progress.done += k; report(false); },
    onEnd: () => { end(); tell({ state: "done" }); },
    onCancel: () => { end(); tell({ state: "cancelled" }); },
    onError: (e) => { end(); tell({ state: "error", error: errorInfo(e) }); },
  });
  tell({ state: "progress", n: 0, done: 0 });
  return new Response(body, {
    status: 200,
    headers: {
      "Content-Type": "application/zip",
      "Content-Length": String(layout.total),
      "Content-Disposition": contentDisposition(rec.filename),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "sandbox; default-src 'none'",
    },
  });
}

/** What the page needs to say why an archive failed (no keys, no URLs). */
function errorInfo(e) {
  if (e instanceof HttpError) return { kind: "http", status: e.status, code: e.code, retryAfter: e.retryAfter, state: (e.body && (e.body.status || e.body.state)) || "" };
  if (e instanceof T.WasmError) return { kind: "wasm", code: e.code };
  if (e && e.name === "AbortError") return { kind: "abort" };
  return { kind: "other" };
}

/** null = no Range header, false = unsatisfiable, else [start, endExclusive]. */
function parseRange(value, size) {
  if (!value) return null;
  const m = /^bytes=(\d*)-(\d*)$/.exec(value.trim());
  if (!m || (m[1] === "" && m[2] === "")) return false;
  let start;
  let end;
  if (m[1] === "") {
    start = Math.max(0, size - Number(m[2]));
    end = size;
  } else {
    start = Number(m[1]);
    end = m[2] === "" ? size : Math.min(Number(m[2]) + 1, size);
  }
  if (start >= size || start >= end) return size === 0 && start === 0 ? [0, 0] : false;
  return [start, end];
}
