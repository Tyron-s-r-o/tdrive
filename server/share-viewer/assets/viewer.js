// SPDX-License-Identifier: AGPL-3.0-or-later
// Share viewer: opens a link, decrypts in the browser with tshare.wasm, shows photos (kind
// `photos`) or files (kind `files`: one file, or a folder tree). Minimal UI;
// the security rules are the share link protocol and shares.md §2, §6.6, §11:
// - the fragment is read once into the wasm module; the secret and keys never enter a URL,
//   storage, the Cache API or the console; nothing is rendered as markup (textContent only,
//   Trusted Types enforced by the CSP);
// - sender names and titles are shown isolated (<bdi dir=auto>);
// - only media types on the §6.6 list are shown inline; everything else downloads;
// - originals and videos are fetched only after a tap; thumbnails and photo renditions on open.

import * as T from "./tshare.js";
import { t, setLang, lang, LANGS, ofCount, items as itemsText, size as fmtSize, date as fmtDate } from "./i18n.js";
import { fetcher, openManifest, readWhole, plainStream, HttpError, httpError } from "./objstream.js";
import { Names, safeComponent, zipLayout, zipStream } from "./zip.js";
import { attachmentName, downloadType } from "./download.js";

const MiB = 1 << 20;
const IMAGE_MAX = 64 * MiB; // whole-object decrypt in the page
const TEXT_MAX = MiB; // shares.md §6.6
const BLOB_MAX = 512 * MiB; // without a Service Worker
const SAFARI_WARN = 1024 * MiB; // Safari buffers worker downloads in memory
const FETCH_INIT = { credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer", redirect: "error" };
const UA = navigator.userAgent;
const IS_SAFARI = /Safari\//.test(UA) && !/Chrome|Chromium|CriOS|FxiOS|Edg|Android/.test(UA);

const S = {
  h: 0, // share handle (wasm)
  shareId: null,
  token: null,
  status: null,
  manifest: null,
  fetchRange: null,
  sw: null, // Promise<boolean>
  reg: null, // ServiceWorkerRegistration
  registry: new Map(), // media handle → record (answers the worker's "lookup")
  folder: null,
  rerender: null,
};

// ---- DOM helpers (no markup strings anywhere) -----------------------------------------------
function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : String(v));
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) e.append(kid);
  return e;
}
const bdi = (text) => el("bdi", { dir: "auto", text: shown(text) });
const $ = (id) => document.getElementById(id);
const main = () => $("app");

/** replaceChildren without the null/false placeholders of conditional children. */
function put(node, ...kids) {
  node.replaceChildren(...kids.flat().filter((k) => k !== null && k !== undefined && k !== false));
}

function setMain(...nodes) {
  put(main(), ...nodes);
}

/** Sender names for display: bidirectional and zero-width controls shown as "_" (as in the
 * saved file name, shares.md §6.6), so a name cannot disguise its extension. */
const shown = (name) => String(name).replace(/[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/g, "_");

// ---- Trusted Types: the one script URL this page uses ---------------------------------------
const tt = window.trustedTypes && window.trustedTypes.createPolicy
  ? window.trustedTypes.createPolicy("tshare-viewer", {
    createScriptURL(u) {
      if (u !== "/sw.js") throw new TypeError("script URL refused");
      return u;
    },
  })
  : null;

// ---- chrome: header, footer ------------------------------------------------------------------
// Inline SVG icons (DOM nodes, no markup strings; stroke icons as on the website).
const SVG_NS = "http://www.w3.org/2000/svg";
function icon(cls, paths, { size = 18, stroke = 1.5, circle = null } = {}) {
  const svg = document.createElementNS(SVG_NS, "svg");
  for (const [k, v] of Object.entries({ class: cls, viewBox: "0 0 24 24", width: size, height: size, fill: "none", stroke: "currentColor", "stroke-width": stroke, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true", focusable: "false" })) svg.setAttribute(k, String(v));
  if (circle) {
    const c = document.createElementNS(SVG_NS, "circle");
    c.setAttribute("cx", "12"); c.setAttribute("cy", "12"); c.setAttribute("r", String(circle));
    svg.append(c);
  }
  for (const d of paths) {
    const p = document.createElementNS(SVG_NS, "path");
    p.setAttribute("d", d);
    svg.append(p);
  }
  return svg;
}
const globeIcon = () => icon("lang-globe", ["M3.5 9h17M3.5 15h17M12 3c2.4 2.5 3.6 5.5 3.6 9s-1.2 6.5-3.6 9c-2.4-2.5-3.6-5.5-3.6-9S9.6 5.5 12 3z"], { circle: 9 });
const checkIcon = () => icon("lang-check", ["m5 12.5 4.5 4.5L19 7.5"], { size: 16, stroke: 1.75 });
const downloadIcon = () => icon("dl-icon", ["M12 4v11M7 10.5l5 5 5-5M5 19.5h14"], { size: 18, stroke: 1.75 });

function renderFooter() {
  const reportable = !!pathShareId();
  const langBtn = el("button", { type: "button", class: "lang-btn", "aria-haspopup": "dialog", "aria-expanded": "false", onclick: (e) => openLangMenu(e.currentTarget) },
    globeIcon(),
    el("span", { class: "vh", text: `${t("language")}: ` }),
    el("span", { lang: lang(), text: LANGS[lang()] || lang() }));
  put($("foot"),
    el("span", { class: "muted", text: t("e2e") }),
    el("span", { class: "foot-actions" },
      reportable ? el("button", { type: "button", class: "link", onclick: openReport }, t("report")) : null,
      // The server redirects to its source code (server.source_url).
      el("a", { class: "link", href: "/source", target: "_blank", rel: "noopener noreferrer" }, t("source")),
      langBtn),
  );
}

/**
 * Language picker: a modal <dialog> (focus stays inside, Esc and a click outside close it, the
 * rest of the page is inert) drawn as the website's small list, hanging above the footer button.
 * The list is LANGS, so a new language needs no markup.
 */
function openLangMenu(btn) {
  const close = () => dlg.close();
  const list = el("ul", { class: "lang-menu", role: "list" },
    Object.entries(LANGS).map(([code, label]) => el("li", {},
      el("button", { type: "button", class: "lang-opt", lang: code, "aria-current": code === lang() ? "true" : null, "data-autofocus": code === lang() ? true : null, onclick: () => { switchLang(code); close(); } },
        el("span", { text: label }), checkIcon()))));
  const dlg = el("dialog", { class: "lang-dialog", "aria-label": t("language") }, list);
  const place = () => {
    const r = btn.getBoundingClientRect();
    const w = Math.min(208, window.innerWidth - 32);
    dlg.style.width = `${w}px`;
    dlg.style.left = `${Math.max(16, Math.min(r.right - w, window.innerWidth - 16 - w))}px`;
    dlg.style.bottom = `${Math.max(8, window.innerHeight - r.top + 8)}px`;
  };
  // A click on the backdrop lands on the <dialog> itself, outside its list.
  dlg.addEventListener("click", (e) => { if (e.target === dlg) close(); });
  dlg.addEventListener("keydown", (e) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    const opts = [...dlg.querySelectorAll(".lang-opt")];
    const k = opts.indexOf(document.activeElement);
    opts[(k + (e.key === "ArrowDown" ? 1 : opts.length - 1)) % opts.length].focus();
    e.preventDefault();
  });
  dlg.addEventListener("close", () => {
    window.removeEventListener("resize", place);
    dlg.remove();
    btn.setAttribute("aria-expanded", "false");
    const now = document.querySelector(".lang-btn");
    if (now) now.focus();
  });
  document.body.append(dlg);
  place();
  window.addEventListener("resize", place);
  btn.setAttribute("aria-expanded", "true");
  dlg.showModal();
  const cur = dlg.querySelector("[data-autofocus]") || dlg.querySelector(".lang-opt");
  if (cur) cur.focus();
}

function switchLang(code) {
  setLang(code);
  closeOverlay();
  renderFooter();
  if (S.rerender) S.rerender();
}

function renderHeader(title, meta, scope = null) {
  Z.scope = scope;
  put($("head"),
    el("div", { class: "head-text" },
      el("h1", {}, bdi(title)),
      meta ? el("p", { class: "muted", text: meta }) : null),
    scope || Z.job ? Z.box : null,
  );
  paintZip();
}

function headerMeta(count) {
  const parts = [];
  if (count !== null) parts.push(itemsText(count));
  if (S.status && S.status.expires_at) parts.push(t("until", { d: fmtDate(new Date(S.status.expires_at * 1000)) }));
  return parts.join(" · ");
}

// ---- states ------------------------------------------------------------------------------------
function showState(key, vars = {}, { retry = false, detail = null } = {}) {
  S.rerender = () => showState(key, vars, { retry, detail: detail && detail.key ? detail : null });
  put($("head"));
  Z.scope = null;
  setMain(el("section", { class: "state", role: "status" },
    el("p", { class: "state-text", text: t(key, vars) }),
    detail ? el("p", { class: "muted", text: t(detail.key, detail.vars) }) : null,
    retry ? el("button", { type: "button", class: "btn", onclick: () => openShare() }, t("retry")) : null,
  ));
}

function showLoading() {
  S.rerender = showLoading;
  setMain(el("section", { class: "state", role: "status", "aria-busy": "true" }, el("p", { class: "muted", text: t("opening") })));
}

function showError(e) {
  if (e instanceof HttpError) {
    const body = e.body || {};
    switch (e.status) {
      case 404: return showState("notfound");
      case 410: return showState(body.status === "revoked" || body.state === "revoked" ? "revoked" : "expired");
      case 451: {
        const r = typeof body.reason === "string" && /^[a-z_]{1,32}$/.test(body.reason) ? body.reason : "other";
        return showState("removed", {}, { detail: { key: "reason", vars: { r: t(`r_${r}`) } } });
      }
      case 429:
        if (e.code === "share_egress_exceeded") return showState("egress");
        return showState("rate", { s: e.retryAfter || 60 }, { retry: true });
      case 503: return showState("unavailable", {}, { retry: true });
      default: return showState("network", {}, { retry: true });
    }
  }
  if (e instanceof T.WasmError) return showState(e.code === -2 ? "newer" : "corrupt");
  return showState("network", {}, { retry: true });
}

/** A short inline error for an item (not the whole page). */
function itemError(e) {
  if (e instanceof HttpError) {
    if (e.status === 429 && e.code === "share_egress_exceeded") return t("egress");
    if (e.status === 429) return t("rate", { s: e.retryAfter || 60 });
    if (e.status === 410 || e.status === 451 || e.status === 404) return t(e.status === 451 ? "removed" : e.status === 404 ? "notfound" : (e.body.status === "revoked" ? "revoked" : "expired"));
    if (e.status === 503) return t("unavailable");
    return t("network");
  }
  if (e instanceof T.WasmError) return t("corrupt");
  return t("failed");
}

// ---- start -------------------------------------------------------------------------------------
function pathShareId() {
  const m = /^\/[pf]\/([A-Za-z0-9_-]{22})\/?$/.exec(location.pathname);
  return m ? m[1] : null;
}

async function start() {
  document.title = location.pathname.startsWith("/p/") ? "tPhotos" : "tDrive";
  renderFooter();
  if (typeof WebAssembly !== "object" || !window.fetch || !window.ReadableStream || !window.TextDecoder) return showState("unsupported");
  if (location.hash.length < 2) {
    window.addEventListener("hashchange", () => location.reload());
    return showState("missing");
  }
  showLoading();
  try {
    await T.load();
  } catch (e) {
    return showState(e instanceof TypeError || /wasm \d/.test(String(e && e.message)) ? "network" : "unsupported", {}, { retry: false });
  }
  // The page URL is the link. http://localhost only for the development harness.
  const dev = location.protocol === "http:" && location.hostname === "localhost";
  try {
    const link = location.href;
    const info = T.linkParse(link, dev);
    S.h = T.keysNew(link, dev);
    S.token = T.accessToken(S.h);
    S.shareId = info.share_id;
  } catch (e) {
    return showState(e instanceof T.WasmError && e.code === -2 ? "newer" : "invalid");
  }
  // A corrected link pasted into the same tab changes only the fragment: start again.
  window.addEventListener("hashchange", () => location.reload());
  S.sw = setupWorker();
  window.addEventListener("popstate", (ev) => {
    if (!S.manifest || S.manifest.kind !== "files") return;
    closeOverlay();
    S.folder = ev.state && Number.isInteger(ev.state.tshareFolder) ? ev.state.tshareFolder : null;
    renderFiles();
  });
  await openShare();
}

async function openShare() {
  showLoading();
  try {
    const resp = await fetch(`/v1/s/${S.shareId}`, { ...FETCH_INIT, headers: { Authorization: `TDShare ${S.token}` } })
      .catch(() => { throw new HttpError(0, "network"); });
    if (resp.status !== 200) throw await httpError(resp);
    S.status = await resp.json();
    if (S.status.status !== "active" || typeof S.status.manifest !== "string") throw new HttpError(0, "status");
    S.fetchRange = fetcher(S.shareId, S.token);
    S.manifest = await openManifest(S.h, S.status.manifest, S.shareId, S.token);
  } catch (e) {
    return showError(e);
  }
  // The manifest's kind is authoritative, not the letter in the link (shares.md §2).
  document.title = S.manifest.kind === "photos" ? "tPhotos" : "tDrive";
  if (S.manifest.kind === "photos") renderPhotos();
  else renderFiles();
}

// ---- Service Worker ------------------------------------------------------------------------------
async function setupWorker() {
  const sw = navigator.serviceWorker;
  if (!sw || !window.MessageChannel) return false;
  try {
    sw.addEventListener("message", (e) => {
      const d = e.data || {};
      if (d.type === "lookup" && e.ports[0]) e.ports[0].postMessage(S.registry.get(d.handle) || null);
      if (d.type === "zip") onZipMessage(d);
    });
    sw.startMessages();
    const reg = await sw.register(tt ? tt.createScriptURL("/sw.js") : "/sw.js", { type: "module", scope: "/" });
    S.reg = reg;
    if (sw.controller) return await ask({ type: "ping" }).then(() => true, () => false);
    const active = reg.active || (await activated(reg));
    if (!active) return false;
    if (!sw.controller) {
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, 3000);
        sw.addEventListener("controllerchange", () => { clearTimeout(timer); resolve(); }, { once: true });
        active.postMessage({ type: "claim" });
      });
    }
    return !!sw.controller;
  } catch {
    return false;
  }
}

function activated(reg) {
  return new Promise((resolve) => {
    const w = reg.installing || reg.waiting;
    if (!w) return resolve(reg.active);
    const timer = setTimeout(() => resolve(null), 8000);
    w.addEventListener("statechange", () => {
      if (w.state === "activated") { clearTimeout(timer); resolve(w); }
      if (w.state === "redundant") { clearTimeout(timer); resolve(null); }
    });
  });
}

function ask(msg) {
  return new Promise((resolve, reject) => {
    const c = navigator.serviceWorker.controller;
    if (!c) return reject(new Error("no worker"));
    const ch = new MessageChannel();
    const timer = setTimeout(() => reject(new Error("worker timeout")), 3000);
    ch.port1.onmessage = (e) => { clearTimeout(timer); resolve(e.data); };
    c.postMessage(msg, [ch.port2]);
  });
}

/**
 * While the worker streams a download, ping it every 10 s: Firefox stops a worker 30 s after its
 * last event even mid-stream (24-xx). Stops once the worker reports no running download (after
 * the first 20 s, so the download has started) or the worker is gone.
 */
let keepTimer = null;
function keepWorkerAlive() {
  const since = Date.now();
  clearInterval(keepTimer);
  keepTimer = setInterval(async () => {
    const pong = await ask({ type: "ping" }).catch(() => null);
    if (!pong || (pong.running === 0 && Date.now() - since > 20000)) {
      clearInterval(keepTimer);
      keepTimer = null;
    }
  }, 10000);
}

function randomHandle() {
  const b = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

async function workerHandle(objectId, { download = false, filename = null } = {}) {
  const handle = randomHandle();
  const rec = { objectId, entry: S.manifest.objects[objectId], shareId: S.shareId, token: S.token, download, filename };
  if (!download) S.registry.set(handle, rec);
  await ask({ type: "register", handle, rec });
  return handle;
}

function releaseHandle(handle) {
  S.registry.delete(handle);
  ask({ type: "release", handle }).catch(() => {});
}

// ---- object access --------------------------------------------------------------------------------
async function loadWhole(objectId) {
  const o = T.objectOpen(S.h, objectId);
  try {
    return await readWhole(o, S.manifest.objects[objectId], objectId, S.fetchRange);
  } finally {
    T.free(o);
  }
}

function objectStream(objectId, verify) {
  const entry = S.manifest.objects[objectId];
  const o = T.objectOpen(S.h, objectId);
  return plainStream(o, entry, objectId, S.fetchRange, 0, entry.size, { verify, onDone: () => T.free(o) });
}

/** Owner of blob: URLs and worker handles of one view; `clear()` frees them. */
function resources() {
  const urls = [];
  const handles = [];
  return {
    url(blob) { const u = URL.createObjectURL(blob); urls.push(u); return u; },
    handle(h) { handles.push(h); },
    clear() {
      urls.splice(0).forEach((u) => URL.revokeObjectURL(u));
      handles.splice(0).forEach(releaseHandle);
    },
  };
}

async function imageUrl(objectId, res) {
  const entry = S.manifest.objects[objectId];
  if (!T.inlineMime(entry.mime) || !entry.mime.startsWith("image/") || entry.size > IMAGE_MAX) return null;
  return res.url(new Blob(await loadWhole(objectId), { type: entry.mime }));
}

/** URL for <video>/<audio>: the worker's virtual URL, or a verified Blob without a worker. */
async function mediaUrl(objectId, res) {
  const entry = S.manifest.objects[objectId];
  if (!T.inlineMime(entry.mime)) return null;
  if (await S.sw) {
    const h = await workerHandle(objectId);
    res.handle(h);
    return `/_v/${h}`;
  }
  if (entry.size > BLOB_MAX) return null;
  const blob = await new Response(objectStream(objectId, true)).blob();
  return res.url(new Blob([blob], { type: entry.mime }));
}

async function download(objectId, filename, btn) {
  const entry = S.manifest.objects[objectId];
  const name = attachmentName(T.sanitizeName(filename));
  const label = btn ? btn.textContent : "";
  try {
    if (await S.sw) {
      const h = await workerHandle(objectId, { download: true, filename: name });
      // A navigation, not <a download>: Chrome and Safari bypass the worker for <a download>;
      // no frame, so CSP keeps frame-src 'none'.
      keepWorkerAlive();
      location.assign(`/_v/${h}`);
      return;
    }
    if (entry.size > BLOB_MAX) throw new Error("too large");
    if (btn) { btn.disabled = true; btn.textContent = t("downloading"); }
    const type = downloadType(entry.mime, T.inlineMime(entry.mime));
    const blob = new Blob([await new Response(objectStream(objectId, true)).blob()], { type });
    const url = URL.createObjectURL(blob);
    const a = el("a", { href: url, download: name, hidden: true });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  } catch (e) {
    if (btn) btn.after(el("p", { class: "note", text: e.message === "too large" ? t("tooLarge") : itemError(e) }));
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = label; }
  }
}

function downloadButton(objectId, filename, labelKey = "download", primary = true, big = false) {
  const entry = S.manifest.objects[objectId];
  const btn = el("button", { type: "button", class: primary ? (big ? "btn big" : "btn") : "btn secondary" }, t(labelKey));
  btn.addEventListener("click", () => download(objectId, filename, btn));
  const hint = IS_SAFARI && entry.size > SAFARI_WARN ? el("p", { class: "note", text: t("safariLarge") }) : null;
  return hint ? el("span", { class: "dl" }, btn, hint) : btn;
}

const EXT = { "image/jpeg": "jpg", "image/png": "png", "image/gif": "gif", "image/webp": "webp", "image/heic": "heic", "video/mp4": "mp4", "video/quicktime": "mov", "audio/mpeg": "mp3", "audio/mp4": "m4a", "audio/aac": "aac", "audio/wav": "wav", "text/plain": "txt" };
const extOf = (mime) => EXT[mime] || "bin";

// ---- thumbnails (pack ranges, batched) -----------------------------------------------------------
const thumbs = { urls: new Map(), waiting: new Map(), queue: new Set(), timer: 0, observer: null };

function thumbImg(i, cls = "thumb") {
  const img = el("img", { class: cls, alt: "", decoding: "async" });
  const item = S.manifest.items[i];
  if (!item.thumb) return img;
  if (thumbs.urls.has(i)) {
    img.src = thumbs.urls.get(i);
    return img;
  }
  if (!thumbs.waiting.has(i)) thumbs.waiting.set(i, new Set());
  thumbs.waiting.get(i).add(img);
  if (!thumbs.observer) {
    thumbs.observer = new IntersectionObserver((entries) => {
      for (const en of entries) {
        if (!en.isIntersecting) continue;
        thumbs.observer.unobserve(en.target);
        queueThumb(Number(en.target.dataset.item));
      }
    }, { rootMargin: "600px" });
  }
  img.dataset.item = String(i);
  thumbs.observer.observe(img);
  return img;
}

function queueThumb(i) {
  if (thumbs.urls.has(i)) return;
  thumbs.queue.add(i);
  clearTimeout(thumbs.timer);
  thumbs.timer = setTimeout(flushThumbs, 30);
}

async function flushThumbs() {
  const items = S.manifest.items;
  const list = [...thumbs.queue].filter((i) => !thumbs.urls.has(i)).map((i) => ({ i, ...items[i].thumb }));
  thumbs.queue.clear();
  list.sort((a, b) => a.pack - b.pack || a.offset - b.offset);
  // Merge neighbouring entries of one pack into one ranged request (≤ 4 MiB, gaps ≤ 64 KiB).
  const spans = [];
  for (const x of list) {
    const last = spans[spans.length - 1];
    if (last && last.pack === x.pack && x.offset - last.end <= 65536 && x.offset + x.length - last.start <= 4 * MiB) {
      last.end = Math.max(last.end, x.offset + x.length);
      last.list.push(x);
    } else {
      spans.push({ pack: x.pack, start: x.offset, end: x.offset + x.length, list: [x] });
    }
  }
  await Promise.all(spans.map(async (s) => {
    let bytes;
    try {
      bytes = await S.fetchRange(`t-${s.pack}`, s.start, s.end - 1);
    } catch {
      s.list.forEach((x) => markThumbFailed(x.i));
      return;
    }
    for (const x of s.list) {
      try {
        const jpeg = T.thumbOpen(S.h, x.i, bytes.subarray(x.offset - s.start, x.offset - s.start + x.length));
        const url = URL.createObjectURL(new Blob([jpeg], { type: "image/jpeg" }));
        thumbs.urls.set(x.i, url);
        for (const img of thumbs.waiting.get(x.i) || []) img.src = url;
        thumbs.waiting.delete(x.i);
      } catch {
        markThumbFailed(x.i);
      }
    }
  }));
}

function markThumbFailed(i) {
  for (const img of thumbs.waiting.get(i) || []) img.classList.add("failed");
  thumbs.waiting.delete(i);
}

// ---- photos ------------------------------------------------------------------------------------------
const KNOWN_PHOTO = new Set(["photo", "video", "live"]);

function fmtDuration(ms) {
  const s = Math.round(ms / 1000);
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

function renderPhotos() {
  S.rerender = renderPhotos;
  const m = S.manifest;
  renderHeader(m.title || t("photos"), headerMeta(m.items.length), photosScope());
  const grid = el("ul", { class: "grid" });
  m.items.forEach((item, i) => {
    if (!KNOWN_PHOTO.has(item.type)) {
      grid.append(el("li", { class: "tile unknown" }, el("span", { text: t("newerItem") })));
      return;
    }
    const badge = item.type === "video" ? el("span", { class: "badge", text: item.duration_ms ? `▶ ${fmtDuration(item.duration_ms)}` : "▶" })
      : item.type === "live" ? el("span", { class: "badge", text: t("live") }) : null;
    grid.append(el("li", {}, el("button", { type: "button", class: "tile", "aria-label": `${i + 1}`, onclick: () => openLightbox(i) }, thumbImg(i), badge)));
  });
  setMain(grid);
}

function takenDate(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})$/.exec(s || "");
  return m ? new Date(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]) : null;
}

const overlay = { node: null, onKey: null, res: null, restore: null };

function openOverlay(node, onKey) {
  closeOverlay();
  overlay.restore = document.activeElement;
  overlay.node = node;
  overlay.onKey = onKey;
  overlay.res = resources();
  document.body.append(node);
  document.body.classList.add("noscroll");
  const focusable = node.querySelector("[data-autofocus]") || node.querySelector("button");
  if (focusable) focusable.focus();
}

function closeOverlay() {
  if (!overlay.node) return;
  overlay.node.querySelectorAll("video,audio").forEach((v) => { v.pause(); v.removeAttribute("src"); v.load(); });
  overlay.res.clear();
  overlay.node.remove();
  overlay.node = null;
  overlay.onKey = null;
  document.body.classList.remove("noscroll");
  if (overlay.restore && overlay.restore.isConnected) overlay.restore.focus();
}

document.addEventListener("keydown", (e) => {
  if (!overlay.node) return;
  if (e.key === "Escape") { e.preventDefault(); closeOverlay(); return; }
  if (overlay.onKey) overlay.onKey(e);
});

function openLightbox(i) {
  const stage = el("div", { class: "lb-stage" });
  const info = el("div", { class: "lb-info" });
  const actions = el("div", { class: "lb-actions" });
  const lb = el("div", { class: "lb", role: "dialog", "aria-modal": "true" },
    el("div", { class: "lb-top" }, info,
      el("button", { type: "button", class: "icon-btn", "aria-label": t("close"), "data-autofocus": true, onclick: closeOverlay }, "✕")),
    el("button", { type: "button", class: "icon-btn lb-prev", "aria-label": t("prev"), onclick: () => step(-1) }, "‹"),
    stage,
    el("button", { type: "button", class: "icon-btn lb-next", "aria-label": t("next"), onclick: () => step(1) }, "›"),
    actions);
  let current = i;
  let gen = 0;
  const known = S.manifest.items.map((it, k) => (KNOWN_PHOTO.has(it.type) ? k : -1)).filter((k) => k >= 0);
  const step = (d) => {
    const pos = known.indexOf(current);
    const next = known[pos + d];
    if (next !== undefined) show(next);
  };
  // Swipe on images (not on video, whose controls take horizontal drags).
  let touch = null;
  stage.addEventListener("touchstart", (e) => { touch = e.target.tagName === "VIDEO" ? null : [e.touches[0].clientX, e.touches[0].clientY]; }, { passive: true });
  stage.addEventListener("touchend", (e) => {
    if (!touch) return;
    const dx = e.changedTouches[0].clientX - touch[0];
    const dy = e.changedTouches[0].clientY - touch[1];
    if (Math.abs(dx) > 60 && Math.abs(dy) < 80) step(dx < 0 ? 1 : -1);
    touch = null;
  });

  async function show(k) {
    current = k;
    const my = ++gen;
    stage.querySelectorAll("video").forEach((v) => { v.pause(); v.removeAttribute("src"); v.load(); });
    overlay.res.clear();
    const item = S.manifest.items[k];
    const pos = known.indexOf(k);
    const when = takenDate(item.taken);
    put(info, el("span", { text: `${pos + 1} / ${known.length}` }), when ? el("span", { class: "muted", text: fmtDate(when, true) }) : null);
    lb.querySelector(".lb-prev").disabled = pos === 0;
    lb.querySelector(".lb-next").disabled = pos === known.length - 1;
    const base = (item.name || `${item.type}-${k + 1}`).replace(/\.[^.]*$/, "");
    const webEntry = S.manifest.objects[item.web];
    put(actions,
      downloadButton(item.web, `${item.type}-${k + 1}.${extOf(webEntry.mime)}`),
      item.original ? downloadButton(item.original, item.name || `${base}.${extOf(S.manifest.objects[item.original].mime)}`, "downloadOriginal", false) : null,
      item.original_motion ? downloadButton(item.original_motion, `${base}.${extOf(S.manifest.objects[item.original_motion].mime)}`, "downloadOriginalVideo", false) : null,
    );
    const placeholder = thumbImg(k, "lb-media placeholder");
    stage.replaceChildren(placeholder);
    try {
      if (item.type === "video") {
        const src = await mediaUrl(item.web, overlay.res);
        if (my !== gen) return;
        if (!src) return stage.replaceChildren(el("p", { class: "note", text: t("noPlay") }));
        const v = el("video", { class: "lb-media", controls: true, playsinline: true, preload: "metadata" });
        if (thumbs.urls.has(k)) v.poster = thumbs.urls.get(k);
        v.src = src;
        stage.replaceChildren(v);
        return;
      }
      const src = await imageUrl(item.web, overlay.res);
      if (my !== gen) return;
      if (!src) return stage.replaceChildren(el("p", { class: "note", text: t("noPreview") }));
      const img = el("img", { class: "lb-media", alt: "" });
      img.src = src;
      if (item.type !== "live") return stage.replaceChildren(img);
      const liveBtn = el("button", { type: "button", class: "live-btn", "aria-pressed": "false" }, t("live"));
      const wrap = el("div", { class: "live" }, img, liveBtn);
      stage.replaceChildren(wrap);
      liveBtn.addEventListener("click", async () => {
        const playing = wrap.querySelector("video");
        if (playing) { playing.remove(); liveBtn.setAttribute("aria-pressed", "false"); return; }
        liveBtn.disabled = true;
        try {
          const motion = S.manifest.objects[item.motion];
          const url = motion.size <= IMAGE_MAX && T.inlineMime(motion.mime)
            ? overlay.res.url(new Blob(await loadWhole(item.motion), { type: motion.mime }))
            : await mediaUrl(item.motion, overlay.res);
          if (my !== gen || !url) return;
          const v = el("video", { class: "lb-media motion", muted: true, playsinline: true, autoplay: true });
          v.muted = true;
          v.src = url;
          v.addEventListener("ended", () => { v.remove(); liveBtn.setAttribute("aria-pressed", "false"); });
          wrap.insertBefore(v, liveBtn);
          liveBtn.setAttribute("aria-pressed", "true");
          v.play().catch(() => {});
        } catch (e) {
          wrap.append(el("p", { class: "note", text: itemError(e) }));
        } finally {
          liveBtn.disabled = false;
        }
      });
    } catch (e) {
      if (my === gen) stage.replaceChildren(el("p", { class: "note", text: itemError(e) }));
    }
  }

  openOverlay(lb, (e) => {
    if (e.key === "ArrowLeft") step(-1);
    if (e.key === "ArrowRight") step(1);
  });
  show(i);
}

// ---- files -------------------------------------------------------------------------------------------
function children() {
  const map = new Map();
  S.manifest.items.forEach((it, i) => {
    const p = Number.isInteger(it.parent) ? it.parent : null;
    if (!map.has(p)) map.set(p, []);
    map.get(p).push(i);
  });
  return map;
}

function renderFiles() {
  S.rerender = renderFiles;
  const m = S.manifest;
  const files = m.items.filter((it) => it.type === "file");
  const folders = m.items.filter((it) => it.type === "folder");
  if (files.length === 1 && folders.length === 0) {
    const i = m.items.indexOf(files[0]);
    renderHeader(m.title || t("files"), headerMeta(null));
    const res = resources();
    S.rerender = () => { res.clear(); renderFiles(); };
    setMain(el("section", { class: "card single" }, fileCard(i, res, true)));
    return;
  }
  renderFolder(S.folder);
}

function renderFolder(f) {
  const m = S.manifest;
  const kids = children();
  if (f !== null && (!m.items[f] || m.items[f].type !== "folder")) f = null;
  renderHeader(m.title || t("files"), headerMeta(null), folderScope(f));
  // Breadcrumb: root, then each folder up to f.
  const chain = [];
  for (let x = f; x !== null; x = m.items[x].parent) chain.unshift(x);
  const crumbs = el("nav", { class: "crumbs", "aria-label": "breadcrumb" });
  const goto = (x) => {
    S.folder = x;
    history.pushState({ tshareFolder: x }, "");
    renderFiles();
    window.scrollTo(0, 0);
  };
  crumbs.append(chain.length ? el("button", { type: "button", class: "link", onclick: () => goto(null) }, bdi(m.title || t("files"))) : el("span", {}, bdi(m.title || t("files"))));
  chain.forEach((x, k) => {
    crumbs.append(el("span", { class: "sep", "aria-hidden": "true", text: "/" }));
    crumbs.append(k === chain.length - 1 ? el("span", { "aria-current": "page" }, bdi(m.items[x].name)) : el("button", { type: "button", class: "link", onclick: () => goto(x) }, bdi(m.items[x].name)));
  });
  const list = (kids.get(f) || []).slice();
  const rank = (it) => (it.type === "folder" ? 0 : it.type === "file" ? 1 : 2);
  const coll = new Intl.Collator(lang(), { numeric: true, sensitivity: "base" });
  list.sort((a, b) => rank(m.items[a]) - rank(m.items[b]) || coll.compare(m.items[a].name || "", m.items[b].name || ""));
  const ul = el("ul", { class: "files" });
  for (const i of list) {
    const it = m.items[i];
    if (it.type === "folder") {
      const n = (kids.get(i) || []).length;
      ul.append(el("li", {}, el("button", { type: "button", class: "row", onclick: () => goto(i) },
        el("span", { class: "icon folder", "aria-hidden": "true" }),
        el("span", { class: "name" }, bdi(it.name)),
        el("span", { class: "meta", text: itemsText(n) }))));
    } else if (it.type === "file") {
      const entry = m.objects[it.original];
      const ext = (/\.([A-Za-z0-9]{1,4})$/.exec(it.name) || [, ""])[1].toUpperCase();
      ul.append(el("li", { class: "file" },
        el("button", { type: "button", class: "row", onclick: () => openFile(i) },
          el("span", { class: "icon file", "aria-hidden": "true", text: ext }),
          el("span", { class: "name" }, bdi(it.name)),
          el("span", { class: "meta", text: fmtSize(entry.size) })),
        downloadButton(it.original, it.name, "download", false)));
    } else {
      ul.append(el("li", {}, el("div", { class: "row disabled" },
        el("span", { class: "icon", "aria-hidden": "true" }),
        el("span", { class: "name muted", text: t("newerItem") }))));
    }
  }
  setMain(chain.length ? crumbs : null, list.length ? ul : el("p", { class: "muted empty", text: t("empty") }));
}

function previewKind(entry) {
  if (!T.inlineMime(entry.mime)) return null;
  if (entry.mime.startsWith("image/")) return entry.size <= IMAGE_MAX ? "image" : null;
  if (entry.mime === "text/plain") return entry.size <= TEXT_MAX ? "text" : null;
  if (entry.mime.startsWith("video/")) return "video";
  if (entry.mime.startsWith("audio/")) return "audio";
  return null;
}

/**
 * Name, size, thumbnail, Download and (inline types only) Open with the preview below. A file
 * that cannot be shown (an archive, a document, …) gets only its name, size and Download; on a
 * single-file link that button is the big one.
 */
function fileCard(i, res, single = false) {
  const it = S.manifest.items[i];
  const entry = S.manifest.objects[it.original];
  const kind = previewKind(entry);
  const preview = el("div", { class: "preview" });
  const openBtn = kind ? el("button", { type: "button", class: "btn secondary" }, t("open")) : null;
  if (openBtn) {
    openBtn.addEventListener("click", async () => {
      openBtn.disabled = true;
      try {
        if (kind === "image") {
          const img = el("img", { class: "preview-media", alt: "" });
          img.addEventListener("error", () => preview.replaceChildren(el("p", { class: "note", text: t("noPreview") })));
          img.src = await imageUrl(it.original, res);
          preview.replaceChildren(img);
        } else if (kind === "text") {
          const text = new TextDecoder("utf-8").decode(await new Blob(await loadWhole(it.original)).arrayBuffer());
          preview.replaceChildren(el("pre", { class: "text", dir: "auto", text }));
        } else {
          const src = await mediaUrl(it.original, res);
          if (!src) { preview.replaceChildren(el("p", { class: "note", text: t("noPlay") })); return; }
          const media = el(kind, { class: "preview-media", controls: true, playsinline: kind === "video", preload: "metadata" });
          media.src = src;
          preview.replaceChildren(media);
        }
        openBtn.remove();
      } catch (e) {
        preview.replaceChildren(el("p", { class: "note", text: itemError(e) }));
        openBtn.disabled = false;
      }
    });
  }
  return [
    it.thumb ? thumbImg(i, "card-thumb") : null,
    el("h2", { class: "file-name" }, bdi(it.name)),
    el("p", { class: "muted", text: `${fmtSize(entry.size)} · ${entry.mime}` }),
    el("div", { class: "actions" }, downloadButton(it.original, it.name, "download", true, single && !kind), openBtn),
    kind || single ? null : el("p", { class: "muted small", text: t("noPreview") }),
    kind ? preview : null,
  ];
}

function openFile(i) {
  const sheet = el("div", { class: "sheet-wrap", role: "dialog", "aria-modal": "true" });
  openOverlay(sheet);
  sheet.addEventListener("click", (e) => { if (e.target === sheet) closeOverlay(); });
  sheet.append(el("section", { class: "card sheet" },
    el("div", { class: "sheet-top" }, el("button", { type: "button", class: "icon-btn", "aria-label": t("close"), onclick: closeOverlay }, "✕")),
    fileCard(i, overlay.res)));
  sheet.querySelector(".icon-btn").focus();
}

// ---- Download all (one ZIP, streamed by the worker) --------------------------------------------
// Photos: every item — the original when the link has originals, else the rendition the single
// Download gives; a Live Photo adds its motion video (original or rendition). Files: every file
// of the folder on screen and its subfolders (at the root, the whole link), paths relative to it,
// empty folders kept. Each entry is decrypted and verified exactly as a single download
// (objstream.plainStream with `verify`); a failed segment check fails the whole archive.
// With the worker the archive streams through `/_v/<random handle>` (ZIP64 when needed, never
// in memory); without one it is built in memory up to BLOB_MAX.
const Z = { scope: null, job: null, box: null, note: null, timer: 0 };
Z.box = el("div", { class: "dl-all" });

const safeName = (name) => safeComponent(T.sanitizeName(String(name)));

function photosScope() {
  const m = S.manifest;
  const names = new Names();
  const files = [];
  const add = (objectId, name, date) => {
    if (!objectId || !m.objects[objectId]) return;
    files.push({ objectId, name: names.add("", safeName(name)), date, size: m.objects[objectId].size });
  };
  m.items.forEach((item, k) => {
    if (!KNOWN_PHOTO.has(item.type)) return;
    const date = takenDate(item.taken);
    const base = (item.name || `${item.type}-${k + 1}`).replace(/\.[^.]*$/, "");
    if (item.original) add(item.original, item.name || `${base}.${extOf(m.objects[item.original].mime)}`, date);
    else add(item.web, `${item.type}-${k + 1}.${extOf(m.objects[item.web].mime)}`, date);
    if (item.type === "live") {
      const motion = item.original_motion || item.motion;
      if (motion && m.objects[motion]) add(motion, `${base}.${extOf(m.objects[motion].mime)}`, date);
    }
  });
  return files.length ? { name: m.title || t("photos"), files } : null;
}

function folderScope(f) {
  const m = S.manifest;
  const kids = children();
  const names = new Names();
  const files = [];
  const walk = (folder, dir) => {
    for (const i of kids.get(folder) || []) {
      const it = m.items[i];
      if (it.type === "folder") {
        const path = names.add(dir, safeName(it.name), true);
        files.push({ name: path, size: 0 });
        walk(i, path);
      } else if (it.type === "file" && m.objects[it.original]) {
        files.push({ objectId: it.original, name: names.add(dir, safeName(it.name)), size: m.objects[it.original].size });
      }
    }
  };
  walk(f, "");
  if (!files.some((x) => x.objectId)) return null;
  return { name: f === null ? m.title || t("files") : m.items[f].name, files };
}

function paintZip() {
  const j = Z.job;
  if (!j) {
    const btn = el("button", { type: "button", class: "btn secondary dl-all-btn", onclick: () => startZip() }, downloadIcon(), el("span", { text: t("downloadAll") }));
    put(Z.box, btn, Z.note ? el("p", { class: "note", role: "alert", text: Z.note }) : null);
    return;
  }
  if (j.state === "done") {
    put(Z.box, el("p", { class: "dl-all-done", role: "status", text: t("zipDone") }));
    return;
  }
  const count = j.layout.files;
  const line = j.n ? ofCount(j.n, count) : t("zipPreparing");
  const bar = el("progress", { max: String(j.layout.total), value: String(j.done) });
  put(Z.box, el("div", { class: "zip-progress" },
    el("div", { class: "zip-text" },
      el("span", { class: "zip-line", role: "status", text: line }),
      el("span", { class: "muted small", text: `${fmtSize(j.done)} / ${fmtSize(j.layout.total)}` })),
    bar,
    el("button", { type: "button", class: "btn secondary zip-cancel", onclick: cancelZip }, t("cancel")),
    IS_SAFARI && j.mode === "sw" && j.layout.total > SAFARI_WARN ? el("p", { class: "note", text: t("safariLarge") }) : null));
}

/** Repaints at most every 200 ms while bytes flow; at once for state changes. */
function paintSoon() {
  if (Z.timer) return;
  Z.timer = setTimeout(() => { Z.timer = 0; paintZip(); }, 200);
}

function endZip(note = null) {
  const j = Z.job;
  clearTimeout(Z.timer);
  Z.timer = 0;
  Z.note = note;
  if (j && !note && j.state === "done") {
    paintZip();
    setTimeout(() => { if (Z.job === j) { Z.job = null; if (!Z.scope) Z.box.remove(); paintZip(); } }, 4000);
    return;
  }
  Z.job = null;
  if (!Z.scope) Z.box.remove();
  paintZip();
}

function zipFailure(e) {
  if (e && e.name === "AbortError") return t("zipCancelled");
  if (e && e.message === "too large") return t("zipTooLarge");
  return t("zipFailed", { r: itemError(e) });
}

/** The worker can stream archives only from this version on (an older one still controlling
 * the page after a deploy would not know the record). */
async function workerZips() {
  if (!(await S.sw)) return false;
  const pong = await ask({ type: "ping" }).catch(() => null);
  if (pong && pong.zip) return true;
  if (!S.reg) return false;
  try {
    await S.reg.update();
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, 5000);
      navigator.serviceWorker.addEventListener("controllerchange", () => { clearTimeout(timer); resolve(); }, { once: true });
    });
  } catch {
    return false;
  }
  const again = await ask({ type: "ping" }).catch(() => null);
  return !!(again && again.zip);
}

async function startZip() {
  if (Z.job || !Z.scope) return;
  const scope = Z.scope;
  const filename = `${safeName(scope.name)}.zip`;
  let layout;
  try {
    layout = zipLayout(scope.files);
  } catch (e) {
    return endZip(zipFailure(e));
  }
  const job = { layout, n: 0, done: 0, state: "running", mode: null, handle: null, abort: null };
  Z.job = job;
  Z.note = null;
  paintZip();
  try {
    if (await workerZips()) {
      job.mode = "sw";
      job.handle = randomHandle();
      const files = scope.files.map((f) => ({ name: f.name, size: f.size, date: f.date || null, objectId: f.objectId || null, entry: f.objectId ? S.manifest.objects[f.objectId] : null }));
      await ask({ type: "register", handle: job.handle, rec: { zip: true, download: true, filename, files, shareId: S.shareId, token: S.token } });
      if (Z.job !== job) return; // cancelled meanwhile
      // A navigation, as single downloads; the page stays, the worker reports progress.
      // The worker says "started" as soon as it answers; silence means the navigation failed.
      job.watchdog = setTimeout(() => { if (Z.job === job && !job.started) endZip(zipFailure(new HttpError(0, "network"))); }, 15000);
      keepWorkerAlive();
      location.assign(`/_v/${job.handle}`);
      return;
    }
    if (layout.total > BLOB_MAX) throw new Error("too large");
    job.mode = "memory";
    const ctrl = new AbortController();
    job.abort = () => ctrl.abort();
    const body = zipStream(layout, (i) => objectStream(scope.files[i].objectId, true), {
      signal: ctrl.signal,
      onFile: (n) => { job.n = n; paintZip(); },
      onBytes: (k) => { job.done += k; paintSoon(); },
    });
    const blob = await new Response(body).blob();
    if (Z.job !== job) return;
    const url = URL.createObjectURL(new Blob([blob], { type: "application/zip" }));
    const a = el("a", { href: url, download: filename, hidden: true });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    job.state = "done";
    endZip();
  } catch (e) {
    if (Z.job === job) endZip(zipFailure(e));
  }
}

function cancelZip() {
  const j = Z.job;
  if (!j) return;
  if (j.mode === "sw" && j.handle) ask({ type: "zip-cancel", handle: j.handle }).catch(() => {});
  if (j.abort) j.abort();
  endZip(t("zipCancelled"));
}

/** Progress and the end of a worker-streamed archive. */
function onZipMessage(d) {
  const j = Z.job;
  if (!j || j.mode !== "sw" || d.handle !== j.handle) return;
  j.started = true;
  clearTimeout(j.watchdog);
  if (d.state === "progress") {
    j.n = d.n;
    j.done = d.done;
    paintSoon();
  } else if (d.state === "done") {
    j.n = j.layout.files;
    j.done = j.layout.total;
    j.state = "done";
    endZip();
  } else if (d.state === "cancelled") {
    endZip(t("zipCancelled"));
  } else if (d.state === "error") {
    const x = d.error || {};
    const e = x.kind === "http" ? new HttpError(x.status, x.code || "", x.retryAfter || 0, { status: x.state || "" })
      : x.kind === "wasm" ? new T.WasmError(x.code, "zip")
        : x.kind === "abort" ? Object.assign(new Error("cancelled"), { name: "AbortError" }) : new Error("zip");
    endZip(zipFailure(e));
  }
}

// ---- report ------------------------------------------------------------------
function openReport() {
  const id = pathShareId();
  if (!id) return;
  const cats = ["illegal_content", "copyright", "malware", "abuse", "other"];
  const select = el("select", { name: "category", id: "r-cat" }, cats.map((c) => el("option", { value: c, text: t(`cat_${c}`) })));
  const text = el("textarea", { id: "r-text", rows: "4", maxlength: "1800" });
  const contact = el("input", { id: "r-contact", type: "text", maxlength: "200", autocomplete: "email" });
  const include = el("input", { id: "r-link", type: "checkbox" });
  const status = el("p", { class: "note", role: "status" });
  const send = el("button", { type: "submit", class: "btn" }, t("send"));
  const form = el("form", { class: "card sheet report", novalidate: true },
    el("h2", { text: t("reportTitle") }),
    el("label", { for: "r-cat", text: t("reportReason") }), select,
    el("label", { for: "r-text", text: t("reportText") }), text,
    el("label", { for: "r-contact", text: t("reportContact") }), contact,
    el("label", { class: "check" }, include, el("span", { text: t("reportLink") })),
    el("p", { class: "muted small", text: t("reportLinkHint") }),
    el("div", { class: "actions" }, send, el("button", { type: "button", class: "btn secondary", onclick: closeOverlay }, t("cancel"))),
    status);
  form.addEventListener("submit", async (e) => {
    e.preventDefault(); // no form submission (CSP form-action 'none'); JSON by fetch
    send.disabled = true;
    let body = text.value.trim();
    if (include.checked) body = `${body}${body ? "\n\n" : ""}${location.href}`;
    while (new TextEncoder().encode(body).length > 2000) body = body.slice(1);
    const payload = { category: select.value };
    if (body) payload.text = body;
    if (contact.value.trim()) payload.contact = contact.value.trim().slice(0, 200);
    const headers = { "Content-Type": "application/json" };
    if (S.token && S.shareId === id) headers.Authorization = `TDShare ${S.token}`;
    try {
      const resp = await fetch(`/v1/s/${id}/report`, { ...FETCH_INIT, method: "POST", headers, body: JSON.stringify(payload) });
      if (resp.status !== 202) throw new Error(String(resp.status));
      form.replaceChildren(el("p", { class: "state-text", text: t("sent") }),
        el("div", { class: "actions" }, el("button", { type: "button", class: "btn", "data-autofocus": true, onclick: closeOverlay }, t("close"))));
      form.querySelector("button").focus();
    } catch {
      status.textContent = t("sendFailed");
      send.disabled = false;
    }
  });
  const wrap = el("div", { class: "sheet-wrap", role: "dialog", "aria-modal": "true" }, form);
  wrap.addEventListener("click", (e) => { if (e.target === wrap) closeOverlay(); });
  openOverlay(wrap);
  select.focus();
}

start();
