// SPDX-License-Identifier: AGPL-3.0-or-later
// End-to-end, headless browsers: the real viewer served by the real server opens links
// made by the real core. Chrome over CDP, Firefox over WebDriver BiDi (Node built-ins,
// random ports). Started by shares_viewer_e2e.rs when
// TDRIVE_E2E_BROWSERS is set:
//
//   node browser.mjs <plan.json> viewer chrome firefox    grid, lightbox, original download,
//                                                         40 MB video seek, Live, folder tree,
//                                                         text, downloads by SHA-256, language
//                                                         picker, "Download all" ZIPs by SHA-256
//   node browser.mjs <plan.json> states chrome firefox    revoked, expired, removed, wrong key
//
// The browser talks to a recording proxy in front of the share listener (common.mjs): the wire
// is checked for the fragment and the token (the page and its Service Worker). Console: no
// errors on the happy paths, no CSP or Trusted Types message. E2E_SHOTS=<dir> saves screenshots.
// Downloaded ZIPs are checked with Python's zipfile (CRC of every entry) and `unzip -t`.
// Temporary profiles are removed and the browsers stopped at the end.

import { spawn, execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkWire, fragmentOf, loadPlan, reporter, sha256, sha256File, sleep, startProxy, startShaper, via } from "./common.mjs";

const [planPath, phase, ...which] = process.argv.slice(2);
const plan = loadPlan(planPath);
const shots = process.env.E2E_SHOTS || null;
if (shots) mkdirSync(shots, { recursive: true });

// ---- drivers (random ports, English UI) ---------------------------------
class Rpc {
  constructor(url) {
    this.ws = new WebSocket(url);
    this.id = 0;
    this.pending = new Map();
    this.methods = new Map();
    this.handlers = [];
    this.ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`${this.methods.get(msg.id)}: ${typeof msg.error === "string" ? `${msg.error}: ${msg.message}` : JSON.stringify(msg.error)}`));
        else resolve(msg.result);
      } else {
        for (const h of this.handlers) h(msg);
      }
    };
  }
  open() {
    return new Promise((resolve, reject) => { this.ws.onopen = resolve; this.ws.onerror = reject; });
  }
  send(method, params = {}, extra = {}) {
    const id = ++this.id;
    this.methods.set(id, method);
    this.ws.send(JSON.stringify({ id, method, params, ...extra }));
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      setTimeout(() => { if (this.pending.has(id)) { this.pending.delete(id); reject(new Error(`timeout ${method}`)); } }, 120000);
    });
  }
}

async function poll(fn, ms = 15000, step = 100) {
  const end = Date.now() + ms;
  let last;
  while (Date.now() < end) {
    try {
      last = await fn();
      if (last) return last;
    } catch (e) {
      last = e;
    }
    await sleep(step);
  }
  throw new Error(`poll timeout (${last instanceof Error ? last.message : JSON.stringify(last)})`);
}

const freePort = () => new Promise((resolve) => {
  const s = net.createServer();
  s.listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

class Chrome {
  constructor() { this.name = "chrome"; this.console = []; this.requests = []; this.downloads = new Map(); this.vHeaders = []; }
  async start() {
    this.profile = mkdtempSync(join(tmpdir(), "sv-e2e-chrome-"));
    this.dl = join(this.profile, "dl");
    mkdirSync(this.dl);
    this.proc = spawn("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", [
      "--headless=new", "--remote-debugging-port=0", `--user-data-dir=${this.profile}`, "--no-first-run",
      "--no-default-browser-check", "--autoplay-policy=no-user-gesture-required", "--lang=en-US", "about:blank"], { stdio: "ignore" });
    const port = await poll(() => {
      const f = join(this.profile, "DevToolsActivePort");
      return existsSync(f) && readFileSync(f, "utf8").split("\n")[0];
    }, 30000);
    const ver = await poll(async () => (await fetch(`http://127.0.0.1:${port}/json/version`)).json());
    this.version = ver.Browser;
    this.rpc = new Rpc(ver.webSocketDebuggerUrl);
    await this.rpc.open();
    const { targetId } = await this.rpc.send("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await this.rpc.send("Target.attachToTarget", { targetId, flatten: true });
    this.sid = sessionId;
    this.rpc.handlers.push((m) => {
      if (m.method === "Runtime.consoleAPICalled") this.console.push(`${m.params.type}: ${m.params.args.map((a) => a.value ?? a.description).join(" ")}`);
      if (m.method === "Runtime.exceptionThrown") this.console.push(`exception: ${m.params.exceptionDetails.exception?.description ?? m.params.exceptionDetails.text}`);
      if (m.method === "Log.entryAdded") this.console.push(`${m.params.entry.level} ${m.params.entry.source}: ${m.params.entry.text}`);
      if (m.method === "Network.requestWillBeSent") this.requests.push(m.params.request.url);
      // Response headers of the worker's /_v/ answers (downloads): no URL kept, only headers.
      if (m.method === "Network.responseReceived" && /\/_v\/[0-9a-f]{32}/.test(m.params.response.url)) {
        const hd = Object.fromEntries(Object.entries(m.params.response.headers || {}).map(([k, v]) => [k.toLowerCase(), v]));
        this.vHeaders.push({ type: m.params.type, disposition: hd["content-disposition"] || "", contentType: hd["content-type"] || "" });
      }
      if (m.method === "Browser.downloadWillBegin") this.downloads.set(m.params.guid, { name: m.params.suggestedFilename, state: "begin" });
      if (m.method === "Browser.downloadProgress" && this.downloads.has(m.params.guid)) Object.assign(this.downloads.get(m.params.guid), { state: m.params.state, bytes: m.params.receivedBytes });
    });
    await this.rpc.send("Browser.setDownloadBehavior", { behavior: "allowAndName", downloadPath: this.dl, eventsEnabled: true });
    for (const m of ["Page.enable", "Runtime.enable", "Log.enable", "Network.enable"]) await this.s(m);
  }
  s(method, params = {}) { return this.rpc.send(method, params, { sessionId: this.sid }); }
  async viewport(width, height) {
    await this.s("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
  }
  async goto(url) {
    await this.s("Page.navigate", { url: "about:blank" });
    await this.s("Page.navigate", { url });
    await poll(() => this.eval("document.readyState === 'complete'"));
  }
  async eval(expression, gesture = false) {
    const r = await this.s("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: gesture });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    return r.result.value;
  }
  async key(key) {
    const codes = { Escape: 27, Tab: 9, ArrowDown: 40, ArrowUp: 38, Enter: 13 };
    for (const type of ["keyDown", "keyUp"]) await this.s("Input.dispatchKeyEvent", { type, key, code: key, windowsVirtualKeyCode: codes[key] });
  }
  async shot(path) {
    const { data } = await this.s("Page.captureScreenshot", { format: "png" });
    writeFileSync(path, Buffer.from(data, "base64"));
  }
  async download(name, ms = 120000) {
    const d = await poll(() => [...this.downloads.entries()].find(([, v]) => v.name === name && (v.state === "completed" || v.state === "canceled")), ms, 250);
    if (d[1].state !== "completed") throw new Error(`download ${name} ${d[1].state}`);
    this.downloads.delete(d[0]);
    return join(this.dl, d[0]);
  }
  async stop() {
    try { await this.rpc.send("Browser.close"); } catch { /* closed */ }
    await sleep(500);
    try { this.proc.kill(); } catch { /* gone */ }
    rmSync(this.profile, { recursive: true, force: true });
  }
}

class Firefox {
  constructor() { this.name = "firefox"; this.console = []; this.requests = []; }
  async start() {
    this.profile = mkdtempSync(join(tmpdir(), "sv-e2e-firefox-"));
    this.dl = join(this.profile, "dl");
    mkdirSync(this.dl);
    const prefs = {
      "browser.download.folderList": 2, "browser.download.dir": this.dl, "browser.download.useDownloadDir": true,
      "browser.download.always_ask_before_handling_new_types": false, "browser.download.manager.showWhenStarting": false,
      "browser.helperApps.neverAsk.saveToDisk": "application/octet-stream,text/plain,video/mp4,image/jpeg,application/zip",
      "browser.download.start_downloads_in_tmp_dir": false, "browser.shell.checkDefaultBrowser": false,
      "datareporting.policy.dataSubmissionEnabled": false, "toolkit.telemetry.reportingpolicy.firstRun": false,
      "media.autoplay.default": 0, "browser.aboutwelcome.enabled": false,
      "intl.accept_languages": "en-US", "intl.locale.requested": "en-US",
    };
    writeFileSync(join(this.profile, "user.js"), Object.entries(prefs).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join("\n"));
    const port = await freePort();
    // A direct launch is blocked by macOS app-data protection; `open -n` works.
    execFileSync("open", ["-n", "-a", "Firefox", "--args", "--headless", "--no-remote", "--profile", this.profile, "--remote-debugging-port", String(port)]);
    this.rpc = new Rpc(await poll(async () => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/session`);
      await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
      ws.close();
      return `ws://127.0.0.1:${port}/session`;
    }, 30000, 500));
    await this.rpc.open();
    const s = await this.rpc.send("session.new", { capabilities: { alwaysMatch: { acceptInsecureCerts: false } } });
    this.version = `Firefox ${s.capabilities.browserVersion}`;
    this.ctx = (await this.rpc.send("browsingContext.create", { type: "tab" })).context;
    await this.rpc.send("browsingContext.navigate", { context: this.ctx, url: "about:blank", wait: "complete" });
    await this.rpc.send("session.subscribe", { events: ["log.entryAdded", "network.beforeRequestSent"] });
    this.rpc.handlers.push((m) => {
      if (m.method === "log.entryAdded") this.console.push(`${m.params.level} ${m.params.type}: ${m.params.text}`);
      if (m.method === "network.beforeRequestSent") this.requests.push(m.params.request.url);
    });
  }
  async viewport(width, height) {
    await this.rpc.send("browsingContext.setViewport", { context: this.ctx, viewport: { width, height }, devicePixelRatio: 1 });
  }
  async goto(url) {
    await this.rpc.send("browsingContext.navigate", { context: this.ctx, url: "about:blank", wait: "complete" });
    await this.rpc.send("browsingContext.navigate", { context: this.ctx, url, wait: "complete" });
  }
  async eval(expression, gesture = false) {
    const r = await this.rpc.send("script.evaluate", { expression, target: { context: this.ctx }, awaitPromise: true, userActivation: gesture, resultOwnership: "none" });
    if (r.type === "exception") throw new Error(r.exceptionDetails.text);
    const v = r.result;
    if (!v || v.type === "null" || v.type === "undefined") return null;
    return v.value;
  }
  async key(key) {
    const value = { Escape: "\uE00C", Tab: "\uE004", ArrowDown: "\uE015", ArrowUp: "\uE013", Enter: "\uE007" }[key];
    await this.rpc.send("input.performActions", { context: this.ctx, actions: [{ type: "key", id: "kb", actions: [{ type: "keyDown", value }, { type: "keyUp", value }] }] });
  }
  async shot(path) {
    const { data } = await this.rpc.send("browsingContext.captureScreenshot", { context: this.ctx });
    writeFileSync(path, Buffer.from(data, "base64"));
  }
  async download(name, ms = 120000) {
    const path = join(this.dl, name);
    await poll(() => {
      const files = readdirSync(this.dl);
      return existsSync(path) && !files.some((f) => f.endsWith(".part")) && statSync(path).size > 0 ? true : false;
    }, ms, 250);
    await sleep(300);
    return path;
  }
  async stop() {
    try { await this.rpc.send("browser.close", {}); } catch { /* closed */ }
    await sleep(1000);
    try { execFileSync("pkill", ["-f", this.profile]); } catch { /* gone */ }
    rmSync(this.profile, { recursive: true, force: true });
  }
}

// ---- scenarios -----------------------------------------------------------------------------------
const waitJs = (d, js, ms = 20000) => poll(() => d.eval(js), ms);
const click = (d, selector) => d.eval(`(() => { const e = document.querySelector(${JSON.stringify(selector)}); if (!e) throw new Error("no ${selector.replace(/"/g, "'")}"); e.click(); return true; })()`, true);
const clickRow = (d, text) => d.eval(`(() => { const r = [...document.querySelectorAll('.files .row')].find((r) => r.querySelector('.name') && r.querySelector('.name').textContent === ${JSON.stringify(text)}); if (!r) throw new Error('no row ${text}'); r.click(); return true; })()`, true);
const rows = (d) => waitJs(d, "[...document.querySelectorAll('.files .row .name')].map((e) => e.textContent).join('|') || 0");
const escape = (d) => d.eval("document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'})), true");
const shot = async (d, name) => { if (shots) await d.shot(join(shots, `${d.name}-${name}.png`)); };
const fileSha = (path) => sha256File(path);

/**
 * The download was saved as an attachment, not shown: Chrome saw the worker's answer with
 * `Content-Disposition: attachment` (the name in both forms) and the given type; in both browsers
 * the file arrived in the download folder (checked by the caller) and the page did not navigate.
 */
async function attachmentChecks(d, name, type, pagePrefix) {
  const stays = await d.eval(`location.pathname.startsWith(${JSON.stringify(pagePrefix)}) && !!document.querySelector('main .btn')`);
  if (!stays) throw new Error("the page navigated away (preview instead of a download)");
  if (d.name !== "chrome") return "download event (file saved), page stays";
  const h = await poll(() => d.vHeaders.find((x) => x.type === "Document" && x.disposition) || null, 5000);
  d.vHeaders.length = 0;
  const m = /^attachment; filename="([\x20-\x7e]*)"; filename\*=UTF-8''(\S+)$/.exec(h.disposition);
  if (!m || decodeURIComponent(m[2]) !== name || /[\/\\"]/.test(m[1])) throw new Error(`Content-Disposition ${h.disposition}`);
  if (h.contentType !== type) throw new Error(`Content-Type ${h.contentType}`);
  return `Content-Disposition attachment, ${h.contentType}, page stays`;
}

/** Entries of a downloaded ZIP: Python's zipfile reads (and CRC-checks) every entry; `unzip -t`
 * tests the archive as well. Returns {name → sha256 or "dir"}. */
function zipEntries(path) {
  const py = `
import hashlib, json, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
bad = z.testzip()
print(json.dumps({"bad": bad, "entries": {i.filename: ("dir" if i.is_dir() else hashlib.sha256(z.read(i)).hexdigest()) for i in z.infolist()}}))
`;
  const r = JSON.parse(execFileSync("python3", ["-I", "-c", py, path], { encoding: "utf8" }));
  if (r.bad !== null) throw new Error(`zipfile: bad entry ${r.bad}`);
  const t = execFileSync("unzip", ["-t", path], { encoding: "utf8" });
  if (!/No errors detected/.test(t)) throw new Error("unzip -t reported errors");
  return r.entries;
}

function sameEntries(got, want) {
  const g = Object.keys(got).sort();
  const w = Object.keys(want).sort();
  if (g.join("|") !== w.join("|")) throw new Error(`entries ${g.join(", ")} ≠ ${w.join(", ")}`);
  for (const k of w) if (got[k] !== want[k]) throw new Error(`${k}: SHA-256 differs`);
  return `${g.length} entries: ${g.join(", ")}`;
}

/** Clicks "Download all", waits for the page's "Downloaded" (the worker's progress messages
 * reached it), then for the file; returns its path. */
async function downloadAll(d, zipName, shotName = null) {
  await click(d, ".dl-all .dl-all-btn");
  if (shotName) {
    try {
      await poll(() => d.eval("!!document.querySelector('.zip-progress')"), 5000, 20);
      await shot(d, shotName);
    } catch { /* finished before the progress could be captured */ }
  }
  await waitJs(d, "!!document.querySelector('.dl-all-done') || (document.querySelector('.dl-all .note') ? 'note: ' + document.querySelector('.dl-all .note').textContent : 0)", 120000)
    .then((v) => { if (typeof v === "string") throw new Error(v); });
  return d.download(zipName);
}

async function viewer(d, r, P) {
  const photos = plan.links.photos;
  const files = plan.links.files;
  const single = plan.links.single;
  const items = photos.items;
  await d.viewport(1440, 900);

  await r.check("photos: grid with 3 decrypted thumbnails", async () => {
    await d.goto(via(P, photos.url));
    const n = await waitJs(d, "(() => { const i = [...document.querySelectorAll('.grid .thumb')]; return i.length === 3 && i.every((x) => x.complete && x.naturalWidth > 0) ? i.map((x) => x.naturalWidth + 'x' + x.naturalHeight).join(' ') : 0; })()");
    await shot(d, "photos-grid");
    return n;
  });
  await r.check("photos: lightbox shows the 1600×1200 web rendition", async () => {
    await click(d, ".grid li:nth-child(1) .tile");
    const wh = await waitJs(d, "(() => { const i = document.querySelector('.lb-stage img.lb-media:not(.placeholder)'); return i && i.complete && i.naturalWidth ? i.naturalWidth + 'x' + i.naturalHeight : 0; })()");
    if (wh !== "1600x1200") throw new Error(wh);
    return wh;
  });
  await r.check("photos: Download original → SHA-256 = the original", async () => {
    await waitJs(d, "[...document.querySelectorAll('.lb-actions button')].length === 2");
    await d.eval("document.querySelectorAll('.lb-actions button')[1].click(), true", true);
    const path = await d.download("IMG_0001.JPG");
    if (fileSha(path) !== sha256File(items[0].original)) throw new Error("SHA-256 differs");
    return `IMG_0001.JPG ${statSync(path).size} B`;
  });
  await r.check("photos: 40 MB video plays and seeks to 50 % (through the worker)", async () => {
    await escape(d);
    await click(d, ".grid li:nth-child(2) .tile");
    const res = await waitJs(d, `(async () => {
      const v = document.querySelector('.lb video'); if (!v || !v.src) return 0;
      v.muted = true; await v.play(); await new Promise((r) => setTimeout(r, 700));
      await new Promise((res, rej) => { v.addEventListener('seeked', res, {once: true}); setTimeout(() => rej(new Error('seek timeout')), 20000); v.currentTime = v.duration * 0.5; });
      await new Promise((r) => setTimeout(r, 1000));
      return JSON.stringify({d: +v.duration.toFixed(2), t: +v.currentTime.toFixed(2), rs: v.readyState, err: v.error && v.error.code, via: v.src.includes('/_v/') ? 'worker' : 'blob'});
    })()`, 60000);
    const o = JSON.parse(res);
    if (!(o.d > 19 && o.t >= o.d * 0.5 - 0.5 && o.rs >= 2 && !o.err && o.via === "worker")) throw new Error(res);
    await d.eval("document.querySelector('.lb video').pause(), true");
    await shot(d, "photos-video");
    return res;
  });
  await r.check("photos: Live Photo still + motion plays", async () => {
    await escape(d);
    await click(d, ".grid li:nth-child(3) .tile");
    await waitJs(d, "!!document.querySelector('.live-btn') && document.querySelector('.live img').naturalWidth === 1200");
    await click(d, ".live-btn");
    return waitJs(d, "(async () => { const v = document.querySelector('.live video'); if (!v) return 0; await new Promise((r) => setTimeout(r, 600)); return v.currentTime > 0 ? 'motion t=' + v.currentTime.toFixed(2) : 0; })()");
  });
  await escape(d);

  await r.check("header: Download all right of the title (desktop), wraps on a narrow screen", async () => {
    await d.goto(via(P, photos.url));
    await waitJs(d, "document.querySelectorAll('.grid .thumb').length === 3");
    const geo = (w) => d.eval(`(() => { const b = document.querySelector('.dl-all .dl-all-btn'); const h = document.querySelector('.head h1'); const head = document.querySelector('.head'); if (!b || !h) return null; const rb = b.getBoundingClientRect(), rh = h.getBoundingClientRect(), hd = head.getBoundingClientRect(); return JSON.stringify({ label: b.textContent, sameRow: rb.top < rh.bottom, right: Math.round(hd.right - parseFloat(getComputedStyle(head).paddingRight) - rb.right), below: rb.top >= rh.bottom, inside: rb.left >= 0 && rb.right <= ${w} }); })()`);
    await waitJs(d, "!!document.querySelector('.dl-all .dl-all-btn')");
    const desk = JSON.parse(await geo(1440));
    if (desk.label !== "Download all" || !desk.sameRow || Math.abs(desk.right) > 1) throw new Error(JSON.stringify(desk));
    await shot(d, "30-header-desktop");
    await d.viewport(390, 844);
    await sleep(300);
    const narrow = JSON.parse(await geo(390));
    if (!narrow.inside) throw new Error(JSON.stringify(narrow));
    await shot(d, "30-header-narrow");
    await d.viewport(1440, 900);
    return `desktop: same row, right-aligned; 390 px: ${narrow.below ? "below the title" : "same row"}`;
  });

  await r.check("language: globe + English opens a modal list; Esc closes; Slovenčina switches and back", async () => {
    const btn = await d.eval("(() => { const b = document.querySelector('.foot .lang-btn'); return b && JSON.stringify({ text: b.textContent, svg: !!b.querySelector('svg'), pressed: document.querySelectorAll('.foot [aria-pressed]').length }); })()");
    const b = JSON.parse(btn);
    if (b.text !== "Language: English" || !b.svg || b.pressed) throw new Error(btn);
    const open = async () => {
      await click(d, ".foot .lang-btn");
      return JSON.parse(await waitJs(d, "(() => { const g = document.querySelector('dialog.lang-dialog[open]'); if (!g) return 0; const a = document.activeElement; return JSON.stringify({ modal: g.matches(':modal'), label: g.getAttribute('aria-label'), opts: [...g.querySelectorAll('.lang-opt')].map((o) => o.textContent + (o.getAttribute('aria-current') === 'true' ? '*' : '')), focus: g.contains(a) ? a.textContent : 'outside', expanded: document.querySelector('.foot .lang-btn').getAttribute('aria-expanded') }); })()"));
    };
    const o = await open();
    if (!o.modal || o.label !== "Language" || o.opts.join("|") !== "English*|Slovenčina" || o.focus !== "English" || o.expanded !== "true") throw new Error(JSON.stringify(o));
    await sleep(350); // the list fades in for 0.2 s
    await shot(d, "30-lang-open-desktop");
    await d.key("ArrowDown");
    const moved = await d.eval("document.activeElement.textContent");
    await d.key("Escape");
    const after = await waitJs(d, "!document.querySelector('dialog.lang-dialog') && document.activeElement && document.activeElement.classList.contains('lang-btn') ? 'closed, focus on the button' : 0");
    await open();
    await click(d, ".lang-dialog .lang-opt[lang=sk]");
    const sk = await waitJs(d, "document.documentElement.lang === 'sk' && !document.querySelector('dialog.lang-dialog') && JSON.stringify({ foot: document.querySelector('.foot .lang-btn').textContent, dl: document.querySelector('.dl-all .dl-all-btn').textContent, meta: document.querySelector('.head p').textContent, focus: document.activeElement.classList.contains('lang-btn') })");
    const s = JSON.parse(sk);
    if (s.foot !== "Jazyk: Slovenčina" || s.dl !== "Stiahnuť všetko" || !/položky/.test(s.meta) || !s.focus) throw new Error(sk);
    await d.viewport(390, 844);
    await sleep(200);
    const o2 = await open();
    if (o2.opts.join("|") !== "English|Slovenčina*") throw new Error(JSON.stringify(o2));
    await sleep(350);
    await shot(d, "30-lang-open-narrow-sk");
    await click(d, ".lang-dialog .lang-opt[lang=en]");
    await waitJs(d, "document.documentElement.lang === 'en' && document.querySelector('.dl-all .dl-all-btn').textContent === 'Download all'");
    await shot(d, "30-footer-narrow");
    await d.viewport(1440, 900);
    return `arrow → ${moved}; Esc: ${after}; SK: ${s.foot}, ${s.dl}; back to English`;
  });

  await r.check("photos: Download all → Cancel stops it, the page says so, the button comes back", async () => {
    await click(d, ".dl-all .dl-all-btn");
    await poll(() => d.eval("(() => { const c = document.querySelector('.dl-all .zip-cancel'); if (!c) return false; c.click(); return true; })()", true), 5000, 10);
    const note = await waitJs(d, "(() => { const n = document.querySelector('.dl-all .note'); return n && document.querySelector('.dl-all .dl-all-btn') ? n.textContent : 0; })()");
    if (note !== "Download cancelled.") throw new Error(note);
    // The browser's download of the cut archive fails; nothing complete is left behind.
    await sleep(1500);
    if (d.name === "chrome") {
      for (const [g, v] of [...d.downloads.entries()]) {
        if (v.state === "completed") throw new Error("the cancelled archive completed");
        d.downloads.delete(g);
      }
    } else {
      await poll(() => !readdirSync(d.dl).some((f) => f.endsWith(".part")), 15000, 250);
      if (existsSync(join(d.dl, "Summer 2026.zip"))) throw new Error("the cancelled archive was saved");
    }
    return note;
  });

  await r.check("photos: Download all → one ZIP, entries = the senders' files (original, video, Live still + motion)", async () => {
    const path = await downloadAll(d, "Summer 2026.zip", "30-progress-desktop");
    return sameEntries(zipEntries(path), {
      "IMG_0001.JPG": sha256File(items[0].original),
      "video-2.mp4": sha256File(items[1].web),
      "live-3.jpg": sha256File(items[2].web),
      "live-3.mp4": sha256File(items[2].motion),
    });
  });

  await r.check("files: folder tree, subfolders, breadcrumb, back button", async () => {
    await d.goto(via(P, files.url));
    const root = await rows(d);
    if (root !== "Docs|notes.txt") throw new Error(root);
    await shot(d, "files-root");
    await clickRow(d, "Docs");
    const docs = await waitJs(d, "(() => { const t = [...document.querySelectorAll('.files .row .name')].map((e) => e.textContent).join('|'); return t.startsWith('Deep') ? t : 0; })()");
    if (docs !== "Deep|big.bin|small.txt") throw new Error(docs);
    await clickRow(d, "Deep");
    const deep = await waitJs(d, "(() => { const t = [...document.querySelectorAll('.files .row .name')].map((e) => e.textContent).join('|'); return t === 'deep.txt' ? t : 0; })()");
    const crumbs = await waitJs(d, "document.querySelector('.crumbs') && document.querySelector('.crumbs').textContent.includes('Deep') && document.querySelector('.crumbs').textContent");
    await d.eval("history.back(), true");
    await waitJs(d, "[...document.querySelectorAll('.files .row .name')].map((e) => e.textContent).join('|') === 'Deep|big.bin|small.txt'");
    return `Docs: ${docs}; Deep: ${deep}; crumbs: ${crumbs}`;
  });
  await r.check("files: hard-linked 5-segment big.bin downloads with SHA-256 = the sender's", async () => {
    if (d.vHeaders) d.vHeaders.length = 0;
    await d.eval("[...document.querySelectorAll('.files li.file')].find((r) => r.textContent.includes('big.bin')).querySelector('.btn').click(), true", true);
    const path = await d.download("big.bin");
    if (fileSha(path) !== sha256File(files.tree.find((t) => t.path === "Docs/big.bin").original)) throw new Error("SHA-256 differs");
    const stays = await d.eval("!!document.querySelector('.files .row') && location.pathname.startsWith('/f/')");
    if (!stays) throw new Error("the page navigated away");
    return `${statSync(path).size} B; ${await attachmentChecks(d, "big.bin", "application/octet-stream", "/f/")}`;
  });
  await r.check("files: Download all at the root → the whole tree; in Docs → that folder", async () => {
    await d.goto(via(P, files.url));
    await rows(d);
    const of = (p) => sha256File(files.tree.find((t) => t.path === p).original);
    const root = sameEntries(zipEntries(await downloadAll(d, "Trip.zip")), {
      "Docs/": "dir", "Docs/Deep/": "dir", "notes.txt": of("notes.txt"), "Docs/big.bin": of("Docs/big.bin"),
      "Docs/small.txt": of("Docs/small.txt"), "Docs/Deep/deep.txt": of("Docs/Deep/deep.txt"),
    });
    await clickRow(d, "Docs");
    await waitJs(d, "[...document.querySelectorAll('.files .row .name')].map((e) => e.textContent).join('|') === 'Deep|big.bin|small.txt'");
    await waitJs(d, "!!document.querySelector('.dl-all .dl-all-btn')", 10000);
    await shot(d, "30-files-header-desktop");
    const docs = sameEntries(zipEntries(await downloadAll(d, "Docs.zip")), {
      "Deep/": "dir", "big.bin": of("Docs/big.bin"), "small.txt": of("Docs/small.txt"), "Deep/deep.txt": of("Docs/Deep/deep.txt"),
    });
    return `Trip.zip ${root}; Docs.zip ${docs}`;
  });
  await r.check("files: Open shows notes.txt as text (textContent)", async () => {
    await d.goto(via(P, files.url));
    await rows(d);
    await clickRow(d, "notes.txt");
    await waitJs(d, "!!document.querySelector('.sheet .actions .btn.secondary')");
    await click(d, ".sheet .actions .btn.secondary");
    const text = await waitJs(d, "(document.querySelector('.sheet pre.text') || {}).textContent || 0");
    const want = readFileSync(files.tree.find((t) => t.path === "notes.txt").original, "utf8");
    if (text !== want) throw new Error(`shown ${text.length} chars, want ${want.length}`);
    await escape(d);
    return `${text.length} chars`;
  });

  await r.check("single file: name, Open shows the text, Download = the sender's", async () => {
    await d.goto(via(P, single.url));
    const name = await waitJs(d, "(document.querySelector('.single .file-name') || {}).textContent || 0");
    if (name !== "readme.txt") throw new Error(name);
    await click(d, ".single .actions .btn.secondary");
    const text = await waitJs(d, "(document.querySelector('pre.text') || {}).textContent || 0");
    const want = readFileSync(single.tree[0].original, "utf8");
    if (text !== want) throw new Error("shown text differs");
    await shot(d, "single-file");
    await d.eval("document.querySelector('.single .actions .btn').click(), true", true);
    const path = await d.download("readme.txt");
    if (fileSha(path) !== sha256File(single.tree[0].original)) throw new Error("SHA-256 differs");
    return `${name}, ${text.length} chars`;
  });

  const archive = plan.links.archive;
  if (archive) {
    const zipName = archive.tree[0].path;
    await r.check("single .zip file: name, size, big Download, no Open or preview; downloads as an attachment, SHA-256 = the sender's", async () => {
      await d.goto(via(P, archive.url));
      const name = await waitJs(d, "(document.querySelector('.single .file-name') || {}).textContent || 0");
      if (name !== zipName) throw new Error(name);
      const ui = await d.eval("JSON.stringify({ btns: [...document.querySelectorAll('.single .actions .btn')].map((b) => b.className), preview: !!document.querySelector('.single .preview, .single img.preview-media, .single video, .single pre') })");
      if (ui !== JSON.stringify({ btns: ["btn big"], preview: false })) throw new Error(ui);
      await shot(d, "single-zip");
      if (d.vHeaders) d.vHeaders.length = 0;
      await d.eval("document.querySelector('.single .actions .btn').click(), true", true);
      const path = await d.download(zipName);
      if (fileSha(path) !== sha256File(archive.tree[0].original)) throw new Error("SHA-256 differs");
      return `${statSync(path).size} B; ${await attachmentChecks(d, zipName, "application/octet-stream", "/f/")}`;
    });
  }

  await r.check("console: no errors, no CSP or Trusted Types messages", async () => {
    // Known: Firefox logs "Loading '' failed. The ServiceWorker intercepted the request
    // and encountered an unexpected error" (in the browser's UI language) when the media element
    // abandons a range response of the worker on a seek; playback and seeking are fine. Counted.
    const known = (l) => d.name === "firefox" && /worker/i.test(l) && /''/.test(l);
    const all = d.console.filter((l) => /^(error|exception)/i.test(l));
    const errors = all.filter((l) => !known(l));
    const csp = d.console.filter((l) => /Content.Security.Policy|Trusted Type|CSP/i.test(l));
    if (errors.length || csp.length) throw new Error([...errors, ...csp].slice(0, 3).join(" | ").slice(0, 300));
    const k = all.length - errors.length;
    return `${d.console.length} console lines${k ? `, ${k} known Firefox line(s) for an abandoned worker range` : ""}`;
  });
}

async function states(d, r, P) {
  await d.viewport(1440, 900);
  const stateOf = (url) => d.goto(url).then(() => waitJs(d, "document.querySelector('.state .state-text') ? document.querySelector('.state').textContent : 0"));
  const cases = [
    ["revoked link", plan.links.files.url, /revoked/],
    ["expired link", plan.links.short.url, /expired/],
    ["taken-down link (reason)", plan.links.taken.url, /removed[\s\S]*abuse/],
  ];
  for (const [name, url, want] of cases) {
    await r.check(`${name} → ${want}`, async () => {
      const s = await stateOf(via(P, url));
      if (!want.test(s)) throw new Error(s);
      if (name.startsWith("taken")) await shot(d, "state-removed");
      return s;
    });
  }
  await r.check("wrong key → not found", async () => {
    const url = via(P, plan.links.photos.url);
    const frag = fragmentOf(url);
    const s = await stateOf(`${url.split("#")[0]}#${frag.slice(0, 20)}${frag[20] === "A" ? "B" : "A"}${frag.slice(21)}`);
    if (!/not found/.test(s)) throw new Error(s);
    return s;
  });
  await r.check("console: only the expected HTTP statuses, no CSP messages", async () => {
    const errors = d.console.filter((l) => /^(error|exception)/i.test(l) && !/status of (404|410|451)/.test(l));
    const csp = d.console.filter((l) => /Content.Security.Policy|Trusted Type|CSP/i.test(l));
    if (errors.length || csp.length) throw new Error([...errors, ...csp].slice(0, 3).join(" | ").slice(0, 300));
  });
}

/**
 * Speed (shares_download_speed.rs, ignored by default): the big single-file link downloaded
 * through the Service Worker, from the server directly and over the emulated wide-area link
 * (common.mjs startShaper, SPEED_* knobs), plus the page's decrypt and SHA-256 speed.
 */
async function speed(d, r, P) {
  const L = plan.links.speed;
  const want = sha256File(L.original);
  const env = process.env;
  const shaping = { rttMs: Number(env.SPEED_CLIENT_RTT_MS || 40), connMBps: Number(env.SPEED_CONN_MBPS || 6), linkMBps: Number(env.SPEED_LINK_MBPS || 12) };
  const shaper = await startShaper(P, shaping);
  extraOrigins.push(shaper.origin);
  const mbs = (bytes, ms) => (bytes / 1e6 / (ms / 1000)).toFixed(1);
  try {
    await d.viewport(1440, 900);
    await r.check("page: decrypt + SHA-256 speed", async () => {
      await d.goto(via(P, L.url));
      await waitJs(d, "(document.querySelector('.single .file-name') || {}).textContent === 'big.bin'");
      const res = JSON.parse(await d.eval(`(async () => {
        const T = await import('/assets/tshare.js');
        const { fetcher, openManifest } = await import('/assets/objstream.js');
        const { Sha256 } = await import('/assets/sha256.js');
        await T.load();
        const url = ${JSON.stringify(via(P, L.url))};
        const info = T.linkParse(url, true);
        const h = T.keysNew(url, true);
        const token = T.accessToken(h);
        const st = await (await fetch('/v1/s/' + info.share_id, { cache: 'no-store', credentials: 'omit', headers: { Authorization: 'TDShare ' + token } })).json();
        const m = await openManifest(h, st.manifest, info.share_id, token);
        const [oid, entry] = Object.entries(m.objects).find(([, e]) => e.size === ${L.size});
        const o = T.objectOpen(h, oid);
        const B = entry.block_size;
        const reads = T.rangePlan(o, 0, 16 * B);
        const fr = fetcher(info.share_id, token);
        const seg = 'c-' + oid + '.s0';
        const hdr = await fr(seg, 0, 51);
        T.segmentCheck(o, 0, hdr);
        const ct = await fr(seg, reads[0].ciphertext_start, reads[reads.length - 1].ciphertext_end - 1);
        const base = reads[0].ciphertext_start;
        let t0 = performance.now();
        for (const rd of reads) T.blockDecrypt(o, 0, hdr, rd.block, ct.subarray(rd.ciphertext_start - base, rd.ciphertext_end - base));
        const dec = performance.now() - t0;
        t0 = performance.now();
        new Sha256().update(ct).hex();
        const sha = performance.now() - t0;
        T.free(o); T.free(h);
        return JSON.stringify({ dec: 16 * B / 1e6 / (dec / 1000), sha: ct.length / 1e6 / (sha / 1000) });
      })()`));
      console.log(`SPEED ${d.name} page decrypt: ${res.dec.toFixed(1)} MB/s, SHA-256: ${res.sha.toFixed(1)} MB/s`);
      return `decrypt ${res.dec.toFixed(1)} MB/s, SHA-256 ${res.sha.toFixed(1)} MB/s`;
    });
    const download = async (origin, what) => {
      await d.goto(via(origin, L.url));
      await waitJs(d, "(document.querySelector('.single .file-name') || {}).textContent === 'big.bin'");
      const t0 = Date.now();
      await d.eval("document.querySelector('.single .actions .btn').click(), true", true);
      const path = await d.download("big.bin", 900000);
      // Firefox's file can show up before it is complete: wait for the full size; a download
      // that stops growing for 60 s is reported with the time it stopped.
      let last = -1;
      let grew = Date.now();
      await poll(() => {
        const n = statSync(path).size;
        if (n !== last) { last = n; grew = Date.now(); }
        return n === L.size || Date.now() - grew > 60000;
      }, 900000, 100).catch(() => {});
      if (statSync(path).size !== L.size) throw new Error(`stalled at ${statSync(path).size} B, ${((grew - t0) / 1000).toFixed(1)} s after the click`);
      const ms = Date.now() - t0;
      const size = statSync(path).size;
      if (size !== L.size) throw new Error(`size ${size}`);
      if (sha256File(path) !== want) throw new Error("SHA-256 differs");
      rmSync(path, { force: true });
      console.log(`SPEED ${d.name} ${what}: ${mbs(size, ms)} MB/s (${(size / 1048576).toFixed(0)} MiB in ${(ms / 1000).toFixed(1)} s)`);
      return `${mbs(size, ms)} MB/s`;
    };
    await r.check("Service Worker download, server directly", () => download(P, "download direct"));
    await r.check(`Service Worker download over the shaped link (RTT ${shaping.rttMs} ms, ${shaping.connMBps}/${shaping.linkMBps} MB/s)`, () => download(shaper.origin, "download shaped"));
  } finally {
    await shaper.close();
  }
}

// ---- main ------------------------------------------------------------------------------------------
/** Origins of this run's own proxies in front of P (the speed phase's link emulation). */
const extraOrigins = [];
let ok = true;
for (const b of which) {
  const proxy = await startProxy(plan.server);
  const P = proxy.origin;
  const r = reporter(`${b} ${phase}`);
  const d = b === "chrome" ? new Chrome() : b === "firefox" ? new Firefox() : null;
  if (!d) throw new Error(`unknown browser ${b}`);
  const secrets = [];
  try {
    await d.start();
    console.log(`== ${b}: ${d.version}`);
    // The secrets the wire must not carry: the links' fragments and tokens. The tokens are
    // derived with the viewer's own module (not printed).
    const T = await import("../../assets/tshare.js");
    await T.load(readFileSync(new URL("../../wasm/tshare.wasm", import.meta.url)));
    for (const L of Object.values(plan.links)) {
      const url = via(P, L.url);
      const h = T.keysNew(url, true);
      secrets.push({ fragment: fragmentOf(url), token: T.accessToken(h) });
      T.free(h);
    }
    if (phase === "viewer") await viewer(d, r, P);
    else if (phase === "states") await states(d, r, P);
    else if (phase === "speed") await speed(d, r, P);
    else throw new Error(`unknown phase ${phase}`);
    await r.check("browser requests stay on the share origin", async () => {
      const foreign = d.requests.filter((u) => !u.startsWith(P) && !extraOrigins.some((o) => u.startsWith(o)) && !u.startsWith("blob:") && !u.startsWith("data:") && u !== "about:blank");
      if (foreign.length) throw new Error(`foreign: ${foreign.slice(0, 3).map((u) => u.slice(0, 40)).join(", ")}`);
      return `${d.requests.length} requests seen by the browser`;
    });
    await r.check("wire (page + Service Worker): no fragment, token only in Authorization: TDShare", async () => checkWire(proxy.log, secrets));
  } catch (e) {
    console.log(`FAIL ${b} ${phase} run — ${String((e && e.message) || e).split("\n")[0]}`);
    r.results.push({ ok: false });
  } finally {
    await d.stop();
    await proxy.close();
  }
  ok = r.finish() && ok;
}
process.exit(ok ? 0 : 1);
