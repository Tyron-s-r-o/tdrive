// SPDX-License-Identifier: AGPL-3.0-or-later
// End-to-end, Node: links made by the real core, served by the real server's share
// listener from a local sshd box, opened with the viewer's own modules as the server serves
// them (assets/tshare.js + /assets/tshare.wasm + assets/objstream.js — the same reads the page
// and the Service Worker do). Started by core/crates/tcore-app/tests/shares_viewer_e2e.rs:
//
//   node run.mjs <plan.json> open                       every object, thumbnails, ranges, headers,
//                                                       wrong key, tampering, wire check
//   node run.mjs <plan.json> gone <link> <status> <state>   revoked / expired (410), removed (451)
//   node run.mjs <plan.json> egress <link> <other>      per-share daily egress → 429
//   node run.mjs <plan.json> rate <link> <other>        per-share request rate → 429
//
// Requests go through a recording proxy (common.mjs) whose log is checked for the secret and
// the token. Nothing is printed that contains a link, secret or token.

import { readFileSync, writeFileSync, copyFileSync } from "node:fs";
import { join } from "node:path";
import * as T from "../../assets/tshare.js";
import { fetcher, openManifest, plainStream, readWhole, HttpError } from "../../assets/objstream.js";
import {
  VIEWER, VIEWER_HEADERS, assert, checkWire, fragmentOf, loadPlan, reporter, rng, sha256, sha256File,
  startProxy, via, waitReady,
} from "./common.mjs";

const [planPath, phase, ...args] = process.argv.slice(2);
const plan = loadPlan(planPath);
const proxy = await startProxy(plan.server);
const P = proxy.origin;
// The viewer's modules fetch relative URLs (same origin as the page): resolve them at the proxy.
const realFetch = globalThis.fetch;
globalThis.fetch = (u, init) => realFetch(typeof u === "string" && u.startsWith("/") ? `${P}${u}` : u, init);
const INIT = { credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer", redirect: "error" };
const r = reporter(`node ${phase}`);
const secrets = [];

async function openLink(name) {
  const L = plan.links[name];
  const url = via(P, L.url);
  const info = T.linkParse(url, true);
  const h = T.keysNew(url, true);
  const token = T.accessToken(h);
  secrets.push({ fragment: fragmentOf(url), token });
  return { L, url, h, token, id: info.share_id };
}

const status = (id, token) =>
  fetch(`/v1/s/${id}`, { ...INIT, headers: token ? { Authorization: `TDShare ${token}` } : {} });

async function active(link) {
  const resp = await status(link.id, link.token);
  assert(resp.status === 200, `status ${resp.status}`);
  const body = await resp.json();
  assert(body.status === "active" && typeof body.manifest === "string", JSON.stringify(Object.keys(body)));
  return body;
}

async function collect(stream) {
  const reader = stream.getReader();
  const parts = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value);
  }
  return Buffer.concat(parts);
}

/** One object: whole (every segment verified) and streamed with the download's hash check. */
async function checkObject(link, m, oid, path, role) {
  const entry = m.objects[oid];
  assert(entry, `object ${role} missing`);
  const plain = readFileSync(path);
  assert(entry.size === plain.length, `${role}: size ${entry.size} vs ${plain.length}`);
  const fetchRange = fetcher(link.id, link.token);
  const o = T.objectOpen(link.h, oid);
  try {
    const whole = Buffer.concat(await readWhole(o, entry, oid, fetchRange));
    assert(sha256(whole) === sha256(plain), `${role}: whole object differs`);
    const streamed = await collect(plainStream(o, entry, oid, fetchRange, 0, entry.size, { verify: true }));
    assert(streamed.equals(plain), `${role}: verified stream differs`);
  } finally {
    T.free(o);
  }
  return entry;
}

/** `n` random ranges plus the edges; each equal to the plaintext slice. */
async function checkRanges(link, m, oid, path, n, seed) {
  const entry = m.objects[oid];
  const plain = readFileSync(path);
  const size = entry.size;
  const B = entry.block_size;
  const SEG = B * entry.segment_blocks;
  const fetchRange = fetcher(link.id, link.token);
  const rand = rng(seed);
  const ranges = [[0, 1], [size - 1, size], [B - 1, B + 1], [0, Math.min(size, 3 * B + 7)]];
  if (SEG < size) ranges.push([SEG - 10, SEG + 10]);
  while (ranges.length < n) {
    const a = Math.floor(rand() * size);
    const len = 1 + Math.floor(rand() * Math.min(3 << 20, size - a));
    ranges.push([a, Math.min(size, a + len)]);
  }
  const o = T.objectOpen(link.h, oid);
  try {
    for (const [a, b] of ranges.slice(0, Math.max(n, ranges.length))) {
      if (a < 0 || b > size || a >= b) continue;
      const got = await collect(plainStream(o, entry, oid, fetchRange, a, b));
      assert(got.equals(plain.subarray(a, b)), `range ${a}-${b} differs`);
    }
  } finally {
    T.free(o);
  }
  return ranges.length;
}

async function rejects(promiseOrFn, what) {
  try {
    await (typeof promiseOrFn === "function" ? promiseOrFn() : promiseOrFn);
  } catch (e) {
    assert(e instanceof T.WasmError || (e && e.code < 0), `${what}: refused with a non-wasm error ${e && e.message}`);
    // -1 (bad argument) would mean the call was misused, not that the content was refused.
    assert(e.code !== -1, `${what}: refused as a bad argument (${e.message})`);
    return e.code;
  }
  throw new Error(`${what}: accepted`);
}

/** Flips a byte (`at`, or the middle for -1) of a file on the box for the duration of `fn`, then restores it. */
async function tampered(path, at, fn) {
  const orig = readFileSync(path);
  const bad = Buffer.from(orig);
  const i = at < 0 ? Math.floor(orig.length / 2) : at;
  assert(i < orig.length, "tamper offset beyond the file");
  bad[i] ^= 0x01;
  writeFileSync(path, bad);
  try {
    return await fn();
  } finally {
    writeFileSync(path, orig);
  }
}

function headersOf(resp) {
  const out = {};
  resp.headers.forEach((v, k) => {
    if (k !== "date") out[k] = v;
  });
  return out;
}

// ---- phases ----------------------------------------------------------------------------------
async function open() {
  await r.check("the viewer's wasm as served by the server (instantiateStreaming)", async () => {
    const resp = await fetch("/assets/tshare.wasm", INIT);
    assert(resp.headers.get("content-type") === "application/wasm", resp.headers.get("content-type"));
    const served = Buffer.from(await resp.arrayBuffer());
    assert(sha256(served) === sha256File(join(VIEWER, "wasm", "tshare.wasm")), "served wasm differs from the repository");
    await T.load("/assets/tshare.wasm");
    return `${served.length} B`;
  });

  const photos = await openLink("photos");
  const files = await openLink("files");
  const single = await openLink("single");
  const archive = plan.links.archive ? await openLink("archive") : null;

  await r.check("viewer header set and CSP on every viewer response", async () => {
    const paths = [`/p/${photos.id}`, `/f/${files.id}/`, "/assets/viewer.js", "/assets/tshare.js", "/assets/tshare.wasm", "/sw.js", "/robots.txt"];
    const bodies = [];
    for (const p of paths) {
      const resp = await fetch(p, INIT);
      assert(resp.status === 200, `${p}: ${resp.status}`);
      for (const [k, v] of Object.entries(VIEWER_HEADERS)) assert(resp.headers.get(k) === v, `${p}: ${k} = ${resp.headers.get(k)}`);
      assert(!resp.headers.get("set-cookie"), `${p}: a cookie`);
      if (p === "/sw.js") assert(resp.headers.get("service-worker-allowed") === "/", "sw.js scope header");
      bodies.push(Buffer.from(await resp.arrayBuffer()));
    }
    assert(bodies[0].equals(bodies[1]), "the page differs per id or kind");
    assert(!bodies[0].toString().includes(photos.id), "the page carries the share id");
    return `${paths.length} responses`;
  });

  await r.check("share API header set (no-store, nosniff, no CORS, no cookie)", async () => {
    const resp = await status(photos.id, photos.token);
    assert(resp.status === 200, `status ${resp.status}`);
    assert(/no-store/.test(resp.headers.get("cache-control") || ""), "cache-control");
    assert(resp.headers.get("x-content-type-options") === "nosniff", "nosniff");
    assert(!resp.headers.get("access-control-allow-origin"), "CORS header");
    assert(!resp.headers.get("set-cookie"), "cookie");
    await resp.arrayBuffer();
  });

  // photos: photo (with original), 40 MB video, Live Photo.
  let pm = null;
  await r.check("photos: status, manifest (kind, title, item types)", async () => {
    const body = await active(photos);
    assert(body.kind === "photos" && body.expires_at > Date.now() / 1000, `kind ${body.kind}`);
    pm = await openManifest(photos.h, body.manifest, photos.id, photos.token);
    assert(pm.kind === "photos" && pm.title === photos.L.title, `manifest kind/title`);
    assert(pm.items.map((i) => i.type).join() === photos.L.items.map((i) => i.type).join(), pm.items.map((i) => i.type).join());
    return `${pm.items.length} items, ${Object.keys(pm.objects).length} objects`;
  });
  await r.check("photos: thumbnails decrypted, SHA-256 = the sender's", async () => {
    const fetchRange = fetcher(photos.id, photos.token);
    for (const [i, exp] of photos.L.items.entries()) {
      const th = pm.items[i].thumb;
      assert(th, `item ${i} has no thumbnail`);
      const jpeg = T.thumbOpen(photos.h, i, await fetchRange(`t-${th.pack}`, th.offset, th.offset + th.length - 1));
      assert(sha256(jpeg) === sha256File(exp.thumb), `thumbnail ${i}`);
    }
  });
  await r.check("photos: every object whole + verified stream, SHA-256 = the sender's", async () => {
    const out = [];
    for (const [i, exp] of photos.L.items.entries()) {
      const it = pm.items[i];
      assert((it.name ?? null) === exp.name, `item ${i} name`);
      for (const role of ["web", "motion", "original"]) {
        if (!exp[role]) {
          assert(it[role] === null, `item ${i} ${role} should be null`);
          continue;
        }
        const entry = await checkObject(photos, pm, it[role], exp[role], `${it.type}.${role}`);
        assert(entry.role === (role === "original" ? "original" : "rendition"), `${role} role`);
        out.push(`${it.type}.${role} ${entry.size} B`);
      }
    }
    return out.join(", ");
  });
  const seed = Number(process.env.E2E_SEED) || (Date.now() % 2147483647);
  await r.check(`photos: 50 ranges of the video = plaintext slices (seed ${seed})`, async () => {
    const vi = photos.L.items.findIndex((i) => i.type === "video");
    const oid = pm.items[vi].web;
    const n = await checkRanges(photos, pm, oid, photos.L.items[vi].web, 50, seed);
    const e = pm.objects[oid];
    return `${n} ranges over ${e.size} B (${e.segments.length} segment, block ${e.block_size} B, ${e.mime})`;
  });

  // files: folder with subfolders.
  for (const link of [files, single, archive].filter(Boolean)) {
    const name = link === files ? "files" : link === single ? "single" : "archive";
    let m = null;
    await r.check(`${name}: status, manifest, tree = the shared folder`, async () => {
      const body = await active(link);
      assert(body.kind === "files", `kind ${body.kind}`);
      m = await openManifest(link.h, body.manifest, link.id, link.token);
      assert(m.kind === "files", "manifest kind");
      if (link.L.title) assert(m.title === link.L.title, `title ${m.title}`);
      const pathOf = (i) => (m.items[i].parent === null ? m.items[i].name : `${pathOf(m.items[i].parent)}/${m.items[i].name}`);
      const got = m.items.map((it, i) => `${it.type}:${pathOf(i)}`).sort().join("|");
      const want = link.L.tree.map((t) => `${t.type}:${t.path}`).sort().join("|");
      assert(got === want, `tree ${got}`);
      if (name !== "files") assert(m.items.length === 1 && m.items[0].parent === null, "single file shape");
      return got;
    });
    await r.check(`${name}: every file whole + verified stream + ranges, SHA-256 = the sender's`, async () => {
      const pathOf = (i) => (m.items[i].parent === null ? m.items[i].name : `${pathOf(m.items[i].parent)}/${m.items[i].name}`);
      const out = [];
      for (const [i, it] of m.items.entries()) {
        if (it.type !== "file") continue;
        const exp = link.L.tree.find((t) => t.path === pathOf(i));
        const entry = await checkObject(link, m, it.original, exp.original, exp.path);
        if (exp.path.endsWith(".txt")) assert(entry.mime === "text/plain", `${exp.path}: ${entry.mime}`);
        if (exp.path.endsWith(".zip")) assert(entry.mime === "application/zip" && !T.inlineMime(entry.mime), `${exp.path}: ${entry.mime}`);
        await checkRanges(link, m, it.original, exp.original, 12, seed + i);
        out.push(`${exp.path} ${entry.size} B/${entry.segments.length} seg`);
      }
      return out.join(", ");
    });
    if (name === "files") {
      await r.check("files: the hard-linked file has several segments (library parameters)", async () => {
        const it = m.items.find((x) => x.name === "big.bin");
        const e = m.objects[it.original];
        assert(e.segments.length > 1, `${e.segments.length} segments`);
        return `${e.segments.length} segments of ${e.block_size * e.segment_blocks} B`;
      });
    }
  }

  // Wrong secret, unknown id, no token, another link's token: one identical 404.
  await r.check("wrong secret = unknown id = no token = another link's token: identical 404", async () => {
    const frag = fragmentOf(photos.url);
    const wrongUrl = `${photos.url.split("#")[0]}#${frag.slice(0, 20)}${frag[20] === "A" ? "B" : "A"}${frag.slice(21)}`;
    const hw = T.keysNew(wrongUrl, true);
    const wrong = T.accessToken(hw);
    T.free(hw);
    secrets.push({ fragment: fragmentOf(wrongUrl), token: wrong });
    const unknown = `${photos.id[0] === "A" ? "B" : "A"}${photos.id.slice(1)}`;
    const man = (await active(photos)).manifest;
    const tries = [
      [`/v1/s/${photos.id}`, wrong],
      [`/v1/s/${unknown}`, photos.token],
      [`/v1/s/${photos.id}`, null],
      [`/v1/s/${photos.id}`, files.token],
      [`/v1/s/${photos.id}/o/${man}`, wrong],
      [`/v1/s/${unknown}/o/${man}`, photos.token],
      [`/v1/s/${photos.id}/o/t-0`, single.token],
    ];
    const seen = [];
    for (const [path, token] of tries) {
      const resp = await fetch(path, { ...INIT, headers: token ? { Authorization: `TDShare ${token}` } : {} });
      seen.push({ status: resp.status, headers: headersOf(resp), body: await resp.text() });
    }
    assert(seen.every((s) => s.status === 404), seen.map((s) => s.status).join());
    const first = JSON.stringify({ h: seen[0].headers, b: seen[0].body });
    for (const s of seen) assert(JSON.stringify({ h: s.headers, b: s.body }) === first, "the 404 answers differ");
    // The wrong key also opens nothing locally: the real manifest under the wrong key fails.
    return `${tries.length} × 404, same headers and body`;
  });

  // Tampering on the box: the viewer refuses.
  const man = (await active(photos)).manifest;
  const it0 = pm.items[0];
  await r.check("tampered manifest (one bit) → refused", async () => {
    const code = await tampered(join(photos.L.dir, man), -1, () => rejects(openManifest(photos.h, man, photos.id, photos.token), "manifest"));
    const again = await openManifest(photos.h, man, photos.id, photos.token);
    assert(again.items.length === pm.items.length, "restored manifest");
    return `code ${code}`;
  });
  await r.check("manifest of another link under this name → refused", async () => {
    const taken = await openLink("taken");
    const other = (await active(taken)).manifest;
    const path = join(photos.L.dir, man);
    const orig = readFileSync(path);
    copyFileSync(join(taken.L.dir, other), path);
    try {
      return `code ${await rejects(openManifest(photos.h, man, photos.id, photos.token), "foreign manifest")}`;
    } finally {
      writeFileSync(path, orig);
      // A refused manifest leaves the share handle without one: open the real one again.
      await openManifest(photos.h, man, photos.id, photos.token);
    }
  });
  await r.check("tampered segment ciphertext → whole read, verified stream and range refused", async () => {
    const fetchRange = fetcher(photos.id, photos.token);
    const entry = pm.objects[it0.web];
    const o = T.objectOpen(photos.h, it0.web);
    try {
      const codes = await tampered(join(photos.L.dir, `c-${it0.web}.s0`), 100, async () => [
        await rejects(async () => readWhole(o, entry, it0.web, fetchRange), "whole"),
        await rejects(collect(plainStream(o, entry, it0.web, fetchRange, 0, entry.size, { verify: true })), "verified stream"),
        await rejects(collect(plainStream(o, entry, it0.web, fetchRange, 0, 16)), "range"),
      ]);
      const ok = Buffer.concat(await readWhole(o, entry, it0.web, fetchRange));
      assert(ok.length === entry.size, "restored segment");
      return `codes ${codes.join(", ")}`;
    } finally {
      T.free(o);
    }
  });
  await r.check("tampered segment header (salt) → range from the middle refused", async () => {
    const fetchRange = fetcher(photos.id, photos.token);
    const entry = pm.objects[it0.web];
    const o = T.objectOpen(photos.h, it0.web);
    try {
      const mid = Math.floor(entry.size / 2);
      return `code ${await tampered(join(photos.L.dir, `c-${it0.web}.s0`), 20, () => rejects(collect(plainStream(o, entry, it0.web, fetchRange, mid, mid + 10)), "header"))}`;
    } finally {
      T.free(o);
    }
  });
  await r.check("segment of another object under this name → refused", async () => {
    const fetchRange = fetcher(photos.id, photos.token);
    const entry = pm.objects[it0.web];
    const liveWeb = pm.items[2].web;
    const path = join(photos.L.dir, `c-${it0.web}.s0`);
    const orig = readFileSync(path);
    copyFileSync(join(photos.L.dir, `c-${liveWeb}.s0`), path);
    const o = T.objectOpen(photos.h, it0.web);
    try {
      return `codes ${[
        await rejects(async () => readWhole(o, entry, it0.web, fetchRange), "swapped whole"),
        await rejects(collect(plainStream(o, entry, it0.web, fetchRange, 0, 16)), "swapped range"),
      ].join(", ")}`;
    } finally {
      writeFileSync(path, orig);
      T.free(o);
    }
  });
  await r.check("tampered thumbnail entry → refused", async () => {
    const fetchRange = fetcher(photos.id, photos.token);
    const th = it0.thumb;
    return `code ${await tampered(join(photos.L.dir, `t-${th.pack}`), th.offset + 40, async () =>
      rejects(async () => T.thumbOpen(photos.h, 0, await fetchRange(`t-${th.pack}`, th.offset, th.offset + th.length - 1)), "thumbnail"))}`;
  });

  await r.check("wire: no fragment anywhere, token only in Authorization: TDShare", async () => checkWire(proxy.log, secrets));
}

async function gone(name, wantStatus, wantState) {
  const link = await openLink(name);
  await r.check(`${name}: status ${wantStatus} ${wantState}`, async () => {
    const resp = await status(link.id, link.token);
    assert(resp.status === Number(wantStatus), `status ${resp.status}`);
    const body = await resp.json();
    if (resp.status === 451) assert(body.reason === wantState, JSON.stringify(body));
    else assert(body.status === wantState, JSON.stringify(body));
    // Objects stop as well, and the answer for a wrong token stays 404.
    const obj = await fetch(`/v1/s/${link.id}/o/t-0`, { ...INIT, headers: { Authorization: `TDShare ${link.token}` } });
    assert(obj.status === Number(wantStatus), `object ${obj.status}`);
    await obj.arrayBuffer();
    const wrong = await status(link.id, "A".repeat(43));
    assert(wrong.status === 404, `wrong token ${wrong.status}`);
    await wrong.arrayBuffer();
    const page = await fetch(`/p/${link.id}`, INIT);
    assert(page.status === 200, "the viewer page is still served (no lookup)");
    await page.arrayBuffer();
    return JSON.stringify(body);
  });
  await r.check("wire", async () => checkWire(proxy.log, secrets));
}

async function egress(name, otherName) {
  await waitReady(P);
  const link = await openLink(name);
  const other = await openLink(otherName);
  await r.check(`${name}: the video download is cut, then 429 share_egress_exceeded with Retry-After`, async () => {
    const m = await openManifest(link.h, (await active(link)).manifest, link.id, link.token);
    const [oid, entry] = Object.entries(m.objects).sort((a, b) => b[1].size - a[1].size)[0];
    const fetchRange = fetcher(link.id, link.token);
    let first = "complete";
    try {
      const bytes = await fetchRange(`c-${oid}.s0`);
      if (bytes.length < entry.size) first = `short (${bytes.length} B)`;
    } catch (e) {
      first = e instanceof HttpError ? `${e.status} ${e.code}` : "cut";
    }
    assert(first !== "complete", `a ${entry.size} B object passed a 4 MiB budget`);
    const resp = await fetch(`/v1/s/${link.id}/o/c-${oid}.s0`, { ...INIT, headers: { Authorization: `TDShare ${link.token}`, Range: "bytes=0-51" } });
    const body = await resp.json().catch(() => ({}));
    const retry = Number(resp.headers.get("retry-after"));
    assert(resp.status === 429 && body.code === "share_egress_exceeded", `${resp.status} ${body.code}`);
    assert(retry > 0 && retry <= 86400, `Retry-After ${retry}`);
    return `first read: ${first}; then 429, Retry-After ${retry} s`;
  });
  await r.check(`${otherName}: another link of the account still reads`, async () => {
    const m = await openManifest(other.h, (await active(other)).manifest, other.id, other.token);
    const it = m.items[0];
    const exp = other.L.tree[0];
    await checkObject(other, m, it.original, exp.original, exp.path);
  });
  await r.check("wire", async () => checkWire(proxy.log, secrets));
}

async function rate(name, otherName) {
  await waitReady(P);
  const link = await openLink(name);
  const other = await openLink(otherName);
  await r.check(`${name}: 429 rate_limited with Retry-After after a burst`, async () => {
    let ok = 0;
    for (let i = 0; i < 40; i++) {
      const resp = await status(link.id, link.token);
      if (resp.status === 200) {
        ok++;
        await resp.arrayBuffer();
        continue;
      }
      const body = await resp.json().catch(() => ({}));
      const retry = Number(resp.headers.get("retry-after"));
      assert(resp.status === 429 && body.code === "rate_limited", `${resp.status} ${body.code}`);
      assert(retry > 0, `Retry-After ${retry}`);
      assert(ok >= 1, "the first request was refused");
      return `${ok} answered, then 429 (Retry-After ${retry} s)`;
    }
    throw new Error(`no 429 after ${ok} requests`);
  });
  await r.check(`${otherName}: another link still answers`, async () => {
    const resp = await status(other.id, other.token);
    assert(resp.status === 200, `status ${resp.status}`);
    await resp.arrayBuffer();
  });
  await r.check("wire", async () => checkWire(proxy.log, secrets));
}

try {
  if (phase !== "open") await T.load(readFileSync(join(VIEWER, "wasm", "tshare.wasm")));
  if (phase === "open") await open();
  else if (phase === "gone") await gone(...args);
  else if (phase === "egress") await egress(...args);
  else if (phase === "rate") await rate(...args);
  else throw new Error(`unknown phase ${phase}`);
} catch (e) {
  console.log(`FAIL node ${phase} — ${String((e && e.message) || e).split("\n")[0]}`);
  r.results.push({ ok: false });
} finally {
  await proxy.close();
}
process.exit(r.finish() ? 0 : 1);
