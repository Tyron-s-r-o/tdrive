// SPDX-License-Identifier: AGPL-3.0-or-later
// Download speed of a share link (24-xx), Node: where the time goes between the box, the
// server and the viewer's own reads. Started by core/crates/tcore-app/tests/shares_download_speed.rs
// (ignored by default; a large single-file link on a local sshd behind a latency proxy):
//
//   node speed.mjs <plan.json>
//
// Measured: the server alone (one whole-segment GET; 4 MiB ranges one at a time), the viewer's
// decrypt + SHA-256 speed, and the viewer's verified download (objstream.plainStream, as the
// Service Worker runs it) directly and through a wide-area link emulation (common.mjs
// startShaper: SPEED_CLIENT_RTT_MS, SPEED_CONN_MBPS, SPEED_LINK_MBPS; SPEED_SWEEP=1 also tries other
// window sizes and depths). Prints `SPEED <what>: <MB/s>` lines; nothing that contains a link,
// secret or token.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";
import * as T from "../../assets/tshare.js";
import { fetcher, openManifest, plainStream } from "../../assets/objstream.js";
import { Sha256 } from "../../assets/sha256.js";
import { VIEWER, assert, loadPlan, reporter, sha256File, startShaper } from "./common.mjs";

const [planPath] = process.argv.slice(2);
const plan = loadPlan(planPath);
const L = plan.links.speed;
const WANT = sha256File(L.original);
const env = process.env;
const shaping = {
  rttMs: Number(env.SPEED_CLIENT_RTT_MS || 40),
  connMBps: Number(env.SPEED_CONN_MBPS || 6),
  linkMBps: Number(env.SPEED_LINK_MBPS || 12),
};
const shaper = await startShaper(plan.server, shaping);
let origin = plan.server;
const realFetch = globalThis.fetch;
globalThis.fetch = (u, init) => realFetch(typeof u === "string" && u.startsWith("/") ? `${origin}${u}` : u, init);
const INIT = { credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer", redirect: "error" };
const r = reporter("node speed");
const mbs = (bytes, ms) => (bytes / 1e6 / (ms / 1000)).toFixed(1);
const results = {};
const say = (what, bytes, ms, extra = "") => {
  results[what] = Number(mbs(bytes, ms));
  console.log(`SPEED ${what}: ${mbs(bytes, ms)} MB/s (${(bytes / 1048576).toFixed(0)} MiB in ${(ms / 1000).toFixed(2)} s)${extra}`);
  return `${mbs(bytes, ms)} MB/s`;
};

async function drain(resp) {
  const reader = resp.body.getReader();
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return n;
    n += value.length;
  }
}

async function main() {
  await T.load(readFileSync(join(VIEWER, "wasm", "tshare.wasm")));
  const url = L.url;
  const info = T.linkParse(url, true);
  const h = T.keysNew(url, true);
  const token = T.accessToken(h);
  const id = info.share_id;
  const auth = { Authorization: `TDShare ${token}` };
  const st = await (await fetch(`/v1/s/${id}`, { ...INIT, headers: auth })).json();
  const m = await openManifest(h, st.manifest, id, token);
  const [oid, entry] = Object.entries(m.objects).find(([, e]) => e.size === L.size);
  assert(entry, "the big object is in the manifest");
  const B = entry.block_size;
  const SEG = B * entry.segment_blocks;
  const seg0 = `c-${oid}.s0`;
  const seg0Len = 52 + Math.min(entry.segment_blocks, Math.ceil(entry.size / B)) * (B + 16);
  console.log(`object: ${(entry.size / 1048576).toFixed(0)} MiB, block ${B / 1048576} MiB, segment ${SEG / 1048576} MiB; ` +
    `client link: RTT ${shaping.rttMs} ms, ${shaping.connMBps} MB/s per connection, ${shaping.linkMBps} MB/s in all; ` +
    `box RTT ${plan.sftp_rtt_ms} ms`);

  await r.check("server alone: one GET of segment 0", async () => {
    origin = plan.server;
    const t0 = performance.now();
    const n = await drain(await fetch(`/v1/s/${id}/o/${seg0}`, { ...INIT, headers: auth }));
    assert(n === seg0Len, `got ${n} of ${seg0Len}`);
    return say("server one GET", n, performance.now() - t0);
  });

  await r.check("server alone: 4 MiB ranges, one at a time", async () => {
    origin = plan.server;
    const STEP = 4 * (B + 16);
    const count = Math.min(16, Math.floor(seg0Len / STEP));
    const lat = [];
    const t0 = performance.now();
    let n = 0;
    for (let i = 0; i < count; i++) {
      const a = 52 + i * STEP;
      const t = performance.now();
      const resp = await fetch(`/v1/s/${id}/o/${seg0}`, { ...INIT, headers: { ...auth, Range: `bytes=${a}-${a + STEP - 1}` } });
      n += await drain(resp);
      lat.push(performance.now() - t);
    }
    lat.sort((x, y) => x - y);
    return say("server 4 MiB ranges sequential", n, performance.now() - t0, `, median ${lat[lat.length >> 1].toFixed(0)} ms per request`);
  });

  await r.check("viewer: decrypt + SHA-256 speed (wasm + sha256.js)", async () => {
    origin = plan.server;
    const o = T.objectOpen(h, oid);
    try {
      const blocks = Math.min(32, Math.ceil(entry.size / B));
      const reads = T.rangePlan(o, 0, blocks * B);
      const fr = fetcher(id, token);
      const hdr = await fr(seg0, 0, 51);
      T.segmentCheck(o, 0, hdr);
      const ct = await fr(seg0, reads[0].ciphertext_start, reads[reads.length - 1].ciphertext_end - 1);
      const base = reads[0].ciphertext_start;
      let t0 = performance.now();
      for (const rd of reads) T.blockDecrypt(o, 0, hdr, rd.block, ct.subarray(rd.ciphertext_start - base, rd.ciphertext_end - base));
      const dec = performance.now() - t0;
      t0 = performance.now();
      const hs = new Sha256();
      hs.update(ct);
      hs.hex();
      const sha = performance.now() - t0;
      say("wasm decrypt", blocks * B, dec);
      say("js sha256", ct.length, sha);
      return `decrypt ${mbs(blocks * B, dec)} MB/s, SHA-256 ${mbs(ct.length, sha)} MB/s`;
    } finally {
      T.free(o);
    }
  });

  const download = async (what) => {
    const o = T.objectOpen(h, oid);
    const hash = createHash("sha256");
    const t0 = performance.now();
    let n = 0;
    try {
      const reader = plainStream(o, entry, oid, fetcher(id, token), 0, entry.size, { verify: true }).getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        n += value.length;
        hash.update(value);
      }
    } finally {
      T.free(o);
    }
    const ms = performance.now() - t0;
    assert(n === entry.size, `got ${n} of ${entry.size}`);
    assert(hash.digest("hex") === WANT, "SHA-256 differs from the sender's file");
    return say(what, n, ms);
  };

  await r.check("viewer download (verified), server directly", async () => {
    origin = plan.server;
    return download("viewer download direct");
  });

  await r.check("shaped link: one GET of segment 0 (one TCP connection, upper bound)", async () => {
    origin = shaper.origin;
    const t0 = performance.now();
    const n = await drain(await fetch(`/v1/s/${id}/o/${seg0}`, { ...INIT, headers: auth }));
    assert(n === seg0Len, `got ${n} of ${seg0Len}`);
    return say("shaped one GET", n, performance.now() - t0);
  });

  await r.check("viewer download (verified) over the shaped link", async () => {
    origin = shaper.origin;
    return download("viewer download shaped");
  });

  // SPEED_SWEEP=1: window size × windows in flight over the shaped link (first 128 MiB).
  if (env.SPEED_SWEEP) {
    for (const [blocks, ahead] of [[4, 1], [4, 2], [8, 2], [8, 3], [16, 3], [8, 4], [16, 4]]) {
      await r.check(`sweep: ${blocks}-block windows, ${ahead} in flight`, async () => {
        origin = shaper.origin;
        const o = T.objectOpen(h, oid);
        const t0 = performance.now();
        let n = 0;
        try {
          const reader = plainStream(o, entry, oid, fetcher(id, token), 0, Math.min(entry.size, 128 << 20), { blocks, ahead }).getReader();
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            n += value.length;
          }
        } finally {
          T.free(o);
        }
        return say(`sweep ${blocks}x${ahead}`, n, performance.now() - t0);
      });
    }
  }
  T.free(h);
}

let ok = false;
try {
  await main();
  ok = r.finish();
} catch (e) {
  console.log(`FAIL node speed — ${String((e && e.message) || e).split("\n")[0]}`);
} finally {
  await shaper.close();
}
console.log(`SPEED-JSON ${JSON.stringify(results)}`);
process.exit(ok ? 0 : 1);
