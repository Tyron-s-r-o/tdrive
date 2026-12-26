// SPDX-License-Identifier: AGPL-3.0-or-later
// Shared pieces of the end-to-end run: the plan written by the Rust test
// (core/crates/tcore-app/tests/shares_viewer_e2e.rs), a recording reverse proxy in front of the
// real server's share listener, and the wire check. Node built-ins only.
//
// Nothing here prints a link, a secret or a token.

import http from "node:http";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const VIEWER = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

/** the share link protocol, verbatim. */
export const CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; " +
  "img-src 'self' blob:; media-src 'self' blob:; style-src 'self'; worker-src 'self'; frame-src 'none'; " +
  "manifest-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; " +
  "require-trusted-types-for 'script'";

export const VIEWER_HEADERS = {
  "content-security-policy": CSP,
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), interest-cohort=()",
  "x-robots-tag": "noindex, nofollow",
};

export const loadPlan = (path) => JSON.parse(readFileSync(path, "utf8"));
export const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
export const sha256File = (path) => sha256(readFileSync(path));
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** The link with the proxy's origin instead of the server's (same path and fragment). */
export function via(origin, link) {
  const u = new URL(link);
  return `${origin}${u.pathname}${u.hash}`;
}

/** The fragment (the link's secret). */
export const fragmentOf = (link) => link.slice(link.indexOf("#") + 1);

/**
 * A reverse proxy on 127.0.0.1 that forwards to `target` and records every request: method,
 * path, headers, body. A response cut by the server is cut for the client as well.
 */
export async function startProxy(target) {
  const t = new URL(target);
  const log = [];
  const server = http.createServer((req, res) => {
    const entry = { method: req.method, url: req.url, headers: { ...req.headers }, body: [], status: 0 };
    log.push(entry);
    req.on("data", (c) => entry.body.push(c));
    const up = http.request(
      { host: t.hostname, port: t.port, method: req.method, path: req.url, headers: { ...req.headers, host: t.host } },
      (ur) => {
        entry.status = ur.statusCode;
        res.writeHead(ur.statusCode, ur.rawHeaders);
        ur.pipe(res);
        ur.on("close", () => {
          if (!ur.complete) res.destroy();
        });
      },
    );
    up.on("error", () => {
      if (!res.headersSent) res.writeHead(502);
      res.destroy();
    });
    res.on("close", () => {
      if (!res.writableFinished) up.destroy();
    });
    req.pipe(up);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    origin: `http://localhost:${port}`,
    log,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections();
        server.close(resolve);
      }),
  };
}

/** Waits until the share listener answers through the proxy (after a server restart). */
export async function waitReady(origin) {
  for (let i = 0; i < 200; i++) {
    try {
      const r = await fetch(`${origin}/robots.txt`, { cache: "no-store" });
      if (r.status === 200) return;
    } catch {
      /* not yet */
    }
    await sleep(50);
  }
  throw new Error("the share listener does not answer");
}

/**
 * Every recorded request: no fragment (secret) or `#` in the path, no secret or token in any
 * header or body, the token only as `Authorization: TDShare <token>` and only on `/v1/s/`
 * requests, only the allowed methods. Returns a one-line summary; throws on a violation.
 */
export function checkWire(log, secrets, { methods = ["GET"] } = {}) {
  const frags = secrets.map((s) => s.fragment);
  const tokens = secrets.map((s) => s.token);
  const all = [...frags, ...tokens];
  let withToken = 0;
  for (const e of log) {
    const where = `${e.method} ${e.url.replace(/\/v1\/s\/[^/]+/, "/v1/s/<id>").slice(0, 60)}`;
    if (!methods.includes(e.method)) throw new Error(`unexpected method: ${where}`);
    if (e.url.includes("#")) throw new Error(`'#' in a request path: ${where}`);
    if (all.some((s) => e.url.includes(s))) throw new Error(`a secret or token in a request path: ${where}`);
    for (const [name, value] of Object.entries(e.headers)) {
      const v = Array.isArray(value) ? value.join(", ") : String(value);
      if (name === "authorization") {
        const m = /^TDShare ([A-Za-z0-9_-]{43})$/.exec(v);
        if (!m) throw new Error(`Authorization not "TDShare <token>": ${where}`);
        if (!e.url.startsWith("/v1/s/")) throw new Error(`token sent outside the share API: ${where}`);
        withToken++;
        if (frags.some((f) => v.includes(f))) throw new Error(`the secret in Authorization: ${where}`);
        continue;
      }
      if (all.some((s) => v.includes(s))) throw new Error(`a secret or token in header ${name}: ${where}`);
    }
    const body = Buffer.concat(e.body).toString("latin1");
    if (all.some((s) => body.includes(s))) throw new Error(`a secret or token in a request body: ${where}`);
  }
  if (!log.length) throw new Error("no requests recorded");
  return `${log.length} requests on the wire, ${withToken} with Authorization: TDShare, 0 with the fragment`;
}

/** A tiny test reporter: PASS/FAIL lines, exit code at the end. */
export function reporter(prefix) {
  const results = [];
  return {
    results,
    async check(name, fn) {
      try {
        const detail = await fn();
        results.push({ name, ok: true });
        console.log(`PASS ${prefix} ${name}${typeof detail === "string" && detail ? ` — ${detail}` : ""}`);
      } catch (e) {
        results.push({ name, ok: false });
        console.log(`FAIL ${prefix} ${name} — ${String((e && e.message) || e).split("\n")[0]}`);
      }
    },
    finish() {
      const failed = results.filter((r) => !r.ok).length;
      console.log(`${prefix}: ${results.length - failed}/${results.length} passed`);
      return failed === 0;
    },
  };
}

export function assert(cond, message) {
  if (!cond) throw new Error(message);
}

/** Deterministic PRNG (mulberry32). */
export function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * A TCP proxy on 127.0.0.1 in front of `target` that behaves like a wide-area link (speed
 * runs, 24-xx): every byte is delayed by half the round trip in each direction; server → client
 * data is clocked out one congestion window per round trip, the window starts at 10 segments,
 * doubles each round in which it was filled (slow start) up to `connMBps` × RTT, and falls back
 * to 10 segments after the connection was idle for longer than the retransmission timeout
 * (Linux `tcp_slow_start_after_idle`, a common default). All connections
 * share `linkMBps`. Back-pressure reaches the server (at most 4 MiB queued per connection, as
 * `tcp_wmem`). Client → server data is only delayed.
 */
export async function startShaper(target, { rttMs = 40, connMBps = 6, linkMBps = 12 } = {}) {
  const net = await import("node:net");
  const t = new URL(target);
  const IW = 10 * 1460;
  const owd = rttMs / 2;
  const cap = Math.max(IW, Math.floor((connMBps * 1e6 * rttMs) / 1000));
  const rto = Math.max(200, 3 * rttMs);
  const QUEUE_MAX = 4 << 20;
  const link = { tokens: (linkMBps * 1e6 * rttMs) / 1000, last: Date.now() };
  const takeLink = (want) => {
    const now = Date.now();
    link.tokens = Math.min((linkMBps * 1e6 * rttMs) / 1000, link.tokens + ((now - link.last) / 1000) * linkMBps * 1e6);
    link.last = now;
    const n = Math.max(0, Math.min(want, Math.floor(link.tokens)));
    link.tokens -= n;
    return n;
  };
  const sockets = new Set();
  const server = net.createServer((client) => {
    const up = net.connect(Number(t.port), t.hostname);
    sockets.add(client);
    sockets.add(up);
    client.setNoDelay(true);
    up.setNoDelay(true);
    const queue = [];
    let queued = 0;
    let cwnd = IW;
    let lastSent = 0;
    let pumping = false;
    let upEnded = false;
    let closed = false;
    const close = () => {
      if (closed) return;
      closed = true;
      client.destroy();
      up.destroy();
      sockets.delete(client);
      sockets.delete(up);
    };
    const pump = () => {
      if (closed) return;
      if (!queued) {
        pumping = false;
        if (upEnded) setTimeout(() => client.end(), owd);
        return;
      }
      pumping = true;
      if (Date.now() - lastSent > rto) cwnd = IW;
      const want = Math.min(cwnd, queued);
      const n = takeLink(want);
      if (n === 0) {
        setTimeout(pump, 2);
        return;
      }
      const parts = [];
      let left = n;
      while (left > 0) {
        const head = queue[0];
        if (head.length <= left) {
          parts.push(queue.shift());
          left -= head.length;
        } else {
          parts.push(head.subarray(0, left));
          queue[0] = head.subarray(left);
          left = 0;
        }
      }
      queued -= n;
      if (queued < QUEUE_MAX && up.isPaused()) up.resume();
      lastSent = Date.now();
      const chunk = Buffer.concat(parts);
      setTimeout(() => !closed && client.write(chunk), owd);
      if (n >= cwnd) cwnd = Math.min(cap, cwnd * 2);
      setTimeout(pump, rttMs);
    };
    up.on("data", (d) => {
      queue.push(d);
      queued += d.length;
      if (queued >= QUEUE_MAX) up.pause();
      if (!pumping) pump();
    });
    up.on("end", () => {
      upEnded = true;
      if (!pumping) pump();
    });
    client.on("data", (d) => setTimeout(() => !closed && up.write(d), owd));
    client.on("end", () => setTimeout(() => !closed && up.end(), owd));
    // The server closing: what is queued still goes out (then the client side is ended).
    up.on("error", () => {
      upEnded = true;
      if (!pumping) pump();
    });
    up.on("close", () => {
      upEnded = true;
      if (!pumping) pump();
    });
    client.on("error", close);
    client.on("close", () => setTimeout(close, owd + 1));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    origin: `http://localhost:${port}`,
    close: () =>
      new Promise((resolve) => {
        for (const s of sockets) s.destroy();
        server.close(resolve);
      }),
  };
}
