// SPDX-License-Identifier: AGPL-3.0-or-later
// Reading content objects of a share (shares.md §6.4, content.md §5): ciphertext comes from the
// public API in ranges, the wasm module checks every segment header against the pins and
// decrypts block by block. Used by the page and by the Service Worker.

import * as T from "./tshare.js";
import { Sha256 } from "./sha256.js";

export class HttpError extends Error {
  constructor(status, code, retryAfter = 0, body = {}) {
    super(`http ${status} ${code}`);
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
    this.body = body;
  }
}

export async function httpError(resp) {
  let body = {};
  try {
    body = await resp.json();
  } catch {
    /* no JSON body */
  }
  const retry = Number(resp.headers.get("Retry-After")) || 0;
  return new HttpError(resp.status, (body && body.code) || "", retry, body || {});
}

const FETCH_INIT = { credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer", redirect: "error" };

/** `fetchRange(name, start?, endInclusive?, signal?)` → bytes of object `name` of the share. */
export function fetcher(shareId, token) {
  return async function fetchRange(name, start, endIncl, signal) {
    const headers = { Authorization: `TDShare ${token}` };
    if (start !== undefined) headers.Range = `bytes=${start}-${endIncl}`;
    let resp;
    try {
      resp = await fetch(`/v1/s/${shareId}/o/${name}`, { ...FETCH_INIT, headers, signal });
    } catch (e) {
      if (signal && signal.aborted) throw e;
      throw new HttpError(0, "network");
    }
    if (resp.status !== 200 && resp.status !== 206) throw await httpError(resp);
    let buf;
    try {
      buf = new Uint8Array(await resp.arrayBuffer());
    } catch (e) {
      if (signal && signal.aborted) throw e;
      throw new HttpError(0, "network");
    }
    if (start === undefined) return buf;
    const want = endIncl - start + 1;
    if (resp.status === 206) {
      if (buf.length !== want) throw new HttpError(0, "short");
      return buf;
    }
    if (buf.length < start + want) throw new HttpError(0, "short");
    return buf.subarray(start, start + want);
  };
}

/** Reads a manifest object as a stream into the wasm reader (limits enforced while reading). */
export async function openManifest(h, name, shareId, token) {
  const MAX = 4194420;
  const resp = await fetch(`/v1/s/${shareId}/o/${name}`, { ...FETCH_INIT, headers: { Authorization: `TDShare ${token}` } }).catch(() => {
    throw new HttpError(0, "network");
  });
  if (resp.status !== 200) throw await httpError(resp);
  T.manifestBegin(h, name);
  const reader = resp.body.getReader();
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read().catch(() => {
      throw new HttpError(0, "network");
    });
    if (done) break;
    n += value.length;
    if (n > MAX) {
      reader.cancel();
      throw new T.WasmError(-12, "manifest_push");
    }
    T.manifestPush(h, value);
  }
  return JSON.parse(T.manifestFinish(h));
}

/** Whole object, every segment verified (length, header, SHA-256) before decrypting. */
export async function readWhole(o, entry, objectId, fetchRange) {
  const parts = [];
  for (let k = 0; k < entry.segments.length; k++) {
    parts.push(T.segmentOpen(o, k, await fetchRange(`c-${objectId}.s${k}`)));
  }
  return parts;
}

/** Statuses worth another try for one window: network trouble, a full stream slot, storage
 * briefly away. `share_egress_exceeded` (429 until the next UTC day) is final. */
const RETRY_STATUS = new Set([0, 429, 502, 503, 504]);

const pause = (ms, signal) =>
  new Promise((resolve, reject) => {
    const t = setTimeout(resolve, ms);
    if (signal) signal.addEventListener("abort", () => (clearTimeout(t), reject(new DOMException("aborted", "AbortError"))), { once: true });
  });

/** `fn()` with up to 3 more tries for a retryable HttpError (Retry-After honoured, ≤ 10 s). */
export async function retrying(fn, signal) {
  for (let attempt = 0; ; attempt++) {
    try {
      return await fn();
    } catch (e) {
      const retry = e instanceof HttpError && RETRY_STATUS.has(e.status) && e.code !== "share_egress_exceeded";
      if (!retry || attempt >= 3 || (signal && signal.aborted)) throw e;
      await pause(e.retryAfter > 0 ? Math.min(10, e.retryAfter) * 1000 : 400 * 2 ** attempt, signal);
    }
  }
}

/**
 * Plaintext bytes `start … end` (exclusive) as a pull-based ReadableStream: ciphertext windows
 * (whole blocks, never across a segment) are fetched `ahead` at a time and released in order;
 * nothing beyond that is fetched until the consumer reads, and everything stops on cancel.
 * Downloads (the whole object, `verify`) use 8-block windows, 3 in flight: on a long link each
 * request must ramp its TCP connection up again, so one small request at a time leaves most of
 * the line idle (24-xx, measured). Media ranges use 4-block windows, 2 in flight (seeks cancel
 * them). With `verify` (whole object from 0), every segment's ciphertext is hashed and its last
 * block is released only after the SHA-256 matches the pin, so a download never completes with
 * unverified bytes.
 */
export function plainStream(o, entry, objectId, fetchRange, start, end, { verify = false, onDone, blocks, ahead } = {}) {
  const B = entry.block_size;
  const SEG = B * entry.segment_blocks;
  const whole = verify && start === 0 && end === entry.size;
  const WINDOW = (blocks || (whole ? 8 : 4)) * B;
  const AHEAD = ahead || (whole ? 3 : 2);
  const ctrl = new AbortController();
  const headers = new Map();
  const queue = [];
  let pos = start;
  let planned = start;
  let hash = null;
  let finished = false;
  const segName = (k) => `c-${objectId}.s${k}`;

  const header = (k) => {
    if (!headers.has(k)) {
      headers.set(k, retrying(() => fetchRange(segName(k), 0, 51, ctrl.signal), ctrl.signal).then((h) => {
        T.segmentCheck(o, k, h);
        return h;
      }));
    }
    return headers.get(k);
  };

  // The window from `from`: up to WINDOW bytes, ending at a block edge, the segment's end or `end`.
  const window = (from) => {
    const segEnd = (Math.floor(from / SEG) + 1) * SEG;
    const to = Math.min(end, from - (from % B) + WINDOW, segEnd);
    const reads = T.rangePlan(o, from, to);
    const k = reads[0].segment;
    const base = reads[0].ciphertext_start;
    const last = reads[reads.length - 1].ciphertext_end - 1;
    const p = Promise.all([header(k), retrying(() => fetchRange(segName(k), base, last, ctrl.signal), ctrl.signal)]).then(
      ([hdr, ct]) => ({ to, k, hdr, reads, ct, base }),
    );
    p.catch(() => {});
    return { to, p };
  };

  const fill = () => {
    while (!finished && queue.length < AHEAD && planned < end) {
      const w = window(planned);
      queue.push(w);
      planned = w.to;
    }
  };

  const done = () => {
    if (finished) return;
    finished = true;
    ctrl.abort();
    queue.length = 0;
    if (onDone) onDone();
  };

  return new ReadableStream({
    start() {
      // The first windows start at once (the response head goes out meanwhile).
      try {
        fill();
      } catch {
        /* reported by the first pull */
      }
    },
    async pull(controller) {
      try {
        if (pos >= end) {
          controller.close();
          done();
          return;
        }
        fill();
        const w = queue.shift();
        fill();
        const cur = await w.p;
        const out = [];
        for (const r of cur.reads) {
          const slice = cur.ct.subarray(r.ciphertext_start - cur.base, r.ciphertext_end - cur.base);
          const plain = T.blockDecrypt(o, cur.k, cur.hdr, r.block, slice);
          if (whole) {
            if (r.block === 0) hash = new Sha256().update(cur.hdr);
            hash.update(slice);
            const blockEnd = r.plaintext_offset + plain.length;
            const segDone = blockEnd === entry.size || blockEnd % SEG === 0;
            if (segDone && hash.hex() !== entry.segments[cur.k].sha256) throw new T.WasmError(-8, "segment hash");
          }
          out.push(plain.subarray(r.skip, r.skip + r.take));
        }
        pos = cur.to;
        controller.enqueue(out.length === 1 ? out[0] : concat(out));
        if (pos >= end) {
          controller.close();
          done();
        }
      } catch (e) {
        // After cancel the aborted fetches reject: the stream is already closed for the reader.
        if (!finished) controller.error(e);
        done();
      }
    },
    cancel() {
      done();
    },
  }, { highWaterMark: 1 });
}

function concat(parts) {
  const n = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
