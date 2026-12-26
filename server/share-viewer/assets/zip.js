// SPDX-License-Identifier: AGPL-3.0-or-later
// Streaming ZIP writer for "Download all" (page and Service Worker). Store only (no compression:
// photos and videos are already compressed), UTF-8 names (flag bit 11), CRC-32 and sizes in a
// data descriptor after each entry (flag bit 3), so an entry streams without being buffered.
// ZIP64 records only where a value does not fit 32 bits (APPNOTE 6.3.10, 4.5.3). Sizes are known
// up front (the manifest's plaintext sizes), so the whole archive length is known before the
// first byte: the worker can send Content-Length. Nothing here touches keys or the network.

const MAX32 = 0xffffffff;
const enc = new TextEncoder();

// ---- CRC-32 (IEEE, slice-by-8) ---------------------------------------------------------------
const CRC = (() => {
  const t = new Uint32Array(8 * 256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  for (let n = 0; n < 256; n++) {
    let c = t[n];
    for (let k = 1; k < 8; k++) {
      c = t[c & 0xff] ^ (c >>> 8);
      t[k * 256 + n] = c >>> 0;
    }
  }
  return t;
})();

/** CRC-32 of `data`, continuing from `crc` (the previous result; 0 to start). */
export function crc32(data, crc = 0) {
  let c = ~crc >>> 0;
  let i = 0;
  const n = data.length;
  const T = CRC;
  for (; i + 8 <= n; i += 8) {
    const a = (data[i] | (data[i + 1] << 8) | (data[i + 2] << 16) | (data[i + 3] << 24)) ^ c;
    const b = data[i + 4] | (data[i + 5] << 8) | (data[i + 6] << 16) | (data[i + 7] << 24);
    c = T[1792 + (a & 0xff)] ^ T[1536 + ((a >>> 8) & 0xff)] ^ T[1280 + ((a >>> 16) & 0xff)] ^ T[1024 + (a >>> 24)]
      ^ T[768 + (b & 0xff)] ^ T[512 + ((b >>> 8) & 0xff)] ^ T[256 + ((b >>> 16) & 0xff)] ^ T[b >>> 24];
  }
  for (; i < n; i++) c = T[(c ^ data[i]) & 0xff] ^ (c >>> 8);
  return ~c >>> 0;
}

// ---- names -----------------------------------------------------------------------------------
/** `s` cut to at most `max` UTF-8 bytes on a character boundary. */
export function cutBytes(s, max) {
  if (enc.encode(s).length <= max) return s;
  let out = "";
  let n = 0;
  for (const ch of s) {
    const len = enc.encode(ch).length;
    if (n + len > max) break;
    out += ch;
    n += len;
  }
  return out;
}

/**
 * One path component safe inside an archive and on disk (defence in depth after the wasm
 * module's `sanitize_name`, shares.md §6.6): no separators, controls, `:` or bidirectional /
 * zero-width controls; no leading dots, no trailing dots or spaces; never empty, `.` or `..`;
 * at most 255 bytes.
 */
export function safeComponent(name) {
  let s = String(name ?? "")
    .replace(/[\u0000-\u001f\u007f/\\:​-‏‪-‮⁦-⁩]/g, "_")
    .replace(/^\.+/, "")
    .replace(/[. ]+$/, "");
  s = cutBytes(s, 255).replace(/[. ]+$/, "");
  return s || "_";
}

const fold = (s) => s.normalize("NFC").toLowerCase();

/**
 * Unique names per directory (case- and normalisation-insensitive, so the archive extracts on
 * macOS and Windows): a taken name becomes `name (2).ext`, `name (3).ext`, … A file and a folder
 * of the same name in one directory collide as well.
 */
export class Names {
  constructor() {
    this.dirs = new Map(); // dir path → Set of folded names
  }

  /** `dir` is "" or a path ending in "/" returned by an earlier `add(…, true)`. */
  add(dir, name, isDir = false) {
    if (!this.dirs.has(dir)) this.dirs.set(dir, new Set());
    const taken = this.dirs.get(dir);
    const base = safeComponent(name);
    const dot = isDir ? -1 : base.lastIndexOf(".");
    const stem = dot > 0 ? base.slice(0, dot) : base;
    const ext = dot > 0 ? base.slice(dot) : "";
    let out = base;
    for (let k = 2; taken.has(fold(out)); k++) {
      const suffix = ` (${k})${ext}`;
      out = `${cutBytes(stem, 255 - enc.encode(suffix).length)}${suffix}`;
    }
    taken.add(fold(out));
    return `${dir}${out}${isDir ? "/" : ""}`;
  }
}

// ---- layout ----------------------------------------------------------------------------------
function dosTime(d) {
  if (!(d instanceof Date) || Number.isNaN(d.getTime())) d = new Date();
  const y = d.getFullYear();
  if (y < 1980) return { time: 0, date: (1 << 5) | 1 };
  if (y > 2107) return { time: (23 << 11) | (59 << 5) | 29, date: (127 << 9) | (12 << 5) | 31 };
  return {
    time: (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1),
    date: ((y - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate(),
  };
}

/**
 * The archive's layout. `files`: `[{name, size, date?}]`, `name` a full path with `/` (a folder
 * ends with `/` and has size 0). `limit` is the largest value written in a 32-bit field (tests
 * lower it to exercise the ZIP64 records with small data). Returns `{total, entries, …}`.
 */
export function zipLayout(files, { limit = MAX32 - 1, now = new Date() } = {}) {
  const entries = [];
  let offset = 0;
  let cdSize = 0;
  for (const f of files) {
    const dir = f.name.endsWith("/");
    const size = dir ? 0 : f.size;
    if (!Number.isSafeInteger(size) || size < 0) throw new RangeError("zip: size");
    const name = enc.encode(f.name);
    if (name.length === 0 || name.length > 0xffff) throw new RangeError("zip: name");
    const big = !dir && size > limit; // sizes need ZIP64 (local extra, 8-byte descriptor)
    const farOffset = offset > limit;
    const localLen = 30 + name.length + (big ? 20 : 0);
    const descLen = dir ? 0 : big ? 24 : 16;
    const n64 = (big ? 2 : 0) + (farOffset ? 1 : 0);
    const centralLen = 46 + name.length + (n64 ? 4 + 8 * n64 : 0);
    entries.push({ name, size, dir, big, farOffset, offset, localLen, descLen, centralLen, dos: dosTime(f.date || now), crc: 0 });
    offset += localLen + size + descLen;
    cdSize += centralLen;
  }
  const cdOffset = offset;
  const zip64End = entries.length >= 0xffff || cdOffset > limit || cdSize > limit;
  const total = cdOffset + cdSize + (zip64End ? 56 + 20 : 0) + 22;
  return { entries, cdOffset, cdSize, zip64End, total, limit, files: entries.filter((e) => !e.dir).length };
}

// ---- records ---------------------------------------------------------------------------------
function u64(v, at, n) {
  v.setUint32(at, n % 0x100000000, true);
  v.setUint32(at + 4, Math.floor(n / 0x100000000), true);
}

function localHeader(e) {
  const b = new Uint8Array(e.localLen);
  const v = new DataView(b.buffer);
  v.setUint32(0, 0x04034b50, true);
  v.setUint16(4, e.big ? 45 : 20, true);
  v.setUint16(6, e.dir ? 0x0800 : 0x0808, true);
  v.setUint16(8, 0, true); // stored
  v.setUint16(10, e.dos.time, true);
  v.setUint16(12, e.dos.date, true);
  // CRC-32 and sizes 0: they follow in the data descriptor (bit 3).
  v.setUint16(26, e.name.length, true);
  v.setUint16(28, e.big ? 20 : 0, true);
  b.set(e.name, 30);
  if (e.big) {
    const x = 30 + e.name.length;
    v.setUint16(x, 0x0001, true);
    v.setUint16(x + 2, 16, true); // sizes 0 here, real ones in the 24-byte descriptor
  }
  return b;
}

function descriptor(e) {
  const b = new Uint8Array(e.descLen);
  const v = new DataView(b.buffer);
  v.setUint32(0, 0x08074b50, true);
  v.setUint32(4, e.crc, true);
  if (e.big) {
    u64(v, 8, e.size);
    u64(v, 16, e.size);
  } else {
    v.setUint32(8, e.size, true);
    v.setUint32(12, e.size, true);
  }
  return b;
}

function centralDirectory(L) {
  const b = new Uint8Array(L.cdSize + (L.zip64End ? 76 : 0) + 22);
  const v = new DataView(b.buffer);
  let p = 0;
  for (const e of L.entries) {
    const n64 = (e.big ? 2 : 0) + (e.farOffset ? 1 : 0);
    const need = n64 ? 45 : 20;
    v.setUint32(p, 0x02014b50, true);
    v.setUint16(p + 4, (3 << 8) | need, true); // made by Unix: external attributes are a mode
    v.setUint16(p + 6, need, true);
    v.setUint16(p + 8, e.dir ? 0x0800 : 0x0808, true);
    v.setUint16(p + 10, 0, true);
    v.setUint16(p + 12, e.dos.time, true);
    v.setUint16(p + 14, e.dos.date, true);
    v.setUint32(p + 16, e.crc, true);
    v.setUint32(p + 20, e.big ? MAX32 : e.size, true);
    v.setUint32(p + 24, e.big ? MAX32 : e.size, true);
    v.setUint16(p + 28, e.name.length, true);
    v.setUint16(p + 30, n64 ? 4 + 8 * n64 : 0, true);
    // comment 0, disk 0, internal attributes 0
    v.setUint32(p + 38, e.dir ? ((0o40755 << 16) | 0x10) >>> 0 : (0o100644 << 16) >>> 0, true);
    v.setUint32(p + 42, e.farOffset ? MAX32 : e.offset, true);
    b.set(e.name, p + 46);
    let x = p + 46 + e.name.length;
    if (n64) {
      v.setUint16(x, 0x0001, true);
      v.setUint16(x + 2, 8 * n64, true);
      x += 4;
      if (e.big) {
        u64(v, x, e.size);
        u64(v, x + 8, e.size);
        x += 16;
      }
      if (e.farOffset) u64(v, x, e.offset);
    }
    p += e.centralLen;
  }
  const count = L.entries.length;
  if (L.zip64End) {
    const at = L.cdOffset + L.cdSize;
    v.setUint32(p, 0x06064b50, true);
    u64(v, p + 4, 44);
    v.setUint16(p + 12, (3 << 8) | 45, true);
    v.setUint16(p + 14, 45, true);
    // disk numbers 0
    u64(v, p + 24, count);
    u64(v, p + 32, count);
    u64(v, p + 40, L.cdSize);
    u64(v, p + 48, L.cdOffset);
    p += 56;
    v.setUint32(p, 0x07064b50, true);
    u64(v, p + 8, at);
    v.setUint32(p + 16, 1, true);
    p += 20;
  }
  v.setUint32(p, 0x06054b50, true);
  v.setUint16(p + 8, L.zip64End ? 0xffff : count, true);
  v.setUint16(p + 10, L.zip64End ? 0xffff : count, true);
  v.setUint32(p + 12, L.zip64End ? MAX32 : L.cdSize, true);
  v.setUint32(p + 16, L.zip64End ? MAX32 : L.cdOffset, true);
  return b;
}

// ---- stream ----------------------------------------------------------------------------------
const abortError = () => {
  const e = new Error("cancelled");
  e.name = "AbortError";
  return e;
};

/**
 * The archive as a pull-based ReadableStream of exactly `layout.total` bytes. `open(i)` returns
 * a ReadableStream of entry i's plaintext (exactly its size). Hooks: `onFile(n)` (1-based, files
 * only) when a file starts, `onBytes(k)` for file bytes passed on, `onEnd()`, `onError(e)`,
 * `onCancel()` (the consumer cancelled). `signal` aborts: the stream errors with an AbortError.
 */
export function zipStream(layout, open, { onFile, onBytes, onEnd, onError, onCancel, signal } = {}) {
  let reader = null;
  let controller = null;
  let over = false;
  let written = 0;
  const finish = (fn, arg) => {
    if (over) return;
    over = true;
    if (reader) reader.cancel().catch(() => {});
    if (fn) fn(arg);
  };

  async function* produce() {
    let nth = 0;
    for (const e of layout.entries) {
      yield localHeader(e);
      if (e.dir) continue;
      if (onFile) onFile(++nth);
      reader = open(layout.entries.indexOf(e)).getReader();
      let crc = 0;
      let n = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (over) throw abortError();
        if (done) break;
        n += value.length;
        if (n > e.size) throw new RangeError("zip: entry longer than its size");
        crc = crc32(value, crc);
        if (onBytes) onBytes(value.length);
        yield value;
      }
      reader = null;
      if (n !== e.size) throw new RangeError("zip: entry shorter than its size");
      e.crc = crc;
      yield descriptor(e);
    }
    yield centralDirectory(layout);
  }
  const gen = produce();

  const abort = () => {
    if (over) return;
    finish(onError, abortError());
    try {
      controller.error(abortError());
    } catch {
      /* already closed */
    }
    gen.return().catch(() => {});
  };

  return new ReadableStream({
    start(c) {
      controller = c;
      if (signal) {
        if (signal.aborted) abort();
        else signal.addEventListener("abort", abort, { once: true });
      }
    },
    async pull(c) {
      if (over) return;
      try {
        const { done, value } = await gen.next();
        if (over) return;
        if (done) {
          if (written !== layout.total) throw new RangeError("zip: length");
          c.close();
          finish(onEnd);
          return;
        }
        written += value.length;
        c.enqueue(value);
      } catch (e) {
        if (over) return;
        finish(onError, e);
        c.error(e);
      }
    },
    cancel() {
      finish(onCancel);
      gen.return().catch(() => {});
    },
  }, { highWaterMark: 1 });
}
