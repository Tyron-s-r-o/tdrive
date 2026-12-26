// SPDX-License-Identifier: AGPL-3.0-or-later
// Node tests of the "Download all" ZIP writer (assets/zip.js): CRC-32, names, the stored and
// ZIP64 layouts, streaming, cancel. Archives are checked with Python's zipfile and `unzip -t`
// (skipped where those tools are missing). `node --test server/share-viewer/test/*.test.mjs`

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import zlib from "node:zlib";
import { Names, crc32, cutBytes, safeComponent, zipLayout, zipStream } from "../assets/zip.js";

const has = (cmd, args) => {
  try {
    execFileSync(cmd, args, { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
};
const PY = has("python3", ["-c", "import zipfile"]);
const UNZIP = has("unzip", ["-v"]);
const sha = (b) => createHash("sha256").update(b).digest("hex");

/** A ReadableStream of `bytes` in chunks of `chunk`. */
function source(bytes, chunk = 1000, onCancel = null) {
  let pos = 0;
  return new ReadableStream({
    pull(c) {
      if (pos >= bytes.length) return c.close();
      c.enqueue(bytes.subarray(pos, pos + chunk));
      pos += chunk;
    },
    cancel() { if (onCancel) onCancel(); },
  });
}

async function build(files, opts = {}) {
  const layout = zipLayout(files.map(({ name, data, date }) => ({ name, size: data ? data.length : 0, date })), opts);
  const seen = [];
  const stream = zipStream(layout, (i) => source(files[i].data, 777), { onFile: (n) => seen.push(n) });
  const out = new Uint8Array(await new Response(stream).arrayBuffer());
  return { layout, out, seen };
}

const PY_CHECK = `
import hashlib, json, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
bad = z.testzip()
out = []
for i in z.infolist():
    data = z.read(i)
    out.append({"name": i.filename, "size": i.file_size, "sha": hashlib.sha256(data).hexdigest(), "crc": i.CRC,
                "dir": i.is_dir(), "flags": i.flag_bits, "method": i.compress_type, "date": list(i.date_time),
                "mode": i.external_attr >> 16})
print(json.dumps({"bad": bad, "entries": out}))
`;

function check(out) {
  const dir = mkdtempSync(join(tmpdir(), "sv-zip-"));
  try {
    const path = join(dir, "t.zip");
    writeFileSync(path, out);
    const py = PY ? JSON.parse(execFileSync("python3", ["-I", "-c", PY_CHECK, path], { encoding: "utf8" })) : null;
    const unzip = UNZIP ? execFileSync("unzip", ["-t", path], { encoding: "utf8" }) : null;
    return { py, unzip };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function sample() {
  return [
    { name: "Docs/", date: new Date(2026, 6, 14, 18, 3, 22) },
    { name: "Docs/a.txt", data: new TextEncoder().encode("hello\n"), date: new Date(2026, 6, 14, 18, 3, 22) },
    { name: "Docs/Empty/" },
    { name: "Docs/žluťoučký kůň.bin", data: randomBytes(70_001) },
    { name: "empty.dat", data: new Uint8Array(0) },
    { name: "IMG_0001.JPG", data: randomBytes(4096 * 3 + 5) },
  ];
}

test("crc32: check value, incremental, against zlib", () => {
  assert.equal(crc32(new TextEncoder().encode("123456789")), 0xcbf43926);
  assert.equal(crc32(new Uint8Array(0)), 0);
  for (const n of [1, 7, 8, 9, 63, 4096, 100_003]) {
    const b = randomBytes(n);
    const whole = crc32(b);
    const cut = Math.floor(n / 3);
    assert.equal(crc32(b.subarray(cut), crc32(b.subarray(0, cut))), whole, `incremental n=${n}`);
    if (zlib.crc32) assert.equal(whole, zlib.crc32(b), `zlib n=${n}`);
  }
});

test("names: sanitised components", () => {
  assert.equal(safeComponent(".."), "_");
  assert.equal(safeComponent("."), "_");
  assert.equal(safeComponent(""), "_");
  assert.equal(safeComponent(null), "_");
  assert.equal(safeComponent("a/b\\c:d"), "a_b_c_d");
  assert.equal(safeComponent("../../etc/passwd"), "_.._etc_passwd");
  assert.equal(safeComponent("...hidden"), "hidden");
  assert.equal(safeComponent("name. . "), "name");
  assert.equal(safeComponent("evil‮txt.exe"), "evil_txt.exe");
  assert.equal(safeComponent("tab\there\u0000\u007f"), "tab_here__");
  const long = "ž".repeat(200); // 400 bytes
  const cut = safeComponent(long);
  assert.ok(new TextEncoder().encode(cut).length <= 255);
  assert.equal(cut, "ž".repeat(127));
  assert.equal(cutBytes("a😀b", 4), "a");
});

test("names: collisions per folder, case- and normalisation-insensitive", () => {
  const n = new Names();
  assert.equal(n.add("", "a.txt"), "a.txt");
  assert.equal(n.add("", "A.TXT"), "A (2).TXT");
  assert.equal(n.add("", "a.txt"), "a (3).txt");
  const d = n.add("", "Docs", true);
  assert.equal(d, "Docs/");
  assert.equal(n.add("", "docs"), "docs (2)"); // a file named like the folder
  assert.equal(n.add("", "DOCS", true), "DOCS (3)/"); // "docs (2)" is the file
  assert.equal(n.add(d, "a.txt"), "Docs/a.txt"); // other folder: no clash
  assert.equal(n.add("", "Café"), "Café");
  assert.equal(n.add("", "Café"), "Café (2)"); // NFC equal
  assert.equal(n.add("", "..", false), "_");
  assert.equal(n.add("", "a/b"), "a_b");
  assert.equal(n.add("", "a:b"), "a_b (2)");
  assert.equal(n.add("", "archive.tar.gz"), "archive.tar.gz");
  assert.equal(n.add("", "archive.tar.gz"), "archive.tar (2).gz");
  const long = `${"x".repeat(251)}.jpg`;
  assert.equal(n.add("", long), long);
  const second = n.add("", long);
  assert.ok(new TextEncoder().encode(second).length <= 255 && second.endsWith(" (2).jpg"), second);
});

test("zip: stored archive with folders, UTF-8 names, empty file; zipfile and unzip -t agree", async () => {
  const files = sample();
  const { layout, out, seen } = await build(files);
  assert.equal(out.length, layout.total);
  assert.equal(layout.zip64End, false);
  assert.deepEqual(seen, [1, 2, 3, 4]);
  assert.equal(layout.files, 4);
  // Local header of the first file entry: signature, version 20, flags 0x0808, stored.
  const v = new DataView(out.buffer);
  const e = layout.entries[1];
  assert.equal(v.getUint32(e.offset, true), 0x04034b50);
  assert.equal(v.getUint16(e.offset + 4, true), 20);
  assert.equal(v.getUint16(e.offset + 6, true), 0x0808);
  assert.equal(v.getUint16(e.offset + 8, true), 0);
  // Its data descriptor carries the CRC-32 and sizes.
  const dd = e.offset + e.localLen + e.size;
  assert.equal(v.getUint32(dd, true), 0x08074b50);
  assert.equal(v.getUint32(dd + 4, true), crc32(files[1].data));
  assert.equal(v.getUint32(dd + 8, true), 6);
  // End of central directory.
  assert.equal(v.getUint32(out.length - 22, true), 0x06054b50);
  assert.equal(v.getUint16(out.length - 22 + 10, true), files.length);
  const { py, unzip } = check(out);
  if (py) {
    assert.equal(py.bad, null);
    assert.deepEqual(py.entries.map((x) => x.name), files.map((f) => f.name));
    for (const [k, f] of files.entries()) {
      const x = py.entries[k];
      assert.equal(x.method, 0);
      assert.equal(x.dir, f.name.endsWith("/"));
      if (f.data) assert.equal(x.sha, sha(f.data), f.name);
      if (f.data) assert.equal(x.crc, crc32(f.data));
      assert.equal(x.mode, f.name.endsWith("/") ? 0o40755 : 0o100644);
    }
    assert.deepEqual(py.entries[1].date, [2026, 7, 14, 18, 3, 22]);
    assert.ok(py.entries[3].flags & 0x800, "UTF-8 flag");
  }
  if (unzip) assert.match(unzip, /No errors detected/);
});

test("zip64: every ZIP64 record (sizes, offsets, end records) with a lowered 32-bit limit", async () => {
  const files = sample();
  const { layout, out } = await build(files, { limit: 100 });
  assert.equal(out.length, layout.total);
  assert.equal(layout.zip64End, true);
  assert.ok(layout.entries.some((e) => e.big) && layout.entries.some((e) => e.farOffset && !e.big));
  const v = new DataView(out.buffer);
  const big = layout.entries.find((e) => e.big);
  assert.equal(v.getUint16(big.offset + 4, true), 45);
  assert.equal(v.getUint16(big.offset + 30 + big.name.length, true), 0x0001); // local ZIP64 extra
  const dd = big.offset + big.localLen + big.size;
  assert.equal(v.getUint32(dd, true), 0x08074b50);
  assert.equal(v.getUint32(dd + 8, true), big.size); // 8-byte sizes
  assert.equal(v.getUint32(dd + 12, true), 0);
  assert.equal(big.descLen, 24);
  // ZIP64 end record and locator before the classic end record.
  assert.equal(v.getUint32(out.length - 22 - 20, true), 0x07064b50);
  assert.equal(v.getUint32(out.length - 22 - 20 - 56, true), 0x06064b50);
  assert.equal(v.getUint32(out.length - 22 + 16, true), 0xffffffff);
  const { py, unzip } = check(out);
  if (py) {
    assert.equal(py.bad, null);
    assert.deepEqual(py.entries.map((x) => [x.name, x.size]), files.map((f) => [f.name, f.data ? f.data.length : 0]));
    for (const [k, f] of files.entries()) if (f.data) assert.equal(py.entries[k].sha, sha(f.data));
  }
  if (unzip) assert.match(unzip, /No errors detected/);
});

test("zip64: layout of a 5 GiB entry and of an entry past 4 GiB", () => {
  const G = 1024 ** 3;
  const L = zipLayout([{ name: "big.mov", size: 5 * G }, { name: "after.jpg", size: 10 }, { name: "edge.bin", size: 0xffffffff }, { name: "fits.bin", size: 0xfffffffe }]);
  const [a, b, c, d] = L.entries;
  assert.equal(a.big, true);
  assert.equal(a.localLen, 30 + 7 + 20);
  assert.equal(a.descLen, 24);
  assert.equal(a.centralLen, 46 + 7 + 4 + 16);
  assert.equal(b.big, false);
  assert.equal(b.farOffset, true);
  assert.equal(b.offset, a.localLen + 5 * G + 24);
  assert.equal(b.centralLen, 46 + 9 + 4 + 8);
  assert.equal(c.big, true); // 0xFFFFFFFF itself is the ZIP64 marker
  assert.equal(d.big, false);
  assert.equal(L.zip64End, true);
  assert.equal(L.total, L.cdOffset + L.cdSize + 56 + 20 + 22);
  const small = zipLayout([{ name: "a", size: 1 }]);
  assert.equal(small.total, 30 + 1 + 1 + 16 + 46 + 1 + 22);
});

test("zip: an entry shorter or longer than its size fails the stream", async () => {
  for (const [size, data] of [[10, randomBytes(9)], [10, randomBytes(11)]]) {
    const L = zipLayout([{ name: "x", size }]);
    let error = null;
    const s = zipStream(L, () => source(data), { onError: (e) => { error = e; } });
    await assert.rejects(new Response(s).arrayBuffer());
    assert.ok(error instanceof RangeError);
  }
});

test("zip: abort signal errors the archive and cancels the entry; consumer cancel reported", async () => {
  const data = randomBytes(1 << 20);
  const L = zipLayout([{ name: "a.bin", size: data.length }, { name: "b.bin", size: data.length }]);
  const ctrl = new AbortController();
  let cancelled = 0;
  let error = null;
  const s = zipStream(L, () => source(data, 4096, () => cancelled++), { signal: ctrl.signal, onError: (e) => { error = e; } });
  const r = s.getReader();
  await r.read();
  await r.read();
  ctrl.abort();
  await assert.rejects(r.read(), (e) => e.name === "AbortError");
  assert.equal(error && error.name, "AbortError");
  assert.equal(cancelled, 1);

  let onCancel = 0;
  cancelled = 0;
  const s2 = zipStream(L, () => source(data, 4096, () => cancelled++), { onCancel: () => onCancel++ });
  const r2 = s2.getReader();
  await r2.read();
  await r2.read();
  await r2.cancel();
  assert.equal(onCancel, 1);
  assert.equal(cancelled, 1);
});
