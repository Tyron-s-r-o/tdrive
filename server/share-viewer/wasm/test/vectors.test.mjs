// SPDX-License-Identifier: AGPL-3.0-or-later
// Runs docs/format/test-vectors/shares-v1.json through tshare.wasm (tcore-share-wasm), the module
// the share viewer uses. Node only, no npm: `node --test server/share-viewer/wasm/test/`
// (`make share-wasm` builds the module first and runs this).
//
// The ciphertexts in the vectors were made by the native Rust code (tcore-share), so this checks
// that the browser module decrypts and verifies exactly what the apps write, and refuses exactly
// what they refuse. Vectors the viewer never needs (the share record, derivations of keys the
// module never exposes) are checked natively only (tcore-share's vectors test).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(
  readFileSync(join(here, "../../../../docs/format/test-vectors/shares-v1.json"), "utf8"),
);
const bytes = readFileSync(join(here, "../tshare.wasm"));
const module = new WebAssembly.Module(bytes);
const instance = new WebAssembly.Instance(module, {});
const w = instance.exports;
const enc = new TextEncoder();
const dec = new TextDecoder();
const BAD_ARGUMENT = -1;
const code = (name) => vectors.error_codes[name];
const b64 = (s) => new Uint8Array(Buffer.from(s, "base64"));
const hex = (u8) => Buffer.from(u8).toString("hex");

/** Calls export `name`; strings and byte arrays become (pointer, length) pairs. */
function call(name, ...args) {
  const flat = [];
  const allocations = [];
  for (const a of args) {
    if (typeof a === "number") {
      flat.push(a);
      continue;
    }
    const data = typeof a === "string" ? enc.encode(a) : a;
    const ptr = data.length ? w.alloc(data.length) : 0;
    if (data.length) new Uint8Array(w.memory.buffer, ptr, data.length).set(data);
    allocations.push([ptr, data.length]);
    flat.push(ptr, data.length);
  }
  const rc = w[name](...flat);
  for (const [ptr, len] of allocations) w.free(ptr, len);
  let result = null;
  if (rc >= 0) {
    result = new Uint8Array(w.memory.buffer, w.result_ptr(), w.result_len()).slice();
    w.result_clear();
  }
  return { rc, result };
}

function lastError() {
  const n = w.last_error();
  const msg = dec.decode(new Uint8Array(w.memory.buffer, w.result_ptr(), n));
  w.result_clear();
  return msg;
}

test("the module has no imports and the expected exports", () => {
  assert.deepEqual(WebAssembly.Module.imports(module), []);
  for (const e of [
    "memory", "alloc", "free", "result_ptr", "result_len", "result_clear", "last_error",
    "handle_free", "link_parse", "keys_new", "access_token", "manifest_open", "manifest_begin",
    "manifest_push", "manifest_finish", "thumb_open", "object_open", "object_new", "segment_check",
    "segment_verify", "segment_open", "block_decrypt", "range_plan", "sanitize_name", "inline_mime",
  ]) {
    assert.ok(e in w, `export ${e}`);
  }
});

test("links", () => {
  for (const l of vectors.links.valid) {
    const { rc, result } = call("link_parse", l.link, 0);
    assert.ok(rc > 0, l.link);
    const parsed = JSON.parse(dec.decode(result));
    assert.equal(parsed.share_id, l.share_id);
    assert.equal(parsed.host, l.host);
    assert.equal(parsed.kind, l.kind);
    assert.ok(!dec.decode(result).includes(Buffer.from(l.secret, "hex").toString("base64url")));
  }
  for (const l of vectors.links.invalid) {
    const { rc } = call("link_parse", l.link, 0);
    assert.equal(rc, code(l.error), `${l.detail}: ${lastError()}`);
  }
  // Development builds only: http://localhost.
  const id = vectors.share.share_id;
  const local = `http://localhost:8723/p/${id}#${vectors.share.fragment}`;
  assert.equal(call("link_parse", local, 0).rc, code("link"));
  assert.ok(call("link_parse", local, 1).rc > 0);
});

test("access token", () => {
  const h = call("keys_new", vectors.manifests[0].link, 0).rc;
  assert.ok(h > 0);
  const { rc, result } = call("access_token", h);
  assert.equal(rc, 43);
  assert.equal(dec.decode(result), vectors.share.access_token);
  assert.equal(w.handle_free(h), 0);
  assert.equal(w.handle_free(h), BAD_ARGUMENT);
});

test("manifests open, whole and in pieces, and their thumbnails", () => {
  for (const m of vectors.manifests) {
    const h = call("keys_new", m.link, 0).rc;
    const ct = b64(m.ciphertext_b64);
    const whole = call("manifest_open", h, m.name, ct);
    assert.ok(whole.rc > 0, `${m.case}: ${lastError()}`);
    assert.equal(dec.decode(whole.result), m.json);
    assert.equal(call("manifest_begin", h, m.name).rc, 0);
    for (let i = 0; i < ct.length; i += 1000) {
      assert.equal(call("manifest_push", h, ct.subarray(i, i + 1000)).rc, 0);
    }
    const pieces = call("manifest_finish", h);
    assert.equal(dec.decode(pieces.result), m.json);
    for (const c of m.thumb_checks) {
      const { rc, result } = call("thumb_open", h, c.item, b64(c.entry_b64));
      if (c.error === null) {
        assert.equal(hex(result), c.plaintext);
      } else {
        assert.equal(rc, code(c.error), `${m.case} item ${c.item}`);
      }
    }
    w.handle_free(h);
  }
});

test("manifest refusals", () => {
  for (const r of vectors.manifest_refusals) {
    const h = call("keys_new", r.link, 0).rc;
    assert.ok(h > 0, r.case);
    let ct = b64(r.ciphertext_b64);
    if (r.extend_with_zeros_to) {
      const longer = new Uint8Array(r.extend_with_zeros_to);
      longer.set(ct);
      ct = longer;
    }
    const { rc } = call("manifest_open", h, r.name, ct);
    assert.equal(rc, code(r.error), `${r.case}: ${rc >= 0 ? "opened" : lastError()}`);
    w.handle_free(h);
  }
});

test("content object: segments, blocks, range plans, refusals", () => {
  const o = vectors.object;
  const oh = call("object_new", o.entry_json).rc;
  assert.ok(oh > 0, lastError());
  const segments = o.segments_b64.map(b64);
  let plain = "";
  segments.forEach((seg, k) => {
    assert.equal(call("segment_verify", oh, k, seg).rc, 0);
    assert.equal(call("segment_check", oh, k, seg.subarray(0, 52)).rc, 0);
    plain += hex(call("segment_open", oh, k, seg).result);
  });
  assert.equal(plain, o.plaintext);
  const full = Buffer.from(o.plaintext, "hex");
  for (const p of o.range_plans) {
    const { result } = call("range_plan", oh, p.start, p.end);
    const reads = JSON.parse(dec.decode(result));
    assert.deepEqual(reads, p.reads);
    let got = "";
    for (const r of reads) {
      const seg = segments[r.segment];
      const block = call(
        "block_decrypt", oh, r.segment, seg.subarray(0, 52), r.block,
        seg.subarray(r.ciphertext_start, r.ciphertext_end),
      );
      assert.ok(block.rc >= 0, lastError());
      got += hex(block.result.subarray(r.skip, r.skip + r.take));
    }
    assert.equal(got, full.subarray(p.start, p.end).toString("hex"));
  }
  assert.equal(call("range_plan", oh, 0.5, 1).rc, BAD_ARGUMENT);
  assert.equal(call("range_plan", oh, 0, full.length + 1).rc, code("invalid"));
  for (const r of o.refusals) {
    const rc = r.op === "verify_segment"
      ? call("segment_verify", oh, r.segment, b64(r.bytes_b64)).rc
      : call("block_decrypt", oh, r.segment, b64(r.header_b64), r.block, b64(r.bytes_b64)).rc;
    assert.equal(rc, code(r.error), r.case);
  }
  w.handle_free(oh);

  // The same object through the opened manifest.
  const m = vectors.manifests[0];
  const h = call("keys_new", m.link, 0).rc;
  call("manifest_open", h, m.name, b64(m.ciphertext_b64));
  const oh2 = call("object_open", h, o.object_id).rc;
  assert.ok(oh2 > 0);
  assert.equal(call("segment_verify", oh2, 0, segments[0]).rc, 0);
  assert.equal(call("segment_verify", h, 0, segments[0]).rc, BAD_ARGUMENT);
  w.handle_free(oh2);
  w.handle_free(h);
});

test("names and media types", () => {
  assert.equal(call("inline_mime", "image/jpeg").rc, 1);
  for (const t of ["text/html", "image/svg+xml", "application/pdf", "IMAGE/JPEG"]) {
    assert.equal(call("inline_mime", t).rc, 0, t);
  }
  assert.equal(dec.decode(call("sanitize_name", "a‮b:c").result), "a_b_c");
  assert.equal(dec.decode(call("sanitize_name", "CON.txt").result), "_CON.txt");
});

test("the result buffer is cleared on failure", () => {
  const h = call("keys_new", vectors.manifests[0].link, 0).rc;
  call("access_token", h);
  assert.ok(call("manifest_open", h, "m-bad", new Uint8Array(10)).rc < 0);
  assert.equal(w.result_len(), 0);
  w.handle_free(h);
});

test("the development fixtures open (server/share-viewer/dev/fixtures)", async (t) => {
  const { existsSync, readdirSync } = await import("node:fs");
  const root = join(here, "../../dev/fixtures");
  if (!existsSync(root)) return t.skip("no fixtures");
  for (const c of readdirSync(root)) {
    const info = JSON.parse(readFileSync(join(root, c, "share.json"), "utf8"));
    const dir = join(root, c, "shares", info.share_id_hex);
    const h = call("keys_new", info.link, 1).rc;
    assert.ok(h > 0, c);
    const opened = call("manifest_open", h, info.manifest_name, readFileSync(join(dir, info.manifest_name)));
    assert.ok(opened.rc > 0, `${c}: ${lastError()}`);
    const manifest = JSON.parse(dec.decode(opened.result));
    assert.equal(manifest.kind, info.kind);
    manifest.items.forEach((item, i) => {
      if (item.thumb) {
        const pack = readFileSync(join(dir, `t-${item.thumb.pack}`));
        const entry = pack.subarray(item.thumb.offset, item.thumb.offset + item.thumb.length);
        assert.ok(call("thumb_open", h, i, entry).rc > 0, `${c} thumb ${i}`);
      }
    });
    for (const [id, entry] of Object.entries(manifest.objects)) {
      const oh = call("object_open", h, id).rc;
      entry.segments.forEach((_, k) => {
        const seg = readFileSync(join(dir, `c-${id}.s${k}`));
        assert.ok(call("segment_open", oh, k, seg).rc >= 0, `${c} ${id}.s${k}: ${lastError()}`);
      });
      w.handle_free(oh);
    }
    w.handle_free(h);
  }
});
