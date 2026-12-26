// SPDX-License-Identifier: AGPL-3.0-or-later
// Node tests of assets/download.js: safe download names and the attachment header.
// `node --test server/share-viewer/test/*.test.mjs`

import { test } from "node:test";
import assert from "node:assert/strict";
import { attachmentName, contentDisposition, downloadType } from "../assets/download.js";

/** The two names of a header value: [ascii fallback, decoded filename*]. */
function names(v) {
  const m = /^attachment; filename="([\x20-\x7e]*)"; filename\*=UTF-8''([A-Za-z0-9!#$&+\-.^_`|~%]*)$/.exec(v);
  assert.ok(m, v);
  assert.ok(!/["\\;/:]/.test(m[1]), `fallback ${m[1]}`);
  return [m[1], decodeURIComponent(m[2])];
}

test("download: attachment with ASCII fallback and UTF-8 name", () => {
  assert.deepEqual(names(contentDisposition("client.zip")), ["client.zip", "client.zip"]);
  assert.deepEqual(names(contentDisposition("Ponuka – klient č. 1.zip")), ["Ponuka _ klient c. 1.zip", "Ponuka – klient č. 1.zip"]);
  assert.deepEqual(names(contentDisposition("archív (1)'s *.tar.gz")), ["archiv (1)'s *.tar.gz", "archív (1)'s *.tar.gz"]);
  assert.deepEqual(names(contentDisposition("写真.zip")), ["__.zip", "写真.zip"]);
  assert.deepEqual(names(contentDisposition('a"b;c%d\\e.zip')), ["a_b_c_d_e.zip", 'a"b;c%d_e.zip']);
  // Fullwidth solidus decomposes to "/" in NFKD; the fallback still has no separator.
  assert.deepEqual(names(contentDisposition("a\uff0fb.zip")), ["a_b.zip", "a\uff0fb.zip"]);
});

test("download: no header injection, no path, no controls", () => {
  for (const bad of ["x.zip\r\nSet-Cookie: a=b", "x\n.zip", "x\u0000.zip", "x\u0085.zip", "x\u2028.zip"]) {
    const v = contentDisposition(bad);
    assert.ok(!/[\r\n\u0000-\u001f\u007f-\uffff]/.test(v), JSON.stringify(v));
    assert.doesNotThrow(() => new Headers({ "Content-Disposition": v }));
  }
  assert.equal(attachmentName("../../etc/passwd"), "_.._etc_passwd");
  assert.equal(attachmentName("C:\\Users\\x.zip"), "C__Users_x.zip");
  assert.equal(attachmentName("..hidden.zip"), "hidden.zip");
  assert.equal(attachmentName("evil\u202egpj.zip"), "evil_gpj.zip");
  assert.equal(attachmentName("name. . "), "name");
});

test("download: empty, lone surrogates, long names", () => {
  for (const empty of ["", "...", " . ", null, undefined]) assert.equal(attachmentName(empty), "download");
  assert.equal(attachmentName("a\ud800b.zip"), "a\ufffdb.zip");
  assert.doesNotThrow(() => contentDisposition("a\udc00\ud800.zip"));
  const long = attachmentName(`${"č".repeat(300)}.zip`);
  assert.ok(new TextEncoder().encode(long).length <= 255);
  assert.ok(!long.includes("\ufffd"));
  assert.ok(names(contentDisposition("š".repeat(300)))[1].length <= 255);
});

test("download: content type octet-stream unless the type is shown inline", () => {
  assert.equal(downloadType("application/zip", false), "application/octet-stream");
  assert.equal(downloadType("image/jpeg", true), "image/jpeg");
});
