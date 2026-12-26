# Share links (format revision 6)

Status: **normative for format 1.0, revision 6** (2026-12-12). Nothing here changes an existing object,
name or derivation; share links add a box folder, a per-share signing key, three derivations from a
new secret, a signed JSON manifest carried in the content format, a thumbnail pack, and one
sealed-object purpose (`0x06`). The server's side (API, limits, takedown) is not documented
yet ([`../README.md`](../README.md)). Reference implementation:
`core/crates/tcore-share`; test vectors:
[`test-vectors/shares-v1.json`](test-vectors/shares-v1.json) (§10).

## 1. Purpose and parties

A **share link** gives anyone who holds it read access to a fixed set of photos or files of one
account, without an account and without the account's keys:

```
https://<host>/p/<share id>#<secret>      photos
https://<host>/f/<share id>#<secret>      files
```

The sender's device encrypts everything a recipient will read under keys that only the link
reaches, and signs the manifest with a per-share key that the link does **not** carry. The
ciphertext lives in a folder on the sender's own storage root (§5). The coordination server reads
that folder with a separate read-only SSH key and serves the ciphertext to whoever presents the
link's access token (§3); it never holds a key that decrypts anything. A
recipient decrypts in the browser (the server's static viewer, running this format compiled to
WebAssembly) or in the app.

| Party | Learns | Does not learn |
|---|---|---|
| **Server** | share id, owning account, created, expiry, revoked; manifest name; the share's public key; the **sizes of fetched objects** (≈ photo and video sizes; for "Automatic"-mode users, whose photos it once sealed, exact sizes can identify which photos were shared); the manifest size bucket (≈ item count, §6.1) and the record size bucket (≈ item count to about 7 items, title length, §8); time, count and byte ranges of every fetch; recipient IPs in memory for rate limits (not logged unless `log_client_ip`); user agent of fetches; that a link-preview bot fetched a link; reports and what reporters write | the secret, titles, names, contents, thumbnails, which objects are originals, number of items except as inferable from sizes and fetch patterns |
| **Server with the reader key on the drive account** | as above, plus it **could** read all ciphertext on the box — and, since Storage Box keys cannot be restricted, also write, delete and add keys on that box account — and match hard links to library blobs (link counts are visible in SFTP directory listings and in a shell on the box) — the same capability the gateway key already has. A malicious server can keep serving a share after revoke or expiry until a sender device deletes the folder | contents |
| **Storage provider** (Hetzner) | a new folder per link (named by the share id), its file sizes, hard-link counts (which library blobs are shared), reads from the server's IP | contents |
| **Cloudflare** | nothing: the share host is DNS-only | — |
| **Web server in front of the share host** (Apache) | paths (share id, object names) and client IPs if its access log is on — the share vhost MUST log neither; never the fragment | the secret |
| **Anyone with the full link** | everything the link opens. Messengers that keep messages in clear (e-mail, Slack, non-E2E chats) **hold the key**; e-mail security gateways (link rewriting and scanning) may fetch the full URL including the fragment | — |
| **Recipient's browser** | the key stays in history and synced history (§11) | — |

**Protected:** confidentiality of everything a recipient decrypts (titles, names, capture dates,
thumbnails, renditions, originals, the item list) against the server, the storage provider,
Cloudflare and anyone who holds only the share id; **integrity against everyone**, including
other holders of the link, for the manifest, thumbnails and every object read whole (§6.4,
§11); integrity of range-streamed playback against everyone who does not hold the link.
**Not protected:** sizes and timing (as for the drive itself, README §5), the fact that a link
exists and when it is used, and — on the web only — an operator who serves a malicious viewer
(§11). A link is a bearer capability: holding it is the whole authorization.

## 2. Link

```
link     = "https://" host "/" letter "/" share-id [ "/" ] [ "?" query ] "#" secret
letter   = "p" (kind photos) | "f" (kind files)
share-id = 22 characters base64url without padding  → 16 bytes
secret   = 43 characters base64url without padding  → 32 bytes
```

- **Secret**: 32 bytes from a CSPRNG, fresh per share, never reused, never derived from any
  account key. **Share signing key**: an Ed25519 key pair (RFC 8032) from a fresh random 32-byte
  seed per share; the seed is kept only in the share record (§8). **Share id** =
  `SHA-256("tdrive/v1/share/id" ‖ public_key[32])[0..16]`, so the link commits to the signing key
  without carrying it.
- Base64url is RFC 4648 §5 without padding. Parsers MUST refuse non-canonical encodings (the
  unused low bits of the last character — 4 bits of a 22-character id, 2 bits of a 43-character
  secret — MUST be zero), characters outside the alphabet, and padding. One share therefore has
  exactly one textual id and one textual secret.
- Parsers accept one trailing `/` after the id and ignore a query part (some messengers append
  one); they refuse any other path shape and any id length other than 22.
- **Version by fragment length.** The version 1 fragment is exactly 43 characters. Any other
  length is reserved for a later link version; a version 1 parser MUST refuse it with "this link
  needs a newer app" and MUST NOT try to interpret it.
- `host` is the server's share host (`shares.public_url`). Apps accept a pasted
  link from any host and fetch from that host (which then receives the access token). Scheme
  `https` is required; `http://localhost` is accepted only by development builds. The API base of
  a link is `https://<host>`.
- The letter only routes the link (`/p` to tPhotos, `/f` to tDrive). Readers MUST NOT trust it:
  the manifest's `kind` is authoritative (§6.2).
- The secret MUST NOT be sent in any request (only the derived access token is) and MUST NOT be
  placed in any URL other than the fragment of the link itself, in logs, crash reports,
  analytics, `localStorage`, IndexedDB, the Cache API or a Service Worker URL. It is displayed
  and copied only as part of the link.

## 3. Derivations and signature

All derivations are `HKDF-SHA256(ikm, salt, info, L)` (RFC 5869), salt empty, `L = 32`. The
identifiers are 16 raw bytes (README §1); `item_index` is a u32, big-endian.

| Output | ikm | info | Used as |
|---|---|---|---|
| access token | secret[32] | `"tdrive/v1/share/access" ‖ share_id[16]` | bearer token for the public API; the server stores `SHA-256(access token)` |
| share manifest key | secret[32] | `"tdrive/v1/share/manifest" ‖ share_id[16] ‖ manifest_object_id[16]` | file key of the manifest object (content format, file id = `manifest_object_id`), §6 |
| thumbnail entry key | secret[32] | `"tdrive/v1/share/thumb" ‖ share_id[16] ‖ manifest_object_id[16] ‖ item_index[4]` | entry key of item `item_index`'s pack entry, pack-entry object id = `manifest_object_id`, §7 |

| Value | Definition |
|---|---|
| share id | `SHA-256("tdrive/v1/share/id" ‖ public_key[32])[0..16]` |
| manifest signature | Ed25519 signature by the share signing key over `"tdrive/v1/share/sig" ‖ share_id[16] ‖ manifest_object_id[16] ‖ json` (`json` = the exact manifest JSON bytes, §6.1) |

- Signature verification MUST follow RFC 8032 §5.1.7 and MUST refuse non-canonical `S`,
  non-canonical point encodings and small-order public keys (as `ed25519-dalek`'s
  `verify_strict`). Readers check, in this order: share id = SHA-256 of the label and the public
  key (first 16 bytes), then the signature, then parse the JSON.
- Renditions and originals do **not** derive from the secret. Each has its own random 32-byte
  file key and 16-byte file id, listed in the manifest (§6.4). An original that is already on the
  box keeps the file key and file id of its library version (§5.1).
- The share id is in every derivation and the manifest object id in every key that protects
  manifest data, so a manifest key or a thumbnail key never opens data of another manifest or
  another share.
- The access token, the manifest keys and the thumbnail keys are independent HKDF outputs: the
  access token, which the server sees on every request, reveals nothing about any key. The public
  key is sent to the server at registration, which checks the share id against
  it; it reveals nothing about any key either.
- The "share manifest key" is unrelated to the storage-root **manifest key** of `keys.md` §2
  (HMAC of `format.json`); the names differ on purpose.

### 3.1 Labels

Every label of this document, checked against every label of `keys.md` §2–§3, `objects.md`
§1–§3, `photos.md` §2, the content format and the code (`tdrive-op-v1`, `tdrive-chain-v1`,
`tdrive/manifest`, `tdrive/v1/conflict-node`, …):

| Label | Use | Followed by |
|---|---|---|
| `tdrive/v1/share/access` | HKDF info | `share_id[16]` |
| `tdrive/v1/share/manifest` | HKDF info | `share_id[16] ‖ object_id[16]` |
| `tdrive/v1/share/thumb` | HKDF info | `share_id[16] ‖ object_id[16] ‖ item_index[4]` |
| `tdrive/v1/share/id` | SHA-256 input | `public_key[32]` |
| `tdrive/v1/share/sig` | Ed25519 message prefix | `share_id[16] ‖ object_id[16] ‖ json` (variable, last) |
| `tdrive/v1/obj/share-record` | sealed-object AAD label, purpose `0x06` (§8) | `account_id[16] ‖ share_id[16] ‖ version[8]` |

No new label is a prefix of another label (new or existing), and no existing label is a prefix
of a new one (`tdrive/v1/seal` and `tdrive/v1/share/…` part at the 12th character). Each label is
followed only by fixed-length fields, or by one variable field at the very end. The pack-entry and
content derivations used inside a share are the existing ones (`tdrive/v1/pack-entry`,
`tdrive/v1/content`), unchanged.

## 4. Kinds and item types

| `kind` | Letter | Items |
|---|---|---|
| `photos` | `p` | `photo`, `video`, `live` |
| `files` | `f` | `file`, `folder` (§6.3.1) |

A manifest whose items do not fit its kind is refused. Share links are one mechanism for both
apps: a tPhotos album or selection is a `photos` share (the viewer shows a gallery); a tDrive
share is a `files` share of **one file** (exactly one `file` item and no `folder`: the viewer shows
that file), of several files, or of **a folder** (a tree of `folder` and `file` items under the
shared folder, which is the root and not an item itself: the viewer shows a file list with
subfolders that open).

## 5. Box layout

```
<storage root>/shares/<share id, 32 hex>/
  m-<revision, 20 digits>-<object id, 32 hex>     the manifest (§6)
  t-<n>                                            thumbnail pack n (§7), n = 0…9999, no leading zeros
  c-<object id, 32 hex>.s<k>                       segment k of a content object (rendition or original)
```

- `<share id>` is the 16 bytes of the share id in lower-case hex (README §1); `<object id>` are
  16 random bytes drawn per object; `k` is the decimal segment index without leading zeros,
  0 … 65 535. One prefix for renditions and originals, so names do not say which is which.
- **Server-servable names** match
  `^(m-[0-9]{20}-[0-9a-f]{32}|t-(0|[1-9][0-9]{0,3})|c-[0-9a-f]{32}\.s(0|[1-9][0-9]{0,4}))$` with
  `k ≤ 65 535` (all within `[a-z0-9.-]{1,80}`); the only `m-` name served is the registered one.
  Anything else in the folder (temporary names) is never served.
- **Version 1 has exactly one manifest per share, revision 1.** Revisions ("Add to link") are
  reserved for a later revision of this document, which must also say how superseded objects are
  deleted. A folder holds only objects the registered manifest references.
- **Drive readers, garbage collection and verification MUST ignore `shares/`**: they never list,
  read, count or delete anything under it. The root classifier (README §3) treats `shares` as an
  unknown name. A storage root holding only `shares/` classifies as empty.
- Writers write every object first and the manifest last. Objects other than hard links are
  written under a temporary name `<final name>.part` and renamed without replace (`NoReplace`, as
  the drive writes blobs); hard links are created at their final names. After the manifest is
  complete the sender registers it with the server.
- **No resume across regeneration.** A writer encrypts a rendition, a re-encrypted original or a
  manifest only from plaintext that is fully materialised first (a local file whose SHA-256 it
  records). It MAY resume an interrupted `.part` (`content.md` §7) only after checking that the
  plaintext still has that hash; otherwise it MUST discard the `.part` and start with a new
  object id and file key. (Transcoders are not deterministic; resuming with a regenerated
  rendition would reuse key and nonces on different plaintext.)
- A share folder belongs to exactly one share and is deleted as a whole (§9.2).

### 5.1 Originals and hard links

- An original whose library version is complete, verified in the tree and stored in content
  segments under `blobs/` MAY be shared by **hard-linking** each segment blob
  `blobs/ab/cd/<blob id>` to `c-<object id>.s<k>` (`hardlink@openssh.com`), in segment order. The
  manifest then lists the version's own file id, file key and each segment's SHA-256 and salt
  (§6.4; the salt is read from the 52-byte segment header); nothing is re-encrypted. The object
  id is drawn fresh, so the share's names do not repeat the library's blob ids or file id.
- A writer MUST NOT hard-link: a blob of a version that is not yet in the verified tree or
  whose upload may still be resumed (a resumed upload truncates and rewrites the blob in place,
  `content.md` §7, which would change the shared bytes); a **pack blob** (`packs/`, `thumbs/`: it
  holds other files' entries); any blob of another account or root. Small files (pack entries)
  and anything not on the box are **re-encrypted** under a fresh file key and file id and
  uploaded as `c-…` objects.
- When the hard-link extension is unavailable a writer copies the segment bytes unchanged
  (download and upload), which keeps the same file key; it MUST NOT rely on `copy-data@openssh.com`
  (README §6.3).
- A hard link keeps the bytes after the library deletes its own name, so deleting a photo does
  not break a link; the space is freed when the share folder is deleted.

## 6. Manifest

### 6.1 Object

- A content-format object (`content.md`) with file key = the share manifest key of its object id
  (§3) and file id = `manifest_object_id`, the object id written in its name
  `m-<revision>-<object id>`. Writers and readers MUST use `B` = 1 MiB and `N` = 256 (readers
  refuse other parameters in a manifest).
- Plaintext layout:

  ```
  signature[64] ‖ public_key[32] ‖ json ‖ 0x80 ‖ 0x00 × z
  ```

  with `z` minimal (0 … 4 095) so that the plaintext length is a multiple of **4 096**. Unpadding:
  strip trailing `0x00`, then exactly one `0x80`; refuse if more than 4 095 zero bytes were
  stripped, if no `0x80` follows, or if fewer than 97 bytes remain; they also refuse a plaintext
  whose length is not a multiple of 4 096 (writers never produce one). `json` is the rest after the first 96 bytes; the signature (§3) covers exactly
  those bytes.
- The padded plaintext is at most **4 MiB** (4 194 304 bytes), so the object is at most
  4 194 304 + 52 + 16 · 4 = 4 194 420 bytes. Its plaintext length is not known from authenticated
  metadata in advance: readers decrypt it as a stream (`content.md` §5.2) and MUST stop and
  refuse as soon as more than that many ciphertext bytes or more than 4 MiB of plaintext arrive.
- The object is never rewritten. In version 1 its revision is 1 (§5).

### 6.2 Plaintext JSON

```json
{
  "v": 1,
  "share_id": "<22 base64url>",
  "rev": 1,
  "kind": "photos",
  "title": "Summer 2026",
  "created": 1765500000,
  "items": [
    { "type": "photo", "name": null, "w": 4032, "h": 3024, "duration_ms": 0,
      "taken": "2026-07-14T18:03:22",
      "thumb": { "pack": 0, "offset": 8, "length": 41233, "sha256": "<64 hex>" },
      "web": "9b1f…32 hex", "motion": null, "original": null, "original_motion": null }
  ],
  "objects": {
    "9b1f…32 hex": { "role": "rendition", "file_id": "<32 hex>", "key": "<43 base64url>",
                      "size": 1834522, "mime": "image/jpeg",
                      "block_size": 1048576, "segment_blocks": 256,
                      "segments": [ { "sha256": "<64 hex>", "salt": "<64 hex>" } ] }
  }
}
```

| Field | Type | Rule |
|---|---|---|
| `v` | integer | `1`. Readers MUST refuse any other value ("needs a newer app") |
| `share_id` | string | the share id, 22 base64url; MUST equal the link's |
| `rev` | integer | 1 … 2^53 − 1; MUST equal the revision in the object's name (1 in version 1) |
| `kind` | string | `photos` or `files` (§4) |
| `title` | string or null | ≤ 200 bytes UTF-8 |
| `created` | integer | unix seconds; informational |
| `items` | array | 1 … **1 000** items, in display order; the array index is the `item_index` of §3 |
| `objects` | object | object id (32 lower-case hex) → object (§6.4); 1 … 4 000 entries |

Expiry is **not** in the manifest: the server is authoritative, and "Extend"
changes it without touching the manifest.

### 6.3 Item

Unknown `type` → the item is skipped and shown as "needs a newer app".

| Field | Type | Rule |
|---|---|---|
| `type` | string | `photo`, `video`, `live`, `file`, `folder` (§6.3.1) |
| `name` | string or null | 1 … 255 bytes UTF-8, not `.` or `..` (§6.6); required for `file` and `folder`; for photos only when originals are included (the original's file name), else null |
| `parent` | integer or null | `files` manifests only, and there present in every `file` and `folder` item: the index of the containing `folder` item, null for the shared root (§6.3.1). In `photos` manifests absent (writers omit it) or null |
| `w`, `h` | integer | pixels of the displayed rendition (0 if unknown or `file`) |
| `duration_ms` | integer | `video`, `live` (motion); else 0 |
| `taken` | string or null | capture time as **local date-time without zone**, `YYYY-MM-DDTHH:MM:SS`; null if unknown or `file`. No location, no zone, no device |
| `thumb` | object or null | `{pack, offset, length, sha256}`: pack number `n` of `t-<n>`, byte offset (≥ 8), length (49 … 262 192) and SHA-256 (64 hex) of the item's whole pack entry (salt ‖ ciphertext), §7 |
| `web` | object id or null | displayed rendition: still JPEG (`photo`, `live`) or H.264 MP4 (`video`); required for `photo`, `video`, `live`; null for `file` |
| `motion` | object id or null | motion MP4 of a `live`; required for `live`, null otherwise |
| `original` | object id or null | the original (required for `file`; for photos only with "Include originals") |
| `original_motion` | object id or null | the paired original video of a `live` with originals; null otherwise |

Every object id an item names MUST be a key of `objects` with the matching role (`web`, `motion`
→ `rendition`; `original`, `original_motion` → `original`). An object MAY be named by several
items. Every object MUST be named by at least one item.

The fields of a `file` item besides `type`, `name`, `parent` and `original` are 0 or null, except
`thumb` (a preview, optional); `web`, `motion` and `original_motion` are null.

### 6.3.1 Folders (`files` manifests)

```json
{ "type": "folder", "name": "Docs", "parent": null }
{ "type": "file", "name": "a.txt", "parent": 0, "w": 0, "h": 0, "duration_ms": 0, "taken": null,
  "thumb": null, "web": null, "motion": null, "original": "<32 hex>", "original_motion": null }
```

- A `folder` item has exactly `type`, `name` (required) and `parent`. Writers emit no other field;
  readers refuse a folder whose other fields are present and not null (or 0 for `w`, `h`,
  `duration_ms`). A folder names no object and has no thumbnail. Empty folders are allowed.
- `parent` is the `item_index` of a `folder` item that comes **earlier** in `items`, or null for the
  shared root. Readers refuse a parent that is not an earlier item (this also refuses every cycle
  and every dangling index) and a parent that is not a `folder` (a file, or an item of unknown
  type). An item of unknown type may carry `parent`; if present it obeys the same rule.
- **Depth**: a folder whose parent is the root has depth 1; readers refuse a folder at depth
  greater than **32**. Folders count as items: at most 1 000 items in all (§6.2).
- **Names are unique per folder**: readers refuse two `file` or `folder` items with the same parent
  whose names are equal after ASCII case folding (`A.TXT` and `a.txt` collide, so a folder saves on
  case-insensitive file systems). Other Unicode case and normalisation differences are not
  refused; a reader that saves a folder to disk still sanitises (§6.6) and resolves collisions.
- `folder` items in a `photos` manifest, and a non-null `parent` there, are refused.
- The single-file share stays simple: one `file` item with `parent` null, no folder. The title of a
  folder share is the shared folder's name (written by the sender; informational like any title).
- The share record (§8) references a folder with ref type `1` (drive node id), in manifest order
  like every item.

### 6.4 Object entry

| Field | Type | Rule |
|---|---|---|
| `role` | string | `rendition` or `original` |
| `file_id` | string | 32 hex: the content file id (a hard-linked original: its library version's) |
| `key` | string | 43 base64url (canonical): the 32-byte file key |
| `size` | integer | plaintext length `n`, 0 … 2^53 − 1; authoritative for random access (`content.md` §5.1) |
| `mime` | string | media type, ≤ 100 bytes, `type/subtype` in lower case without parameters (§6.6) |
| `block_size`, `segment_blocks` | integer | `B`, `N` of every segment, within the ranges of `content.md` §2; readers MUST check each segment header against them |
| `segments` | array | one `{sha256, salt}` per segment blob, in order (64 hex each); length MUST equal `max(1, ⌈n / (B·N)⌉)` ≤ 65 536 |

The segment names follow from the object id: `c-<object id>.s<k>`. Readers MUST:

- compare the segment header of every segment they read (or the first bytes of any range that
  includes it) with `B`, `N`, `k` and `segments[k].salt`; a range read that starts after the
  header first fetches the 52-byte header;
- compare the SHA-256 of every segment they read whole (downloads, images, saving) with
  `segments[k].sha256` before releasing its plaintext as complete.

With the file id in every block's AAD and the salt in the key, this detects a segment replaced by
any other ciphertext, including an older upload of the same version (`content.md` §6, last row),
against everyone who does not hold the file key. A holder of the link knows the file keys and could
build different blocks under the pinned salt; only the whole-segment hash (signed with the manifest)
catches that, so range-streamed playback is authentic only against parties without the link (§11).

### 6.5 Strict parsing

Readers (the wasm module and the native code are the same crate) MUST:

- verify the share id and signature (§3) before parsing;
- require valid UTF-8 without a byte-order mark, a single JSON object, nesting depth ≤ 8;
- accept integers only in the form `0|[1-9][0-9]*` (no sign, fraction, exponent or `-0`) and
  within `0 … 2^53 − 1`;
- refuse **duplicate keys** in any object (including `objects`), compared after unescaping, and
  strings with invalid escapes or lone surrogates;
- refuse a manifest that breaks any limit or cross-reference of §6.2–§6.4;
- ignore unknown fields (additive changes within `v = 1`).

Writers emit no unknown fields in version 1 and no insignificant whitespace.

### 6.6 Names, media types and what a viewer does with them

- Names MUST NOT be empty, `.` or `..`, and MUST NOT contain U+0000–U+001F, U+007F, `/` or `\`
  (readers refuse such a manifest). Readers MUST still sanitise any name
  before using it as a file name: replace those, `:` and the bidirectional and zero-width controls
  (U+200B–U+200F, U+202A–U+202E, U+2066–U+2069) by `_`; strip leading dots and trailing dots and
  spaces; prefix Windows reserved names (`CON`, `NUL`, `COM1`, …) with `_`; cut to 255 bytes.
  Viewers show sender text (title, names) isolated (`dir=auto`, `<bdi>`).
- A viewer displays an object inline only if its `mime` is on this list: `image/jpeg`,
  `image/png`, `image/gif`, `image/webp`, `image/heic` (only where the platform decodes it),
  `video/mp4`, `video/quicktime`, `audio/mpeg`, `audio/mp4`, `audio/aac`, `audio/wav`,
  `text/plain` (≤ 1 MiB, rendered as text, never as markup). Every other type — in particular
  `application/pdf` (in version 1), `text/html`, `application/xhtml+xml`, `image/svg+xml`,
  `text/xml`, `application/javascript` — is offered for download only, as
  `application/octet-stream` (the Service Worker sets `Content-Disposition: attachment`, or an
  `<a download>` element saves a `blob:`). Readers SHOULD decode images with a pixel limit
  (downsampling larger ones). The manifest is written by the sender, who may be hostile to the
  recipient; these rules are the recipient's protection.

### 6.7 Renditions and thumbnails (writer rules)

- Photo rendition: JPEG, long edge ≤ 2560 px, orientation applied. Video rendition: H.264 MP4,
  ≤ 1080p. Live Photo motion: H.264 MP4. Thumbnail: JPEG, long edge ≤ 512 px, plaintext ≤ 256 KiB.
- Renditions and thumbnails MUST NOT carry location (EXIF/XMP GPS, QuickTime location atoms) or
  device serial numbers, and SHOULD carry no metadata at all besides colour profile. Originals are
  shared byte for byte, with all their metadata; the sender's UI says so.

## 7. Thumbnail pack

- `t-<n>` is a pack blob (`objects.md` §1): object header kind `0x02` followed by entries, no
  index. Packs are numbered from 0 by the device that creates the share; writers close a pack at
  32 MiB.
- The thumbnail of item `i` is one pack entry sealed with entry key = the thumbnail entry key of
  `(share_id, manifest_object_id, i)` (§3) and pack-entry object id = `manifest_object_id`, with a
  fresh random 32-byte salt per entry. Its location and SHA-256 are the item's `thumb` field.
- Readers MUST compare the entry's SHA-256 with `thumb.sha256` before opening it. The key binds the
  entry to its item, manifest and share; the signed hash binds it against holders of the link, who
  could otherwise seal a different thumbnail under the same derived key.

## 8. Share record (sealed metadata object, purpose `0x06`)

The record lets every device of the sender list, copy, extend, revoke and clean up its links. It
is a sealed metadata object (`objects.md` §2) under the account's object key, stored opaque by the
server, with:

- purpose `0x06`, label `tdrive/v1/obj/share-record`, context
  `account_id[16] ‖ share_id[16] ‖ version[8]`, where `version` is the `record_version` the server
  will assign (1 at creation, `expected_version + 1` on `PATCH`; as purpose `0x03`), so an older
  record cannot be served under a newer version;
- the usual 128-byte padding; the whole sealed object at most **32 768 bytes** (plaintext ≤ 32 639).

Plaintext (integers big-endian):

```
 0   1  record version = 1
 1  32  secret
33  32  signing key seed (Ed25519)
65   1  kind: 1 photos, 2 files
66   1  flags: bit 0 = originals included; other bits 0 (readers refuse unknown bits)
67   8  created, unix seconds (u64)
75   8  requested expiry, unix seconds (u64); the server's value is authoritative
83  16  manifest object id
99   2  title length t (u16, ≤ 200)
101  t  title, UTF-8
 …   2  item reference count c (u16, ≤ 1 000)
 …  17·c  item references, in manifest order: ref type u8 ‖ id[16]
```

- Ref types: `1` drive file or folder node id; `2` photo asset id (`photos.md` §2; for a photo not yet backed
  up, the derived asset id of its source key, which is the id it will have); `3` a local file that is not
  in the drive (id all zero). Readers treat unknown
  types as opaque. References are for the sender's devices only and never appear in the manifest.
- A folder link (`DriveFolderContents`) references the folder's contents, not the folder; the record
  has no field for the folder's id and gets none (readers refuse trailing bytes, so a field would
  break older readers). Sender apps that badge shared items recover the folder: the references
  whose parent is not referenced all sit in one non-root folder whose name equals the title
  (TDriveLive `DriveLinkAdapter.badgeItemIDs`; the creating device also remembers the selection).
- Readers MUST refuse: an unknown record version, unknown flag bits, a kind other than 1 or 2,
  lengths over the limits, invalid UTF-8, a signing key whose public key does not hash to the share
  id (§3), and any byte after the last reference.
- The record holds the secret, so a sender device can rebuild the link
  (`shares.public_url` from `/v1/meta` ‖ letter ‖ id ‖ secret) and read the manifest from its own
  box. Its size bucket tells the server roughly how many items a link has. It does not authenticate
  the server's state: expiry, revocation and takedown come from the server.

## 9. Lifecycle (client behaviour)

### 9.1 Create

1. Draw secret, signing seed and manifest object id; derive the share id and the keys (§3).
2. Make renditions and thumbnails into local files; write the folder (§5): objects, packs, hard
   links, manifest last.
3. Seal the record (§8); `POST /v1/shares` with the share id, public key, kind,
   `SHA-256(access token)`, expiry, manifest name and record. Only after `201`
   (or `200` for a repeated identical request) show the link.
4. A request that failed without an answer is repeated (it is idempotent). The folder is deleted
   only after a definite refusal (`4xx` other than `429`), or after `GET /v1/shares` shows that the
   share is not registered.

### 9.2 Revoke, expiry, takedown, cleanup

- Revoke: `DELETE /v1/shares/{id}` (the server stops serving at once), then delete the folder.
- Expired or revoked shares: any of the sender's devices deletes the folder when it sees the state
  in `GET /v1/shares`. **Removed** (taken down or account blocked) shares: the folder is kept until
  the share leaves the list (`shares.retention_days`), so an operator's mistaken takedown can be
  undone; then deleted.
- **Orphan folders.** A device MAY list `shares/` and delete a folder whose share id the server
  does not list, but only when every file in it is older than 24 hours (another device may be
  creating that share right now). Deleting folders is the only write any client makes under
  `shares/` besides creating them.
- Folders are deleted file by file, then the directory. Deleting a hard link does not touch the
  library blob.

## 10. Test vectors

`test-vectors/shares-v1.json`, generated by `tcore-share` and checked by its test suite and
by the wasm module in Node. It covers:

- links: valid (`/p/`, `/f/`, trailing `/`, query part) and invalid (non-canonical last character
  of id and secret, padding, wrong lengths, a 44-character fragment → "newer app", unknown letter);
- the share id from a fixed signing seed; derivations: access token and its SHA-256, share manifest
  key, thumbnail entry keys for item 0 and item 999, from fixed secret and manifest object id;
- a manifest object: JSON, signature, padded plaintext, ciphertext of one segment (fixed salt), and
  the refusals: public key not matching the share id, bad signature, non-canonical signature,
  wrong `share_id`, `rev` ≠ name, unknown `v`, duplicate key in `objects` (also with an escaped
  key), integer `1.0`, dangling object id, over 4 MiB, more than 4 095 padding zeros;
- an object entry with segment salt and hash, and refusal of a segment whose header salt differs;
- a thumbnail pack with two entries (fixed salts), refusal when entry 0 is opened as item 1 and when
  its hash differs;
- folders (§6.3.1): a folder share and a single-file share (valid), and the refusals: folder in a
  `photos` manifest, cycle, dangling parent, parent that is a file, duplicate name in one folder
  (ASCII case folded), folder with a media field, names `..` and `a/b`, folders 33 deep;
- a share record: plaintext, sealed object (fixed nonce), refusal under another share id and under
  another version.

## 11. Security notes

- **Original file keys are disclosed per version.** "Include originals" puts the file key of
  exactly that library version in the manifest. A recipient learns nothing about other versions
  or files; whoever also has the box (the provider) can decrypt that one version's library blob,
  which is the same content the link already gives.
- **Holders of the link cannot forge what others see** — not the manifest (signed with a key that
  is not in the link), not thumbnails and not whole objects (hashes in the signed manifest). This
  matters because the server operator may receive a link in a report and a
  recipient may control a server. Residual: the blocks of a **range-streamed** video, before the
  whole segment has been read, are authenticated only by the file key, which every link holder
  knows.
- **Revocation does not make a recipient forget.** Whatever a recipient decrypted, saved or
  cached is theirs; revocation and expiry stop further fetches only. The UI says "Anyone with the
  link can view and save."
- **The secret lives in the link.** It stays in browser history and synced history, in the
  messenger that carried it (in clear unless the messenger is end-to-end encrypted), in e-mail
  security gateways that fetch links, in the clipboard, and is visible to browser extensions on the
  page. There is no password in version 1.
- **The web viewer is code from the server.** A malicious or compromised operator of the share host
  can serve a viewer that sends the fragment home. The in-app reader does not have this exposure
  when the link is opened in the app; an operator who controls the share host also controls the
  `apple-app-site-association` file and can make taps open the browser instead, so apps also offer
  opening a link from the clipboard or the share sheet. The viewer is published with the server
  source, has no third-party code, and is served with a strict CSP.
- **Fragment hygiene.** The fragment is never sent in HTTP requests or `Referer`. The viewer and
  the apps MUST NOT log the link or put the secret or any derived key into a URL (Service Worker
  URLs carry an opaque handle; keys are passed by `postMessage`), storage, crash reports or
  analytics; apps redact the fragment wherever they log a URL. Link previews fetch only the static
  page, which is the same for every id.
- **Hostile senders.** A link may come from someone hostile to the recipient. Readers enforce every
  limit of §6, the media-type list of §6.6, and decode media only through the platform's decoders.
  The share origin holds the keys of every share open in that browser, which is why nothing a
  sender supplies is ever rendered as a document on it (no HTML, SVG or PDF in version 1).
- **Nonces.** Every AEAD key used here is either random per object (renditions, re-encrypted
  originals), the library's own (hard-linked originals, unchanged), or derived per share, per
  manifest and per item; every content segment and pack entry draws a fresh 32-byte salt that
  enters its key derivation, sealed records draw a random 24-byte nonce, and resumption is allowed
  only for byte-identical plaintext (§5). Under these rules no (key, nonce) pair encrypts two
  different plaintexts.
