# The photo library (format revision 3)

Status: in use by released clients (2026-12-09); changes only add to it. Reference implementation:
`core/crates/tcore-meta/src/photo.rs` (schema), `core/crates/tcore-meta/src/db/photo.rs`
(local index), `core/crates/tcore-app/src/profile/photos.rs` (adoption, edits, albums).

The photo library adds **no operation types**. It is a schema over the tree operations of
META-MODEL §3–§5 (`CreateFolder`, `CreateFile`, `NewVersion`, `Move`, `Rename`, `Trash`,
`Restore`, `Delete`, `SetMeta`), applied with the same deterministic rules (META-MODEL §4) in
the same verified op log. Consequences, by design:

- every device that applies the log computes the same photo library;
- the blob reference counts and garbage collection (META-MODEL §9) cover photo content;
- snapshots and checkpoints carry the library unchanged (it is part of the tree);
- a client that does not know this schema sees an ordinary folder (`.tphotos`) and keeps
  applying the log; drive clients MUST hide [`LIBRARY_ROOT`](#1-reserved-nodes) and MUST NOT
  offer to rename, move, trash or delete it.

## 1. Reserved nodes

| Node | Id (hex) | Parent | Name |
|---|---|---|---|
| Library root | `7f0c3a525e8b4c1d9a6e2b7d40f1c001` | the drive root | `.tphotos` |
| Albums root | `7f0c3a525e8b4c1d9a6e2b7d40f1c002` | library root | `albums` |

Created on first use by any device with `CreateFolder` at these fixed ids; a concurrent
second creation is a duplicate no-op (META-MODEL §4). Names are cosmetic (a name clash is
resolved as for any folder). Writers MUST refuse `Rename`, `Move`, `Trash` and `Delete` of
either (the reference engine refuses them as intents).

## 2. Assets and resources

An **asset** is a folder whose parent is the library root and which carries the attribute
`p.asset`. Its **resources** are the files inside it, each carrying `p.res`. A resource's
content is an ordinary file version (`content.md`); one asset may have several resources
(original, edited rendition, Live Photo video, …).

Attributes (`SetMeta`; key ≤ 64 bytes, value ≤ 4096 bytes; every value starts with a version
byte `1`; integers big-endian; `opt(x)` = `00` or `01 ‖ x`; `str` = u16 length ‖ UTF-8):

| Key | On | Value |
|---|---|---|
| `p.asset` | asset | `01 ‖ kind u32 ‖ width u32 ‖ height u32 ‖ duration_ms u64 ‖ opt(source_device[16]) ‖ opt(str source_id) ‖ opt(sha256[32] of the original's plaintext)` |
| `p.time` | asset | `01 ‖ utc_ms i64 ‖ opt(tz_offset_minutes i16) ‖ source u8` (0 upload time, 1 file time, 2 photo library, 3 embedded EXIF/QuickTime, 4 set by the person) |
| `p.fav` | asset | `[1]`; absent = not a favourite |
| `p.hidden` | asset | `[1]`; absent = visible. An importer sets it when it creates the asset of a photo hidden on its source (Photos' Hidden album); hidden assets are not in the timeline |
| `p.caption` | asset | UTF-8, ≤ 2048 bytes (no version byte) |
| `p.kw` | asset | `01 ‖ count u32 ‖ str…` (≤ 64 keywords of ≤ 100 bytes, sorted, unique) |
| `p.loc` | asset | `01 ‖ lat u64 ‖ lon u64 ‖ has_alt u8 [‖ alt u64]` (f64 bit patterns, WGS 84 degrees / metres): a location an import recorded (Google Takeout `geoData`), a phone sent with its backup, or the location backfill read from the original's embedded metadata (`photo-index.md` §1; writers never replace an existing value with a read one); absent = none recorded (the file may still carry EXIF GPS) |
| `p.same` | asset | 16-byte id of the asset kept in its place: the same photo arrived again in better quality (a phone original after a re-encoded Google Takeout copy, or the reverse; rule: same SHA-256, or capture instants ≤ 2 s apart with the same media class and aspect ratio, never for bursts or ambiguous candidates). The asset carrying it is hidden (`p.hidden`), not deleted; its albums, favourite, caption, keywords and location were copied to the kept asset |
| `p.res` | resource | `01 ‖ role u8 ‖ sha256[32] of the plaintext ‖ opt(inbox name[16]) ‖ opt(str uniform type)` |
| `p.album` | album node | `[1]` album, `[2]` folder of albums |
| `p.order` | album node | order key (§4) among its siblings |
| `p.name` | album node | display name, UTF-8 ≤ 255 bytes (no version byte); the node's own name is its id in hex, so album names may repeat |
| `m.<asset id, 32 hex>` | album | order key (§4) of the member |
| `p.nolib` | album, or the albums root | `[1]`; absent = off. On an album: its members are hidden from the Library (the timeline, its sections and counts, a TV's carousel) and shown only in their albums. On the albums root: the same for every album (the account-wide setting; it wins over the albums' own flags). A member in the trash, or in an album in the trash, is not affected; `p.hidden` stays separate (a photo hidden per photo stays in Hidden). Readers that do not know the key show the photos as before |
| `p.cover` | album | `01 ‖ asset id[16]`: the member chosen as the album's cover. Absent, an unknown version or length, or naming an asset that is not a live member (removed from the album, in the trash, deleted): readers use the first live member in album order, the pick every reader made before the key. Readers that do not know the key show the first member. An album with no live member of its own shows the cover of its first sub-album (`p.in`, in order) that has one |
| `p.in` | album | `01 ‖ count u8 ‖ album id[16]…` (≤ 8 ids, nearest first): the album this album sits in, then that album's parents. The album itself stays in the tree **next to** its parent album (same folder of albums, or the top). Effective parent: the first id of the path that is a live album (not a folder, not in the trash) in the same folder; none (absent, unknown version, malformed, all gone or moved elsewhere) → directly in the folder. A cycle (concurrent moves into each other) is broken at the album with the smallest id, which goes back to the folder. Readers that do not know the key list the album as an ordinary album of its folder |

Kind flags: photo 1, video 2, Live Photo 4, screenshot 8, panorama 16, HDR 32, portrait 64,
burst 128, slow motion 256, time-lapse 512, RAW 1024. Roles: 0 other, 1 original, 2 edited,
3 Live Photo video, 4 edited Live Photo video, 5 adjustment data, 6 alternate (RAW). Readers
treat unknown roles as 0 and unknown kind bits as absent.

**Several resources in one role.** A resource file is named `<role>-<32 hex digits of its id>`
(`original-…`, `edited-…`, `other-…`; cosmetic, the same on every device because the id is
derived; files written before this rule are named after the role alone and stay valid), so
resources never clash by name. Writers apply one rule per role when a resource arrives for an
asset that already has one in that role with other content (another id):

- **edits replace** — 2 edited, 4 edited Live Photo video, 5 adjustment data: after the new
  resource is submitted, the asset's earlier files in that role are trashed and deleted (a
  re-edit); importing a replaced content again changes nothing (its derived id stays deleted);
- **everything else is kept** — 1 original, 3 Live Photo video, 6 alternate and 0 other (for
  example the two adjustment bases of an edited Live Photo, photo and paired video, both
  `other`): all files are kept side by side; an import never deletes an original.

The same content in the same role derives the same id: a repeated import is a no-op. Readers
show the edited rendition if there is one, else the original (the lowest id when several).

### Derived ids

Ids two devices must agree on without communicating are derived (SHA-256, first 16 bytes,
UUID v4 version/variant bits set as for conflict copies, META-MODEL §4):

| Id | Input |
|---|---|
| Asset of a photo with a source key | `"tdrive/v1/photo/asset-source" ‖ source key (UTF-8)` |
| Asset of an upload without a source key | `"tdrive/v1/photo/asset-upload" ‖ inbox name[16]` |
| Resource adopted from an upload | `"tdrive/v1/photo/resource-upload" ‖ inbox name[16]` |
| Asset of a direct import without a source key | `"tdrive/v1/photo/asset-digest" ‖ sha256[32] of the plaintext` (one asset per content) |
| Resource of a direct import | `"tdrive/v1/photo/resource-import" ‖ asset id[16] ‖ role u8 ‖ sha256[32]` |

The **inbox name** is the gateway's random `target_name`: the uploader's
result headers (`TDrive-Upload-Name`), the server's list and the inbox file names all carry it,
so every path to an upload derives the same ids. A **direct import** (a local file imported
by a device, a Google Takeout item with source key `takeout:<item id>`) goes through the
ordinary upload path; importing the same file again derives the same ids and changes nothing. A **source key** is the uploading app's stable
identifier of the photo (for example its photo-library identifier); all resources of one photo
then join one asset.

## 3. Conflict rules (all from META-MODEL §4; stated here for photos)

1. **Same upload adopted twice** (two devices, or one device after a crash): the second
   `CreateFolder`/`CreateFile` at the same derived id is a duplicate no-op — exactly one asset
   and one resource. The loser's uploaded blobs are unreferenced and collected by GC.
2. **Attribute edits** (favourite, caption, keywords, hidden, capture time): last writer in log
   order wins, per key. Keywords are one value: concurrent keyword edits do not merge.
3. **Trash / restore** are the tree's trash marks: restore of an asset trashed by another device
   applies; trashing what the author had not seen created or moved applies as for files.
4. **Permanent delete** (only from the trash): removes the asset and its resources. A
   concurrent *attribute* edit does **not** protect against it (attributes are not creation,
   placement or content). A resource created concurrently (unseen by the deleter) is rescued
   to the library root, where it is not shown as an asset (kept, recoverable; open item).
5. **Albums and folders**: nesting is the tree (`Move`); a move that would create a cycle is a
   no-op, so two concurrent moves of two folders into each other leave exactly one applied.
   Display names are `p.name` (last rename wins; names may repeat). Writers keep albums at most
   five levels below the albums root (folders four deep); concurrent moves can exceed this,
   readers MUST still show deeper albums. Deleting a folder first moves its albums and folders
   to the folder's parent, then deletes it; an album created in it concurrently (unseen by the
   deleter) is rescued to the nearest surviving ancestor by the tree rule. Deleting an album
   keeps its photos (membership is an attribute of the album).
   **Albums inside albums** are not tree nesting but `p.in` (§2), so readers that
   only descend into folders still list them. Writers refuse moving an album into itself or one
   of its sub-albums and putting a folder into an album, keep every album at most eight levels
   below the albums root (folders and albums counted), and move an album's sub-albums along
   with it (they always share its folder). Deleting an album moves its sub-albums up one level
   (rewriting their `p.in`) or deletes them with it; one put into it concurrently (unseen by the
   deleter) falls back to the next live album of its path — the nearest surviving ancestor — on
   every device.
6. **Membership**: one attribute per (album, asset): concurrent adds of different photos by
   different devices all survive; add and remove of the same photo: last in log order wins.
7. **Order**: members and albums sort by `(order key, id)` as byte strings. Keys are written by
   fractional indexing (§4); concurrent inserts at the same place get distinct keys (random
   suffix), never reorder existing items, and every device sorts identically.

## 4. Order keys

Base-62 digits `0-9A-Za-z` (ASCII order), length 1–96, never ending in `0`. A key between
`a` (or the start) and `b` (or the end) is formed digit by digit: where the bounds leave room,
take the middle digit; otherwise copy the lower bound's digit and continue (the upper bound
stops constraining once a lower digit was copied); then append 4 random digits from `1-z`.
This is fractional indexing over a dense alphabet (the scheme of Figma's multiplayer ordering);
between any two distinct keys there is always another, so an insert never rewrites other keys.

## 5. Adoption of gateway uploads (client behaviour)

Normative for clients that adopt; the server is unchanged.

1. The client records the request (inbox name, upload id, the uploader's digest and blob
   count, the photo's metadata) before acting.
2. It lists the inbox; `<name>.env` + `<name>.s<k>` (mode `seal_on_receipt`) or `<name>.blob`
   (mode `ciphertext`). It computes SHA-256 of every blob **on the storage** (`sha256sum`), then
   the digest — SHA-256 over the blob hashes in order, a single `ciphertext` blob's own hash —
   and refuses the upload unless it equals the uploader's `TDrive-Upload-Sha256`.
3. It reads the 114-byte upload envelope (the first blob, or the first 114 bytes of the
   `.blob`), opens the file key with the account identity key (`objects.md`, upload envelope),
   and decrypts the segments that follow as one content stream (`content.md`), hashing every
   blob again as it reads (refused if it differs from step 2) and the plaintext.
4. It writes the plaintext as a **new version under a new client-generated file key** (the
   ordinary upload path, segments named `blobs/…`), never reusing the gateway's file key or
   file id, and creates the library roots (if missing), the asset and the resource at the
   derived ids (§2) with their attributes.
5. Only when the resource exists in its verified tree (whoever created it) does it delete the
   inbox blobs and ask the server to forget the upload. Each step is repeated safely after a
   crash; deletion of a missing inbox blob counts as done.

**Duplicates.** Before creating the asset of an adopted original (step 4), a client SHOULD look
up its plaintext digest; when a live asset (one out of the trash) already has an original with
that digest, the upload is resolved to that asset: nothing is created, and once that asset's
resource is in the verified tree the inbox blobs are deleted and the upload forgotten, as in
step 5. The other resources of the same photo follow their original to that asset: one it
already holds (same role and digest) is resolved the same way, any other becomes a new resource
of that asset. A match in the trash does not count. This is client behaviour: two clients that
differ here still converge on the same log, and the format is unchanged.

**`ciphertext` uploads ("encrypted on device")** carry one blob: the upload envelope followed by
the content segments, exactly as the gateway would have written them, made on the device with
only the account's **public** key (`tcore_app::seal_resource`). They are adopted by any device
holding the account keys exactly like sealed uploads.

## 6. Local index (not a format; informative)

`p_asset` (schema v3 of the local database, extended in v4): one row per asset of the verified
tree with capture time, local date `yyyymmdd`, kind, favourite, hidden, trashed, dimensions,
duration, digest, media class and size (v8: `hidden` is 0 shown, 1 hidden per photo, 2 hidden from the Library by `p.nolib`); indexes `(trashed, hidden, t DESC, id DESC)`,
`(trashed, hidden, media, t DESC, id DESC)`, `(trashed, hidden, ymd, fav, t, media)` and
`digest`. Triggers on the remote tree mark changed assets (v4: also when a file inside an asset
changes); the index is refreshed before each query. Sections are `GROUP BY ymd / 10000 | 100 | 1`;
pages are keyset (`(t, id) < cursor`).

The **media class** (v4) puts every asset in exactly one of three: video (kind flag video;
slow motion, time-lapse and screen recordings included), screenshot (flag screenshot, not a
video), photo (everything else — a Live Photo is a photo, not a video). A timeline filter is a
set of classes: one class pages on its own index, two merge one keyset scan each, so a page reads
`O(page)` rows however rare the class. Counts by kind (photos, videos, Live Photos, screenshots,
favourites) and plaintext sizes (sum of the head versions of an asset's files) are one pass over
the index. The v4 migration fills the class from the stored kind at once and recomputes every
row's size on the next query; nothing is downloaded or re-imported.
