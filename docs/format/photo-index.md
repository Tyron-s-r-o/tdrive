# Photo index (photo understanding) — format v1

What is in every photo of the account library — caption, keywords, labels, text in
the picture, faces, utility vs memory, place, a similarity vector — stored **encrypted on the
user's storage**, so search works the same on Mac, iPhone, Android, TV, web and later Windows.

Reference implementation: `core/crates/tcore-understand` (records, files, merge, search,
geocoder, leases; no I/O) and `core/crates/tcore-app/src/profile/photos/understanding.rs`
(encryption, storage, op log). Integers are little-endian; `var` is unsigned LEB128; `str` is
`var` length + UTF-8; `bytes` is `var` length + bytes.

## 1. Model

- A **record** is what one analyzer found in one photo. A photo has at most one record per
  analyzer id (`apple`, `place`, later `windows-onnx`); the search reads all of them.
- An **analyzer** is identified by `(id, version)`. A new version means "analyze again"; the old
  record stays searchable until the new one replaces it. An analyzer declares **capabilities**;
  what it cannot fill stays empty, and a record lacking a capability another analyzer of the
  same id has is analyzed again by that one (a phone without Apple Intelligence writes no
  caption; a Mac with it adds one).
- **Vectors** carry an embedding-space id (`apple.featureprint/2`). Vectors of different spaces
  are never compared or mixed.
- The **place** is resolved on the device by an offline geocoder (§6) — no Apple or Google
  geocoding service is ever called. Place-only records (analyzer `place`, version 1) come from
  any device that knows the coordinates (a phone for its own photos, any device for imported
  photos with `p.loc`).
- **Location backfill** (analyzer `loc`, version = the parser version, 1 since 2026-12-23): a
  device (the Mac) reads the capture location of photos without `p.loc` and without a `place`
  record from their originals
  (EXIF GPS of JPEG/HEIC/TIFF/PNG, `©xyz` or the `mdta` ISO 6709 key of QuickTime/MP4), reading
  only the content blocks that hold it (`content.md` §5.1: block 0, the block of a video's
  `moov` or of a HEIF `Exif` item, at most 4 blocks). A found location is written as `p.loc`
  (`photos.md` §2, never over an existing one) plus a `place` record. Every photo looked at gets
  a `loc` record with no capabilities and no content (only `source`, the content fingerprint):
  "looked at with this parser"; a photo without a location is not read again until the version
  is bumped or its content changes. Readers ignore `loc` records (no words, not "searchable").
- Dates, kinds and favourites are **not** in the index: they come from the library metadata
  (`photos.md`).

## 2. Record

### 2.1 Encoding (record version 1)

```
u8   version = 1
[16] photo                 asset node id
str  analyzer id           ≤ 64 bytes
var  analyzer version
var  capabilities          bits: 1 caption, 2 keywords, 4 labels, 8 text, 16 faces,
                           32 attributes, 64 vector, 128 place
i64  analyzed_ms           Unix ms
[16] device                writer device id
u64  source                content fingerprint (first 8 bytes of the original's SHA-256; 0 unknown)
u8   present               bit 0 aesthetic, bit 1 place, bit 2 vector; other bits must be 0
str  caption               ≤ 1024 bytes (English for now)
var  n, n × str keyword    ≤ 32 × 96 bytes
var  n, n × (str label, u8 confidence×255)      ≤ 48 labels
str  text                  recognised text, ≤ 4096 bytes
var  faces
var  attributes            bits: 1 utility, 2 memory, 4 has text, 8 document, 16 selfie,
                           32 dog, 64 cat, 128 low quality
[if aesthetic] i8          score × 127 (−1…1)
[if place]     i32 lat×10⁵ | i32 lon×10⁵ | str city | str region | str country (ISO alpha-2)
[if vector]    str space | f32 scale | var dim (≤ 4096) | dim × i8
```

Vectors are normalised to unit length, then quantised: `value[i] = data[i] × scale`. The
encoding is canonical (decode → encode gives the same bytes). A decoder rejects trailing bytes,
unknown `present` bits, non-finite floats and anything over the limits.

### 2.2 Merge

For one `(photo, analyzer id)`, record A replaces B when A's analyzer version is higher; at
equal versions, when A was analyzed later; at equal times, when A's encoding is smaller
(bytewise). The merge is a join: reading files in any order, any number of times, gives the same
index on every device.

## 3. Files

```
file   = "TPIX" | u8 version = 1 | u8 kind (1 bundle, 2 delta) | u16 flags = 0 | zlib(body)
body   = header | var count | count × (u32 month | bytes record)
bundle header = u32 month | u64 generation | [16] writer | i64 created_ms
                | var n | n × ([16] device | u64 seq)        (absorbed deltas)
delta header  = [16] device | u64 seq | i64 created_ms
```

- `month` = `YYYYMM` of the capture time (UTC), `0` = no date. A bundle holds only its month.
- Decompressed body ≤ 64 MiB, ≤ 200 000 records, a record ≤ 16 KiB.
- Bundle records are sorted by (photo, analyzer id), the absorbed list by (device, seq).

### 3.1 Names (directory `photo-index/` in the storage root)

```
b-<YYYYMM>-<generation, 16 hex>-<writer, first 4 bytes, 8 hex>.tpix     monthly bundle
d-<device, 32 hex>-<seq, 16 hex>.tpix                                   delta
```

Files are immutable; other names in the directory are ignored. The directory is outside
`blobs/` and `packs/`, so drive garbage collection never touches it; this format manages its
own deletion (§3.3).

### 3.2 Writing

A device writes new records as one delta (`seq` increases per device; the reference client uses
`max(last + 1, now_ms)`), then sets the notice (§5.1).

### 3.3 Compaction

A device that is caught up with the op log (it knows every photo) and holds a compact lease
(§5.2) for some months writes, per month, a bundle with `generation` = highest generation read
+ 1, containing every record of that month and naming every delta it read that touches the
month as absorbed. Then it deletes:
- bundles of that month with a lower generation it has read;
- deltas that every month they touch has absorbed in a bundle it has read.

Records of photos that are gone from the library (also from the trash) and were analyzed more
than 7 days ago are left out. Readers merge every file they find, so a race between two
compacting devices only costs a duplicate bundle, which the next compaction removes.

## 4. Encryption

Each file is sealed like a thumbnail (`objects.md` §1): split into parts of ≤ 1 MiB, each part a
pack entry under a fresh file key, the key wrapped by the photo library's collection key.

```
"TPIC" | u8 version = 1 | u8 n (1…64)
n × ([16] part id | u16 wrapped_len | wrapped key | u32 entry_len)
pack header | n pack entries (in order)
```

The part id is the `FileId` of the key wrap and the `ObjectId` of the pack entry. Any failure
(wrap, AEAD, length) rejects the whole file. The storage and the server see only ciphertext,
file names (month, generation, device id) and sizes.

## 5. Op log

Attributes of the library root (`photos.md` §1, the reserved `.tphotos` folder; sealed `SetMeta` ops like every op; the server sees opaque ops,
no server change). Older apps ignore unknown keys.

### 5.1 Notice `p.ix`

`u8 1 | [16] device | u64 seq` of the newest write (delta or compaction). A device that sees a
new value lists `photo-index/` and reads the files it has not read.

### 5.2 Lease `p.ixl.<device, 32 hex>`

```
u8 1 | [16] device | u8 purpose (1 analyze, 2 compact) | i64 expires_ms | str analyzer id
| var n (≤ 256) | n × u32 month
```

A device reserves months before analyzing them; others skip months under an active lease of the
same analyzer id (an analyzer with another id may work the same months). The location backfill
uses the same value under its own key `p.ixl.<device, 32 hex>.loc` (purpose 1, analyzer id
`loc`), so it never replaces the device's analysis lease. A lease is active until
`expires_ms` + 2 minutes of clock skew; the holder clears it (value absent) when done. Leases
are advisory: double work only costs time, the merge (§2.2) keeps the result deterministic.

## 6. Offline geocoder

Built into the core (`tcore-understand/data/geo.bin.z`, format TGEO v1, `src/geo.rs`): GeoNames
`cities5000` (≈ 70 000 places), first-level regions, countries with English and Slovak names
(CLDR). The nearest place within 25 km names the city; region and country within 150 km;
farther (open sea) gives no place. Attribution: `tcore-understand/data/ATTRIBUTION.md`
(GeoNames CC BY 4.0, Unicode License v3).

## 7. Search (informative)

The engine (`tcore-understand/src/search.rs`) is built from the merged index and the library's
catalog and queried offline: folded, diacritics-insensitive terms (caption, keywords, labels
with confidence, recognised text, place names), English synonyms and Slovak words mapped to
English concepts (tables shared with the iOS search), place phrases with Slovak case endings,
dates (years, months, seasons, "last summer", "včera"), kinds and favourites; all words must
match. Similar photos: cosine over one embedding space. Measured: 100 000 photos, worst query
0.6 ms, similar photos 3 ms, engine build 0.3 s (release, M-series Mac).
