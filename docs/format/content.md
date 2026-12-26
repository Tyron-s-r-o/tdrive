# Object header and file content

## 1. Object header

Every standalone object starts with 8 bytes:

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 4 | magic | `"TDRV"` (`54 44 52 56`) |
| 4 | 1 | major | `1` |
| 5 | 1 | minor | `0` (writer's minor version) |
| 6 | 1 | kind | see below |
| 7 | 1 | flags | `0` in 1.0 |

| Kind | Object | Specified in |
|---|---|---|
| `0x01` | content segment | this file |
| `0x02` | pack blob | `objects.md` §1 |
| `0x03` | wrapped key | `keys.md` §3 |
| `0x04` | sealed metadata object | `objects.md` §2 |
| `0x05` | upload envelope | `objects.md` §4 |

A reader MUST refuse: a bad magic; a major version it does not implement; an unknown kind; a
kind other than the one it expects; any flag bit set (no flags exist in 1.0). It MUST accept any
minor version. The header is always part of the object's authenticated data.

## 2. Files, segments, blocks

A file version of `n` plaintext bytes is encrypted with its own random 32-byte **file key** and
its own random 16-byte **file id**. It is split into **segments** of `S` bytes, each stored as a
separate blob, and each segment into **blocks** of `B` bytes:

| Parameter | Version 1.0 writers | Readers accept |
|---|---|---|
| `B` (block size) | 1 MiB = 1 048 576 | any power of two from 16 B to 1 MiB |
| `N` (blocks per segment) | 256 | ≥ 1, with `B · N ≤ 4 GiB` |
| `S = B · N` | 256 MiB | |

- Every segment except the last holds exactly `N` full blocks.
- The last segment holds 1 to `N` blocks; all are full except possibly its last.
- The file's last block (the last block of the last segment) has `1..B` bytes, or 0 bytes for
  an empty file (`n = 0`: one segment holding one empty block).
- The file's last block is the only block with `last = 1`. A file whose size is a multiple of
  `B` therefore ends with a full block marked `last = 1`; there is no extra empty block.

```
segments = max(1, ⌈n / S⌉)          blocks = max(1, ⌈n / B⌉)
ciphertext (all segment blobs) = 52 · segments + n + 16 · blocks
segment blob with p plaintext bytes = 52 + p + 16 · max(1, ⌈p / B⌉)
full segment blob (1.0) = 52 + 268 435 456 + 4 096 = 268 439 604 bytes
```

The ciphertext size depends only on `n` and the parameters (no padding).

## 3. Segment blob

```
segment blob = header[52] ‖ block_0 ‖ block_1 ‖ … ‖ block_(k-1)

header
 0   8  object header, kind 0x01
 8   4  block_size B          u32
12   4  segment_blocks N      u32
16   4  segment_index         u32 (0 for the first segment)
20  32  salt                  random, fresh for every segment blob written
```

All segments of a file MUST carry the same `B` and `N`; the segment index MUST equal the
segment's position.

## 4. Block encryption

```
okm          = HKDF-SHA256(ikm = file_key, salt = salt,
                           info = "tdrive/v1/content" ‖ file_id[16] ‖ segment_index[4], L = 48)
segment_key  = okm[0..32]
nonce_prefix = okm[32..48]

for block b (0-based within the segment), plaintext P_b:
nonce_b = nonce_prefix[16] ‖ segment_index[4] ‖ b[4]                       24 bytes
aad_b   = header[52] ‖ file_id[16] ‖ b[4] ‖ last[1]                         73 bytes
block_b = XChaCha20-Poly1305(segment_key, nonce_b, aad_b, P_b)              |P_b| + 16 bytes
```

`last` is `0x01` for the file's last block and `0x00` otherwise. Block `b` of a segment starts at
byte `52 + b · (B + 16)` of the segment blob.

Writers MUST draw a new salt every time they start writing a segment blob from its beginning.
A writer that continues a partly written segment (§7) reuses the stored header and MUST
encrypt the same plaintext as before, because the same key and nonces are used again; if the
source may have changed, it MUST start a new file version (new file id and file key).

## 5. Reading

### 5.1 Random access (length known)

The plaintext length `n` MUST come from authenticated metadata, never from blob sizes. For
plaintext offset `o`:

```
segment = ⌊o / S⌋       r = o mod S
block   = ⌊r / B⌋       offset_in_block = r mod B
block ciphertext starts at 52 + block · (B + 16) in segment blob `segment`
block ciphertext length = |P_block| + 16, |P_block| from n
last    = (segment = segments − 1) and (block = blocks in that segment − 1)
```

Read the segment header (52 bytes, cacheable) and the block, derive the segment key, decrypt.

The inverse — which plaintext byte a ciphertext byte at offset `c` of segment `s` carries — is
`s · S + ⌊(c − 52) / (B + 16)⌋ · B + ((c − 52) mod (B + 16))`, undefined for `c < 52` (header) and
for `(c − 52) mod (B + 16) ≥ B` (tag).

### 5.2 Streaming (length known or not)

Concatenate the segment blobs in order and process the stream:

1. Read 52 header bytes; check the object header, that `segment_index` equals the expected
   index and that `B`, `N` equal those of segment 0.
2. Read blocks. With a known length, each block's length and `last` flag follow from §5.1; any
   byte after the last block is an error. Without a known length, read `B + 16` bytes per block;
   decide `last` only when either more data follows (then `last = 0`) or the stream ends (then
   `last = 1`). After `N` blocks, continue at step 1 with the next index.
3. At the end of the stream the last block must have authenticated with `last = 1`.

A reader holds at most one block in memory.

## 6. What the construction detects

| Attack | Detected because | Reference implementation reports |
|---|---|---|
| bit flip anywhere | AEAD tag; header and salt are in the AAD | `BlockAuthenticationFailed` or a header error |
| wrong key or file id | segment key and AAD depend on both | `BlockAuthenticationFailed` |
| reorder or duplicate blocks | `b` in nonce and AAD | `BlockAuthenticationFailed` |
| block from another file, version or upload | file id in AAD, file key and salt in the key | `BlockAuthenticationFailed` |
| reorder or duplicate segments | `segment_index` in header and key | `SegmentIndexMismatch` |
| drop the final block or segment | no block with `last = 1` before the end | `Truncated` |
| cut inside a block or header | length or tag | `Truncated` |
| append after the final block | `last = 1` already seen (or length known) | `TrailingData` |
| newer major version | header check before decryption | `UnsupportedVersion` |
| changed minor version or parameters | header in AAD | `BlockAuthenticationFailed` / `InvalidParams` |
| segments with different parameters | header check | `ParamsMismatch` |
| whole segment replaced by the same segment of an older upload of the **same** file version | — | not detectable by the stream alone |

The last row cannot happen when every version has a fresh file id and file key (§2), which is
required. As defence in depth the metadata SHOULD record each segment's salt or SHA-256 (the
storage layer computes the SHA-256 for remote verification anyway); a reader that pins the
recorded header detects the replacement. The operation schema 1 of the metadata model records
the SHA-256 of every segment blob in every version operation (mandatory there, META-MODEL §5).

### 6.1 Content digest attribute (`tdrive.sha256`, revision 5)

A drive client SHOULD record the SHA-256 of a file version's whole plaintext (the same function
as `p.res` in `photos.md`) as the node attribute `tdrive.sha256` with value
`01 ‖ version file id[16] ‖ sha256[32]` (49 bytes), set by a `SetMeta` operation that the
uploading client pushes right after the `CreateFile` or `NewVersion` that adds the version.

- The attribute is valid only while the embedded version id is the node's head version; readers
  MUST ignore it otherwise, and MUST ignore any other first byte or length.
- Clients that do not write it (all clients before revision 5) are conformant; their versions
  simply have no digest. Clients that do not know the key ignore it.
- It lets a client recognise identical content without downloading it.

## 7. Resume

To continue an interrupted upload of a segment blob whose stored length is `L`:

```
if L < 52: rewrite the segment from the beginning with a new header (new salt)
else:      k = min(⌊(L − 52) / (B + 16)⌋, N); truncate to 52 + k · (B + 16);
           read the stored header; continue with block k
```

The stored length may exceed what the writer saw acknowledged; truncating to a whole block
removes any partial block. If the truncated length equals the expected segment length, the
segment is complete. Encrypting block `k` needs only the file key, file id, header and
plaintext of block `k` — no state from block `k − 1`.
