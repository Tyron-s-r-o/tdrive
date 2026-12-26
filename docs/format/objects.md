# Packs, metadata objects, op-log hashes, upload envelopes, `format.json`

## 1. Pack blobs

Files smaller than 128 KiB and thumbnails are stored as entries of a pack blob (target size
16–64 MiB; the reference implementation closes packs at 32 MiB).

```
pack  = object header[8] (kind 0x02) ‖ entry ‖ entry ‖ …
entry = salt[32] ‖ XChaCha20-Poly1305(key, nonce, aad, plaintext)       |plaintext| + 48 bytes

okm        = HKDF-SHA256(ikm = entry key, salt = salt,
                         info = "tdrive/v1/pack-entry" ‖ object_id[16], L = 56)
key, nonce = okm[0..32], okm[32..56]
aad        = "tdrive/v1/pack-entry" ‖ object_id[16]
```

- Every entry has its own random 32-byte key (a file key, wrapped by its collection key like
  any other) and a 16-byte object id (for a file entry: its file id).
- An entry is addressed by `(pack blob id, offset, length)`, recorded in the encrypted
  metadata; `offset ≥ 8`. Reading an entry needs only those bytes.
- Entry plaintext is at most 1 MiB.
- There is no index and no framing: the pack's bytes do not show where entries begin.
- Entries are not bound to their pack or offset, so a pack could be compacted by copying entry
  bytes into a new pack and updating the metadata; nothing would be re-encrypted. **Version 1
  does not compact** (README §6.3): a pack blob is deleted only when every entry in it is dead.
  A server-side copy command (`copy-data@openssh.com`) has not been tested on the real Storage
  Box; an implementation MUST NOT rely on it, and a future compaction must use plain reads and
  writes unless that test is done.

## 2. Sealed metadata objects

Small objects encrypted under the metadata key: op-log operations, checkpoints and objects the
server stores for the client.

```
 0   8  object header, kind 0x04
 8   1  purpose
 9  24  nonce (random)
33   …  XChaCha20-Poly1305(object_key, nonce, aad, padded) ‖ tag[16]

object_key = HKDF-SHA256(metadata_key, "", "tdrive/v1/derive/object", 32)
aad        = bytes[0..9] ‖ label(purpose) ‖ context(purpose)
padded     = plaintext ‖ 0x80 ‖ 0x00 × z,  z ≥ 0 minimal so that |padded| is a multiple of 128
length     = 49 + 128 · (⌊|plaintext| / 128⌋ + 1)
```

| Purpose | Object | Label | Context |
|---|---|---|---|
| `0x01` | op-log operation (server `payload`) | `tdrive-op-v1` | `account_id[16] ‖ device_id[16] ‖ client_op_id[16]` |
| `0x02` | checkpoint `meta/heads/<device hex>-<revision>` (README §3, §6.1) | `tdrive/v1/obj/checkpoint` | `device_id[16]` |
| `0x03` | storage connection | `tdrive/v1/obj/storage-connection` | `account_id[16] ‖ version[8]` |
| `0x04` | device display name | `tdrive/v1/obj/device-name` | `account_id[16] ‖ device_id[16]` |
| `0x05` | snapshot locator | `tdrive/v1/obj/snapshot-locator` | `account_id[16] ‖ seq[8]` |
| `0x06` | share record (revision 6, `shares.md` §8) | `tdrive/v1/obj/share-record` | `account_id[16] ‖ share_id[16] ‖ version[8]` |

- For an op, `device_id` and `client_op_id` are the outer values the server returns; the
  server's limit of 64 KiB applies to the whole sealed object (plaintext ≤ 65 407 bytes).
  Other objects are limited to 1 MiB.
- For the storage connection, `version` is the version the server will assign
  (`expected_version + 1`), so an older blob cannot be served under a newer version.
- **Device display name (purpose `0x04`) is sealed after the server has assigned the device
  id.** Its context contains `device_id`, which a new device learns only from the answer to
  sign-up, sign-in or recovery. A client therefore signs in **without** a `display_name_ct` in
  the device descriptor and sets the name afterwards (`PATCH /v1/devices/{device_id}`).
  A name sealed with any other `device_id` does not open.
- **Checkpoint (purpose `0x02`).** The context is the device id only. The plaintext layout
  (schema 1) is META-MODEL §7: account, device, revision, position, chain hash, counter, written
  time, blob leases, retired flag; a reader checks that account and device inside equal the
  expected ones, and a retired checkpoint holds no leases. The reference implementation lists at
  most 60 000 leases per checkpoint (`MAX_LEASES`). TO BE SPECIFIED: whether a reader MUST also
  compare the revision inside with the revision in the object name (the envelope does not bind
  the name), and the behaviour when a checkpoint exceeds the lease limit; authoritative:
  `core/crates/tcore-meta/src/sealed.rs` (`Checkpoint::encode` / `decode` / `open`,
  `CHECKPOINT_SCHEMA`, `MAX_LEASES`) and the checkpoint reader in `core/crates/tcore-sync/src/engine.rs`.
- **Snapshot locator (purpose `0x05`).** The plaintext is "object id ‖ path" (META-MODEL §8).
  TO BE SPECIFIED: how the path is length-prefixed or terminated and its character set;
  authoritative: `core/crates/tcore-sync/src/engine.rs` (construction of the locator,
  `ObjectContext::SnapshotLocator`) and `core/crates/tcore-format/src/envelope.rs`.
- **Share record (purpose `0x06`, revision 6).** Stored opaque by the server for each share link
  so that every device of the account can list, copy, extend, revoke and clean
  up its links. The plaintext (version, the link's secret, the share's signing seed, kind, flags, times,
  manifest object id, title, item references) is `shares.md` §8; the whole sealed object is at most
  32 768 bytes. The context binds it to its share and, as for the storage connection, to the
  version the server assigns (`record_version`), so a record does not open for another share id or
  under a newer version.
- Unpadding: strip trailing `0x00` bytes, then one `0x80`; anything else is an error.
- A reader MUST check the purpose byte against the purpose it expects before decrypting.
- The plaintext encoding of operations (purpose `0x01`), checkpoints (purpose `0x02`) and
  snapshots is specified by the metadata model, META-MODEL.md §5, §7 and §8 (README §6), which
  is normative; it is not copied here. Larger metadata (snapshots) is stored in the content
  format (`content.md`) with a metadata blob key (`keys.md` §2). No log segments are written in
  version 1 (README §3).
- **Snapshot body (TO BE SPECIFIED).** META-MODEL §8 lists the sections of a snapshot (nodes,
  tombstones, versions, attributes, device chains, recent chain hashes) but not the byte-level
  record layout of each section, nor the content parameters (block size, segment size) a writer
  uses for snapshots. Authoritative until written down: `core/crates/tcore-meta/src/sealed.rs`
  (`SNAPSHOT_SCHEMA`, `SnapshotData::encode` / `decode`, `encode_tree`, `seal_snapshot`) and
  `core/crates/tcore-sync/src/spec.rs` (`content_params`, default `ContentParams::V1`).

## 3. Op-log hashes

As specified by the server specification §8.3, with SHA-256 as `H`:

```
payload_hash(p) = SHA-256(p)               p = the sealed op exactly as the server stores it
C_0             = SHA-256("tdrive-chain-v1" ‖ account_id[16])
C_n             = SHA-256(C_(n−1) ‖ n[8, little-endian] ‖ client_op_id[16] ‖ SHA-256(p_n))
```

`prev_device_op_hash` in an operation is the `payload_hash` of the same device's previous
operation. The client-side verification rules for the chain (gaps, forks, replays, rollbacks)
are META-MODEL §6.

## 4. Upload envelope (gateway, "seal on arrival")

In the Automatic photo-backup mode the gateway receives plaintext over HTTPS. At upload creation
it draws a file id and a file key, seals the key to the account's identity public key and
encrypts the body block by block, as it arrives, into ordinary content segments (`content.md`)
under that file id and key. It writes:

```
<name>.env        upload envelope (114 bytes)
<name>.s0, .s1 …  content segment blobs
```

```
envelope
 0   8  object header, kind 0x05
 8  16  file_id
24  90  wrapped key: scheme 0x02, purpose 0x04, context = file_id ‖ binding,
        binding = envelope bytes[0..8]
```

The client opens the envelope with its identity key, re-wraps the file key under a collection
key (purpose 3), records the segments in its metadata and moves the blobs. Content is never
re-encrypted. The gateway holds the file key and at most one block of plaintext in memory and
writes only ciphertext.

## 5. `meta/format.json`

Released clients verify this object but do not write it yet (README §4).

```json
{"manifest":{"format":"tdrive","version":{"major":1,"minor":0},
             "storage_id":"0b8c1e2a-…","revision":1,"created_at":1765000000,
             "content":{"block_size":1048576,"segment_blocks":256},
             "pack_threshold":131072},
 "mac":"<base64url without padding of 32 bytes>"}
```

- `mac = HMAC-SHA256(manifest_key, "tdrive/manifest" ‖ M)`, where `M` is the exact byte
  sequence of the value of `"manifest"` in the file (no re-serialisation; whitespace counts).
  Verify the MAC before interpreting any field. Files over 64 KiB are refused.
- Fields: `format` = `"tdrive"`; `version` = highest version written to this root; `storage_id`
  = random id of this root; `revision` = incremented by every rewrite; `created_at` = unix
  seconds; `content` = defaults for new files (each segment header is authoritative for its
  file); `pack_threshold` = files below this size are packed. Unknown fields are ignored.
- Rewrite with a temporary name and an atomic rename (`posix-rename@openssh.com`).

### 5.1 Version negotiation

| Manifest version vs. client | Client behaviour |
|---|---|
| same major, minor ≤ client's | read and write; may rewrite the manifest (to raise the minor before writing objects that need it) |
| same major, minor > client's | read and write objects of its own minor; MUST NOT rewrite the manifest; objects of unknown kinds or flags fail one by one; suggest an update |
| major > client's | MUST NOT read or write; ask for an app update |
| major < client's | only a client that still implements that major may open it; otherwise refuse |

### 5.2 Downgrade protection

Each device persists a high-water mark per storage root: `(storage_id, version, revision)`.
On every read of `format.json`, after the MAC:

- `storage_id` differs → refuse (another root);
- `(version, revision)` is lower, compared lexicographically → **rollback**: alarm, do not
  write;
- otherwise accept and raise the high-water mark.

A new device has no high-water mark; it SHOULD compare the version with the one recorded in the
encrypted metadata snapshot it bootstraps from.
