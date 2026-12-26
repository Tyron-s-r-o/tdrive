# tDrive metadata model, version 1 (normative)

Status: draft 1, 2026-12-08. Reference implementation: `core/crates/tcore-meta`
(`op`, `apply`, `verify`, `sealed`) and `core/crates/tcore-sync` (engine). MUST / SHOULD / MAY as in RFC 2119. Identifiers are 16 raw bytes in
every hash, AAD and encoding ([README.md](README.md) §1).

## 1. Principle

The server orders sealed operations ("ops") and cannot read them. Every device applies the same
verified log, in log order, with the deterministic function of §4. Convergence follows from
determinism; there is no merge step and no central lock.

Every op carries its author's view (`base_seq`). **An op never destroys or hides state its author
had not seen. State that would be lost that way is *rescued*, never dropped.** Names and
positions are last-writer-wins in log order. A content conflict keeps both versions.

## 2. Identifiers, stamps, visibility

- A node (file or folder) has a random id (UUID v4 bytes), never changed by renames or moves and
  never reused. The root is the all-zero id; it cannot be renamed, moved, trashed or deleted.
- A version is identified by the file id of its content object (fresh per version).
- The **stamp** of an op is `(seq, device, counter)`: its log position and its author's device
  counter. For an op still in the author's outbox, `seq` is `2^64 − 1` (local view only).
- An op `X` with `base_seq = b` authored by device `d` as its counter `c` has **seen** a stamp
  `s` iff `s.seq ≤ b` or (`s.device = d` and `s.counter < c`).

## 3. State

- **Live node**: id, kind (folder | file), parent (a live folder; the root is its own parent),
  name, stamps `created`, `placed` (op that put it under its current parent: create, move, rescue,
  restore), `content` (files: op that set the head version), head version (files), own trash mark
  (`stamp`, author's clock `at_ms`) or none, attributes (key → bytes).
- A node is **in the trash** if it or an ancestor has an own trash mark.
- **Tombstone** of a permanently deleted node: id, kind, last parent, last name, `deleted` = stamp
  of the deleting op. Tombstones are kept for ever (late ops of long-offline devices are resolved
  with them).
- **Versions** of a file: every version ever added, oldest first (no pruning in v1).
- A node is **unseen by X** iff `placed` or (if any) `content` is not seen by X.
- `visible(n)`: starting at `n` (following tombstone parents while `n` is deleted; skipping
  files), the nearest live folder that is not in the trash: below the topmost trashed folder on
  the path, its parent.
- **Name keys**: `NFC(lower(NFC(name)))`. Among the children of a folder that have no own trash
  mark, keys are unique. A name that collides is replaced by `stem (conflict)ext`, then
  `stem (conflict 2)ext`, … (first free one; `ext` = from the last `.` not at position 0;
  stem shortened to stay within 255 bytes).
- **Stored names** are sanitised identically everywhere: NFC; `/` and control characters → `_`;
  empty → `unnamed`; `.`/`..` → `_`/`__`; at most 255 bytes (cut at a character boundary).
- **Content digest attribute** `tdrive.sha256` (format revision 5, `docs/format/content.md`
  §6.1): `01 ‖ version id ‖ SHA-256 of the plaintext`, written by the uploading client as a
  SetMeta right after its CreateFile/NewVersion, in the same outbox transaction. Readers use it
  only while the embedded version id is the head (a NewVersion by a client that does not write
  it leaves a stale value, which then reads as "no digest"). Clients use it
  to decide "identical" without downloading. Local only, not a rule: `submit_intents_atomic`
  and `replace_file` record a batch all or nothing (one rejected intent rolls the transaction
  back), and `replace_file` checks the file's head version under the engine lock. Replace =
  Trash(old) + CreateFile(new) in one batch, or, for this device's own upload that has not
  reached the storage, dropping its unsent changes + CreateFile. Pinned outcomes
  (`tcore-app/tests/upload_conflicts.rs`): another device's edit of the replaced file that had
  not seen the trash takes it out of the trash (edit wins) under `stem (conflict)ext`, next to
  the new file; a file created in a folder another device trashed without seeing it is rescued
  to the folder's parent.
- **Local change journal** (schema version 7, `tcore-meta/src/db/changes.rs`): each
  profile's database records which nodes changed in its listed tree (remote tree, local
  overlay, digest attribute, end of a pending upload) under a growing local position, so the
  File Provider and Spotlight can ask "what changed since anchor N". Local bookkeeping only: it
  is never synced, not part of the op log, the snapshot or any format, and two devices' positions
  have nothing in common. Pruned to the newest 100 000 nodes; an older anchor expires and the
  reader enumerates again.

## 4. Rules (op applied at stamp S by author view `seen`)

| Op | Rule |
|---|---|
| CreateFolder / CreateFile `{node, parent, name[, version]}` | `node` exists (live or tombstone): no-op. Parent live folder, not in trash or in a trash X has seen → create there. Parent in a trash X has **not** seen → create at `visible(parent)` (rescue). Parent is a file → `visible(parent's parent)`. Parent deleted and X **saw** the deletion → drop: tombstone `node` with the parent's `deleted` stamp. Parent deleted, unseen → `visible(parent)` (rescue). Unknown parent → root. Stamps `created = placed = content = S`. |
| NewVersion `{node, base, version}` | Live file in a trash X has not seen at all → take it out (clear own mark, move to `visible`) first. Then: head = `base` → add version, head = it, `content = S`. Otherwise **content conflict**: new file `conflict_id = SHA-256("tdrive/v1/conflict-node" ‖ client_op_id)[0..16]` (UUID v4 bits set) next to it named `conflict(name)` holding the version. Tombstone seen by X (or a folder) → drop. Tombstone unseen → resurrect the file at `visible(last parent)` with only this version. Unknown → no-op. |
| Rename `{node, name}` | Live, not root → set name (collision rule; nodes with an own trash mark are outside the namespace and keep the name as given). Else no-op. |
| Move `{node, parent, name?}` | No-op if: node not live or root; parent not a live folder; parent equals or lies below node (**cycle**); parent in a trash X has not seen. Otherwise: if node has an own trash mark X has not seen, clear it (moving a node someone else trashed meanwhile takes it out). `placed = S`; name (given or current) with the collision rule. |
| Trash `{node}` | No-op if not live, root, already own-marked, or its `content` unseen by X (edit wins). Otherwise rescue every member of its subtree that is unseen by X (not descending into members with their own trash mark) to `visible(node's parent)`, `placed = S`; then set the own mark `(S, authored_ms)`. |
| Restore `{node}` | No-op if not live, root, or not in the trash. Clear own mark; if the parent is a live folder not in the trash, stay (collision rule); else move to `visible(parent)`, `placed = S`. |
| Delete `{node}` (permanent) | No-op if: not live, root; not in the trash (**restore wins over delete**); the nearest trash mark on its path unseen by X; node itself unseen by X (edit wins). Otherwise: members unseen by X (with their own trash mark or not) are rescued to `visible(node's parent)`; every other node of the subtree becomes a tombstone with `deleted = S` (children first); its versions and their blob references go. |
| SetMeta `{node, key, value?}` | Live → set/remove (last writer wins). Else no-op. |

Consequences (each covered by a hand-written test in `tcore-meta/tests/rules.rs`):

- Concurrent renames / moves: the later in log order wins; a rename and a move compose.
- Concurrent moves that would form a cycle: the later one is a no-op. No orphans are possible:
  every live node's parent is a live folder, because deletion tombstones whole subtrees and
  rescues what it may not delete.
- Edit vs. delete: an edit (new version, create inside, move inside) the deleter or trasher had
  not seen survives, outside the trash.
- Delete vs. move-into: a move into a folder in an unseen trash, or into a deleted folder, is a
  no-op (the node stays where it was); a member placed into the trash after the deleter's view is
  rescued by the delete.
- Same-name creation: deterministic suffixes, also across case and Unicode normalisation.
- **"(conflict)" copies** arise only from NewVersion whose `base` is not the head at apply time.

Local view: the outbox replayed over the remote tree in *projected sealing order* (sealed ops by
counter, then unsealed ops in authoring order) with pending stamps. Intents are validated against
the local view; a node that exists there only as the prediction of a pending op's conflict copy
MUST NOT be the target of a new intent (the final log may not create it).

## 5. Op encoding (schema 1)

Plaintext sealed with `docs/format/objects.md` §2 purpose 1. Big-endian; strings `u16` length ‖
UTF-8 (names ≤ 1024 bytes in an op, cut to 255 when applied); byte strings `u32` length; options
`0x00` | `0x01` ‖ value; lists `u32` count. The decoder MUST reject anything else (unknown tags,
non-0/1 option bytes, bad UTF-8, trailing bytes), so each value has one encoding.

```
record  = 0x01 ‖ account[16] ‖ device[16] ‖ counter u64 (≥ 1) ‖ prev_device_op_hash[32]
          ‖ base_seq u64 ‖ base_chain_hash[32] ‖ authored_ms u64 ‖ op
op      = 0x01 node[16] parent[16] name                         CreateFolder
        | 0x02 node[16] parent[16] name version                 CreateFile
        | 0x03 node[16] opt(base_version[16]) version           NewVersion
        | 0x04 node[16] name                                    Rename
        | 0x05 node[16] parent[16] opt(name)                    Move
        | 0x06 node[16]                                         Trash
        | 0x07 node[16]                                         Restore
        | 0x08 node[16]                                         Delete
        | 0x09 node[16] key(str ≤ 64) opt(bytes ≤ 4096)         SetMeta
version = file_id[16] ‖ size u64 ‖ modified_ms u64 ‖ collection_id[16] ‖ epoch u32
          ‖ wrapped_file_key(bytes ≤ 256, purpose 3 of keys.md) ‖ content
content = 0x01 block_size u32 ‖ segment_blocks u32 ‖ count u32 ‖ (blob[16] ‖ sha256[32])×count
        | 0x02 pack_blob[16] ‖ offset u64 (≥ 8) ‖ length u32 (= size + 48)
```

- Segments: `count` MUST equal the layout's segment count for `size`; `sha256` is the SHA-256 of
  the whole segment blob as verified on storage (mandatory in schema 1). A sealed op is ≤ 64 KiB, so one version lists ≤ ~1,300 segments
  (≈ 340 GiB at 256 MiB segments); larger files need a segment-list object (future schema).
- Pack entries: the entry's object id is the version's file id.
- A record of a schema other than 1 is `UnsupportedSchema`: the device MUST stop applying (an
  op cannot be skipped without breaking determinism) and ask for an update.

## 6. Verification (client side of the client-side checks)

Per op, in this order; any failure halts remote application for the account (persisted; local
changes continue in the outbox; only an explicit user action resumes):

1. `seq = applied + 1` (else `gap` / `unexpected_seq`).
2. AEAD with AAD = account ‖ *outer* device ‖ *outer* `client_op_id` (`forged`); decode
   (`malformed`, `unsupported_schema`); inner account = ours, inner device = outer.
3. Device chain: `counter = last + 1` and `prev_device_op_hash = payload_hash(last)`. Counter
   below: an exact duplicate (same payload hash remembered for that counter — a stale retry after
   server compaction) is chained but not applied; another payload is `device_fork`; a forgotten
   counter is `replay`. Counter above: `device_gap`.
4. `base_seq < seq`; `base_chain_hash = C_base_seq` (`base_chain_mismatch` = fork). Bases older
   than the device's chain history (it bootstrapped from a snapshot) are accepted unverified and
   counted.
5. Own ops: must be one this device sealed, same id and payload, at the acknowledged position
   (`own_op_mismatch`); an own op with no record is `local_state_rolled_back`.
6. `C_seq = SHA-256(C_{seq−1} ‖ seq_le64 ‖ op_id ‖ SHA-256(payload))`, persisted per position.
7. Heads: a head or compaction point below the highest position the server has vouched for
   (verified, or reported as head in any authenticated response) is `head_rollback`;
   an acknowledgement at a position that contradicts verified history is `ack_invalid`.
8. Checkpoints (§7): revision below the high-water mark (`checkpoint_rollback`); own checkpoint
   ahead of local state, or own retired (`local_state_rolled_back`); a checkpoint at a position
   the server does not serve (`withheld`, compared with a head fetched *after* reading); chain
   hash differs at a position both know (`checkpoint_fork`); positions ahead are kept as
   commitments and checked when reached. A device's checkpoints disappearing from the box is
   `checkpoint_rollback`.

Session gates: a device MUST NOT seal or write to the box before, in the same process run, it has
read the checkpoints (its own included) and caught up with the server. After a submission whose
outcome is unknown (error, lost response) it MUST catch up again before resending: after server
compaction a resend would be appended a second time.

## 7. Checkpoints with leases

Object `meta/heads/<device hex>-<revision, 20 digits>`, envelope purpose 2 (context = device id):

```
0x01 ‖ account[16] ‖ device[16] ‖ revision u64 ‖ seq u64 ‖ C_seq[32] ‖ counter u64 ‖ written_ms u64
     ‖ count u32 ‖ leased_blob[16]×count ‖ retired u8
```

- Every revision is a **new object**; the writer deletes its own older revisions only after a
  newer one is confirmed written. A late write of an older revision therefore never replaces a
  newer one. Readers take the highest revision per device. The revision counter is persisted
  before the write.
- `leases`: blobs the device uploaded or is about to upload for ops not confirmed at `seq`. A
  blob is leased in a written checkpoint **before** its upload starts and released only after
  its op is applied (or abandoned).
- Written at most every 5 minutes while state changes, and whenever new leases must be
  published; read at session start, at least hourly, and by garbage collection.
- **Removed devices** are *retired*, not deleted: a final checkpoint with `retired = 1`, no
  leases, a revision above the last one seen (written by the device at sign-out, or by any other
  device when the user removes it). Retired checkpoints stay on the box for ever: their
  commitment still detects forks; they no longer hold back garbage collection. A device that
  finds its own checkpoint retired stops. A checkpoint that vanishes is an alarm, so deleting
  one cannot hide a device.

## 8. Snapshots and restore without the server

Object `meta/snapshot-<seq, 20 digits>-<object id, 32 hex>`, content format (`content.md`) under
`blob_key(object id)` with file id = object id. The object id is in the name so a device that has
only the box and the master key can derive the key; it is random and leaks nothing.

```
"tdrive-snapshot\0" ‖ 0x01 ‖ account[16] ‖ seq u64 ‖ C_seq[32] ‖ writer[16] ‖ written_ms u64
‖ nodes (sorted by id) ‖ tombstones ‖ versions (by node, oldest first) ‖ attributes
‖ device chains (device, last counter, last payload hash) ‖ recent chain hashes (≤ 4,096)
```

Registered with the server through a locator (purpose 5: object id ‖ path). Restore: list
`meta/`, take the highest `seq` (≥ the server's `compacted_through` when catching up), check
account and seq inside, check the recent chain hashes against what the device holds, import,
continue the log from `seq`.

## 9. Garbage collection (safety argument)

A blob B is deleted only if all hold, established in this order:

1. B is listed on the box (`t1`).
2. Checkpoints of all devices are read (`t2 > t1`), then the server head is fetched (`t3 > t2`)
   and verified against them; the collector has applied at least that head **and** the
   position of every checkpoint whose leases it uses (the newest read, which may be newer than
   the verified one).
3. B is in no lease of a non-retired checkpoint, no lease/upload/outbox op of the collector.
4. B is not referenced by the collector's remote tree, and if it was referenced, every
   non-retired device's checkpoint is at or past the position that released it (if never
   referenced here: past the collector's snapshot import point).
5. A snapshot at or past the collector's position is on the box.

Why no device can still need B: v1 ops reference only blobs their author uploaded for that op
(claim C1). If device X will submit or has submitted an op referencing B: X leased B in a
checkpoint before uploading it; B was listed at `t1`, so the lease was on the box before `t1 <
t2`. X removes the lease only after applying its op at position `s` and writes it in a checkpoint
with `seq ≥ s`; then (2) forces the collector to `≥ s` with the same chain (else it halts), so B
is referenced in its tree (or released by a later op, which (4) makes every device acknowledge).
The leases and the positions MUST come from the same checkpoint reads: a newer read can show a
lease already released for an op the collector has not applied yet.
If X abandoned the op, it removed it from its outbox before releasing the lease, so it never
submits it. Late writes of older checkpoint revisions cannot hide a lease (§7). Under a fork that
no op has crossed yet, (4) still holds: a release in one history is not acknowledged by devices
of the other history (their checkpoint chain disagrees or is behind). (5) keeps the newest
snapshot restorable. Pack blobs are deleted only as a whole (no compaction in v1; `copy-data`
is not used).

## 10. Box object names

All ids in names are 32 lower-case hex digits; positions and revisions 20 decimal digits:
`blobs/<b0>/<b1>/<id>`, `packs/<b0>/<id>`, `meta/heads/<device>-<revision>`,
`meta/snapshot-<seq>-<object id>`. Every name is safe on case-insensitive file systems and in the
Storage Box restricted shell.

## 11. Viewer devices (read-only) (added 2026-12-19)

A **viewer** is a device whose profile has the role `viewer` (the Apple TV). The role
is fixed per profile directory (recorded in its database at creation; opening it with the other
role is refused). A viewer:

1. **Never writes to the box.** No checkpoint (§7), no snapshot (§8), no upload, no thumbnail,
   no deletion (no garbage collection, §9; no trash purge), no retired checkpoint for itself at
   sign-out or for another device. Its client refuses every writing storage call below the
   facade as well.
2. **Never seals an op.** Every intent is refused before anything is recorded; an outbox row it
   finds (recorded before it became a viewer) is never sealed or submitted. It never registers
   a snapshot or calls another server route that changes the account.
3. **Verifies like any device.** §6 applies unchanged (chains, heads, checkpoints of the other
   devices, session gates); a halt is a halt.
4. **Is not in the garbage-collection acknowledgement set.** §9 counts only devices with
   non-retired checkpoints; a viewer has none, so a viewer that is behind or unused for weeks
   does not hold collection back.
5. **May observe content disappearing.** A blob, pack or thumbnail it reads may have been
   collected after an op it has not applied yet released it. It MUST treat a missing object as
   "not found" (no thumbnail for a missing thumbnail), never as tampering, and recheck after
   catching up. Integrity failures of objects that *are* there keep their meaning.
6. **Rebuilds a lost database under the same device id.** With its secrets intact (session,
   master key, storage connection) it starts from an empty database, replays or bootstraps
   (§8) and continues; §6 rules 5 and 8 cannot fire because it has no own ops and no own
   checkpoint.
7. **Mirrors its floors** (highest head, compaction point, key bundle and storage connection
   versions seen) in its secret store and takes the higher of that copy and `floors.bin` at
   start, so a purged profile directory does not lower them before the first server answer.
8. **Bounds box access by server contact**: after 24 hours without a
   successful authenticated server request it stops every box access until one succeeds; on
   `401` or WebSocket close `4401`/`4403` it wipes its profile and secrets.

Safety argument. The guarantees of §6–§9 for the other devices rest on what each device
*authored*: leases protect blobs it uploads (§7, §9 claim C1), checkpoints commit its counter and
chain, snapshots it wrote must stay restorable. A viewer authors none of these: no op references a
blob it uploaded, no lease of its can be released early, no commitment of its can be needed to
detect a fork of its own ops (it has none), and the snapshots it relies on are written and kept by
full devices. Leaving it out of the acknowledgement set and out of the checkpoint set therefore
weakens nothing for the other devices; the only cost is rule 5, which it bears itself. Fork
detection against the server still works for the viewer through the other devices' checkpoints
(rule 8 of §6).

The role is a **client policy, not a cryptographic restriction**: a viewer holds the same master
key and box credentials as any device (E1). The server-side device role
`viewer` only limits what its session may do on the server; a modified
viewer can still write to the box (a known limit).
