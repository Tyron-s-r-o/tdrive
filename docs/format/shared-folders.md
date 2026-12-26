# Shared folders between accounts (revision 1, 2026-12-23)

A shared folder of tDrive is a **space of kind `folder`** in the machinery of shared albums
(`shared-albums.md`): the same account signing keys and identity cards (§2 there), space keys,
key versions, 0x05 wraps and grants (§3), invites with the owner's one-tap Allow (§4), the
signed, hash-chained log with its verification, rollback floors and signed heads (§5), and the
objects on the owner's box (§7). Everything there holds unless this document says otherwise.
Reference implementation: `core/crates/tcore-space` (`state/tree.rs` for the folder rules).

## 1. What differs from an album

| | Album | Shared folder |
|---|---|---|
| Genesis body | no `space_kind` | `"space_kind": "folder"` |
| Invite link | `https://<host>/a/<id>#…` | `https://<host>/s/<id>#…` (same fragment) |
| Items | photos (`photo`/`video`/`live`) | `dir` and `file` with `name` and `parent` |
| Member permission | everyone `edit` | `read` or `edit` per member (`AddMember.perm`, `SetPermission`) |
| New version | `EditItem.files` | `EditItem.files` **with `base`** |
| Limit counts | inbox bytes of items and history | the same — trashed items and old versions included |

## 2. The kind (D1)

The genesis `MemberBody` carries `space_kind` (`"album"` or `"folder"`; absent = album). It is
fixed for the life of the space; `space_kind` in an `AddMember` is invalid, as is `perm` in a
genesis. A member records the kind its invite link announced (`/a/` album, `/s/` folder) and its
verifier refuses a genesis of another kind (`invalid space kind`, a hard stop like any invalid
membership entry). An album client (tPhotos) refuses `/s/` links; folder lists never show albums
and album lists never show folders.

## 3. Invite links

`https://<host>/s/<space id, 22 b64url>#<secret>.<owner account>.<owner ed25519 key>` — exactly
the album link of `shared-albums.md` §4 with the path `s/` (`/f/` is taken by tDrive's file share
links). Token, join MAC and the owner's Allow are unchanged. The owner's device seals the
permission the invite gives together with the invite secret (`nonce ‖ AEAD(…, secret ‖ perm)`,
one byte: 0 read, 1 edit), so a server cannot change what a member gets; at Allow the owner's
device writes that permission into the `AddMember` (an invite without one: `read`).

## 4. Permissions (D8)

- `AddMember.perm`: `"read"` or `"edit"` (absent = edit). Albums: must be absent.
- `SetPermission` = kind **0x08**, owner only, membership (clear) body `{"perm":"read"|"edit"}`,
  `subject` = an active member that is not the owner. Invalid in an album. Like `Leave`, its
  header's key version is not checked (the server applies it on acceptance).
- The verifier judges an `AddItem` / `EditItem` / `TrashItem` by its author's permission **at
  the entry's log position** (each member's permission history is kept, so an entry opened
  later — a new member replaying older entries — is judged the same). From a `read` member it is
  **Ignored** (deterministic, no effect anywhere). The owner is always `edit`.
- The server refuses those kinds and inbox uploads from a `read` member (`403 read_only`).

## 5. Items and the tree (D2, D7)

Item manifests (`shared-albums.md` §6) of a folder:

| Field | |
|---|---|
| `kind` | `"dir"` or `"file"` |
| `name` | 1–255 bytes UTF-8, no `/`, no control character (NUL, line breaks, tabs, …), not `.` / `..` |
| `parent` | 32 hex of a `dir` item; absent (or `""`) = the shared folder's root |
| `files` | `dir`: none; `file`: exactly one, role `original` (no thumbnail) |
| `modified_ms` | modification time of the content (Unix ms), optional |
| `from`, photo fields | not used (`from` is invalid) |

Rules, checked on the state at the entry's position (an entry that breaks one is Ignored):

- a parent exists, is a `dir` and is not in the trash (itself or a dir above it);
- depth ≤ 64 (children of the root are at depth 1); a move checks the deepest item it carries;
- a move never puts an item into itself or below itself (no cycles);
- an item id that exists or was purged cannot be added again.

**Names that collide** (same Unicode lower-case form in one parent) are all kept; when shown, the
item that took the name later (log position of the entry that gave it its current name and
parent) gets a number: `a.txt`, `a (2).txt`; a dir or a name without extension gets it at the
end (`Photos (2)`); a number already used by another item's real name is skipped. A shown name
is itself at most 255 bytes: a long name is cut (at a character) to make room for the number,
and an "extension" too long to keep beside it is not treated as one.

## 6. Edits, versions and conflicts (D5, D6)

`EditItem` of a folder: `name` (rename), `parent` (move; `""` = root), `files` + `base` +
`modified_ms` (new version). Caption, time and location fields are invalid in a folder. An item in
the trash (or below a trashed dir) cannot be edited.

- A new version (`files`) **must** carry `base` = the file id (32 hex) of the current `original`.
  A base that is not current — or missing — makes the entry Ignored (`stale base`). The replaced
  file goes to the item's history (who wrote it and its time are kept); nothing is overwritten.
- An honest writer builds its entry on the newest head (the log's compare-and-swap, `409
  log_conflict`); when the current version is no longer its base it writes an `AddItem` **conflict
  copy** instead, in the same parent (the root if that is gone): `"<stem> (conflict – <writer>)<.ext>"`,
  writer = the local part of its e-mail address. Restoring an old version is a new version with
  that content (the owner reuses its objects; a member whose old version is the owner's writes
  the content again, as members may name inbox objects only).
- `TrashItem` (any `edit` member) hides the item and everything below it; `RestoreItem` (owner)
  brings them back — to the root when the item's dir is gone or in the trash;
  `PurgeItem` (owner) removes the item and everything below it for good; the owner's device then
  deletes their objects that no other item names.

## 7. Content

Files are content objects (`content.md`): members' new files in 1 MiB blocks × 8 per segment
(8 MiB segments), every segment its own object — the owner writes `spaces/<id>/c-<file id>.s<k>`
on its box, a member `PUT`s `inbox/c-<file id>.s<k>` through the server. A shared drive folder
hard-links the segments of every version and re-encrypts packed small files (as albums).

- **Upload resume.** The writer keeps a journal on its device (sealed under a key from its master
  key: it holds the file key) keyed by space, source path, size and modification time, with each
  segment's name, size and SHA-256 written **before** the segment is sent. A later call keeps the
  segments the storage holds (the owner: its box; a member: `GET /v1/spaces/{id}/inbox?after=`,
  which lists only the member's own uploads) and continues the encryption at the next segment
  under the same file key; nothing already stored is sent again. An inbox `PUT` of an existing
  name is `409` (the journal is then dropped and the upload starts over). A member's resumed
  upload checks once more, before it announces the file, that the segments it kept are still
  listed (else it starts over): the owner's device releases uploads nobody announced after
  three days — never a segment of a file that has a younger segment (an upload in progress).
- **Download resume.** Segment by segment, in ranges of 8 MiB, resumed within the segment; the
  whole segment is checked against the manifest's SHA-256 **before** it is decrypted; plaintext
  goes to `<dest>.part`, the file appears at `dest` only when complete (rename).

## 8. Limit (D9)

`InfoBody.contribution_limit` is the folder's limit for members' bytes: the stored size of every
inbox object a current item names — current versions, old versions in history and items in the
trash. Purged items no longer count. The server's reservation of inbox bytes is unchanged.

## 9. Change feed (D10)

Every item carries `changed_seq`, the log position of the last entry that changed how it is shown:
its own add/edit/trash/restore, a trash/restore/move of a dir above it, or a change of the names
it collides with. Purged items leave a tombstone (`item → seq`). For an anchor `since`:

- `updated` = items shown whose `changed_seq > since`;
- `deleted` = items not shown (trashed, below a trashed dir) whose `changed_seq > since`, and
  tombstones with `seq > since`;
- the new anchor is the head's sequence number.

## 9a. The owner's drive folder stays in place (2026-12-23)

Sharing a drive folder does not move it: the folder node keeps its parent and name and gets the
drive attribute `tdrive.space` (a sealed `SetMeta`, value = the 16-byte space id). Its drive
children are published into the space — each file as an `AddItem` with its oldest version
followed by one `EditItem` (with `base`) per newer version, so the drive history becomes the
item history — and then removed from the drive tree by `Trash` + `Delete` in the same batch as
the `SetMeta` (nothing remains in the drive trash; the space's segments are hard links of their
own). Clients show the folder's content from the space and refuse drive creates/moves into it.
The publisher keeps a device-local journal (drive node → item, newest version carried) and runs
passes until nothing changed, so an interrupted share continues and late edits are carried over.
The folder is linked (and its drive children removed) only right after a pass that found
everything published; a folder that keeps changing is not linked (the call fails and can be
repeated). A folder that contains a shared folder cannot be shared; a drive item cannot be
restored from the trash into a linked folder.

Stopping the share (owner) first sets every member to `read` (`SetPermission`: from that log
position on no member write takes effect, so the tree is final), removes the attribute, writes
the space's whole tree back under the folder as normal drive items (downloaded and imported
again), and deletes the space; a journal (item → drive node, versions written) makes it
resumable. Every file comes back with its history: the oldest version is imported, each newer
one is written as a new drive version of the same file. Items in the folder trash are written
back too and then moved to the drive trash (deepest first), where they can be restored. The space
of a folder is deleted only this way: deleting it like an album (which deletes its objects) is
refused for a folder that holds files, is linked to a drive folder, or that this device recorded
as a folder when its log cannot be read. The link journals are sealed like the upload journal,
with the label `tdrive/v1/space/link-journal` (device-local).

Drive items inside a linked folder (written by an owner device that had not synced the link, or
created in the instant of the link) are redirected: any owner device that sees them publishes them
into the space's top level as for a share (a journal per folder, label as above) and then removes
them from the drive with `Trash` + `Delete`, only while the folder is still linked to that space.

The owner's devices read a shared folder's objects straight from the owner's box (the physical
paths of §3), not through the server, and with the server unreachable they list and read from the
state they verified; members read through the server.

## 10. Labels

No new labels. The invite seal reuses `tdrive/v1/space/local-invite`; the upload journal is sealed
with a key derived from the metadata key with `tdrive/v1/space/upload-journal` (device-local; not
in the prefix-free set of wire labels). The labels of `shared-albums.md` §8 stay prefix-free.
