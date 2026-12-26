# Shared albums between accounts (revision 2, 2026-12-22)

A library album of one account (the **owner**) shared with other accounts (**members**). The
photos stay once on the owner's storage and are never re-encrypted; the server cannot read them.
Reference implementation: `core/crates/tcore-space` (formats, verifier), `tcore-crypto` (wrap
purpose 0x05, signing seed), `tcore-app/src/spaces/` (the client), `server/src/spaces/`.

Conventions as in [`README.md`](README.md): `‖` concatenation, ids are 16 raw bytes, integers
big-endian, base64url without padding in JSON and links.

## 1. Overview

| Piece | Where | Who can read it |
|---|---|---|
| Album key `AK_v` (random, per key version `v`) | sealed to every member's X25519 key, owner included (§3.3) | members holding a grant of `v` |
| Shared log: signed, hash-chained entries | server (`space_log`) and every member device | clear header: server; bodies: `AK_v` holders |
| Item manifests (file ids, sizes, segment hashes, file keys wrapped under `AK_v`) | encrypted log bodies | members |
| Album objects: hard links of the owner's library segments, re-encrypted thumbnails and small files | `spaces/<space id>/` on the owner's box | ciphertext; the server streams it to members |
| Contributions | `spaces/inbox/<space id>/` on the owner's box (written by the server) | ciphertext |

## 2. Account signing key and identity card

```text
ed25519 seed = HKDF-SHA256(MK, "", "tdrive/v1/derive/identity-ed25519")
card         = account_id[16] ‖ x25519_pk[32] ‖ ed25519_pk[32] ‖ sig[64]          (144 bytes)
sig          = Ed25519(seed, "tdrive/v1/space/card" ‖ account_id ‖ x25519_pk ‖ ed25519_pk)
```

`x25519_pk` is the existing identity key (`keys.md`). Verification uses RFC 8032 strict
verification (`verify_strict`) and refuses weak keys; a low-order X25519 key is refused. The master
key never changes, so an account's card never changes: a different card for an account seen
before is never legitimate.

**Pins (TOFU, hard stop).** Each profile keeps the first card it saw per account. Any later card
with other keys for that account is `KeyChanged`: the album stops (status *Blocked*) until a
person compares the safety code again and accepts the new key explicitly.

**Safety code.** `fingerprint(card) = SHA-256("tdrive/v1/space/safety" ‖ account_id ‖ x25519_pk ‖
ed25519_pk)`; its first 30 bytes as six 5-byte big-endian numbers, each `mod 100000` as 5 digits
(30 digits). The safety code of two accounts is both fingerprints, the smaller first (60 digits),
shown in 12 groups of 5.

**Link code.** Before the owner's card is known, a member sees the owner's code from the invite
link: `SHA-256("tdrive/v1/space/link-fp" ‖ owner account ‖ owner ed25519_pk)`, first 30 bytes as
six 5-byte numbers `mod 100000` (30 digits); the owner's apps show the same number as "your
code". Comparing codes is optional; a device may mark a card *verified* (kept per card
fingerprint, so a changed key is never verified). When a key change blocks an album, the device
keeps the card that caused it and shows the safety code of that **new** card; accepting pins it.

## 3. Album key and file keys

### 3.1 Key versions

Version 0 is drawn at genesis. Removing a member (`RemoveMember`) or a rotation (`Rotate`) draws
`AK_{v+1}` and grants it to every remaining member. New items use the newest version; older items
stay under their version (re-wrapping them would add nothing: a removed member already knows
their file keys). New members receive grants of every version so far.

### 3.2 Wrap purpose 0x05

| purpose | wraps | under | AAD label | context |
|---|---|---|---|---|
| 0x05 | file key | `AK_v` | `tdrive/v1/space/file-key` | `space_id ‖ v (u32) ‖ item_id ‖ file_id` |

The blob is the symmetric wrapped-key format of `keys.md` (82 bytes). A wrapped key moved to
another album, key version, item or file fails authentication. The file key is the one the
owner's library already uses for that content version (`unwrap` with the collection key, `wrap`
again under `AK_v`): the content is not touched.

### 3.3 Grants

```text
grant = seal(member x25519_pk,
             AAD = "tdrive/v1/space/grant" ‖ space_id ‖ v ‖ member account_id ‖ owner ed25519_pk,
             AK_v)
```

`seal` is `keys.md` §sealing (`tdrive/v1/seal`). The AAD binds the album, the version, the
recipient and the owner's signing key, so a grant cannot be opened as a gateway key or pairing
challenge, and a grant sealed by anyone else is refused (the entry carrying it must also be
signed by the owner, §5).

### 3.4 Album metadata key

`meta_v = HKDF-SHA256(AK_v, "", "tdrive/v1/space/meta" ‖ space_id ‖ v)`; encrypted entry bodies are
`nonce[24] ‖ XChaCha20-Poly1305(meta_v, nonce, AAD = entry header, JSON)`.

## 4. Invites

```text
link      = https://<host>/a/<space_id b64>#<secret b64>.<owner account b64>.<owner ed25519_pk b64>
token     = HKDF-SHA256(secret, "", "tdrive/v1/space/invite-token" ‖ space_id)
mac key   = HKDF-SHA256(secret, "", "tdrive/v1/space/invite-mac"   ‖ space_id)
join MAC  = HMAC-SHA256(mac key, "tdrive/v1/space/join" ‖ space_id ‖ member card)
```

The secret is 32 random bytes; the fragment never reaches the server. The same text is the QR
code. `http://` is accepted only for `127.0.0.1`, `localhost` and `[::1]` (development).

1. The owner's device registers `SHA-256(token)`, an expiry (≤ 7 days) and the secret sealed for
   the owner's own devices: `nonce[24] ‖ XChaCha20-Poly1305(blob_key(invite id), AAD =
   "tdrive/v1/space/local-invite" ‖ space_id ‖ invite_id, secret)` (`blob_key` of the account's
   metadata key, `keys.md`). The server stores this blob and hands it back with join requests; it
   cannot open it. Every full device of the owner can.
2. The member's app pins the owner's signing key from the link (refusing it if the account was
   pinned with another key), and sends `{space_id, token, card, join MAC}`. The server checks the
   token's hash, that the card is self-signed and is the caller's own account, and stores a
   pending join.
3. Any of the owner's devices lists the request (with the e-mail and the 60-digit safety code),
   checks the MAC with the secret and the card against its pins, and appends `AddMember` **only
   after the person taps Allow** (a request whose card conflicts with a pin is shown as a key
   change and needs an explicit accept after comparing the code). A server without the secret
   cannot make a valid MAC for a card of its own, so it cannot put its key in the album; a request
   that fails the MAC is declined automatically. The server accepts `AddMember` only for a pending
   request of an invite that is still valid; revoking an invite drops its requests.
4. The member's verifier refuses a genesis not signed by the pinned owner key.

## 5. The shared log

### 5.1 Entry

```text
0    4  magic "TDSE"           34  16  author account
4    1  version = 1            50  16  author device
5    1  kind                   66  16  subject account (membership kinds; zero otherwise)
6   16  space_id               82  32  prev_hash (zero for genesis)
22   8  seq (0, 1, 2, …)       114  4  body_len
30   4  key version v          118  …  body
                               end 64  Ed25519 by the author over "tdrive/v1/space/entry" ‖ header ‖ body
chain hash = SHA-256("tdrive/v1/space/chain" ‖ whole entry)
```

Bodies are at most 256 KiB; the server takes at most 128 KiB per entry from members other than
the owner, 512 MiB of log per album and 64 MiB per member and album.

### 5.2 Kinds

| kind | name | who | body | effect |
|---|---|---|---|---|
| 0x01 | Genesis | owner, seq 0, v 0 | clear: `{card, grants:[v0 to owner]}` | owner is a member |
| 0x02 | AddMember | owner | clear: `{card, grants:[v 0…current], label?}` | subject joins |
| 0x03 | RemoveMember | owner | clear: `{grants: new v to every remaining member}` | subject removed, `v+1` |
| 0x04 | Rotate | owner | as 0x03, subject zero | `v+1` |
| 0x05 | Leave | the member itself | `{}` | subject (= author) leaves; the owner's next sync appends `Rotate` |
| 0x06 | Close | owner | `{}` | nothing may follow |
| 0x07 | SetInfo | owner | encrypted `{title, contribution_limit, owner_ref?}` | `owner_ref`: the library album, sealed for the owner's devices (`blob_key(SHA-256("tdrive/v1/space/album-ref" ‖ space_id)[0..16])`, AAD `tdrive/v1/space/album-ref`) |
| 0x10 | AddItem | any member | encrypted item manifest (§6) | |
| 0x11 | EditItem | any member | encrypted `{item, caption?, taken_ms?, loc?, files?}` | new files replace the role, old ones kept in history |
| 0x12 | TrashItem | any member | encrypted `{item}` | album trash |
| 0x13 | RestoreItem | owner | encrypted `{item}` | out of the trash |
| 0x14 | PurgeItem | owner | encrypted `{item}` | gone for everyone |

### 5.3 Verification (every device, the owner's too)

An entry is accepted only if: it names this album; (a genesis that the owner account signed with
a key other than the pinned one is a key change, not a bad signature); `seq = head + 1` and `prev_hash = hash(head)`;
the album is not closed; its author is an active member and the signature verifies with the
author's card from the log (genesis: the owner key pinned from the invite or the owner's own
key); owner-only kinds come from the owner; membership rules hold (subject, key versions, exactly
one grant per remaining member on rotation, grants of every version on add); every card passes
the pins.

An encrypted entry whose header names another key version than the current one is treated like
an invalid body below: it stays in the chain and has no effect. (The server cannot check the key
version, so any member can get such an entry into the log; refusing it would stop the album for
everyone.) A `Leave` is accepted whatever key version its header carries, for the same reason:
the server has taken the member out by then.

The body of an encrypted entry is applied on the state at its position. If it does not
authenticate or is not valid there (an edit of a purged item, a member's file outside the inbox,
a contribution over the limit), the entry stays in the chain and **has no effect** — the same on
every device, so one bad member entry cannot block the album. Entries encrypted under a version
the device does not hold yet (before it joined) wait until its grants arrive and are then applied
in order.

Writers build their entry on the newest head; the server appends with compare-and-swap on `seq`
and `prev_hash` (`409 log_conflict`); the writer fetches, re-applies and rebuilds.

### 5.4 Rollback and signed heads

Each device stores every verified entry and refuses a server head below or beside it
(`Rollback`). The owner's devices sign the head after their changes:

```text
head = space_id ‖ seq (u64) ‖ hash[32] ‖ issued_ms (u64) ‖ Ed25519(owner, "tdrive/v1/space/head" ‖ space_id ‖ seq ‖ hash ‖ issued_ms)
```

stored on the server and as `spaces/<id>/head` on the owner's box. Members refuse a signed head
that contradicts their log or is older than one they accepted, and treat one ahead of what the
server delivers as a rollback. (With the server carrying the bytes, the box copy is not an
independent channel for members yet.)

## 6. Item manifest

```json
{"item": "<32 hex>", "kind": "photo|video|live", "taken_ms": 0, "loc": {"lat": 0, "lon": 0},
 "caption": "", "name": "", "width": 0, "height": 0, "from": "<32 hex, owner only>",
 "files": [{"role": "original|edited|motion|thumb", "file_id": "<32 hex>", "size": 0, "mime": "",
            "block_size": 0, "segment_blocks": 0, "kv": 0, "key": "<0x05 wrapped key>",
            "segments": [{"name": "c-<file id>.s0", "sha256": "<b64>", "size": 0}]}]}
```

`from` names the member who contributed an item the owner adopted into its library (only the
owner may set it). A `thumb` file is at most 1 MiB of plaintext (1 MiB + 64 KiB stored); readers
refuse a larger one without downloading it. Readers fetch every segment, check its whole-segment SHA-256 against the manifest before keeping
its plaintext, and decrypt with `content.md` (file key from §3.2, `file_id`). Location is part of
the manifest: members always see it; originals also carry EXIF.

Owner item ids are `HKDF-derived` from the owner's metadata key (`blob_key(SHA-256("tdrive/v1/space/item-of"
‖ space_id ‖ asset_id)[0..16])[0..16]`), so all of the owner's devices agree on them without
revealing the asset id.

## 7. Objects on the owner's box

```text
spaces/<space id hex>/c-<file id hex>.s<k>        hard links of library segments (same inode)
                                                  and re-encrypted thumbnails / small files
spaces/<space id hex>/head                        the owner's latest signed head
spaces/inbox/<space id hex>/c-<file id hex>.s<k>  contributions (written by the server); their
                                                  manifest name is `inbox/c-<file id hex>.s<k>`
```

- **Never move a library blob.** Segments are hard-linked like share links (`shares.md` §5.1);
  only versions whose every segment is confirmed (hash known) are linked. Packs are never
  linked: small files are decrypted and encrypted again as a new object under a fresh key.
  Thumbnails are encrypted again from the library thumbnail.
- Objects the owner's device writes use 1 MiB blocks, 8 blocks per segment.
- Drive readers, garbage collection and verification ignore `spaces/` (as `shares/`).
- Members never get write access to the hard-linked folder; their files go to
  `spaces/inbox/<id>/` through the server, which refuses existing names and enforces the owner's
  limit. Contributions live outside the album folders, so the server's write access can be a
  folder without hard links of library files (on Tyron storage a sub-account whose home is
  `spaces/inbox`; reads use a read-only sub-account whose home is `spaces`).
- Adoption: any of the owner's devices imports a contribution into the library album, publishes
  it as an owner item with `from`, then purges the contribution and deletes its inbox objects
  through the server (`DELETE …/inbox/<name>`), which releases them from the limit. A photo the
  library already holds is reused only when its bytes are the same (SHA-256), or when it is in
  this album already and is the same moment and shape. The capture time and size in a member's
  manifest are claims: they never select another photo of the owner's library, and an adopted
  photo never takes part in the library's same-moment rule (a member who guessed when the owner
  took a photo could otherwise get that photo published to the album, or hidden behind its own
  file).
- Purging an item deletes its links and copies; the library photo stays. Deleting the album
  deletes the folder.

## 8. Labels

`tdrive/v1/derive/identity-ed25519`, `tdrive/v1/space/file-key`, `tdrive/v1/space/card`,
`tdrive/v1/space/safety`, `tdrive/v1/space/invite-token`, `tdrive/v1/space/invite-mac`,
`tdrive/v1/space/join`, `tdrive/v1/space/grant`, `tdrive/v1/space/entry`, `tdrive/v1/space/chain`,
`tdrive/v1/space/meta`, `tdrive/v1/space/head`; local only: `tdrive/v1/space/item-of`,
`tdrive/v1/space/local-invite`, `tdrive/v1/space/link-fp`, `tdrive/v1/space/album-ref`. None is a prefix of another or of a
label of `keys.md` (tested).

## 9. What this does not protect

- A member can keep and re-share everything it saw; a removed member keeps the items and file
  keys it had (same as share links). Anyone who also reads the owner's box can then decrypt those
  library versions. Only re-encrypting the content would end that.
- The server sees the membership graph, invite and join times, each entry's clear header (its
  kind, author, device, size and time), and — since it carries the bytes — which objects each
  member reads and when.
- On an own Storage Box the server's album key is a main-account key: the restriction to
  `spaces/` is in the server's software (`server/src/spaces/paths.rs`); a compromised server could
  read or damage the whole box. On managed storage (space on the server
  operator's own box) the box restricts it (sub-accounts).
- Paired TVs and web browsers of a member hold its master key; they do not show
  shared albums (the server refuses viewer devices on these routes).
