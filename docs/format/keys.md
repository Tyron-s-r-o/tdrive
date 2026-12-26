# Keys

## 1. Hierarchy

```
password ──OPAQUE (OPRF + Argon2id KSF)──▶ export_key
export_key ──HKDF──▶ KEK ──wraps (purpose 1)──▶ master key MK (32 random bytes, once per account)
recovery phrase (24 words) ─▶ entropy ──HKDF──▶ RK ──wraps (purpose 2)──▶ the same MK
                                      └──HKDF──▶ RAK ──SHA-256──▶ recovery_auth_hash (server)
MK ──HKDF──▶ metadata key ──HKDF──▶ object key      (sealed metadata objects)
                          └──HKDF──▶ metadata blob keys (snapshots, log segments)
MK ──HKDF──▶ X25519 identity key pair (public key published in the key bundle)
MK ──HKDF──▶ collection key (collection id, epoch) ──wraps (purpose 3)──▶ file key (random)
X25519 identity public key ◀──sealed (purpose 4)── file key of a gateway upload
MK ──HKDF──▶ manifest key (HMAC of format.json)
```

The master key never changes. A password change re-wraps it under the new KEK; recovery
unwraps it with RK and re-wraps it under a new KEK; a new recovery phrase re-wraps it under a
new RK. Everything derived from MK stays valid through all three.

Each file **version** (content object) has its own random file key and its own random file id.
Moving a file to another collection re-wraps its file key; content is never re-encrypted.

## 2. Derivations

All derivations are `HKDF-SHA256(ikm, salt, info, L)` (RFC 5869). Unless stated, the salt is
empty and `L = 32`.

| Output | ikm | salt | info | L |
|---|---|---|---|---|
| KEK | OPAQUE `export_key` (32–64 bytes; 64 for suite 1) | — | `"tdrive/v1/kek" ‖ account_id[16]` | 32 |
| RK (recovery wrap key) | phrase entropy[32] | — | `"tdrive/v1/recovery-wrap"` | 32 |
| RAK (recovery auth key) | phrase entropy[32] | — | `"tdrive/v1/recovery-auth"` | 32 |
| metadata key | MK | — | `"tdrive/v1/derive/metadata"` | 32 |
| identity secret | MK | — | `"tdrive/v1/derive/identity-x25519"` | 32 |
| signing seed (Ed25519, shared albums) | MK | — | `"tdrive/v1/derive/identity-ed25519"` | 32 |
| collection key | MK | — | `"tdrive/v1/derive/collection" ‖ collection_id[16] ‖ epoch[4]` | 32 |
| manifest key | MK | — | `"tdrive/manifest/mac-key"` | 32 |
| metadata blob key | metadata key | — | `"tdrive/v1/derive/blob" ‖ object_id[16]` | 32 |
| object key | metadata key | — | `"tdrive/v1/derive/object"` | 32 |
| sealing key ‖ nonce | X25519 shared secret | `epk ‖ recipient_pk` | `"tdrive/v1/seal"` | 56 |
| segment key ‖ nonce prefix | file key | segment salt[32] | `"tdrive/v1/content" ‖ file_id[16] ‖ segment_index[4]` | 48 |
| pack entry key ‖ nonce | entry key | entry salt[32] | `"tdrive/v1/pack-entry" ‖ object_id[16]` | 56 |
| pairing code (§3.2) | pairing secret[32] | link_id[16] | `"tdrive/v1/pair/code" ‖ hello_nonce[16] ‖ tv_public_key[32] ‖ SHA-256(server_origin)[32]` | 8 |
| pairing seal key ‖ nonce (§3.2) | X25519 shared secret[32] ‖ pairing secret[32] | `epk ‖ tv_public_key` | `"tdrive/v1/pair/seal" ‖ link_id[16]` | 56 |

- Identifiers enter as 16 raw bytes (`README.md` §1), never as UUID text. For the KEK,
  `account_id` is the account UUID the server returns in `signup/verify` (signup) and
  `login/finish` / `recovery/verify` (login, recovery), decoded to its 16 bytes.
- `recovery_auth_hash = SHA-256(RAK)`. A fast hash suffices: RAK has 256 bits of entropy.
- The identity secret is used as an X25519 secret scalar (clamped by X25519); the public key is
  `X25519(secret, 9)`. A client MUST compare the public key the server serves with the one it
  derives and refuse a mismatch.
- The account id binds the KEK and the wrapped master key to one account on one server. The
  master-key derivations do **not** include the account id, so an account can move to another
  server (new account id) and keep reading its storage.
- A metadata blob key MUST be used for one blob only: draw a fresh `object_id` per blob written.
  For a snapshot, the `object_id` is also the file id of the content object and is written in
  the object's name, `meta/snapshot-<seq>-<object id hex>` (README §3, §6.2), so that a device
  that has only the storage root and the master key can derive the key without the server.
- No label is a prefix of another.

## 3. Wrapped keys

A wrapped key is a self-describing object of kind `0x03` (object header: `content.md` §1).

```
symmetric (scheme 0x01), 82 bytes          sealed (scheme 0x02), 90 bytes
 0  8  object header, kind 0x03             0  8  object header, kind 0x03
 8  1  scheme = 0x01                        8  1  scheme = 0x02
 9  1  purpose                              9  1  purpose
10 24  nonce (random)                      10 32  epk (ephemeral X25519 public key)
34 48  AEAD(key, nonce, aad, wrapped key)  42 48  AEAD(seal key, seal nonce, aad, wrapped key)

aad = bytes[0..10] ‖ label(purpose) ‖ context(purpose)
```

| Purpose | Wraps | Under | Scheme | Label | Context |
|---|---|---|---|---|---|
| `0x01` | MK | KEK | 1 | `tdrive/v1/mk` | `account_id[16]` |
| `0x02` | MK | RK | 1 | `tdrive/v1/recovery/mk` | `account_id[16]` |
| `0x03` | file key | collection key | 1 | `tdrive/v1/file-key` | `collection_id[16] ‖ epoch[4] ‖ file_id[16]` |
| `0x04` | file key | identity public key | 2 | `tdrive/v1/seal/file-key` | `file_id[16] ‖ binding` |
| `0x05` | file key | shared-album key `AK_v` | 1 | `tdrive/v1/space/file-key` | `space_id[16] ‖ v[4] ‖ item_id[16] ‖ file_id[16]` ([`shared-albums.md`](shared-albums.md) §3.2) |

- The symmetric scheme uses the wrapping key directly as the XChaCha20-Poly1305 key with a
  random nonce.
- The context is not stored; the reader supplies it from where the blob is used. `binding` (purpose
  4 only) is defined by the user of the purpose: the upload envelope passes its 8-byte header.
- A reader MUST check, in this order: object header, scheme known, purpose known, scheme matches
  the purpose, total length exact, purpose equals the expected one; then authenticate.

### 3.1 Sealing (scheme 2)

```
esk       = 32 random bytes
epk       = X25519(esk, 9)
shared    = X25519(esk, recipient_pk)       MUST be refused if all 32 bytes are zero
okm       = HKDF-SHA256(ikm = shared, salt = epk ‖ recipient_pk, info = "tdrive/v1/seal", L = 56)
key       = okm[0..32], nonce = okm[32..56]
output    = epk ‖ XChaCha20-Poly1305(key, nonce, aad, plaintext)
```

This is the X25519 recipient construction of age (age-encryption.org/v1) with our label,
XChaCha20-Poly1305 and associated data. The opener computes `shared = X25519(recipient_sk, epk)`
and refuses an all-zero result. Every ephemeral key encrypts exactly one message.

### 3.2 Pairing (revision 7)

Byte formats of device pairing by QR code. The protocol, its routes and the order of the checks are
not documented yet ([`../README.md`](../README.md)).
None of these objects is ever written to the Storage Box. Test vectors: `test-vectors/v1.json`,
section `pairing`.

Inputs. `link_id` (16 raw bytes, `README.md` §1), `tv_public_key` / `tv_secret_key` (the TV's
X25519 key pair, fresh per link), `pairing_secret` (32 random bytes, fresh per link), `server_origin`
(the ASCII origin string in the form of the pairing protocol, e.g. `https://drive.example.com`),
`hello_nonce` (16 random bytes chosen by the phone), `account_id` and `device_id` (16 raw bytes).
`SHA-256` is FIPS 180-4; `‖` is concatenation; integers are unsigned big-endian.

**Labels.** All five are new and none is a prefix of another or of any label in §2, §3 or the
other format documents (`tdrive/v1/seal` is not a prefix of `tdrive/v1/pair/seal`):

| Label | Use |
|---|---|
| `tdrive/v1/pair/code` | HKDF info, confirmation code |
| `tdrive/v1/pair/seal` | HKDF info, grant key and nonce |
| `tdrive/v1/pair/grant` | AEAD associated data of the grant |
| `tdrive/v1/pair/challenge` | AEAD associated data of the challenge |
| `tdrive/v1/pair/response` | HMAC message prefix of the response |

**Confirmation code.**

```
okm  = HKDF-SHA256(ikm = pairing_secret, salt = link_id,
                   info = "tdrive/v1/pair/code" ‖ hello_nonce ‖ tv_public_key ‖ SHA-256(server_origin),
                   L = 8)
code = (okm read as a u64, big-endian) mod 1 000 000, written as six ASCII digits with leading zeros
```

The bias of the reduction is below 2⁻⁴⁴. The server knows `link_id` and `hello_nonce` but not
`pairing_secret`, so it cannot compute the code. The TV key and the origin are in the info
because the QR is visible to the whole room: someone who photographed it and
offers the phone a look-alike QR with their own key gets a different code from the one the real TV
shows. Display groups it as "482 913"; comparison is on the six digits in constant time.

**Grant sealing** (scheme 2 of §3.1 with a pre-shared key):

```
esk    = 32 random bytes;  epk = X25519(esk, 9)
shared = X25519(esk, tv_public_key)                          MUST be refused if all 32 bytes are zero
okm    = HKDF-SHA256(ikm  = shared ‖ pairing_secret,          64 bytes
                     salt = epk ‖ tv_public_key,              64 bytes
                     info = "tdrive/v1/pair/seal" ‖ link_id, L = 56)
key    = okm[0..32], nonce = okm[32..56]
aad    = "tdrive/v1/pair/grant" ‖ link_id ‖ account_id ‖ SHA-256(server_origin)      84 bytes
grant  = epk ‖ XChaCha20-Poly1305(key, nonce, aad, plaintext[512])                 560 bytes
```

The opener computes `shared = X25519(tv_secret_key, epk)`, refuses an all-zero result, derives the
same key and nonce, and authenticates with its own `link_id`, the `account_id` of the claim answer
and its own origin string. A grant whose length is not exactly 560 bytes is refused before any
computation. Why the pairing secret is in the IKM: opening needs `tv_secret_key`, but anyone who
learns `tv_public_key` could seal to it; mixing in the secret that only the QR carries means only a
device that read the QR can **produce** a grant the TV accepts, so the server cannot sign the TV
in to an account of its choosing. Every `esk` seals exactly one grant, so the derived nonce is never
reused; `link_id` in the info separates links even if a TV key were reused.

**Grant plaintext** (fixed 512 bytes; binary, so the master key never sits in a text string):

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | version = `0x01` |
| 1 | 16 | `account_id` |
| 17 | 32 | master key |
| 49 | 8 | key-bundle version floor (u64) |
| 57 | 8 | storage-connection version floor (u64; 0 = none) |
| 65 | 8 | op-log head floor (u64) |
| 73 | 8 | op-log `compacted_through` floor (u64) |
| 81 | 16 | approver `device_id` |
| 97 | 8 | `issued_at`, unix seconds (u64; informational, not checked) |
| 105 | 1 | `n` = e-mail length, 0–254 |
| 106 | n | account e-mail, UTF-8 (display only) |
| 106 + n | 406 − n | zero bytes |

The floors are the four values the approving client keeps per account.
A writer MUST refuse an e-mail longer than 254 bytes. A reader MUST refuse, after
authentication: a length other than 512, a version other than 1, `account_id` different from the
expected one, `n > 254`, an e-mail that is not valid UTF-8, any non-zero padding byte. It parses
into zeroizing buffers.

**Challenge** (proof that the approving device holds the master key):

```
c      = 32 random bytes (server)
aad_ch = "tdrive/v1/pair/challenge" ‖ link_id ‖ approver device_id                 56 bytes
ch     = seal(identity_public_key, aad_ch, c)        §3.1 unchanged (label "tdrive/v1/seal"), 80 bytes
```

The phone opens `ch` with the identity key pair derived from the master key (§2) and its own
`aad_ch`. The identity key also receives purpose-`0x04` sealed file keys (§3), whose associated data
begins with the object header (`"TDRV"`), not with `tdrive/v1/pair/challenge`; such a blob therefore
fails authentication when presented as a challenge, and the phone never returns what it opened.

**Response.**

```
r = HMAC-SHA256(key = c, "tdrive/v1/pair/response" ‖ link_id ‖ SHA-256(grant))      32 bytes
```

The server recomputes `r` with the grant it received and compares in constant time; one attempt per
link. `r` binds the proof to this link and to this exact grant.

## 4. Key bundle (what the server stores)

| Field | Content |
|---|---|
| `format` | `1` = this specification |
| `wrapped_master_key` | wrapped key, purpose `0x01` |
| `recovery_wrapped_master_key` | wrapped key, purpose `0x02` |
| `recovery_auth_hash` | `SHA-256(RAK)` |
| `public_key` | identity public key (32 bytes) |
| `wrapped_private_key` | not used: the identity key is derived from MK, so there is nothing to store. **A client sends the field absent.** Clients built before specification revision 2 (the API client of 2026-12-08) sent one zero byte (base64url `AA`) because the first server build required a non-empty value; a server SHOULD accept both and MUST ignore the content, and a client MUST ignore whatever a server returns in this field. |

## 5. Recovery phrase

- 32 random bytes of entropy, encoded with BIP39 (English list): 256 bits ‖ first 8 bits of
  `SHA-256(entropy)`, split into 24 groups of 11 bits, each an index into the 2048-word list.
- Keys come from the entropy (§2), **not** from the BIP39 seed (no PBKDF2, no passphrase).
- Input normalisation: split on any whitespace, compare case-insensitively (ASCII), accept any
  word given by a prefix of at least 4 letters that matches exactly one word; then verify the
  checksum. Errors are reported as: wrong word count, unknown word at position *i*, checksum.

## 6. Password KSF (OPAQUE), suite 1

The password is never used directly. OPAQUE (RFC 9807) yields `export_key` (64 bytes), from
which the KEK is derived (§2). Suite 1 is part of format version 1:

| Component | Suite 1 |
|---|---|
| OPRF | ristretto255-SHA512 |
| Key exchange | 3DH over ristretto255 with SHA-512; context `"tdrive/v1"`; default identities |
| KSF | Argon2id v1.3, m = 262 144 KiB, t = 3, p = 1, no secret, no associated data, salt = 16 zero bytes, output 64 bytes, password = the 64-byte OPRF output (as `opaque-ke` 4.0.1 implements its `argon2` KSF) |
| Reference | `opaque-ke` 4.0.1 with `Ristretto255`, `TripleDh<Ristretto255, Sha512>`, `Argon2<'static>` |

The KSF runs only on the client, inside OPAQUE's `finish`; the server can neither see nor
enforce its cost. Because `export_key` and therefore the KEK depend on these exact parameters,
they can never change within suite 1: a different cost is a new suite id. Clients take the
parameters from a suite id they know, never from the server, and accept no suite whose cost
lies outside m = 64 MiB, t = 2, p = 1 to m = 1 GiB, t = 10, p = 4. The KSF runs in the app,
never in an extension.

## 7. Master key wrapped by a passkey (web client)

The web client unlocks with a WebAuthn passkey that supports the PRF extension (no password in
the browser). The server stores one `web_wrapped_mk` per passkey; only the PRF output, which
never leaves the browser, opens it. Reference: `core/crates/tcore-web-wasm/src/passkey.rs`.
Nothing here is written to the Storage Box.

**PRF input.** The client asks for `prf.eval.first = SHA-256("tdrive/v1/web/passkey/prf-input")`,
one constant for every passkey and account: the authenticator's per-credential secret makes the
output differ per credential, and the KEK below binds account and credential id. A constant input
lets a discoverable sign-in evaluate the PRF in the same touch that tells it the account.

```
cred_hash = SHA-256(credential_id)                                  raw credential id bytes
key       = HKDF-SHA256(ikm = prf_output[32], salt = empty,
                        info = "tdrive/v1/web/passkey/kek" ‖ account_id[16] ‖ cred_hash[32], L = 32)
aad       = "tdrive/v1/web/passkey/mk" ‖ version ‖ account_id[16] ‖ cred_hash[32]
blob      = version (0x01) ‖ nonce[24] (random) ‖ XChaCha20-Poly1305(key, nonce, aad, MK[32])   73 bytes
```

- A reader MUST refuse, before any computation: a length other than 73, a version other than 1,
  a PRF output other than 32 bytes, a credential id of 0 or more than 1023 bytes.
- After authentication the reader derives the identity public key from the unwrapped MK (§2) and
  compares it in constant time with the key bundle's `public_key` (§4); a mismatch is refused,
  so a server that swaps the blob for one wrapping another key cannot sign the browser in to it.
- The labels are new; none is a prefix of another or of any label in §2, §3 and §3.2.
- The blob is bound to the account and the credential: moved to another account or another
  passkey it does not open. Removing a passkey on the server deletes its blob; the master key
  itself never changes (§1), so a stolen PRF output plus blob stays valid until the blob is
  deleted.
