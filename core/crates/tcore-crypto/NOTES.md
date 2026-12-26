# tcore-crypto — dependency decisions (2026-12-08)

The specification is `docs/format/`; this file records which crates implement the primitives
and why. Nothing here implements a primitive.

## Chosen crates

| Primitive | Crate (resolved) | Licence | Audit / assurance |
|---|---|---|---|
| XChaCha20-Poly1305 | `chacha20poly1305` 0.10.1 (`aead` 0.5, `chacha20` 0.9, `poly1305` 0.8) | Apache-2.0 OR MIT | NCC Group review 2020 (funded by MobileCoin), "no significant findings"; draft-irtf-cfrg-xchacha-03 A.3.1 KAT passes |
| X25519 | `x25519-dalek` 2.0.1 on `curve25519-dalek` 4.1.3 | BSD-3-Clause | Quarkslab audit 2019 (curve25519-dalek and `subtle` in depth, x25519/ed25519 lighter, minor findings); 280 functions of curve25519-dalek 4.1.3 formally verified (verilib); RUSTSEC-2024-0344 fixed in 4.1.3; RFC 7748 §6.1 KAT passes |
| HKDF / HMAC / SHA-256 | `hkdf` 0.12.4, `hmac` 0.12.1, `sha2` 0.10.9 | MIT OR Apache-2.0 | no dedicated audit found; ubiquitous; RFC 5869 A.1/A.3, RFC 4231 #2, FIPS 180 KATs pass |
| Constant-time comparison | `subtle` 2.6 | BSD-3-Clause | Quarkslab 2019 (with dalek) |
| Zeroisation | `zeroize` 1.x | Apache-2.0 OR MIT | no audit found; the standard crate (volatile writes + compiler fence) |
| CSPRNG | `getrandom` 0.2 (OS: `SecRandomCopyBytes` on iOS, `getentropy` on macOS) | MIT OR Apache-2.0 | thin OS wrapper |
| Recovery phrase | `bip39` 3.0 (rust-bitcoin), `default-features = false`, English only | CC0-1.0 | no audit found; BIP39 reference vectors pass |
| Argon2id (OPAQUE KSF) | not linked here; `argon2` 0.5.3 via `opaque-ke` 4.0.1 (dev-dependency only, for the RFC 9106 §5.3 KAT and the timing test) | MIT OR Apache-2.0 | no audit found; RFC 9106 KAT passes |

All are pure Rust. Every runtime dependency is MIT, Apache-2.0, BSD-3-Clause, Unicode-3.0,
Unlicense or CC0 — compatible with Apache-2.0 and App Store distribution.

**iOS:** `cargo build -p tcore-crypto -p tcore-format --target aarch64-apple-ios` and
`--target aarch64-apple-ios-sim` pass (stable 1.98.1).

**`unsafe`:** both crates are `#![forbid(unsafe_code)]`. Dependencies use `unsafe` internally
(`getrandom` FFI, `zeroize` volatile writes, `cpufeatures`, SIMD backends of `chacha20` and
`curve25519-dalek`); nothing forces it into our code.

## Why this generation and not the newest

The newest releases form a newer generation (`chacha20poly1305` 0.11 / `aead` 0.6,
`x25519-dalek` 3 / `curve25519-dalek` 5, `hkdf`/`hmac` 0.13, `sha2` 0.11, `getrandom` 0.4,
`rand_core` 0.10). The first implementation used it and passed the same tests and vectors.
It was moved back because `opaque-ke` 4.0.1 — pinned by the server and needed by the client for
OPAQUE — depends on `digest` 0.10, `curve25519-dalek` 4, `rand` 0.8 / `rand_core` 0.6,
`getrandom` 0.2 and `argon2` 0.5. With the older generation, a client that links this crate and
`opaque-ke` carries **one** copy of each: checked with a scratch crate depending on
`tcore-format`, `tcore-crypto` and `opaque-ke` 4.0.1 (`argon2`, `ristretto255`) —
`cargo tree -d -e normal,no-proc-macro` lists no duplicate. The only second implementation of a
primitive is `bitcoin_hashes` (SHA-256 for the BIP39 checksum, inside `bip39`); replacing `bip39`
with the word list and ~40 lines would remove it, at the cost of owning that code.

Move to the newer generation together with `opaque-ke` 5 (5.0.0-pre.0 already uses it). The
code change is limited to `aead.rs`, `hash.rs` and `rng.rs`; the test vectors do not change.

## Rejected alternatives

- **libsodium bindings** (`libsodium-sys`, `sodiumoxide`): C build for every target,
  `sodiumoxide` unmaintained; the primitives are available in pure Rust.
- **`crypto_box` sealed boxes** (tried first for gateway uploads): no associated data, and it adds
  XSalsa20 and BLAKE2b; the age-style construction in `seal.rs` uses only primitives we already
  have and binds the purpose and file id.
- **`hpke`** (RFC 9180): standard, but a further crate and key schedule for one use; revisit
  for sharing if interoperability with other HPKE users matters.
- **BLAKE2b / BLAKE3** for hashes: SHA-256 is what the server (`payload_hash`) and the Storage
  Box (`sha256sum`) already use; one hash for the whole format.
- **`ring` / `aws-lc-rs`**: no XChaCha20-Poly1305 or HKDF-with-our-API advantage, C/asm builds.
