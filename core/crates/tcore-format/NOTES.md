# tcore-format — notes (2026-12-08)

The specification is `docs/format/`; this crate is its reference implementation. Primitives come
from `tcore-crypto` (see its `NOTES.md`).

## Dependencies

| Crate | Why | Licence |
|---|---|---|
| `tcore-crypto` (path, `default-features = false`) | keys, AEAD, HKDF, sealing | Apache-2.0 |
| `zeroize` | plaintext buffers | Apache-2.0 OR MIT |
| `serde`, `serde_json` (`raw_value`), `base64ct` — feature `manifest` (default) | `meta/format.json`: the MAC covers the raw bytes of the manifest value, so it is never re-serialised | MIT OR Apache-2.0 |

`default-features = false` drops the manifest and its JSON dependencies: what the upload gateway
needs (`content`, `upload`) then depends only on `tcore-crypto` without the recovery phrase.

## Features

- `manifest` (default): `manifest` module.

## Test layout

| File | What |
|---|---|
| `tests/content.rs` | boundaries, every tamper case with its exact error, random access, resume, real sizes |
| `tests/pack.rs`, `tests/envelope.rs`, `tests/upload.rs`, `tests/manifest.rs` | per module |
| `tests/properties.rs` | proptest: offset mapping, round trips, decoders never panic (stand-in for `cargo fuzz`, which is not installed here) |
| `tests/vectors.rs` | generates and verifies `docs/format/test-vectors/v1.json`; regenerate with `TDRIVE_UPDATE_VECTORS=1` |

The real-size round trip through a segment boundary (257 MiB) is `#[ignore]`d in debug builds:
`cargo test -p tcore-format --release --test content -- --ignored` (0.9 s on an M-series Mac).
