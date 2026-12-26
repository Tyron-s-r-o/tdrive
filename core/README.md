# tcore

The Rust core of tDrive and tPhotos: encryption, storage format, storage access, metadata, sync,
transfers and sharing. The apps use it through [UniFFI](https://mozilla.github.io/uniffi-rs/)
bindings.

## Crates

| Crate | What it does |
|---|---|
| `tcore-crypto` | Keys, derivations, authenticated encryption, wrapped keys, recovery phrase, pairing |
| `tcore-format` | The format on the storage: segments, blocks, packs, envelopes, manifest |
| `tcore-share` | Share links: derivations, signed manifest, thumbnail pack |
| `tcore-share-wasm` | `tcore-share` as a WebAssembly module for the share pages; no imports |
| `tcore-space` | Shared albums and folders: identity cards, invites, the signed log and its verifier |
| `tcore-meta` | Operations, the rules that apply them, verification of the log, the local database |
| `tcore-store` | The `BlobStore` trait and its SFTP provider |
| `tcore-transfer` | Resumable, prioritised uploads and downloads |
| `tcore-sync` | The sync engine, without I/O of its own; tested in a simulation |
| `tcore-api` | Client of the server: accounts, sessions, op log, live updates |
| `tcore-understand` | Photo index and search on the device, offline place names |
| `tcore-app` | Everything above behind one type, `Profile`: what an app talks to |
| `tcore-ffi` | The interface for Swift, Kotlin and C# |
| `tcore-web-wasm` | A read-only part of the core for a browser |
| `uniffi-bindgen` | The bindings generator, in the version `tcore-ffi` uses |

Dependencies point one way:

```
tcore-ffi ─▶ tcore-app ─▶ tcore-sync ─▶ tcore-meta ─▶ tcore-format ─▶ tcore-crypto
                      ├─▶ tcore-api, tcore-share, tcore-space, tcore-understand
                      └─▶ tcore-transfer ─▶ tcore-store
```

`tcore-app` also uses `../tools/takeout-import`. Good places to start reading: the module docs of
`tcore-crypto/src/lib.rs`, `tcore-format/src/content/`, `tcore-meta/src/apply.rs` and
`tcore-sync/src/engine.rs`, next to [`docs/format/`](../docs/format/README.md).

## Build and test

```sh
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The tests of `tcore-api` and `tcore-app` build `../server` and run it on localhost, with a throwaway
`sshd` as the storage. Without `/usr/sbin/sshd` they skip what needs it and print `SKIPPED`.

Tests against a real Storage Box are `#[ignore]`d and read their credentials from
`~/.config/tdrive/storage-box.env`; the head of `tcore-app/tests/real_box.rs` explains it.

`unsafe` is forbidden in the workspace, except in the foreign-function boundaries (`tcore-ffi`,
`tcore-share-wasm`, `tcore-web-wasm`).
