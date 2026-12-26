# tcore-meta — decisions

## SQLite: `rusqlite` 0.40 with `bundled` SQLite 3.53

- **Licence:** `rusqlite` and `libsqlite3-sys` MIT; SQLite public domain. Compatible with
  Apache-2.0 and the App Store.
- **Bundled, not the system library.** One SQLite version and one set of compile options on
  every platform (Android's NDK and Windows ship no usable system SQLite), so what the tests
  exercise is what ships, independent of iOS/macOS updates. Cost: about 1 MB of code per
  binary. Two SQLite copies in one process (Apple frameworks use the system one) are fine as long
  as they never open the same file — the profile database is only opened by this crate.
- **Builds for `aarch64-apple-ios` and `aarch64-apple-ios-sim`** (the `cc` crate compiles the
  amalgamation with Xcode's toolchain; checked with `cargo build --target`).
- **Memory:** page cache capped at 2 MiB, `mmap_size = 0`, temporary tables in memory; queries
  read row by row (the tree is never loaded whole), so an app extension's budget is enough.
- **Durability:** WAL, `synchronous = FULL`; one transaction per multi-step change.
- Features: `bundled`, `cache` (prepared-statement cache), `backup` (tests: restoring a device
  from an older copy). No default features (they add a wasm backend).
- **App group containers:** if the database ever moves to a shared container used by an
  extension, SQLite file locks held while the app is suspended get it killed (`0xdead10cc`);
  keep the database in the app's own container, or close it before suspension.

## Serialisation: hand-specified canonical binary

No serde: the operation encoding is part of the public format and must be implementable from
`docs/format/META-MODEL.md` §5 alone. Strict decoders (one encoding per value), property-tested.

## Migrations

`PRAGMA user_version` + an ordered list of SQL scripts (`db/schema.rs`), each applied in its
own transaction with the version bump; forward-only; a file newer than the build is refused
(`SchemaTooNew`).
