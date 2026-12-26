# takeout-import

Turns a Google Photos Takeout export (ZIP parts and/or extracted folders) into a
deduplicated, deterministic import plan: items with Live Photo pairs and edits
merged, album memberships, resolved capture time, location and flags, plus a
categorised "needs attention" list. Library first, thin CLI second. No network
access, no unsafe code, nothing is extracted to disk, inputs are never modified.

```
takeout-import scan takeout-*.zip --out plan.json --state state.json
```

The quirks of real exports it handles are listed in `src/fixture.rs` (`kitchen_sink`) and checked
one by one in `tests/quirks.rs`. The tests use synthetic exports.

```
cargo test                                  # unit, quirk, property, CLI tests
cargo clippy --all-targets -- -D warnings
cargo test --release --test scale -- --ignored --nocapture   # 200,000 entries
cargo run --features fixture --bin takeout-fixture -- /tmp/demo   # demo export
```

Licence: Apache-2.0.
