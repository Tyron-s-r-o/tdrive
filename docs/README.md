# Documentation

| Document | For whom |
|---|---|
| [`format/README.md`](format/README.md) | anyone who wants to check the encryption or write another implementation |
| [`format/META-MODEL.md`](format/META-MODEL.md) | the same: how changes are recorded, ordered and merged |
| [`../server/README.md`](../server/README.md) | anyone who wants to run a server |
| [`../core/README.md`](../core/README.md) | anyone who wants to read or change the core |
| `NOTES.md` in `core/crates/tcore-crypto`, `-format`, `-meta`, `-store` | why these libraries were chosen |

## What is not documented yet

The format documents cover what is stored; the open points are at the end of
[`format/README.md`](format/README.md). The protocol between client and server has no
document of its own here yet. That concerns above all **pairing a device** and **the server's side of
share links**, shared albums and the upload gateway. Where a document or a comment speaks of "the
pairing protocol" or "the share link protocol", the reference today is the code:

| Protocol | Server | Client |
|---|---|---|
| Sign-in, sessions, HTTP API | `server/src/api/`, `server/src/opaque.rs` | `core/crates/tcore-api/src/` |
| Pairing | `server/src/pairing.rs`, `server/src/api/pairing.rs` | `core/crates/tcore-api/src/pairing/` |
| Op log, live updates | `server/src/oplog.rs`, `server/src/realtime.rs` | `core/crates/tcore-sync/src/` |
| Upload gateway | `server/src/gateway/` | `core/crates/tcore-api/src/gateway.rs` |
| Share links | `server/src/shares/` | `core/crates/tcore-app/src/shares/` |
| Shared albums and folders | `server/src/spaces/` | `core/crates/tcore-app/src/spaces/` |

Section numbers in comments (`keys.md` §3, `shares.md` §6.4, META-MODEL §7) refer to the documents in
[`format/`](format/README.md).

Some comments and settings mention the web client (`server/web-app/`). The server can serve it, but
the client itself is not part of this repository; leave `[web_app]` off.

## Writing a second implementation

Start with [`format/README.md`](format/README.md) sections 1 to 4, then `keys.md`, `content.md` and
`objects.md`. The files in [`format/test-vectors/`](format/test-vectors) give inputs and expected
bytes for derivations, wrapped keys, sealed objects, content segments, pairing and share links; there
are none yet for shared albums, shared folders and the photo index. A few points are still
open; they are listed at the end of `format/README.md` with the code that decides them today.
