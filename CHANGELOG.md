# Changelog

Notable changes to the core, the format and the server. The format has its own list, in
[`docs/format/README.md`, section 7](docs/format/README.md#7-change-list). Versions follow
[Semantic Versioning](https://semver.org); below 1.0 a minor version may break compatibility, and
this file then says how to move over.

## [Unreleased]

## [0.1.0]

First public version.

- Core: format 1.0, storage over SFTP, sync, resumable transfers, share links, shared albums and
  folders, device pairing, photo library and search index.
- Server: accounts with OPAQUE, ordered log of encrypted operations, live updates, upload gateway,
  share pages. Push works only with apps of your own; the published apps do not support the relay.
