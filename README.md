# tDrive

End-to-end encrypted files and photos on storage you own. This repository holds the shared Rust core
that encrypts, stores and syncs, the specification of the format, and the server you can run
yourself. The apps are not part of it.

> **Status: preview.** Its makers use it for their own files and photos. There has been **no external
> security audit**, and the version is below 1.0. Keep a second copy of everything you put in.

- **Your storage.** Devices write straight to your own storage over SFTP. The one provider in use
  and tested today is a Storage Box (a storage product of Hetzner Online; this project is not
  connected with the company).
- **Encrypted on the device.** Contents, names, folders, thumbnails and metadata. The storage
  provider and the server get ciphertext. Lose both the password and the recovery phrase and the
  data is gone; nobody can help.
- **A small server.** One binary with SQLite: accounts, the order of encrypted changes, live updates.
  The encrypted metadata is also kept on your storage, so losing the server does not lose the data.
- **One documented exception.** iOS can upload photos while the app is closed only as they are. In
  this optional "Automatic" mode the server receives a photo over TLS and encrypts it as it arrives,
  so it can see those photos, and could replace them.

## Who it is for

People and small teams who already run a server, or want to, and would rather hold their own keys.
It is not a mass-market cloud drive and not a sync tool for arbitrary servers.

The apps for iPhone, iPad, Mac, Android and Windows are built on this core. They are not open
source at the moment. With this repository you can check how files and keys are handled in the core
and what the server gets to see, but not the apps themselves. More about them: [tydrive.eu](https://www.tydrive.eu).

## How it works

```mermaid
flowchart LR
    subgraph device["Your devices"]
        app["App"] --> core["tcore (Rust)<br/>keys, encryption, sync"]
    end
    core -- "ciphertext over SFTP" --> box[("Your storage<br/>file blobs, thumbnails,<br/>metadata snapshots")]
    core -- "sealed operations<br/>HTTPS, WebSocket" --> server["tdrive-server<br/>accounts, order of changes"]
    server --> db[("SQLite<br/>ciphertext, e-mail,<br/>device list")]
    visitor["Browser with a share link<br/>decrypts with WebAssembly"] -- "HTTPS" --> server
    server -- "reads shared ciphertext" --> box
```

1. The password never leaves the device: sign-in uses OPAQUE (RFC 9807), and the key that unlocks
   the master key comes out of it on the client only.
2. A file is split into blocks, each sealed with XChaCha20-Poly1305 under a key of its own, and
   uploaded to your storage. Every position, file and version is bound into the encryption.
3. The change ("file X was added to folder Y") is sealed as well and sent to the server, which puts
   all changes of an account in one order. It cannot read or forge one, and devices notice if one is
   missing.
4. Every device applies the same verified log with the same rules, so all of them end up with the
   same tree, also after conflicts.

The details, down to the byte: [`docs/format/`](docs/format/README.md). It covers what is stored; a few
open points are listed there. The protocol between client and server is not fully documented yet, above all pairing a device and
the server's side of share links; until then the code in `server/` is the reference.

## What is in here

| Path | What | Licence |
|---|---|---|
| [`core/`](core/README.md) | The Rust core: cryptography, format, storage, metadata, sync, transfers, sharing, photo index, bindings for the apps | Apache-2.0 |
| [`docs/format/`](docs/format/README.md) | The storage and encryption format with test vectors, written so that someone else can implement it | Apache-2.0 |
| [`tools/takeout-import/`](tools/takeout-import/README.md) | Turns a Google Photos export into an import plan | Apache-2.0 |
| [`server/`](server/README.md) | The server, its share-link pages and the deployment examples | AGPL-3.0-or-later |

The source files name their licence in an SPDX line (migrations are the exception: they must not
change). The server uses crates of the core; they stay
Apache-2.0. Material by others, such as the GeoNames place names, is listed in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

If you change the server and let other people use it over a network, the AGPL asks you to offer
them your version of the source. The setting `source_url` is there for that.

## Build and test

You need [Rust](https://rustup.rs) 1.98 or newer, a C compiler and `cmake`. The end-to-end tests start the
real server and a local `sshd` on their own; where `/usr/sbin/sshd` is missing they skip those parts
and say so.

```sh
git clone https://github.com/Tyron-s-r-o/tdrive tdrive && cd tdrive
make test          # core, server and tools
make lint          # rustfmt and clippy, warnings are errors
make check-wasm    # rebuild the WebAssembly module of the share pages (needs Node.js)
```

`make check-wasm` builds with the compiler version named in the `Makefile` and compares the result
with the module that is checked in ([`server/share-viewer/wasm/`](server/share-viewer/wasm)), so you
can check that what the share pages run comes from this source. The checked-in module was built on
macOS.

## Run your own server

[`server/README.md`](server/README.md) has everything: requirements, configuration, secrets,
reverse proxy, backups, upgrades, Docker. You need a small Linux machine, a domain with a
certificate and an SMTP account.

## Security

Report a vulnerability privately, as described in [SECURITY.md](SECURITY.md). The same page says
what the design protects, what it does not, and which limitations are known.

What has been checked, and how:

| Part | How it is tested |
|---|---|
| Cryptography and format | Known-answer tests from the RFCs, property tests, tampering tests, published test vectors. No second implementation has checked the vectors yet |
| Sync | Deterministic simulations of several devices with crashes, lost answers and a misbehaving server |
| Server | Integration tests against the real binary, with hostile clients and a throwaway SSH server |
| Sharing | The above, plus adversarial tests in which a member or the server cheats |
| All of it | Internal review rounds, mostly by AI systems. They found real bugs, which were fixed. This does not replace an audit by independent people |

## How this was made, and the part AI played

tDrive is made by Tyron s. r. o. in Slovakia. **Most of this code, its tests and its
documentation was written by AI coding agents**, directed by the maintainer, who decides what is
built, uses it and tests it on real devices. Most reviews were done by AI systems too,
separately from the ones that wrote the code. We say so because you should know it before you trust
the code with your data. Read it critically, and tell us what you find.

## Contributing

Reviews of the format and the cryptography are worth most right now. See
[CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Changes are listed
in [CHANGELOG.md](CHANGELOG.md).
