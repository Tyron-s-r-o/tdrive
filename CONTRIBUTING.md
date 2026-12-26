# Contributing

Thank you for taking a look. The most useful things right now: review of the
[format](docs/format/README.md) and the cryptography, bug reports, tests that fail, and small fixes.
Please open an issue before you start on anything larger, so that no work is wasted.

Security problems go to [SECURITY.md](SECURITY.md), not to a public issue.

## How this repository works

It is an export of the open parts of a private repository that also holds the apps. Releases arrive
here as one commit each. A pull request is reviewed here, applied in the private repository with
your name and sign-off, and comes back with the next export. That is unusual, and it means a
merged change appears under a different commit.

## Setting up

[Rust](https://rustup.rs) 1.98 or newer with `clippy` and `rustfmt`, a C compiler, `cmake`, and OpenSSH's
`sshd` for the end-to-end tests. Node.js 22 or newer for the share pages. No services to start.

```sh
make help      # all commands
make test      # core, server, tools
make lint      # rustfmt and clippy, warnings are errors
```

`core/`, `server/` and `tools/takeout-import/` are separate Cargo workspaces with their own lock
files. Long simulations and benchmarks are `#[ignore]`d; the test files say how to run them.

## Rules for changes

- **Cryptography, format, protocol.** A change to a label, a layout, a size or a rule changes the
  specification in [`docs/format/`](docs/format/README.md) in the same pull request, with new test
  vectors (`TDRIVE_UPDATE_VECTORS=1 cargo test -p tcore-format --test vectors`). A vector that
  changes without a new version is a break in compatibility.
- **No new cryptography or dependencies without an issue first.** The reasons for the present
  choices are in the `NOTES.md` files under `core/crates/`. Licences are checked against
  [`deny.toml`](deny.toml).
- **Secrets never reach logs, errors or `Debug`.** Tests check it (`server/tests/privacy.rs`).
- **Migrations are frozen.** `server/migrations/` is append-only: a server refuses to start when an
  applied file has changed, even in a comment.
- **A fix comes with a test** that fails without it.
- `unsafe` is forbidden except at the foreign-function boundaries. Public items are documented.
- Everything is in English. Keep real names, hosts and credentials out of code, tests and logs.
- If an AI tool wrote a substantial part of your change, say so in the pull request. You are
  responsible for it as for your own work.

## Sign your commits off

Contributions are accepted under the [Developer Certificate of Origin](https://developercertificate.org):
you state that you wrote the change or may submit it. Add the line with `git commit -s`:

```
Signed-off-by: Your Name <you@example.org>
```

CI checks every commit of a pull request for it. There is no contributor licence agreement. Your
contribution is under the licence of the part it changes: AGPL-3.0-or-later in `server/`,
Apache-2.0 everywhere else.
