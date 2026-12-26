# tcore-store — decisions

- SFTP engine: `russh` 0.66 + `russh-sftp` 4.0 at the `RawSftpSession` level (default `russh`
  features, `aws-lc-rs` backend). Fallback: swap the SFTP layer
  for `openssh-sftp-client` over the same transport.
- Async runtime: Tokio (the core's single runtime from `tcore-ffi`).
- `BlobStore` is object safe (`async-trait`), so providers are chosen at run time.

Not measured yet: the maximum file size on a Storage Box, and whether a sub-account shares the
connection limit of the main account.
