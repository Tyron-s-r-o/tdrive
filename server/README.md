# tdrive-server: run your own

The server of tDrive and tPhotos: accounts, the order of encrypted changes, live updates and, if you
turn them on, share links and shared folders. One binary with SQLite; your files stay on your own
storage. **Preview:** run it for yourself, your family or a small team. There has been no external
security audit.

- [What the server sees](#what-the-server-sees)
- [What you need](#what-you-need)
- [Install with systemd](#install-with-systemd) or [with Docker](#install-with-docker)
- [Create your account, then close sign-up](#create-your-account-then-close-sign-up)
- [Backup and restore](#backup-and-restore), [Upgrades](#upgrades)
- Optional: [share links and shared folders](#share-links-and-shared-folders),
  [upload gateway](#upload-gateway), [push](#push), [other parts](#other-parts)
- [Configuration](#configuration), [Limits](#limits), [Development](#development)

## What the server sees

| | |
|---|---|
| **Sees** | e-mail addresses, devices with platform and version, IP addresses (in memory for rate limits; logged only with `log.log_client_ip`), number, size and time of changes, the address of your storage if you turn on a part that reads it, who shares with whom |
| **Never sees** | passwords (sign-in uses OPAQUE), keys, file names, folders, contents, thumbnails |
| **Exception** | the upload gateway's "Automatic" photo backup: a photo arrives over TLS and is encrypted as it streams in; it is never written to disk unencrypted |

Files go straight from the devices to the storage. The encrypted metadata is kept there too, so
losing the server does not lose the files.

## What you need

- A Linux server. A small one is enough: files do not pass through it, except those of share links,
  shared folders and the upload gateway.
- A host name for it, for example `drive.example.com`, and ports 80 and 443. The apps accept only
  `https://` with a certificate that devices trust, so a self-signed one does not work.
- An SMTP account: codes for sign-up and recovery go by e-mail.
- Storage of your own that speaks SFTP, for each user. Tested with a Storage Box. You enter it in
  the app, not here.
- To build the binary: Rust 1.98 or newer, a C compiler, `cmake` and `clang`.

## Install with systemd

As root on Debian or Ubuntu, from the root of this repository:

```sh
apt install build-essential cmake clang caddy sqlite3
cargo build --release --locked --manifest-path server/Cargo.toml

useradd --system --home-dir /var/lib/tdrive --shell /usr/sbin/nologin tdrive
install -d /opt/tdrive/bin /etc/tdrive
install -d -m 0700 -o tdrive -g tdrive /etc/tdrive/secrets
install server/target/release/tdrive-server /opt/tdrive/bin/
install -m 0644 server/deploy/config.example.toml /etc/tdrive/config.toml
install -m 0600 -o tdrive -g tdrive /dev/null /etc/tdrive/secrets/smtp-password
install -m 0644 server/deploy/tdrive-server.service /etc/systemd/system/
install -m 0644 server/deploy/Caddyfile /etc/caddy/Caddyfile
```

1. Edit `/etc/tdrive/config.toml`: `public_url` and the `[email]` section. Write the SMTP password
   into `/etc/tdrive/secrets/smtp-password`.
2. Edit `/etc/caddy/Caddyfile`: your host name.
3. Start and check:

```sh
systemctl daemon-reload && systemctl enable --now tdrive-server && systemctl reload caddy
/opt/tdrive/bin/tdrive-server healthcheck --config /etc/tdrive/config.toml    # ok
curl https://drive.example.com/healthz                                        # {"status":"ok"}
journalctl -u tdrive-server -f
```

The first start creates the database in `/var/lib/tdrive` and the secret files in
`/etc/tdrive/secrets`. **Copy the secret files somewhere safe now** ([why](#backup-and-restore)).

Another reverse proxy works as well. It must pass WebSocket upgrades (`/v1/ws`), set
`X-Forwarded-For`, keep idle connections to the server for less than 20 seconds and not log
`Authorization` headers. List its address in `server.trusted_proxies`, or all clients share one
rate limit. Never list addresses clients can connect from directly.

## Install with Docker

From the root of this repository:

```sh
cp server/deploy/docker.env.example server/deploy/docker.env      # edit: host name, SMTP
mkdir -p server/deploy/secrets
printf %s 'SMTP PASSWORD' > server/deploy/secrets/smtp-password
chown 10001 server/deploy/secrets/smtp-password && chmod 0400 server/deploy/secrets/smtp-password
docker compose -f server/deploy/docker-compose.yml up -d --build
docker compose -f server/deploy/docker-compose.yml ps             # tdrive: healthy
```

- Caddy gets the certificate and is the only container with published ports. **Never publish 8080:**
  it is plain HTTP, and published ports bypass host firewalls such as `ufw`.
- The database is in the volume `data`, the secret files in `secrets`, the gateway's temporary files
  in `uploads`.
- Any setting can be added to `docker.env` as `TDRIVE_<SECTION>__<KEY>`.

## Create your account, then close sign-up

1. In the app, enter `https://drive.example.com` as the server and create an account. The code comes
   by e-mail. Do the same for everybody who should have one.
2. Set `signup = "closed"` in `[accounts]` (Docker: `TDRIVE_ACCOUNTS__SIGNUP=closed`) and restart.
   From then on nobody can create an account; everything else keeps working.

There is no web interface for users and accounts yet. People delete their own account in the app.

## Backup and restore

Two things, kept **apart** from each other:

1. **The secret files** in `/etc/tdrive/secrets`: once, right after the first start, encrypted. They
   do not change, except that a part you turn on later may add one. The server refuses to start
   without them. Someone with the database *and* these files can guess passwords offline; with the
   database alone they cannot.
2. **The database**, daily. It is one SQLite file in use, so do not just copy it:

```sh
install -m 0755 server/deploy/tdrive-backup.sh /opt/tdrive/bin/
install -m 0644 server/deploy/tdrive-backup.service server/deploy/tdrive-backup.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now tdrive-backup.timer
```

This keeps 14 days in `/var/lib/tdrive/backups`. Copy that directory to another machine.
With Docker, stop the server first and archive the volume:

```sh
docker compose -f server/deploy/docker-compose.yml stop tdrive
docker run --rm -v deploy_data:/data -v "$PWD":/out debian:trixie-slim tar czf /out/tdrive-data.tgz -C /data .
docker compose -f server/deploy/docker-compose.yml start tdrive
```

To restore, stop the server, put the secret files back, unpack the newest backup and start:

```sh
systemctl stop tdrive-server
rm -f /var/lib/tdrive/tdrive.sqlite3-wal /var/lib/tdrive/tdrive.sqlite3-shm
gunzip -c /var/lib/tdrive/backups/tdrive-YYYYMMDD-HHMMSS.sqlite3.gz > /var/lib/tdrive/tdrive.sqlite3
chown tdrive:tdrive /var/lib/tdrive/tdrive.sqlite3 && chmod 0600 /var/lib/tdrive/tdrive.sqlite3
systemctl start tdrive-server
```

Use the newest backup you have. Devices remember the last change they saw and treat a server that
knows less as a possible attack.

## Upgrades

1. Back up the database.
2. Build the new version. Keep the old binary. Replace it with `install` or `mv`, not `cp` (the file
   is in use), and restart: `systemctl restart tdrive-server`. With Docker: `up -d --build`.
3. Migrations run at the start and only go forward. To go back, stop the server, restore the backup
   from step 1 and start the old binary.

Requests in progress get up to 30 seconds to finish. The apps reconnect by themselves.

## Share links and shared folders

`[shares]` turns on links that open in a browser, shared albums and shared folders. Off by default.
**You will be serving other people's content**, which you cannot see, to anyone who has a link.

1. A second host name, for example `share.example.com`, pointing at the same server. No CDN or proxy
   service in front: it would see every path, and video through it often breaks its terms.
2. Append [`deploy/shares.example.toml`](deploy/shares.example.toml) to `config.toml`; edit
   `public_url` and `report_email`. Copy the viewer: `cp -r server/share-viewer /opt/tdrive/`.
3. Uncomment the second host in the Caddyfile (Docker: in `Caddyfile.docker` and `docker.env`).
   Leave its access log off: the paths name the links. Restart both.

`GET /v1/meta` then shows `shares.enabled: true`. The apps pick the host up from there. Links to your
server open in the browser, never directly in the App Store apps: Apple and Google allow that only
for host names built into the app.

**What it adds to what the server sees:** the address of the user's storage; for each link its id,
owner, creation, expiry and the sizes and times of what is fetched; the names of encrypted objects;
members and roles of shared folders. The key of a link is the part after `#`, which browsers do not
send. The page that decrypts comes from your server, so people who open a link trust you with it.

**The key to the storage.** The app installs a separate SSH key of the server in the user's
`authorized_keys` and removes it when the feature is turned off. (Older app versions leave it
there: then delete the line with the comment `tdrive-…` yourself.) The server only reads with the
key for links; for shared folders it also writes what members add. A Storage Box cannot restrict a
key, though: whoever controls the server could delete or replace encrypted files with it. They could
not read them, and the apps notice replaced files. To limit this, connect the drive with a
sub-account that holds nothing else.

**Your duties.** Read the mailbox in `report_email`, and act:

```sh
tdrive-server shares reports --since 7 --config /etc/tdrive/config.toml
tdrive-server shares show <id>
tdrive-server shares disable <id> --reason illegal_content    # answers 451 at once
tdrive-server shares enable <id>                              # undo
tdrive-server shares block-account <account id> --reason abuse
tdrive-server shares unblock-account <account id>
```

(all with `--config`, as the user `tdrive`: `sudo -u tdrive …`). Reasons: `illegal_content`,
`copyright`, `malware`, `abuse`, `terms`, `legal_order`, `other`. A reporter may include the full
link, so you can open it.

## Upload gateway

iOS can upload photos while the app is closed only as they are, to a server that speaks a resumable
upload protocol. The gateway (`[gateway]`) receives them over its own TLS listener on port 8443,
encrypts them as they arrive and passes the ciphertext on to the user's storage.

**Not usable with the App Store apps on your own server:** the address of the gateway is fixed when
the app is built. The apps then back up in the foreground ("Encrypted on device"), which needs no
gateway. It is described here for people who build their own app.

```toml
[gateway]
enabled = true
listen = "0.0.0.0:8443"
public_url = "https://upload.example.com:8443"
tls_cert = "/etc/tdrive/upload/fullchain.pem"    # read again on SIGHUP (systemctl reload)
tls_key = "/etc/tdrive/upload/privkey.pem"
temp_dir = "/var/lib/tdrive/uploads"             # ciphertext only
```

- No reverse proxy in front: it must forward `104` responses, and it would see every photo.
- [`deploy/gateway-cert-hook.sh`](deploy/gateway-cert-hook.sh) is a certbot deploy hook that copies a
  renewed certificate and reloads the server.
- Photos pass through memory, so the host must not write memory to disk: no swap for the service
  (`MemorySwapMax=0`) and no core dumps (`LimitCORE=0`), as in the example unit. The server warns at
  the start when either is missing.
- It delivers only to public addresses on `storage_ports` (22, 23). For storage in a private network
  set `storage_allow_private = true`; `[shares]` has the same switch.
- Check from outside: `curl -i -X OPTIONS https://upload.example.com:8443/v1/uploads` answers `200`
  with an `Upload-Limit` header.

## Push

Leave `push.mode = "off"`. Apps sync when they are opened and while they are open; nothing depends on
push. Only the publisher of an app can send push messages to it, so the server also has a relay mode
(`push.mode = "relay"`, and `[relay]` for the publisher's side) in which the relay sees a device
token and the time, and nothing about accounts. **The published apps do not support it yet.** With
apps of your own and an APNs key of your own, use `push.mode = "apns"`.

## Other parts

- **Web client** (`[web_app]`): serves a browser app that is not part of this repository. Leave it
  off.
- **Managed storage** and the admin API (`[managed_storage]`, `[admin]`): lets the operator of a
  hosted service hand out space on their own Storage Box through the provider's API. Made for our own
  service and not supported elsewhere. Leave them off.
- **Metrics**: Prometheus text at `http://127.0.0.1:9091/metrics` (`[metrics]`). No authentication:
  keep it private.

## Configuration

Built-in defaults, then a TOML file (`--config <path>` or `TDRIVE_CONFIG`), then environment
variables `TDRIVE_<SECTION>__<KEY>`. [`config.example.toml`](config.example.toml) lists every key with
its default (a test keeps it so). Unknown keys stop the server. Examples to copy are in
[`deploy/`](deploy/README.md).

| Command | |
|---|---|
| `tdrive-server serve` | the default: migrate, create the secrets of a new instance, serve |
| `tdrive-server healthcheck` | asks the running server; exit code 0 or 1 |
| `tdrive-server migrate` | apply migrations and exit |
| `tdrive-server init-secrets` | write the secret files and exit; never overwrites |
| `tdrive-server shares …` | reports and takedowns, see above |
| `tdrive-server relay …`, `admin init-token` | the optional parts above |

**Mail.** `smtps://user@host:465`, or `smtp://user@host:587?tls=required`. An `@` in the user name is
written `%40`; the password goes into `smtp_password_file`, never into the URL. `mode = "log"` prints
the codes instead and is refused unless `public_url` is `http://localhost…`.

**Listening.** The API speaks plain HTTP behind the proxy. The server refuses an address other than
loopback unless `server.allow_plain_http_on_public_interface = true` confirms that only the proxy can
reach it.

**Secret files.** Mode 0600, readable by the server's user. `opaque_server_setup` (without it nobody
can sign in with a password; the recovery phrase still works), `server_hmac_key` (codes and limits)
and `gateway_key_encryption_key` (created with the first part that keeps an SSH key; encrypts those
keys in the database).

## Limits

- **Signing in.** 20 attempts a minute per address, then growing pauses. Attempts on one account from
  places it has not used are limited to 30 an hour, so someone who knows an e-mail address can delay a
  sign-in from a *new* place. Devices that are signed in and places used in the last 30 days are not
  affected.
- **Removing a device** ends its access to the server. It does not take back keys: the master key
  stays the same after removing a device or changing the password. If a device was stolen unlocked,
  also change the key of your storage.
- **View-only devices** (a TV) can decrypt everything they show. That they only read is enforced by
  the server.
- **Per account:** 50 devices, 512 MiB of encrypted changes, 100 live links, 10 GiB a day for each
  link. All in `config.example.toml`.
- **One server, one database.** No clustering.

## Development

```sh
cd server
TDRIVE_SERVER__PUBLIC_URL=http://localhost:8080 TDRIVE_LOG__FORMAT=pretty cargo run -- serve
curl -s -H 'TDrive-Client: macos/1.0.0' localhost:8080/v1/meta     # every /v1 request needs the header

cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt
scripts/check-docker-context.sh        # builds from exactly the files the Dockerfile copies
```

Codes are printed to standard output in this mode. Tests that need an SFTP server start a throwaway
`sshd` and skip themselves where that is not possible. `tests/smoke.rs` and `tests/smoke_gateway.rs`
drive a binary that is already running (see their headers).

| Path | |
|---|---|
| `src/api/` | `/v1`: sign-in, account, devices, changes, pairing, export |
| `src/oplog.rs`, `src/realtime.rs` | the ordered log of encrypted changes; WebSocket |
| `src/opaque.rs`, `src/secrets.rs`, `src/ratelimit.rs` | passwords, secret files, limits |
| `src/sending.rs` | what slow clients may cost |
| `src/gateway/` | upload gateway |
| `src/shares/`, `share-viewer/` | share links and the page that opens them |
| `src/spaces/` | shared albums and folders |
| `src/push/`, `src/web/`, `src/managed/` | push, web client API, managed storage |
| `migrations/` | embedded and checksummed: never edit one that exists, add a new one |

Formats shared with the apps are in [`../docs/format/`](../docs/format/README.md).

## Licence

[AGPL-3.0-or-later](LICENSE). The crates in `../core` are Apache-2.0. If you change the server and let
others use it, you must offer them your source: set `server.source_url`, which `/v1/meta` and the
share pages show.
