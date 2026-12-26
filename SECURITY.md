# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use one of these:

1. **GitHub**: "Report a vulnerability" on the Security tab of this repository.
2. **E-mail**: security@tydrive.eu

Tell us what you found, the version or commit, how to reproduce it and what an attacker gains. Test
only on servers and storage that are yours, and leave out other people's data.

- You get a first answer within **7 days**.
- We publish the fix and the details together with you, at the latest **90 days** after the report,
  or earlier once a fix is out. If a fix needs longer, we ask you first.
- You are named in the advisory if you want to be.
- There is no bug bounty.

## State

- **No external security audit has been done.** Reviews so far were internal and mostly made by AI
  systems.
- Fixes go to the `main` branch and the newest release. Older versions get none.

## What is protected against whom

In short; the full list is in [`docs/format/README.md`, section 5](docs/format/README.md#5-security-properties).

| Who | Can | Cannot |
|---|---|---|
| **The storage provider** | see the number, size and time of encrypted blobs; delete them | read contents or names; change anything without the devices noticing |
| **The server and whoever runs it** | see e-mail addresses, devices, IP addresses, the number, size and time of changes, who shares with whom; refuse service | read contents, names, folders or keys; forge changes, or leave some out without the devices noticing |
| **The server, "Automatic" photo backup on** | also see, and could replace, each photo: the server is the one that encrypts it | read what is already stored |
| **Someone with a copy of the server's database** | see the metadata above | guess passwords offline without the server's secret files as well |
| **Someone with a share link** | read what the link opens until it ends, and keep a copy | change what others see; read anything else |
| **Someone with a signed-in device** | read everything the account can read | |

### Known limitations

- Whoever holds the master key can read past and future data. A password change does not replace it,
  and removing a device does not take away what the device already had: change the storage
  credentials as well if one is lost.
- For share links and shared folders the server gets an SSH key to your storage. On a Storage Box a
  key of a main account cannot be limited to reading or to one folder, so that restriction is in the
  server's code only. A server under someone else's control could delete data with it. It still could
  not read it.
- A share link opened in a browser runs code from the server. A server under someone else's control
  could deliver a page that sends the key away.
- Put the listener for share links behind a reverse proxy and name the proxy in
  `trusted_proxies`. Otherwise all visitors share one rate limit.
- The size of large files is visible to the storage provider.

## Scope

In scope: everything in this repository, including the format, the protocol between client and
server, the Docker image, the deployment examples and the CI configuration. Reports about the apps
are welcome at the same address.

Out of scope: attacks that need an unlocked or compromised device, pure overload, social
engineering, the storage provider's own systems, and the limitations listed above. If you think one
of these trade-offs is wrong, a public issue is the right place.
