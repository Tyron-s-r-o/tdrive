# Examples to copy

Replace `example.com`. How they fit together: [`../README.md`](../README.md).

| File | What |
|---|---|
| `config.example.toml` | minimal configuration (`/etc/tdrive/config.toml`) |
| `tdrive-server.service` | systemd unit |
| `Caddyfile` | TLS proxy on the same machine |
| `docker-compose.yml`, `docker.env.example`, `Caddyfile.docker` | the same with Docker |
| `tdrive-backup.sh`, `tdrive-backup.service`, `tdrive-backup.timer` | daily database backup |
| `shares.example.toml` | optional: share links and shared folders |
| `gateway-cert-hook.sh` | optional: certificate renewal for the upload gateway |
