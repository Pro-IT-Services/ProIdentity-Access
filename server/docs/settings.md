# Settings

## Which file has what

| Path | What it is |
| --- | --- |
| `/etc/proidentity/config.yaml` | Settings of the server |
| `/etc/proidentity/proidentity.env` | Settings with secrets. They count before `config.yaml` |
| `/etc/proidentity/docker.env` | With Docker, in place of both |
| `/etc/proidentity/storage.key` | [Storage key](storage-key.md), made by the first start. **Keep a copy.** With Docker it lies in the volume `docker_app_data` |
| `/var/lib/proidentity` | What the server keeps beside the database, for example recordings |
| `/var/backups/proidentity` | Backups |
| `/opt/proidentity` | The program, its database changes and scripts. Every update replaces them |
| `/etc/systemd/system/proidentity.service` | The service, without Docker |

After every change:

```sh
sudo proidentity restart
```

Everybody who is connected has to connect again then.

## config.yaml

```yaml
server:
  host: "127.0.0.1"
  port: 8080
  cors_origins:
    - "https://vpn.example.com"

database:
  dsn: "proidentity:PASSWORD@tcp(127.0.0.1:3306)/proidentity"

auth:
  jwt_secret: "set-with-PROIDENTITY_JWT_SECRET"
```

| Field | What it does |
| --- | --- |
| `server.host` | Address at which the server listens without encryption. Leave `127.0.0.1` behind a web proxy |
| `server.port` | Its port, `8080` |
| `server.https_port` | Port for HTTPS with the server's own certificate. `0`: none |
| `server.cors_origins` | Addresses from which a browser may use the server: your public `https://` address |
| `database.dsn` | The database, as `user:password@tcp(host:port)/name` |
| `database.storage_key_file` | Another place for the storage key. Default: `storage.key` beside `config.yaml` |
| `auth.jwt_secret` | Signs who is signed in. Long and secret |
| `auth.token_ttl`, `auth.session_max_age` | How long a sign-in lasts without use (30 days), and at most (90 days) |

## proidentity.env

| Variable | What it does |
| --- | --- |
| `PROIDENTITY_JWT_SECRET` | In place of `auth.jwt_secret`. A new one signs everybody out: `openssl rand -base64 48` |
| `PROIDENTITY_DATABASE_DSN` | In place of `database.dsn` |
| `PROIDENTITY_STORAGE_KEY_FILE` | In place of `database.storage_key_file` |
| `PROIDENTITY_SERVER_HOST`, `PROIDENTITY_SERVER_PORT` | In place of `server.host` and `server.port` |
| `PROIDENTITY_HTTPS_PORT` | In place of `server.https_port`. The installation writes `443`, or `0` if a web proxy is there |
| `PROIDENTITY_TOKEN_TTL`, `PROIDENTITY_SESSION_MAX_AGE` | In place of the two in `auth` |
| `PROIDENTITY_TRUST_LOOPBACK_PROXY`, `PROIDENTITY_TRUSTED_PROXIES`, `PROIDENTITY_DISABLE_X_FORWARDED_FOR`, `PROIDENTITY_TRUST_FORWARDED_HEADER` | [Web proxy](reverse-proxy.md) |
| `PROIDENTITY_WG_INPUT_FILTER` | `off`: people in the VPN reach the server itself without a limit |
| `WG_ADMIN_USER`, `WG_ADMIN_PASS`, `WG_ADMIN_EMAIL` | The first admin. They count only at the very first start |

The files belong to root, and nobody else may read them. If you have changed that:

```sh
sudo chown -R root:root /etc/proidentity
sudo chmod 0640 /etc/proidentity/config.yaml
sudo chmod 0600 /etc/proidentity/proidentity.env /etc/proidentity/storage.key
```

With Docker there are some more: [docker.md](docker.md).

## ProIdentity: approvals and alerts on the phone

1. In the ProIdentity panel (`https://panel.proidentity.cloud`) make an API key with the rights for sign-in approvals and for
   notifications.
2. In the web panel, under System, Settings, save the key and switch on push approval.
3. Under System, Notifications, "Test connection" says whether ProIdentity takes the key for both, and what to change if not.

Leave all restrictions of this key off in the ProIdentity panel, under Protection: "Only API v2", "Extra, and nothing else",
"Signed requests" and "Allowed addresses". This server uses API v1 and doesn't sign its calls. With one of the first three on,
ProIdentity refuses them all: approvals and alerts stop, and people whose 2FA is in the ProIdentity app can't sign in, admins
included. If that has happened, switch the restriction off there. Nothing has to be changed here.
