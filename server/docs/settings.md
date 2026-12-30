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
| `PROIDENTITY_WG_INPUT_FILTER` | `off`: people in the VPN reach the server itself without a limit, also the port of remote management |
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

### How the key is protected

System, Settings, "Protection of the ProIdentity key" shows it in three lines. All of it is chosen in the ProIdentity panel, at the key,
under Protection:

| There | Here |
|---|---|
| Standard | Works, with HTTPS alone |
| **Extra** | A second, post-quantum encryption inside HTTPS, for approvals, codes, alerts and remote management. The server notices it within an hour, or at once with "Test" |
| **Your own keys** (signed requests) | "Set up" leads through it in three steps: copy a value, paste it there, put its ID back here. Then a stolen API key alone is useless |
| "Extra, and nothing else", "Accept only API v2" | Can be switched on as soon as the first line says "On". Version 0.8.0 and older don't work with them |
| Allowed addresses | The public address with which this server goes out to the internet |

What counts, and what happens in special cases:

- **No way back by itself.** Once ProIdentity has answered an encrypted request with this API key, the server sends nothing without the second
  encryption any more, whatever somebody in between answers. So the key has to stay on "Extra" there. Only another API key begins anew.
- **Signed only if ProIdentity demands it.** If you remove this server's key under "Your own keys", the server notices it and goes on
  without signatures. A new key pair counts once ProIdentity takes it, and until then the present one goes on.
- **Between the last two steps** ProIdentity refuses everything from here: approvals, codes and alerts wait. Do them right after each other,
  and stay signed in.
- **Two servers with one API key:** each has a key pair of its own, and ProIdentity refuses the one that it doesn't know. Give each server an
  API key of its own first.
- **Restored from a backup:** the pair is in it, encrypted with the storage key, and works on the new machine, too. With a backup from before the
  pair, ProIdentity refuses the server.
- **ProIdentity refuses the server:** the panel, the log and the audit log say why. In the ProIdentity panel remove the key under "Your own keys",
  or choose "Extra" again. Nothing has to be changed on the server. Meanwhile people get in with a passkey or with codes of another
  authenticator app, but not with codes of the ProIdentity app.
- **A refusal without the second encryption** can be written by anybody in between. Once the first line says "On", the server doesn't follow
  what stands in it, and doesn't repeat it. The panel then says that something changes the answers, and what else it can be.
- **The server's clock** may be wrong by up to an hour. Beyond that encrypted requests don't work.
- **Before you go back to 0.8.0 or older,** remove the server's key under "Your own keys", and switch off "Extra, and nothing else" and
  "Accept only API v2".
