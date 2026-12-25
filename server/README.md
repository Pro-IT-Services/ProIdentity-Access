# ProIdentity Access Server

This directory contains the Go management server, admin Web UI, database
migrations, WireGuard session manager, release installer, systemd service, and
Docker deployment files.

Public repository:

- HTTPS: https://github.com/Pro-IT-Services/ProIdentity-Access
- SSH: git@github.com:Pro-IT-Services/ProIdentity-Access.git

## Recommended Platform

Recommended production OS:

- Debian 13 "Trixie" `amd64`

Recommended production deployment:

- GitHub Release archive
- `server/install-release.sh`
- MariaDB
- systemd
- TLS reverse proxy
- WireGuard UDP ports opened on the firewall

Docker Compose deployment is also available in `server/docker`, but it builds
the image locally from a checked-out repository. Use the release deployment for
the simplest binary install.

## Required Debian 13 Packages

```sh
sudo apt update
sudo apt install -y \
  ca-certificates \
  curl \
  tar \
  gzip \
  openssl \
  coreutils \
  git \
  mariadb-server \
  mariadb-client \
  wireguard-tools \
  iproute2 \
  iptables \
  nftables \
  procps \
  nginx \
  certbot \
  python3-certbot-nginx
```

Enable services and host networking:

```sh
sudo systemctl enable --now mariadb
sudo systemctl enable --now nginx

cat <<'EOF' | sudo tee /etc/sysctl.d/99-proidentity.conf
net.ipv4.ip_forward=1
net.ipv4.conf.all.src_valid_mark=1
EOF

sudo sysctl --system
test -c /dev/net/tun && echo "TUN device is available"
```

## Database Setup

```sh
sudo mariadb
```

```sql
CREATE DATABASE proidentity CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'proidentity'@'localhost' IDENTIFIED BY 'change-this-db-password';
GRANT ALL PRIVILEGES ON proidentity.* TO 'proidentity'@'localhost';
FLUSH PRIVILEGES;
EXIT;
```

Use this DSN in `/etc/proidentity/config.yaml`:

```text
proidentity:change-this-db-password@tcp(127.0.0.1:3306)/proidentity
```

## Install From Release

```sh
curl -fsSL -o install-release.sh \
  https://raw.githubusercontent.com/Pro-IT-Services/ProIdentity-Access/main/server/install-release.sh
sudo sh install-release.sh Pro-IT-Services/ProIdentity-Access
```

This installs the newest release. To install a certain version, add it at the
end of the last line.

Release assets downloaded by the installer:

```text
ProIdentity-Access-Server-VERSION-linux-amd64.tar.gz
ProIdentity-Access-VERSION-SHA256SUMS.txt
```

When `/etc/proidentity/proidentity.env` does not exist, the installer generates
an admin password, JWT secret, database user, database password, and database
DSN. It prints the generated values and SQL you can run if the database and user
do not already exist.

Installed paths:

| Path | Purpose |
| --- | --- |
| `/opt/proidentity/bin/proidentity` | Server binary |
| `/opt/proidentity/migrations/` | Database migrations |
| `/etc/proidentity/config.yaml` | Main config |
| `/etc/proidentity/proidentity.env` | Secret env file |
| `/etc/proidentity/storage.key` | Storage key, made by the first start. **Keep a copy** (see "Storage Key") |
| `/opt/proidentity/VERSION` | Installed server release version |
| `/opt/proidentity/update-release.sh` | Release updater script |
| `/etc/systemd/system/proidentity.service` | systemd service |

## Configuration

Edit:

```sh
sudo nano /etc/proidentity/config.yaml
sudo nano /etc/proidentity/proidentity.env
```

Minimal `/etc/proidentity/config.yaml`:

```yaml
server:
  host: "127.0.0.1"
  port: 8080
  cors_origins:
    - "https://vpn.example.com"

database:
  dsn: "proidentity:change-this-db-password@tcp(127.0.0.1:3306)/proidentity"

auth:
  jwt_secret: "set-with-PROIDENTITY_JWT_SECRET"
```

Config fields:

| Field | Required | Description |
| --- | --- | --- |
| `server.host` | Yes | Bind address. Use `127.0.0.1` behind a reverse proxy. |
| `server.port` | Yes | Backend HTTP port. |
| `server.cors_origins` | Yes | Public HTTPS URL allowed by browser clients. |
| `database.dsn` | Yes | MariaDB DSN. |
| `database.storage_key_file` | Optional | Path of the storage key. Default: `storage.key` next to `config.yaml`. |
| `auth.jwt_secret` | Yes | JWT signing secret. `PROIDENTITY_JWT_SECRET` overrides this value when set. |

Env fields:

| Variable | Required | Description |
| --- | --- | --- |
| `PROIDENTITY_JWT_SECRET` | Yes | Long random JWT signing secret. |
| `PROIDENTITY_DATABASE_DSN` | Optional | Overrides `database.dsn` from `config.yaml`. |
| `PROIDENTITY_STORAGE_KEY_FILE` | Optional | Overrides `database.storage_key_file` from `config.yaml`. |
| `PROIDENTITY_DATABASE_NAME` | Optional install input | Used by `install-release.sh` when generating a DSN. |
| `PROIDENTITY_DATABASE_USER` | Optional install input | Used by `install-release.sh` when generating a DSN. |
| `PROIDENTITY_DATABASE_PASS` | Optional install input | Used by `install-release.sh` when generating a DSN. |
| `PROIDENTITY_DATABASE_HOST` | Optional install input | Defaults to `127.0.0.1:3306` when generating a DSN. |
| `PROIDENTITY_SERVER_HOST` | Optional | Overrides `server.host` from `config.yaml`. |
| `PROIDENTITY_SERVER_PORT` | Optional | Overrides `server.port` from `config.yaml`. |
| `WG_ADMIN_USER` | Yes on first boot | Initial admin username. |
| `WG_ADMIN_PASS` | Yes on first boot | Initial admin password. |
| `WG_ADMIN_EMAIL` | Recommended | Initial admin email. |

Generate secrets:

```sh
openssl rand -base64 48
```

Secure config files:

```sh
sudo chown -R root:root /etc/proidentity
sudo chmod 0750 /etc/proidentity
sudo chmod 0640 /etc/proidentity/config.yaml
sudo chmod 0600 /etc/proidentity/proidentity.env
```

The server makes `storage.key` with the right owner and mode itself. After you put
a copy back, set them again:

```sh
sudo chown root:root /etc/proidentity/storage.key
sudo chmod 0600 /etc/proidentity/storage.key
```

## Start And Verify

```sh
sudo systemctl daemon-reload
sudo systemctl start proidentity
sudo systemctl status proidentity --no-pager
sudo journalctl -u proidentity -n 100 --no-pager
```

The server applies migrations automatically on startup.

Local HTTP check:

```sh
curl -i http://127.0.0.1:8080/
```

## Reverse Proxy

Example Nginx site:

```nginx
server {
    listen 80;
    server_name vpn.example.com;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Forwarded "";
    }
}
```

Enable TLS:

```sh
sudo ln -s /etc/nginx/sites-available/proidentity /etc/nginx/sites-enabled/proidentity
sudo nginx -t
sudo systemctl reload nginx
sudo certbot --nginx -d vpn.example.com
```

Configure trusted proxy headers so logs, audit events, push-auth requests, and
VPN connection history use the real client IP. Set them in
`/etc/proidentity/proidentity.env`, and change the line that is already there.
An `Environment=` line in the systemd unit doesn't work for these: this file
overrides it, also where the value in it is empty.

Same-host reverse proxy (`install-release.sh` sets this by default):

```text
PROIDENTITY_TRUST_LOOPBACK_PROXY=1
```

Separate proxy host, with its exact address:

```text
PROIDENTITY_TRUSTED_PROXIES=192.0.2.10
```

Don't enter a whole network such as `10.0.0.0/8`: everyone in it could then fake
their address in the logs and get around the limits per address. The proxy must
set `X-Forwarded-For` to `$remote_addr`, as above, and not append to what the
client sent.

Apply with:

```sh
sudo systemctl restart proidentity
```

Expose only:

```text
80/tcp
443/tcp
selected WireGuard UDP ports, for example 51820-51840/udp
```

## First Admin Setup

1. Open `https://vpn.example.com`.
2. Sign in with the initial admin account from `/etc/proidentity/proidentity.env`.
3. Change the admin password.
4. Add WireGuard servers.
5. Add resources and bundles.
6. Assign access by user:

```text
USER <> SERVERS <> BUNDLES <> RESOURCES
```

## Phone Approval and Alerts with ProIdentity (optional)

1. In the ProIdentity panel (`https://panel.proidentity.cloud`) create an API key
   with the rights for sign-in approvals and for notifications.
2. Here, save the key and turn on push approval under System > Settings.
3. Under System > Notifications, "Test connection" shows whether ProIdentity
   accepts the key for both, and what to change if it doesn't.

Leave all restrictions of this key in the ProIdentity panel off, under
Protection: "Only API v2", "Extra, and nothing else", "Signed requests" and
"Allowed addresses". This server version uses API v1 and doesn't sign or encrypt
its calls. With one of the first three on, ProIdentity refuses them all: phone
approval and alerts stop, and people whose 2FA is in the ProIdentity app can't
sign in, admins included. If that happened, turn the restriction off in the
ProIdentity panel; nothing has to be changed here.

## Storage Key

2FA secrets, private VPN keys, device keys, assigned VPN profiles and the
ProIdentity API key are encrypted in the database. The key for that is the file
`/etc/proidentity/storage.key`. The first start makes it.

**Copy this file once to a safe place, apart from the database backups.** Without
it nobody can read these secrets any more, and everyone has to set up 2FA and
devices again. Never send it to anyone.

If the file is missing or belongs to another database, the server doesn't start and
says in its log what to do. It never makes a second key for an encrypted database.

```sh
sudo /opt/proidentity/bin/proidentity storage-key check
```

says whether the key fits the database. `docs/storage-key.md` has the details: what
is encrypted, how to restore, a lost key, and how to make a new one.

## Backups

Back up:

```text
/etc/proidentity/config.yaml
/etc/proidentity/proidentity.env
MariaDB database proidentity
```

And in another place than the database:

```text
/etc/proidentity/storage.key
```

Database backup:

```sh
sudo sh -c 'umask 077; f=/root/proidentity-$(date +%Y%m%d-%H%M%S).sql
  mariadb-dump proidentity > "$f" && tail -n 1 "$f" | grep "Dump completed" && gzip "$f"'
```

It worked when it shows `Dump completed`. The secrets in it are encrypted with the
storage key, but the password hashes and personal data of all users aren't: encrypt
the dump before it leaves the server, and keep it apart from `/etc/proidentity`.
Dumps from versions before the storage key (0.7.38 and older) have all secrets
readable. Delete those you don't need any more.

To restore, put `storage.key` and the dump from the same server back, and then start
the server.

## Upgrade

```sh
sudo /opt/proidentity/update-release.sh
sudo systemctl status proidentity --no-pager
```

The updater compares `/opt/proidentity/VERSION` with the latest GitHub release,
downloads the server package when newer, verifies SHA256 checksums, backs up
the current binary and migrations under `/opt/proidentity/backups/`, and
restarts the service if it was running. It then waits until the new version
answers. If it doesn't, the updater shows the last log lines and ends with an
error; run it again when the cause is fixed.

If the existing install does not yet have `/opt/proidentity/update-release.sh`,
download the updater once:

```sh
sudo curl -fsSL -o /tmp/proidentity-update-release.sh https://raw.githubusercontent.com/Pro-IT-Services/ProIdentity-Access/main/server/update-release.sh
sudo sh /tmp/proidentity-update-release.sh
```

The updater writes `/opt/proidentity/VERSION`, so future upgrades can use the
short command above.

Back up the database and `/etc/proidentity` before every upgrade, the storage key
apart from the database.

**The upgrade from 0.7.38 or older encrypts the secrets in the database.** Nobody
has to do anything, and everyone stays signed in. Afterwards copy
`/etc/proidentity/storage.key` to a safe place.

**Going back to 0.7.38 or older:** those versions can't read encrypted secrets.
Nobody could sign in with 2FA, no device could connect, WireGuard servers would not
start, and stored VPN profiles would not open. If you stay on the older version,
all of that is lost for good. So first make the secrets readable again, with the
newer version still installed:

```sh
sudo systemctl stop proidentity
sudo /opt/proidentity/bin/proidentity storage-key decrypt
```

Then put the older program and migrations from `/opt/proidentity/backups/` back and
start the service. Keep `storage.key` for the next upgrade.

If you go back with the database backup from before the upgrade instead, the server
doesn't start after the next upgrade until you run `storage-key encrypt` once,
because `storage.key` says that the database is encrypted. If you already started the older
version without `decrypt`, see "Without `decrypt`" in `docs/storage-key.md`: with the
newer version it can be repaired.

## Docker

Docker deployment files are in `server/docker`.

```sh
git clone https://github.com/Pro-IT-Services/ProIdentity-Access.git
cd ProIdentity-Access/server/docker
sudo ./host-prep.sh
./up.sh
```

See `server/docker/README.md` for Docker environment variables and Compose
operations.

## Proxmox VM Installer

For Proxmox VE, run the interactive VM installer from the Proxmox host shell:

```sh
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Pro-IT-Services/ProIdentity-Access/main/server/proxmox/proidentity-vm.sh)"
```

The wizard collects all required values before creating the VM, including VM
resources, storage, network, database credentials, JWT secret, admin account,
release version, and HTTP listen mode.

Choose the web proxy: the server then listens only inside the VM
(`server.host = 127.0.0.1`), and Nginx in the VM adds HTTPS. Set it up as in
"Reverse Proxy" above.

The other choice, direct mode (`server.host = 0.0.0.0`), has no encryption:
anyone on the network can read the admin password, and the desktop and Android
apps refuse to connect. Use it only for a test.

See `server/proxmox/README.md`.

## Build From Source

Requirements:

- Go, in the version on the `toolchain` line of `go.mod`
- Node.js 22 or newer
- MariaDB
- Linux with WireGuard tools, `iproute2`, firewall tooling, and TUN support

```sh
cd webui
npm ci
npm run build
cd ..
rm -rf internal/api/ui/dist
cp -r webui/dist internal/api/ui/dist
go build -trimpath -o bin/proidentity ./cmd/server
```

Run with a configured database:

```sh
export WG_ADMIN_USER=admin
export WG_ADMIN_PASS='change-this-password'
export WG_ADMIN_EMAIL=admin@example.com
./bin/proidentity config.yaml
```

## Troubleshooting

```sh
sudo systemctl status proidentity --no-pager
sudo journalctl -u proidentity -n 200 --no-pager
mariadb -u proidentity -p -h 127.0.0.1 proidentity
wg --version
ip link show
```

## License

ProIdentity Access is free for personal, internal, and company use under the
ProIdentity Access Free Internal Use License 1.0. Redistribution, resale,
hosted-service/MSP/provider use, white-labeling, and sharing modified builds
require prior written permission from Pro-IT-Services. See the repository root
`LICENSE`.
