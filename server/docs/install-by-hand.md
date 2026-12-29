# Installation by hand

For a database of your own, or a Linux whose packages the script doesn't know. It needs systemd, OpenSSL 3, `curl`, `iptables` and `iproute2`,
and a kernel with WireGuard (5.6 or newer).

On Debian and Ubuntu this line does all of it, database included:

```sh
curl -fsSL https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest/download/install.sh | sudo sh -s native
```

## 1. Install without the rest

Name your database in the command. Then the script installs only the server, prints what is left to do, and starts nothing:

```sh
curl -fsSL https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest/download/install.sh | sudo PROIDENTITY_DATABASE_HOST=192.0.2.20:3306 sh -s native
```

| Variable | |
| --- | --- |
| `PROIDENTITY_DATABASE_HOST` | Address and port, `127.0.0.1:3306` if you don't name it |
| `PROIDENTITY_DATABASE_NAME`, `PROIDENTITY_DATABASE_USER`, `PROIDENTITY_DATABASE_PASS` | Made by the script if you don't name them |
| `PROIDENTITY_DATABASE_DSN` | All in one: `user:password@tcp(host:port)/name` |
| `PROIDENTITY_TRUSTED_PROXIES`, `PROIDENTITY_TRUST_LOOPBACK_PROXY=1` | There is a [web proxy](reverse-proxy.md). Then the server has no HTTPS of its own |
| `PROIDENTITY_HTTPS_PORT` | Another port than 443 for its own HTTPS, `0` for none |

## 2. The database

MariaDB 10.6 or newer. The script prints these lines with your values. Run them in `sudo mariadb`. If the database is on another machine, put
the address of the server in place of `localhost`.

```sql
CREATE DATABASE proidentity CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'proidentity'@'localhost' IDENTIFIED BY 'change-this-password';
GRANT ALL PRIVILEGES ON proidentity.* TO 'proidentity'@'localhost';
FLUSH PRIVILEGES;
```

User, password and address stand in the line `PROIDENTITY_DATABASE_DSN` of `/etc/proidentity/proidentity.env`.

## 3. Start

```sh
sudo systemctl start proidentity
sudo proidentity status
```

The server makes its tables itself and switches IP forwarding on. The password of the first admin is the one that the script has printed. It
also stands in `/etc/proidentity/proidentity.env`.

## A certain version

Each release has its own script, which installs exactly this release:

```text
https://github.com/Pro-IT-Services/ProIdentity-Access/releases/download/v0.8.0/install.sh
```

Older guides load `install-release.sh` and `update-release.sh` into a folder and run them with `Pro-IT-Services/ProIdentity-Access` behind it.
That still works. Versions before 0.7.40 have no signature and can't be installed any more.
