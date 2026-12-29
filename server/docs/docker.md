# Docker

```sh
curl -fsSL https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest/download/install.sh | sudo sh -s docker
```

It installs Docker from the packages of your system if it is missing (`docker.io` and Compose 2), loads the signed release, builds the
images from it on your machine and starts everything. Debian 12 has no Compose 2 in its packages: install Docker as
[its makers say](https://docs.docker.com/engine/install/) first. Docker as a snap doesn't work, because it can't read `/opt`.

## What runs

| Container | What it does |
| --- | --- |
| `proidentity-server` | Server, web panel and VPN. It has the right `NET_ADMIN` and `/dev/net/tun` |
| `proidentity-db` | MariaDB, reachable only for the server |
| `relay`, `tunnel`, `guard` | For remote management. On a new server they wait until an admin switches it on, and nobody gets an answer from them. But `guard` already runs as root with the right to change the firewall of this machine, and sets rules there that hold back the other two |
| `scanner`, `signatures`, `line` | The scanner for copied files, the updates of ClamAV, and what connects the scanner with your server once remote management is set up |

- **A server that is updated gets relay, tunnel and guard only if you want them:** run `sudo proidentity remote on`, then switch remote management
  on in the panel. The server and the VPN go on meanwhile.
- **`sudo proidentity remote off` takes them away,** also after a restart and an update, until you say `on` again.
- If another program has their port or their network, the server runs without them.
- With less than 4 GB of memory the scanner stays away. Later: `sudo proidentity scanner on`.
- **The scanner comes by itself.** Switch remote management on in the panel and set it up in the app. Shortly after, the scanner waits
  in the app under Devices. Compare its code (`sudo proidentity scanner status`) and add it.
- A scanner on a machine of its own is better if many files are copied: checking takes memory and processor.

## Commands

| | |
| --- | --- |
| `sudo proidentity status` | Address, code, and whether it runs |
| `sudo proidentity update` | The newest version |
| `sudo proidentity restart` | After a change of the settings |
| `sudo proidentity backup`, `restore FILE` | [Backups](backup.md) |
| `sudo proidentity remote outside` | Opens UDP port 51850 for computers over the internet. `outside off` closes it |
| `sudo proidentity remote on`, `off` | Starts relay, tunnel and guard. `off` switches remote management off and takes them away |
| `sudo proidentity scanner on`, `off`, `status`, `remove` | The scanner on this machine. `on` also builds it again, with the newest ClamAV |
| `sudo docker logs -f proidentity-server` | What the server says |
| `sudo /opt/proidentity/docker/down.sh` | Stops everything. **With `-v` it also deletes the database and the storage key** |

## Settings

They are in `/etc/proidentity/docker.env`. After a change: `sudo proidentity restart`.

| Variable | What it does |
| --- | --- |
| `MYSQL_DATABASE`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_ROOT_PASSWORD` | The database. The passwords were made by chance, and count only when it is made |
| `PROIDENTITY_HTTPS_PORT` | Port for HTTPS with the server's own certificate, `443`. `0`: a [web proxy](reverse-proxy.md) has it |
| `PROIDENTITY_HTTP_BIND`, `PROIDENTITY_HTTP_PORT` | Where the web proxy reaches the server: `127.0.0.1` and `8080` |
| `PROIDENTITY_WG_UDP_PORTS` | UDP ports of the VPN on this machine, `51820-51840`. Inside they are always these, so another range needs a Compose file of your own |
| `PROIDENTITY_REMOTE_BIND` | Address of this machine at which computers in the local network reach remote management. `127.0.0.1`: only over the tunnel |
| `PROIDENTITY_REMOTE_PORT`, `PROIDENTITY_TUNNEL_PORT` | The ports for that: `7443` in the local network, `51850` over the internet if it is open |
| `PROIDENTITY_REMOTE_PARTS` | `0`: relay, tunnel and guard are away. `proidentity remote on` and `off` write it |
| `PROIDENTITY_SCANNER` | `1`: the scanner runs on this machine, too |
| `PROIDENTITY_IMAGE` | Name of the image that is built here |

All others are the same as without Docker: [settings.md](settings.md).

## A Compose file of your own

Every update replaces the files in `/opt/proidentity`. Put what is yours into `/etc/proidentity/docker-compose.own.yml`. It counts more than
all of ours. Compose adds its lists to ours, for example more ports. To replace one, write `!override` behind its name. So the server can be
reached only from this machine:

```yaml
services:
  proidentity:
    ports: !override
      - "127.0.0.1:8080:8080/tcp"
      - "51820-51840:51820-51840/udp"
```

If you run the server without our scripts, `/var/lib/proidentity` in the container must be a volume. Otherwise the storage key would be lost
with the container, so the server doesn't start.

## A server from `git clone`

Until 0.7.40 the Docker server was built from the source. One line takes it over, with its settings, its database and its storage key:

```sh
curl -fsSL https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest/download/install.sh | sudo sh -s update
```

The old folder isn't needed any more. If you have changed its Compose files, it says so first and does nothing.
Building it from the source still works: [docker/README.md](../docker/README.md).
