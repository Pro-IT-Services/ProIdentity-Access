# ProIdentity Access Server

The server, its web panel, and with remote management its relay, tunnel, agent and scanner. **To install, update or back it up: the
[README of the whole project](../README.md) has one line for each.**

| Guide | |
| --- | --- |
| [Settings](docs/settings.md) | Which file has what, and every setting |
| [A domain and a web proxy](docs/reverse-proxy.md) | Nginx with a public certificate |
| [Ports and firewall](docs/firewall.md) | What has to be open, and what never |
| [Docker](docs/docker.md) | What runs, settings, a Compose file of your own |
| [Proxmox](proxmox/README.md) | A finished virtual machine from one line |
| [Updates](docs/update.md) | Going back, a new key of ours, older versions |
| [Backups](docs/backup.md) | Every night, encrypted, by hand |
| [Storage key](docs/storage-key.md) | What is encrypted, and a lost key |
| [Security keys](docs/security-keys.md) | Which ones work with remote management |
| [Installation by hand](docs/install-by-hand.md) | A database of your own, other systems |
| [Check by hand](docs/check-by-hand.md) | The signature, without a script of ours |
| [When something doesn't work](docs/troubleshooting.md) | Where to look |
| [Building it yourself](docs/build.md) | Server and apps from the source |

## What is where

| Folder | |
| --- | --- |
| `cmd/server` | The program. As `relay`, `tunnel` and `guard` it is also the parts of remote management that others reach |
| `internal` | Its packages |
| `webui` | The web panel |
| `migrations` | Changes of the database, which every start applies |
| `remote` | Remote management: what server, app, agent and scanner share. The agent itself comes finished and signed with every release, its source isn't here |
| `docker`, `Dockerfile`, `systemd`, `proxmox` | How it is started |
| `install-release.sh` | One script for every way to install, update and back it up. The releases have it as `install.sh`, and on a server it is the command `proidentity` |
| `update-release.sh` | The updater, which `proidentity update` starts |

## License

ProIdentity Access is free for personal, internal, and company use under the ProIdentity Access Free Internal Use License 1.0. Redistribution,
resale, hosted-service/MSP/provider use, white-labeling, and sharing modified builds require prior written permission from Pro-IT-Services. See
[LICENSE](LICENSE).
