# ProIdentity Access

**A self-hosted VPN and remote access server for companies.** Your employees connect from home or on the road with one
click, and each person reaches only the servers, printers and applications that you allow. Optionally, your IT can also
help people on their computers and manage servers remotely.

You run it on your own Linux server. There is no cloud account, we host nothing, and we collect no data.

| The app for employees (Windows, Mac, Android, iPhone) | The web panel for the administrator |
| --- | --- |
| ![The Access app, connected to the company's network](server/docs/pictures/app.webp) | ![The web panel with its overview](server/docs/pictures/panel.webp) |

**Contents:** [Features](#features) · [How it works](#how-it-works) · [Requirements](#requirements) · [Installation](#installation) ·
[First setup](#first-setup) · [Remote management](#remote-management-beta) · [Update](#update) · [Backup and restore](#backup-and-restore) ·
[Limitations](#limitations) · [Documentation](#documentation) · [Security](#security) · [License](#license)

## Features

**VPN access**

- WireGuard VPN with new keys for every connection. OpenVPN and WireGuard profiles of other servers can be used as well.
- Access rights for each person: a whole network, a single server, or only one port on it. When you remove a right, open
  connections end immediately.
- Sign-in with password and authenticator app, passkey, security key, or an approval on the phone with ProIdentity.
- Apps in 8 languages that work without administrator rights and update themselves from your server.
- A personal dashboard for each user with links, programs and network shares.

**Administration**

- Web panel with users, roles, connection history, audit log and alerts to your phone.
- Update, backup and restore with one command each.

**Remote management (beta, switched off by default)**

- Screen sharing, Remote Desktop, VNC, SSH terminal, file transfer, and the web pages of switches and printers.
- Every connection has to be approved and is recorded.

## How it works

```mermaid
flowchart LR
  A["Employee at home<br>with the Access app"] -- "encrypted VPN" --> S["Your Linux server<br>with ProIdentity Access"]
  S --> F["File server"]
  S --> R["Internal application"]
  S -. "not allowed: blocked" .-> X["Everything else"]
  P["Administrator<br>with a browser"] -- "web panel" --> S
```

1. You install ProIdentity Access on **one Linux server in your company's network**.
2. In its web panel you create the users and choose what each of them may reach.
3. Your employees install the Access app, type the address of your server, sign in and click **Connect**.

## Requirements

**A Linux server that is always on,** either a physical machine or a virtual one, for example on Proxmox, VMware or Hyper-V.
A fresh installation of Debian or Ubuntu that is used for nothing else is best.

| | Standard installation | Installation with Docker |
| --- | --- | --- |
| Operating system | Debian 12, 13, Ubuntu 22.04, 24.04, 26.04 | Debian 13, Ubuntu 22.04, 24.04, 26.04 |
| Processor | Intel or AMD, 64 bit | Intel or AMD, 64 bit |
| Memory | 1 GB | 4 GB (2 GB without the virus scanner) |
| Free disk space | 2.5 GB | 10 GB |
| With remote management | 20 GB more, for recordings | 20 GB more, for recordings |

**In your router or firewall,** forward two ports to this server, so that people can connect from outside:

| Port | For |
| --- | --- |
| 443 (TCP) | Sign-in in the app, and the web panel |
| 51820 (UDP) | The VPN itself. The port that you choose for your VPN server |

[All ports, and which must never be open](server/docs/firewall.md)

**The apps:** Windows, macOS 13 or newer (Apple processor), Android. The iPhone app is waiting for Apple's approval.

## Installation

Sign in to your Linux server, for example with SSH, and run **one** of these two commands there. Not sure which one? Take the
standard installation.

**Standard installation.** Installs the server and its database (MariaDB) as normal system services.

```sh
curl -fsSL https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest/download/install.sh | sudo sh -s native
```

**Installation with Docker.** Installs everything in containers: server, database, remote management and a virus scanner for
transferred files. Docker is installed too, if it is missing.

```sh
curl -fsSL https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest/download/install.sh | sudo sh -s docker
```

After a few minutes the installer shows three things. Write them down:

- the **address** of the web panel,
- the **password** of the first administrator, whose user name is `admin`,
- the **code of your server**, which you compare in the app when you connect the first time.

`sudo proidentity status` shows address and code again later.

<details>
<summary>Is it safe to run a script from the internet?</summary>

The script downloads the release from this repository and checks its signature before it unpacks anything. The script itself is
not signed, so for that you trust GitHub. If you don't want to, [check and install everything by hand](server/docs/check-by-hand.md).

</details>

<details>
<summary>"curl: command not found" or "sudo: command not found"</summary>

A fresh Debian may have neither. Sign in as `root`, run `apt install -y curl`, and leave out the word `sudo` in the command.

</details>

Other ways: [Proxmox virtual machine with one command](server/proxmox/README.md) · [your own database](server/docs/install-by-hand.md) ·
[your own Docker Compose file](server/docs/docker.md)

## First setup

### 1. In the web panel

1. Open the address in your browser. The first time it shows a certificate warning, because the server made its certificate
   itself. With a domain and a [web proxy](server/docs/reverse-proxy.md) the warning is gone.
2. Sign in as `admin`, change the password and switch on two-factor authentication in your profile.
3. **VPN Servers:** create a VPN server. Its UDP port is the one that you forward in your router. With Docker, choose one from
   51820 to 51840.
4. **Access → Resources:** add what people should reach, for example `192.168.1.20`, port `443`.
5. **Access → Bundles:** group resources, for example "Accounting".
6. **Access → People:** create the users and give each one a VPN server and bundles.

### 2. On the employee's computer or phone

1. Install the app: [Windows and Mac](https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest) ·
   [Android](https://play.google.com/store/apps/details?id=com.proitservices.proidentity.access)
2. Type the address of your server. If it is an IP address, the app shows a code. It has to be the code that the installer showed.
3. Sign in and click **Connect**.

**On a Mac:** the app isn't signed by Apple yet, so macOS blocks it the first time. Allow it under System Settings → Privacy &
Security and open it again.

The [wiki](https://access.proidentity.cloud/wiki/en/first-steps.html) shows all of this with pictures.

## Remote management (beta)

Help an employee on their screen, work on a server, or open the web page of a switch, all in the same app. The connections go
through your own server, which can't read them.

To start, open **Remote management** in the web panel and switch it on. Then install the agent on the computers that you want to
manage. The app makes one installer for all of them. [Step by step](https://access.proidentity.cloud/wiki/en/remote-setup.html)

- **Approval:** each connection is approved with a security key (YubiKey), with the ProIdentity app on the phone, or with a
  6-digit code. [Supported security keys](server/docs/security-keys.md)
- **Transparency:** whoever sits at the computer sees who is connected and can end it at any time.
- **Rights:** for groups of computers or for a single one, if you want only with the approval of a colleague each time.
- **Recording:** connections are recorded, and only people with that right can watch the recordings.
- **Virus scan:** transferred files are checked with ClamAV, on this server or on one of its own.

**Beta** means that we have tested it thoroughly, but no independent company has checked its security yet. Start with computers
that aren't critical.

## Update

Run this on your Linux server:

```sh
sudo proidentity backup
sudo proidentity update
```

The server checks the signature of the new version first. If something is wrong, it changes nothing and keeps running. Connected
users have to connect again afterwards. Read "Before you upgrade" in the
[release notes](https://github.com/Pro-IT-Services/ProIdentity-Access/releases) first.

**From a version before 0.8.0,** run this once instead of `sudo proidentity update`:

```sh
curl -fsSL https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest/download/install.sh | sudo sh -s update
```

[More about updates, and how to go back to an older version](server/docs/update.md)

## Backup and restore

```sh
sudo proidentity backup
```

This writes one file with the database and all settings to `/var/backups/proidentity`. Copy it to another place and encrypt it,
because it contains your users' data.

> **Important:** the storage key is not part of the backup, and without it no backup can be restored. The backup command tells you
> where the key is. Copy it once to a safe place.

To restore, install ProIdentity Access on the new server as described above, put the backup file and `storage.key` into one folder
there, and run:

```sh
sudo proidentity restore FILE
```

[More about backups](server/docs/backup.md)

## Limitations

- The server doesn't run on ARM processors. The virus scanner does.
- The web panel is only in English.
- Remote management works from the apps for Windows and Mac, not from phones.
- Of the security keys, only YubiKeys with firmware 5.7 or newer can approve remote connections.
- Without a free permit, managed computers show a red warning when somebody connects over a VPN or from outside your network, and
  installers can't contain your domain. [How to get the permit](https://access.proidentity.cloud/wiki/en/permit.html)
- ClamAV finds fewer threats than commercial scanners. Files that couldn't be checked are marked as "not checked".

## Documentation

**[Wiki with pictures](https://access.proidentity.cloud/wiki/)** in English and Slovak, for administrators and users.

| Topic | |
| --- | --- |
| [Settings](server/docs/settings.md) | All configuration files and options |
| [Domain and web proxy](server/docs/reverse-proxy.md) | Nginx with a public certificate |
| [Ports and firewall](server/docs/firewall.md) | What has to be open, and what never |
| [Docker](server/docs/docker.md) | Containers, settings, your own Compose file |
| [Proxmox](server/proxmox/README.md) | A ready virtual machine with one command |
| [Updates](server/docs/update.md) | Going back, older versions |
| [Backups](server/docs/backup.md) | Automatic and encrypted backups |
| [Storage key](server/docs/storage-key.md) | What is encrypted, and what to do if the key is lost |
| [Manual installation](server/docs/install-by-hand.md) | Your own database, other systems |
| [Checking a release by hand](server/docs/check-by-hand.md) | The signature, without our script |
| [Troubleshooting](server/docs/troubleshooting.md) | When something doesn't work |
| [Building from source](server/docs/build.md) | Server and apps |

**Source code:** `server/` (server and web panel), `client/` (Windows and Mac), `android/`, `ios/`. The agent for managed computers
is included in each release as a signed program. Its source isn't public for now, because it would make it easy to build one without
the warnings that protect people from fraud.

## Security

- **Encryption:** each VPN connection gets new WireGuard keys and a new preshared key. The apps for Windows and Mac receive it over a
  post-quantum key exchange (X25519 with ML-KEM-768), so recorded traffic stays unreadable even for a future quantum computer.
  Exceptions: web proxies with OpenSSL before 3.5, and imported profiles. It hasn't been measured with the phone apps yet.
- **Signed releases:** each release has two signatures, one of them post-quantum. Secrets in the database are encrypted.
- **Outgoing connections:** your server contacts GitHub when you start an update, and the virus scanner loads its definitions from
  ClamAV. If you switch on approval on the phone, the server also contacts our service ProIdentity. Nothing else leaves it.
- **Your part:** give few people the administrator role, never open port 8080 to a network because it isn't encrypted, and keep
  `/etc/proidentity` and your backups private.

## License

ProIdentity Access is free for personal, internal, and company use under the ProIdentity Access Free Internal Use License 1.0.
Redistribution, resale, hosted-service/MSP/provider use, white-labeling, and sharing modified builds require prior written
permission from Pro-IT-Services. See [LICENSE](LICENSE) before using, modifying, or deploying this project. Third-party software:
[server](server/THIRD-PARTY-NOTICES.txt), [apps](client/installer/THIRD-PARTY-NOTICES.txt).

WireGuard is a registered trademark of Jason A. Donenfeld.
