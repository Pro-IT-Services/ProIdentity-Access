# ProIdentity Access

Your people connect to the company's network with one click, and each of them reaches only what you allow.
You run the server yourself: one Linux machine, one command, free for your company.
We host nothing and collect no data.

| The app, for Windows, Mac, Android and iPhone | The web panel, for the admin |
| --- | --- |
| ![The Access app, connected to the company's network](server/docs/pictures/app.webp) | ![The web panel with its overview](server/docs/pictures/panel.webp) |

## What do you want?

Run one line on a Linux machine. A minute or a few later you see the address of your server, its code for the app,
and the password of the first admin.

| What do you want? | Run this |
| --- | --- |
| **The server,** directly on this machine | `curl -fsSL https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest/download/install.sh \| sudo sh -s native` |
| **Everything with Docker:** server, database, relay and tunnel for remote management, and the virus scanner for copied files | `curl -fsSL https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest/download/install.sh \| sudo sh -s docker` |
| **Only the virus scanner,** on a machine of its own | The Access app shows the line for it: Remote management, Add a device, Scanner |
| **Update** | `sudo proidentity update` |
| **Update** a server that is older than 0.8.0, also one from `git clone` | `curl -fsSL https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest/download/install.sh \| sudo sh -s update` |
| **Backup** into one file | `sudo proidentity backup` |
| **Restore,** also on a new machine | `sudo proidentity restore FILE` |
| **Address, code and state** once more | `sudo proidentity status` |

Not sure? Without a word at the end it asks you, once:

```sh
curl -fsSL https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest/download/install.sh | sudo sh
```

**What the machine needs.** The script says so itself before it begins, if there is too little.

| | System | Memory | Free disk |
| --- | --- | --- | --- |
| Server | Debian 12, 13, Ubuntu 22.04, 24.04, 26.04 | 1 GB | 2.5 GB |
| Everything with Docker | Debian 13, Ubuntu 22.04, 24.04, 26.04 | 4 GB. With 2 GB it leaves the scanner away | 10 GB |
| Only the scanner | Debian 12, 13, Ubuntu 22.04 and newer | 4 GB | 10 GB |

- [Remote management](#remote-management-beta) needs 20 GB more of free disk, for its recordings.
- The server needs a processor by Intel or AMD (64 bit). The scanner also runs on ARM.
- A fresh Debian may have neither `curl` nor `sudo`. Then, as root: `apt install -y curl`, and leave `sudo` away.
- The script installs MariaDB or Docker from the packages of your system, if they are missing.
- It loads the release from here and checks its signature before it unpacks anything. The script itself comes from GitHub
  without a signature. If you don't want to trust GitHub for that: [check by hand](server/docs/check-by-hand.md).

Something else: [Proxmox](server/proxmox/README.md) · [a database of your own](server/docs/install-by-hand.md) ·
[a domain and a web proxy](server/docs/reverse-proxy.md) · [which ports](server/docs/firewall.md)

## First steps

**In the web panel**

1. Open the address in a browser. It warns you, because the server has made its certificate itself. With a domain, put a
   [web proxy](server/docs/reverse-proxy.md) in front, and the warning is gone.
2. Sign in as `admin`. Change the password and switch on 2FA in your profile.
3. **VPN Servers:** add one. Open its UDP port in your firewall, or forward it in your router. With Docker the port has to be
   from 51820 to 51840.
4. **Access, Resources:** what people may reach, for example `192.168.1.20`, port 443.
5. **Access, Bundles:** put resources together, for example "Accounting".
6. **Access, People:** add a person, and choose the servers and bundles.

**In the app**

1. Install it: [Windows and Mac](https://github.com/Pro-IT-Services/ProIdentity-Access/releases/latest),
   [Android](https://play.google.com/store/apps/details?id=com.proitservices.proidentity.access). iPhone: coming, it waits for Apple.
2. Type the address of the server. At an IP address, the app shows a code. It must be the one that the server has shown
   at the end of its installation, or with `sudo proidentity status`.
3. Sign in and click Connect.

The Mac app needs macOS 13 or newer and a processor by Apple. It isn't signed by Apple yet, so macOS blocks it at first: allow
it under System Settings, Privacy & Security, and open it again. From then on the apps update themselves from your server.

## Update

```sh
sudo proidentity backup
sudo proidentity update
```

- The server checks the signature of the new version itself. If something isn't right, nothing is changed and it keeps running.
- Everybody who is connected has to connect again. If you reach the server only through this VPN, the update still goes on by itself.
- Have about 700 MB of free disk space, with Docker 3 GB.
- Read "Before you upgrade" in the release notes. [More about updates, and how to go back](server/docs/update.md).

## Backup

`sudo proidentity backup` puts database, settings and everything else that the server has into one file in
`/var/backups/proidentity`. Take it away from the machine, and encrypt it: it has the data of all your people.

**The storage key isn't in it.** The secrets in the database are encrypted with this key, so without it no backup can be used.
Copy it once to another place. The backup says how.

To restore, set up the new machine with the same line as the old one, put the backup and `storage.key` into one folder, and run
`sudo proidentity restore FILE`. [More about backups](server/docs/backup.md).

## What it can do

- **Access for each person:** servers, bundles and single resources. The server enforces the limits, not the app, and what you
  take away ends at once, also for connections that are open.
- **WireGuard with new keys for every connection.** OpenVPN and WireGuard profiles of other servers can be assigned to people,
  or they import their own.
- **Signing in** with an authenticator app, a passkey, a security key, or an approval on the phone with ProIdentity. What goes to
  ProIdentity can have a second, post-quantum encryption, and be signed by your server, so that a stolen API key alone is useless.
- **Apps that need no administrator rights,** in 8 languages. They know when somebody is in the office and needs no VPN.
- **A dashboard** with links, programs and shares for people or roles.
- **Roles, audit log, connection history** and alerts to the phones of your admins.
- **Every VPN connection gets new WireGuard keys and a new preshared key,** which the apps for Windows and Mac receive over a post-quantum key exchange (X25519 with ML-KEM-768; not measured yet with the phone apps). So traffic that is recorded today stays unreadable, also for a quantum computer. Older web proxies in front of the server can't do this yet, see below.
- **Secrets in the database are encrypted,** and each release has two signatures, one of them post-quantum.

### Remote management (beta)

Help somebody at the screen, open a terminal or Remote Desktop, copy files, or open the web page of a switch: in the same app
and through your own server, which can't read any of it. **It is switched off until an admin switches it on** in the panel,
under Remote management.

- Every connection is approved with a security key (YubiKey), the phone, or to begin with a 6-digit code, and is recorded.
  Only people with the right to it can open the recordings, and two of them delete some together, if there are two.
  [Which security keys work](server/docs/security-keys.md).
- The person at the computer always sees who is there, and can end it.
- Everybody sees only the devices that they may use. A rule opens a single one to a person or a role, if you want only with the yes
  of a colleague each time.
- In your own network and over the VPN there is nothing to set up: computers find the server by themselves, also while the domain,
  the web proxy or the internet is down.
- Copied files are checked by ClamAV on a scanner of your own.
- **Beta means:** we have tested it a lot, but nobody from outside has checked its security yet. Try it on computers that
  aren't critical first.

### What it can't do yet

- The server doesn't run on ARM.
- Behind an older web proxy (OpenSSL before 3.5) the VPN's preshared key travels without post-quantum protection. The server's own HTTPS and newer proxies have it. Imported profiles and OpenVPN keep the keys of their maker.
- The web panel speaks only English.
- Remote management works from the apps for Windows and Mac, not from phones. Other security keys than YubiKeys with firmware 5.7
  or newer aren't accepted.
- ClamAV finds less than a commercial scanner. What it couldn't check is shown as "not checked", never as clean.
- Without a free permit, computers show a red warning when somebody connects over a VPN or from outside, and installers lead only to
  the local addresses of your server, not to its domain. [How to get the permit](https://access.proidentity.cloud/wiki/en/permit.html).

## More

**The [wiki](https://access.proidentity.cloud/wiki/) shows every step with pictures,** in English and Slovak. For whoever runs the server:

| | |
| --- | --- |
| [Settings](server/docs/settings.md) | Which file has what, and every setting |
| [A domain and a web proxy](server/docs/reverse-proxy.md) | Nginx with a public certificate |
| [Ports and firewall](server/docs/firewall.md) | What has to be open, and what never |
| [Docker](server/docs/docker.md) | What runs, settings, a Compose file of your own |
| [Proxmox](server/proxmox/README.md) | A finished virtual machine from one line |
| [Updates](server/docs/update.md) | Going back, a new key of ours, older versions |
| [Backups](server/docs/backup.md) | Every night, encrypted, by hand |
| [Storage key](server/docs/storage-key.md) | What is encrypted, and a lost key |
| [Installation by hand](server/docs/install-by-hand.md) | A database of your own, other systems |
| [Check by hand](server/docs/check-by-hand.md) | The signature, without a script of ours |
| [When something doesn't work](server/docs/troubleshooting.md) | Where to look |
| [Building it yourself](server/docs/build.md) | Server and apps from this source |

In this repository: `server/` (server, web panel, relay and tunnel), `client/` (app for Windows and Mac), `android/` and `ios/`.
The agent, the program on your computers and on the scanner, comes finished and signed with every release. Its source isn't
here for now, because with it somebody could easily build one without our warnings.

## Security and privacy

- **Self-hosted, all of it.** Your server loads its updates from GitHub when you start one, and the scanner its signatures from
  ClamAV. Only if you switch on approvals on the phone, it asks our service ProIdentity for them. Nothing else leaves your server.
- Use the first admin's password once and change it. Give few people the role of an admin.
- Never open port 8080 to a network: it has no encryption.
- Keep `/etc/proidentity` and your backups private.

## License

ProIdentity Access is free for personal, internal, and company use under the ProIdentity Access Free Internal Use License 1.0.
Redistribution, resale, hosted-service/MSP/provider use, white-labeling, and sharing modified builds require prior written
permission from Pro-IT-Services. See [LICENSE](LICENSE) before using, modifying, or deploying this project. What others have made
and we build in: [server](server/THIRD-PARTY-NOTICES.txt), [apps](client/installer/THIRD-PARTY-NOTICES.txt).

WireGuard is a registered trademark of Jason A. Donenfeld.
