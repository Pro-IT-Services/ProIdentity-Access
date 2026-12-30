# Versioning

Current version: **0.8.1**

Version is defined in `wails.json` → `info.productVersion`.  
The build script (`build.ps1` / `build.bat`) reads it from there automatically.

## Bump rules

| Change type                                      | Part to bump | Example          |
|--------------------------------------------------|--------------|------------------|
| Bug fix, typo, minor tweak                       | patch +0.0.1 | 0.1.0 → 0.1.1    |
| New feature, backward-compatible                 | minor +0.1.0 | 0.1.0 → 0.2.0    |
| Breaking change (protocol, API, install layout)  | major +1.0.0 | 0.1.0 → 1.0.0    |

## How to bump

Edit **one** line in `wails.json`:

```json
"productVersion": "0.7.13"
```

Then build and commit:

```
build.bat
git add wails.json
git commit -m "Bump version to 0.7.13"
```

## Changelog

| Version | Type    | Description                                                  |
|---------|---------|--------------------------------------------------------------|
| 0.8.1   | patch   | Remote management: rules for one device with the yes of a colleague, only one's own devices, the server's local addresses first, installers without a permit, Remote Desktop waits for slow servers, attempts apart from the recordings, "without asking" only for what it stands beside |
| 0.8.0   | minor   | Remote management (beta, switched off until an admin switches it on in the panel): screen, Remote Desktop, terminal, files and web pages of the company's computers, confirmed with a security key (YubiKey) or the code from the phone, recorded, with a warning at the computer. The guide opens from Settings. Built with Go 1.27: needs macOS 13. Apps before 0.7.40 go over that one by themselves |
| 0.7.36  | patch   | Waking from sleep: VPN sessions are checked right away, dead tunnels are removed (with a message) and stale network connections dropped, so connecting and push approval no longer hang after sleep. |
| 0.7.37  | patch   | Security fixes: safer data folders and updates (Windows also checks our company signature), the service restarts after a crash and can no longer be blocked by another program, safer OpenVPN on macOS, links and tiles are checked before opening, a VPN that still works is kept after sleep even if the server doesn't answer, and saved tunnels are kept when the old version is uninstalled first (the service copies them and notes it in the Windows event log). OpenVPN connects again after a lost connection. macOS: DNS servers of WireGuard and OpenVPN connections are used, the window moves by its top bar, network share tiles open, imported OpenVPN profiles can be deleted, uninstalling finishes and removes the sign-in, a failed update is reported, and the installer always replaces the old app and closes one opened by hand. |
| 0.7.38  | patch   | Approval on the phone: when no request could be sent, the app says so with the server's reason and offers the code, instead of "Expired". It keeps waiting through a short network failure, waits the full two minutes, can ask again, and shows the real reason when connecting fails after the approval. The server no longer counts a code as wrong when ProIdentity can't check it. |
| 0.7.39  | patch   | Imported WireGuard profiles: the person chooses between "On all my devices" and "Only on this device", can share one later, and sees where each one is. Windows, macOS, Android and iPhone follow the same rules. Signing out, another server or another person ends everything that came with the sign-in, also connections of assigned OpenVPN profiles, and deletes their saved passwords. A saved OpenVPN password is shown and can be deleted. Uninstalling from Settings works in Windows and can keep the imported tunnels. An imported profile that can't be saved or deleted is reported, and profile files with sections in any order are read completely. |
| 0.7.40  | patch   | Updates only with the new release key, from the user's own server; says when the system is too old for updates. The bridge for older apps, last version for macOS 12 |
| 0.7.35  | patch   | OpenVPN: a working connection no longer stays on Connecting and gets stopped after 90 s when OpenVPN's state notifications are lost; "Can't reach the VPN server" is cleared once the server answers. |
| 0.7.34  | patch   | Desktop dashboard: the lock on needs-VPN tiles opens in green on the office network and in blue when connected over the VPN. |
| 0.7.33  | minor   | Disable VPN on local network: per VPN server, admins set office public addresses, subnets and an address to reach; on that network the apps say the VPN is not needed (with Connect anyway) and needs-VPN dashboard tiles open directly. The tray icon opens the full app window. |
| 0.7.32  | patch   | Dashboards: uploaded logos sit on a light plate in every app, as in the web panel, so dark logos stay visible in the dark theme. |
| 0.7.31  | patch   | Server: role members are listed again (Roles page showed 0 members, a person's roles looked empty, opening a role returned not found); roles were saved and granted their permissions all along. |
| 0.7.30  | minor   | Dashboards: admins build dashboards of links, app launchers (desktop), headings and notes, assign them to people or roles, and add tiles to resources and bundles that show to everyone who reaches them; tiles can ask to connect the VPN first. Shown only to people with a dashboard. Server: Manage dashboards permission, launchers need Manage settings and allow known app links only. |
| 0.7.29  | patch   | Account setup wizard: when the server requires 2FA, new accounts choose their own password and set up 2FA (authenticator app, or the ProIdentity app when sign-in approvals use ProIdentity) before anything else. Server: Require 2FA setting, setup page in the web panel, email changes of accounts with 2FA need the admin's proof. |
| 0.7.28  | patch   | Desktop service security fixes (OpenVPN profile directives, per-user sessions, private run folders, service pipe, folder permissions, updater signature first), server address and version shown right after sign-in, reason shown when no sign-in approval is sent; OpenVPN 2.7.10, OpenSSL 3.5.10 (macOS), ovpn-dco-win 2.8.15, Go 1.26.11, vite 8. Server: ProIdentity accounts created again once per user without pushes, password generator, Docker start with forwarding on. |
| 0.7.27  | patch   | Server only: security fixes (push approval, sign-in tokens, passkeys, settings), alerts to admins through ProIdentity notifications, protected admin changes confirmed with phone approval or authenticator code. Desktop apps stay at 0.7.25. The next desktop build is 0.7.28 |
| 0.7.25  | patch   | Warning when the management server can't be reached (main window, connections, tray), outages no longer sign out or drop tunnels, wrong 2FA code at connect no longer signs out; the service can no longer leave a live adapter behind when a connection is stopped while coming up, leftovers from an earlier attempt are replaced, and the connect button waits for the whole attempt |
| 0.7.13  | patch   | Slovak translation (system UI language decides: Slovak -> sk, otherwise English); server admin UI: navigation, stored WireGuard profiles page, user panel, own sessions, paged and searchable connection history |
| 0.7.12  | patch   | Release with all platforms on 0.7.12 (desktop, server, Android, iOS); no functional desktop changes since 0.7.11 |
| 0.7.11  | patch   | One-time session configs: the server adds a per-session PresharedKey (memory only) and ends sessions of disabled/deleted users and removed server access; the service removes session tunnels whose session is over (app killed), the app removes leftovers at start and ends sessions before quitting |
| 0.7.10  | patch   | Server address can be entered without https:// (e.g. vpn.example.com); it is added automatically in setup and Settings |
| 0.7.9   | patch   | Password-manager autofill for OpenVPN sign-in: the window title carries the profile's autofill name while its connect form is open (RoboForm matches `exe://ProIdentity Access/*name*`); admin can set a separate autofill name per server profile, imported profiles use their name; standard username/password field attributes; Enter after the password moves to the TOTP field |
| 0.7.8   | patch   | Connected VPNs: the main screen shows OpenVPN connections too, plus a "Connected now" list (IP, routed networks, server, duration, traffic, Disconnect); two connections that use the same network are refused with a message naming the one in the way |
| 0.7.7   | patch   | Fix OpenVPN stuck on Connecting: management commands are sent one at a time (pipelined commands, including the password, were dropped by openvpn) |
| 0.7.6   | patch   | OpenVPN: names the unreachable server and port (shown after 20 s while retrying); management interface protected with a per-session password |
| 0.7.5   | patch   | OpenVPN: clear error instead of endless Connecting (wrong password, unreachable server, certificate, adapter, unsupported option), unanswerable prompts reported, 90 s connect timeout, per-connection logs |
| 0.7.4   | patch   | The service checks for updates every 10 minutes and shows the prompt to signed-in users (opening the app if needed); the app reopens after an update; Later is remembered per user |
| 0.7.3   | patch   | OpenVPN bundled in the installers (official 2.7.7 on Windows with ovpn-dco and TAP drivers; self-contained build on macOS); no separate OpenVPN install needed |
| 0.7.2   | patch   | Version aligned with the 0.7.2 mobile apps (Android/iOS redesign, VPN notification); no desktop changes since 0.7.0 |
| 0.7.0   | minor   | OpenVPN profiles (import or assigned by admin, TUN/TAP), soft re-login after session expiry, longer sessions, security hardening |
| 0.6.1   | minor   | Harden IPC isolation, auth/session handling, firewall rules, release packaging, and push approval deduplication |
| 0.5.26  | patch   | Fix server endpoint migration on MariaDB production installs |
| 0.5.25  | patch   | Resolve WireGuard DNS endpoints and add endpoint failover    |
| 0.5.24  | patch   | Show cumulative desktop traffic totals instead of live rates |
| 0.5.22  | patch   | Sync local users into ProIdentity Push Auth provisioning     |
| 0.5.20  | patch   | Update free internal and company-use license                 |
| 0.5.19  | patch   | Refresh public license and installer metadata                |
| 0.2.0   | feature | Windows system tray with project icon and tunnel menu        |
| 0.2.0   | feature | Replace all app icons/logos with Pro Identity shield branding |
| 0.1.0   | feature | Initial Windows build: GUI app + daemon + MSI installer      |

## Publishing a client update

Installed clients update themselves: the ProIdentity **service** (LocalSystem on
Windows, root on macOS) downloads the installer from the organization's server,
verifies it and installs it, so users without admin rights can update. The service
checks every 10 minutes and shows the prompt to every signed-in user, opening the
app if it isn't running; Later postpones for 24 hours (not for mandatory updates).

For every installer the **release key** signs a short text with system, version, date,
lowest system, file name, size and SHA-256 (package `relsig`, the same files as in the
server). The feed (`latest.json`) holds one to three of them. The service installs only a
package whose text is signed with the key that counts, made for its system, and newer than
the installed version.

- The release key is a pair: Ed25519 in a hardware key, and ML-DSA-65 in a file.
  Programs check both signatures. Only 0.7.40, built with Go 1.26, checks the first one and
  looks whether the other one is there. The public halves are in `relsig/keys.go`. A program
  without them accepts no update.
- If the key is ever replaced, a list signed by the offline key says so. It comes with the
  feed and is kept in `updates/release-keys.txt` beside the saved tunnels.
- The package comes only from the user's own server: its address is a path there, and
  redirects to another host or port are refused.
- A server that has offered a version can't offer an older one later. If its newest
  signed information is more than 60 days old, the settings page says so. If the release
  key is replaced, both start anew: what a stolen key has signed can't hold up updates.
- If a version needs a newer system, the app says so once and takes the last version
  that fits. The lowest macOS is in `installer/darwin/requirements.plist`. Windows 11
  calls itself 10.0 too: its lowest number is 10.0.22000. On Windows Server the app
  names the server version: Server 2025 for this number.
- `"ProIdentity Daemon.exe" --version`, on macOS `/Library/ProIdentity/proidentity-daemon
  --version`, shows the version, the short codes of both keys and the number of the list.

Apps before 0.7.40 know another key. The feed leads them to 0.7.40 first, for ever, and
0.7.40 to the newest version.

On Windows the service also checks the installer's own (Authenticode) signature,
from 0.7.37 on: it must be valid and made in the name of the company in
`internal/daemon/authenticode_windows.go` (`updatePublisher`). If the company's name
in the certificate ever changes, release a version that accepts both names first.
A PC that has no root certificate for these signatures and can't download it (then
the service's own signature doesn't hold there either) goes by the release
key alone, or it could never update again.

**Windows.** `build.ps1` builds the MSI with our company's signature. **macOS.** Build the
`.pkg` on the Mac with `build.sh`. Both stop if the finished service lacks the release keys
or contains a test key (`tools/relcheck`). The date of the app is that of the commit.

Neither signs an update for the installed apps. That is a step of the release, with the
hardware key: `relsign`, in the release repository. It writes the feed in
`server/internal/api/client_updates/<platform>/`, which is embedded in the server program:
**rebuild and deploy the server** to release the update.

For tests there are public keys in `relsig/testdata`: `build.ps1 -SkipSign -TestKeys` and
`build.sh --test-keys`. Such a build takes updates that anybody can sign, so it is never
for people. Only a build with `-SkipSign` accepts an unsigned installer as an update.
