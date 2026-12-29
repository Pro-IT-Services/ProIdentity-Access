# ProIdentity Access Desktop Client

ProIdentity Access Desktop is a Windows and macOS VPN client built on
WireGuard. It includes a user-facing app and a privileged local daemon so
normal users can connect and disconnect VPN sessions without running the app as
administrator.

WireGuard is a registered trademark of Jason A. Donenfeld.

Public repository:

- HTTPS: https://github.com/Pro-IT-Services/ProIdentity-Access
- SSH: git@github.com:Pro-IT-Services/ProIdentity-Access.git

## Install From Releases

Download installers from:

https://github.com/Pro-IT-Services/ProIdentity-Access/releases

Current release asset names:

```text
ProIdentity-Access-<version>.msi
ProIdentity-Access-<version>.pkg
ProIdentity-Access-<version>-SHA256SUMS.txt
```

### Windows MSI

Run `ProIdentity-Access-<version>.msi`.

The installer:

- Installs the desktop app and daemon under `C:\Program Files\ProIdentity\`.
- Registers the daemon as the `ProIdentity` Windows service.
- Runs the daemon as `LocalSystem`.
- Starts the service immediately.
- Adds a Start Menu shortcut for ProIdentity Access.

Users do not need to run the desktop app as administrator. The daemon performs
privileged tunnel operations.

To update, run the new MSI over the installed version. An update or a repair deletes
nothing that a person saved.

To uninstall, use Settings in the app or Windows Settings, Apps. The app itself goes
either way. What a person saved is in two folders:

| | `%APPDATA%\ProIdentity` | `C:\ProgramData\ProIdentity` |
| --- | --- | --- |
| Contents | Sign-in, device keys, saved passwords, imported OpenVPN profiles | Imported WireGuard tunnels, logs |
| Settings in the app, tunnels kept | Only the imported OpenVPN profiles and the key of the tunnels stay | Everything stays |
| Settings in the app, tunnels not kept | Deleted | This person's tunnels are deleted |
| Windows Settings or `msiexec /x` | Everything stays | Everything stays |

Settings in the app asks whether to keep the imported tunnels, and deletes only what
belongs to the Windows user who uninstalls. Then the app closes, and the service removes
it with the installer, without a window. While an update is being installed, nothing is
deleted or removed. The installer can't ask, so on its own it deletes nothing. To remove
that data afterwards, delete `%APPDATA%\ProIdentity` as each user. The tunnels can't be
read without the key in it; an administrator can delete `C:\ProgramData\ProIdentity`.
`%APPDATA%\ProIdentity Access.exe`, the cache of the web view that draws the app's
window, always stays.

Installing again uses the data that is still there. If the daemon finds a
`C:\ProgramData\ProIdentity` that it can't tell is its own, it moves it to
`ProIdentity.untrusted-<number>` next to it and copies the saved tunnels to a new one.
The Windows event log (Application, source `ProIdentity`) then says where the old folder
is and how many tunnels were copied.

### macOS PKG

Run `ProIdentity-Access-<version>.pkg` (Apple silicon, macOS 13 or newer). It isn't
signed by Apple yet, so allow it under System Settings, Privacy & Security the first time.

The package installs:

- `ProIdentity Access.app`
- A root LaunchDaemon for privileged tunnel operations
- `ProIdentity Access Uninstaller.app`

After installation, launch ProIdentity Access and follow the setup wizard.

To update, run the new package over the installed version. It closes the running app
and replaces it; saved tunnels stay.

To uninstall, open the uninstaller app or use Settings in the app. Both also remove
the saved sign-in and passwords, and ask whether to keep the saved tunnels.

## Managed Mode Setup

1. Open ProIdentity Access.
2. Choose managed setup.
3. Enter the server URL, for example `https://vpn.example.com`.
4. Register the device.
5. Sign in with your VPN account.
6. Connect to an assigned VPN.

Managed mode receives VPN sessions from the ProIdentity Access server. If the
server expires or revokes the session, the client clears local managed state and
returns to the setup wizard.

## Standalone Mode

Standalone mode lets users import standard WireGuard `.conf` files. Local
tunnel data is stored by the daemon and encrypted at rest where supported.

## Imported Profiles

A WireGuard `.conf` file imported while signed in is either on all of the
person's devices or only on this one; the person chooses. For all devices the
app encrypts the profile and stores it on the ProIdentity Access server. It is
fetched again for each connection and never written to disk on the computer.
Someone with full system rights on the server could still read it. The name is
not encrypted: administrators of the server see the names of stored profiles,
whose they are and when they were stored, never the content. Imported OpenVPN
profiles stay on the computer.

Profiles that are only on this device also stay when the person signs out, when
someone else signs in, when the server's address is changed, and when an
administrator removes the device on the server.

"Remember password" of an OpenVPN profile saves the user name, the password and the
passphrase of its key on the computer, for this user of it: encrypted by Windows, or in
the login keychain on macOS. The list of connections shows for which profiles it did, and
deletes it there. For a profile that an administrator assigned it is also deleted when the
person signs out, when someone else signs in, when the server's address is changed, and
when an administrator removes the device, but not when the sign-in only runs out. If the
device is removed after that, the app hears of it at the next sign-in and deletes the
password then. For an imported profile it stays until the profile is deleted.

Connections to VPN servers, and those of WireGuard and OpenVPN profiles that an
administrator assigned, end when the sign-in ends, also when it only runs out.

## Build From Source

Common requirements:

- Go 1.22 or newer
- Node.js 18 or newer

The build scripts load Wails themselves, in the version of `go.mod`.

### Windows MSI Build

Additional requirements:

- .NET SDK
- WiX v4

```powershell
dotnet tool install --global wix --version "4.*"
wix extension add WixToolset.UI.wixext/4.0.6 --global
wix extension add WixToolset.Util.wixext/4.0.6 --global
cd client
powershell -ExecutionPolicy Bypass -File .\build.ps1 -SkipSign
```

The part that shows a Remote Desktop is built by itself on a Debian 13, see
`internal/remote/rdphelper/build.sh`. `-RDPHelper FILE` puts it into the installer. Without it the app has no
Remote Desktop, and says so. On a Mac `build.sh` makes it, too.

Without `-SkipSign` the build needs our company's signing account. Updates that an
unsigned build accepts still need the signature of the release key.

Output:

```text
client/build/ProIdentity-Access-<version>.msi
```

### macOS PKG Build

Additional requirements:

- macOS
- Xcode Command Line Tools
- `pkgbuild` and `productbuild`

```sh
cd client
./build.sh
```

Output:

```text
client/build/darwin/ProIdentity-Access-<version>.pkg
```

Install locally:

```sh
sudo installer -pkg "client/build/darwin/ProIdentity-Access-<version>.pkg" -target /
```

## Architecture

The desktop client is split into two processes:

```text
Desktop app (Wails / React)
  -> local IPC socket or Windows named pipe
Privileged daemon (LocalSystem on Windows, root on macOS)
  -> WireGuard userspace, TUN device, routes, DNS
Operating system networking stack
```

The app handles user interaction. The daemon owns privileged networking,
tunnel lifecycle, route updates, DNS updates, and local tunnel storage.

## Service Management

Windows service commands:

```powershell
sc query ProIdentity
Start-Service ProIdentity
Stop-Service ProIdentity
```

macOS LaunchDaemon commands:

```sh
sudo launchctl list | grep -i proidentity
sudo launchctl kickstart -k system/com.proitservices.proidentity.access.daemon
```

## Security Notes

- The daemon IPC endpoint is local-only and token authenticated.
- The desktop app runs as a normal user.
- The daemon performs privileged WireGuard operations.
- Managed API traffic is encrypted during device registration and authenticated
  requests.
- Managed session expiration, device revocation, and auth failures reset the app
  to the setup wizard.
- Do not commit local configs, logs, build outputs, signing keys, or installer
  artifacts.

## License

ProIdentity Access is free for personal, internal, and company use under the
ProIdentity Access Free Internal Use License 1.0. Redistribution, resale,
hosted-service/MSP/provider use, white-labeling, and sharing modified builds
require prior written permission from Pro-IT-Services. See the repository root
`LICENSE`.
