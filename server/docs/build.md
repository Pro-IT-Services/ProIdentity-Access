# Building it yourself

Nobody has to: the [releases](https://github.com/Pro-IT-Services/ProIdentity-Access/releases) have everything built and signed. What you build
yourself isn't protected by these signatures, because the source comes from GitHub without a check. Please read the [license](../LICENSE) first.

The scripts name the versions of the tools that they need. Go loads the right version for each part itself if you have Go 1.21 or newer.

## Server

With Docker, from the source on this machine: [docker/README.md](../docker/README.md). Without it, on Linux with Go, Node.js 22 or newer and MariaDB:

```sh
cd server/webui
npm ci
PROIDENTITY_REMOTE=1 npm run build
cd ..
rm -rf internal/api/ui/dist
cp -r webui/dist internal/api/ui/dist
go run -tags remote ./tools/installers
go build -trimpath -tags remote -o bin/proidentity ./cmd/server
```

`tools/installers` loads the app installers and the agent, which the server hands out, from the release of this source, and checks their
signatures. A server without them offers no app updates. Without the word `remote` in both places you get a server without remote management.

To try it, with a [database](install-by-hand.md) whose address stands in `config.yaml` (see `config.example.yaml`):

```sh
export WG_ADMIN_USER=admin
export WG_ADMIN_PASS='change-this-password'
export WG_ADMIN_EMAIL=admin@example.com
sudo -E ./bin/proidentity config.yaml
```

## App for Windows

On Windows with Go, Node.js 22 or newer, the .NET SDK and WiX 4 (`dotnet tool install --global wix --version 4.0.6`):

```powershell
cd client
powershell -ExecutionPolicy Bypass -File .\build.ps1 -SkipSign
```

The part that shows a Remote Desktop is built by itself, on a Debian 13: `client/internal/remote/rdphelper/build.sh`. Give its result to the
build with `-RDPHelper FILE`. Without it the app has no Remote Desktop, and says so. On a Mac `build.sh` makes it, too.

## App for Mac

On macOS 13 or newer with Go, Node.js 22 or newer and Apple's command line tools:

```sh
cd client
./build.sh
```

More about both: [client/README.md](../../client/README.md).

## Android and iPhone

- Android: [android/README.md](../../android/README.md), with JDK 17 and the Android SDK.
- iPhone: `cd ios && xcodegen generate`, then open `ProIdentity.xcodeproj` with Xcode. The VPN needs a real device, because the simulator has no
  Network Extension.
