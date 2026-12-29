#!/bin/bash
# Builds the app for this Mac with remote management, to try it out: never a release. It runs beside the installed
# app, with a folder of its own (~/Library/Application Support/<beside>), an identifier of its own for macOS, a name
# of its own in the keychain, and without the VPN service. No installer, and no signature that Apple knows.
#
#   bash internal/remote/build.sh [--beside NAME] [--test-server FILE] [--software-key] [--one-key] [--rdp-helper FILE]
#
#   --beside        name of its folder, also shown in the title. ProIdentity-Trial if nothing is said
#   --test-server   file with the certificate of a test server. The app then trusts only this one on port 443
#   --software-key  never asks for a real security key, but has one made of software that says yes by itself. Only
#                   servers and devices that were built with the tag softkey accept it
#   --one-key       several people may register the same security key, for somebody who has only one. Only with --test-server
#   --rdp-helper    rdphelper, as rdphelper/build-mac.sh makes it. Without it there is no Remote desktop, and the app
#                   says so
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BESIDE=ProIdentity-Trial TAGS=remote,trial TRUST="" HELPER="" ONEKEY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --beside) BESIDE=$2; shift 2 ;;
    --test-server) TRUST=$(base64 < "$2" | tr -d '\n'); shift 2 ;;
    --software-key) TAGS=remote,trial,softkey; shift ;;
    --one-key) ONEKEY=" -X main.oneKey=yes"; shift ;;
    --rdp-helper) HELPER=$(cd "$(dirname "$2")" && pwd)/$(basename "$2"); shift 2 ;;
    *) echo "unknown: $1" >&2; exit 1 ;;
  esac
done
[[ $BESIDE =~ ^[A-Za-z0-9-]+$ ]] || { echo "--beside takes only letters, digits and dashes" >&2; exit 1; }
FLAGS="-X main.beside=$BESIDE$ONEKEY"
[ -z "$TRUST" ] || FLAGS="$FLAGS -X main.trustOnly=$TRUST"
MIN=$(/usr/libexec/PlistBuddy -c 'Print :os:0' "$ROOT/installer/darwin/requirements.plist")
export CGO_CFLAGS="-mmacosx-version-min=$MIN" CGO_LDFLAGS="-mmacosx-version-min=$MIN"

# Otherwise build.sh --skip-ui would put these pages into a normal build.
trap 'rm -rf "$ROOT/frontend/dist"' EXIT
cd "$ROOT/frontend"
export PROIDENTITY_REMOTE=1
npm ci --prefer-offline --no-audit --no-fund
npm run build
node tests/dist.mjs dist
cd "$ROOT"
mkdir -p build/darwin
cp assets/trayicon.png build/appicon.png
PLIST=build/darwin/Info.plist
sed "s/com.wails.ProIdentity Access/com.wails.ProIdentity Access.$BESIDE/" installer/darwin/Info.plist > "$PLIST"
WAILS="github.com/wailsapp/wails/v2/cmd/wails@$(go list -m -f '{{.Version}}' github.com/wailsapp/wails/v2)"
# -m: go.mod stays as it is. -skipbindings: the generated files belong to every build, so they must not name this part.
go run "$WAILS" build -s -m -skipbindings -trimpath -tags "$TAGS" -ldflags "$FLAGS"

APP="$ROOT/build/bin/ProIdentity Access ($BESIDE).app"
rm -rf "$APP"
mv "$ROOT/build/bin/ProIdentity Access.app" "$APP"
cp -R installer/darwin/localized/*.lproj "$APP/Contents/Resources/"
[ -z "$HELPER" ] || cp "$HELPER" "$APP/Contents/MacOS/rdphelper" # it has its own signature, so no --deep below
codesign --force --sign - "$APP"
codesign --verify --strict "$APP"
echo "  $APP"
