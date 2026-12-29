#!/bin/bash
# build.sh — Full macOS build: Frontend → App → Daemon → .pkg installer. Signing the
# update for the installed apps comes later, with relsign.
#
# Usage:
#   ./build.sh                  # full build
#   ./build.sh --skip-ui        # skip npm install/build (reuse existing frontend/dist)
#   ./build.sh --version 1.2.3  # override version
#   ./build.sh --test-keys      # build in the public test keys: never a release. Without
#                               # it the build stops if the release keys aren't in the
#                               # finished service, or if a test key is
#   ./build.sh --build-date D   # the date the app counts as its own (default: the commit's)
#
# Prerequisites:
#   go     1.22+   https://go.dev/dl
#   node   18+     https://nodejs.org
#   Xcode Command Line Tools (pkgbuild, productbuild)  xcode-select --install

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"
BIN_DIR="$REPO_ROOT/build/bin"

# ── Args ──────────────────────────────────────────────────────────────────────
SKIP_UI=false
TEST_KEYS=false
VERSION=""
BUILD_DATE=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-ui)   SKIP_UI=true; shift ;;
        --version)   VERSION="$2"; shift 2 ;;
        --test-keys) TEST_KEYS=true; shift ;;
        --build-date) BUILD_DATE="$2"; shift 2 ;;
        *)           echo "Unknown argument: $1" >&2; exit 1 ;;
    esac
done

if [[ -z "$VERSION" ]]; then
    VERSION=$(python3 -c "import json,sys; print(json.load(open('$REPO_ROOT/wails.json'))['info']['productVersion'])" 2>/dev/null \
              || node -p "require('$REPO_ROOT/wails.json').info.productVersion" 2>/dev/null \
              || echo "0.1.0")
fi

if [[ -z "$BUILD_DATE" ]]; then
    BUILD_DATE=$(git -C "$REPO_ROOT" log -1 --format=%cI) \
        || { echo "ERROR: the date comes from the commit, and there is none. Build in a git checkout, or pass --build-date." >&2; exit 1; }
fi

echo ""
echo "  ProIdentity Access  v$VERSION  (macOS)"
# Remote management is a part of every app. The tag for the test keys counts in both programs.
TAGS=remote
if $TEST_KEYS; then TAGS=remote,relsigtest; fi
if $TEST_KEYS; then echo "  TEST KEYS: not a release"; fi
echo ""

# ── Prerequisites ─────────────────────────────────────────────────────────────
MISSING=false
check() {
    if ! command -v "$1" &>/dev/null; then
        echo "  [MISSING] $1  ->  $2"
        MISSING=true
    fi
}
check go    "https://go.dev/dl"
check node  "https://nodejs.org"
check npm   "https://nodejs.org"
check pkgbuild "xcode-select --install"
check productbuild "xcode-select --install"
$MISSING && exit 1

# The lowest macOS. Wails would take 10.13, where the rest doesn't run.
REQUIREMENTS="$REPO_ROOT/installer/darwin/requirements.plist"
MIN_MACOS=$(/usr/libexec/PlistBuddy -c 'Print :os:0' "$REQUIREMENTS")
export CGO_CFLAGS="-mmacosx-version-min=$MIN_MACOS" CGO_LDFLAGS="-mmacosx-version-min=$MIN_MACOS"

# ── Step 1 — Frontend ─────────────────────────────────────────────────────────
if $SKIP_UI; then
    echo "[1/4] Frontend — skipped (--skip-ui)"
else
    echo "[1/4] Frontend — npm ci"
    (cd "$REPO_ROOT/frontend" && npm ci --prefer-offline --no-audit --no-fund)

    echo "[1/4] Frontend — npm run build"
    (cd "$REPO_ROOT/frontend" && PROIDENTITY_REMOTE=1 npm run build)
fi
# Also a page that was built before: nothing from outside, and with its content policy.
(cd "$REPO_ROOT/frontend" && node tests/dist.mjs dist)

# ── Step 2 — GUI app (Wails embeds frontend into the binary) ──────────────────
# Sync app icon from assets (Wails converts this to .icns for the app bundle)
mkdir -p "$REPO_ROOT/build"
cp "$REPO_ROOT/assets/trayicon.png" "$REPO_ROOT/build/appicon.png"

mkdir -p "$REPO_ROOT/build/darwin"
cp "$REPO_ROOT/installer/darwin/Info.plist" "$REPO_ROOT/build/darwin/Info.plist"

echo "[2/4] App — wails build (darwin/$(uname -m))"
cd "$REPO_ROOT"
# -s skips the frontend build inside wails; step 1 already handled it
rm -rf "$BIN_DIR/ProIdentity.app" "$BIN_DIR/ProIdentity Access.app"
# Wails in the version of go.mod, not the one that happens to be installed: before 2.14 it
# can't read what Go 1.27 writes.
WAILS="github.com/wailsapp/wails/v2/cmd/wails@$(go list -m -f '{{.Version}}' github.com/wailsapp/wails/v2)"
# -trimpath keeps this computer's folder names out of the binaries. -skipbindings and -m: the
# generated files and go.mod stay as they are in git.
go run "$WAILS" build -s -m -skipbindings -trimpath -tags "$TAGS" -ldflags "-X wg-client/internal/update.Version=$VERSION"
[ -d "$BIN_DIR/ProIdentity Access.app" ] || { echo "ERROR: ProIdentity Access.app not found" >&2; exit 1; }
APP_ID=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$BIN_DIR/ProIdentity Access.app/Contents/Info.plist")
[ "$APP_ID" = "com.wails.ProIdentity Access" ] || { echo "ERROR: the app's identifier is now '$APP_ID', see installer/darwin/Info.plist" >&2; exit 1; }
# The texts macOS shows, in the user's language. Wails has signed the app without them.
cp -R "$REPO_ROOT/installer/darwin/localized/"*.lproj "$BIN_DIR/ProIdentity Access.app/Contents/Resources/"
# What shows a Remote Desktop, in a closed box. It is built here from the official sources, and
# has a signature of its own, so there is no --deep.
bash "$REPO_ROOT/internal/remote/rdphelper/build-mac.sh" "$REPO_ROOT/build/third_party/rdphelper"
cp "$REPO_ROOT/build/third_party/rdphelper/rdphelper" "$BIN_DIR/ProIdentity Access.app/Contents/MacOS/rdphelper"
codesign --force --sign - "$BIN_DIR/ProIdentity Access.app"
codesign --verify --strict "$BIN_DIR/ProIdentity Access.app"

# ── Step 3 — Daemon ───────────────────────────────────────────────────────────
echo "[3/4] Daemon — go build"
cd "$REPO_ROOT"
go build -trimpath -tags="$TAGS" -ldflags="-s -w -X wg-client/internal/update.Version=$VERSION -X wg-client/internal/update.BuildDate=$BUILD_DATE" \
    -o "$BIN_DIR/proidentity-daemon" ./cmd/daemon/
[ -f "$BIN_DIR/proidentity-daemon" ] || { echo "ERROR: proidentity-daemon not found" >&2; exit 1; }
if ! $TEST_KEYS; then # in the finished files
    go run ./tools/relcheck "$BIN_DIR/ProIdentity Access.app/Contents/MacOS/ProIdentity Access" "$BIN_DIR/proidentity-daemon"
fi

# ── Step 4 — .pkg installer ───────────────────────────────────────────────────
echo "[4/4] Installer — pkgbuild"
SCRIPTS_DIR="$REPO_ROOT/installer/darwin/scripts"
PKG_WORK="$(mktemp -d)"
trap 'rm -rf "$PKG_WORK"' EXIT
# It stands for "/" in the package.
PKG_ROOT="$PKG_WORK/root"
mkdir -m 755 "$PKG_ROOT"
OUTPUT_PKG="$REPO_ROOT/build/darwin/ProIdentity-Access-$VERSION.pkg"
mkdir -p "$PKG_ROOT/Applications"
mkdir -p "$PKG_ROOT/Library/ProIdentity"
mkdir -p "$PKG_ROOT/Library/LaunchAgents"

cp -R "$BIN_DIR/ProIdentity Access.app" "$PKG_ROOT/Applications/"
cp    "$BIN_DIR/proidentity-daemon"    "$PKG_ROOT/Library/ProIdentity/proidentity-daemon"
cp    "$REPO_ROOT/LICENSE"             "$PKG_ROOT/Library/ProIdentity/LICENSE"
cp    "$REPO_ROOT/installer/THIRD-PARTY-NOTICES.txt" "$PKG_ROOT/Library/ProIdentity/THIRD-PARTY-NOTICES.txt"

# Bundled OpenVPN (built from official sources, GPLv2, separate program)
bash "$REPO_ROOT/tools/build-openvpn-macos.sh"
mkdir -p "$PKG_ROOT/Library/ProIdentity/openvpn"
cp "$REPO_ROOT/build/third_party/openvpn-macos/openvpn"       "$PKG_ROOT/Library/ProIdentity/openvpn/openvpn"
cp "$REPO_ROOT/build/third_party/openvpn-macos/COPYING"       "$PKG_ROOT/Library/ProIdentity/openvpn/COPYING"
cp "$REPO_ROOT/build/third_party/openvpn-macos/COPYRIGHT.GPL" "$PKG_ROOT/Library/ProIdentity/openvpn/COPYRIGHT.GPL"
chmod 755 "$PKG_ROOT/Library/ProIdentity/openvpn/openvpn"
cp    "$REPO_ROOT/installer/darwin/launch_agent/com.proitservices.proidentity.access-ui.plist" \
      "$PKG_ROOT/Library/LaunchAgents/com.proitservices.proidentity.access-ui.plist"

# Bundle the uninstaller app
UNINSTALLER="$PKG_ROOT/Applications/ProIdentity Access Uninstaller.app"
cp -R "$REPO_ROOT/installer/darwin/uninstaller_app" "$UNINSTALLER"
mkdir -p "$UNINSTALLER/Contents/MacOS"
clang -O2 -Wall -mmacosx-version-min="$MIN_MACOS" -o "$UNINSTALLER/Contents/MacOS/ProIdentity Uninstaller" "$REPO_ROOT/installer/darwin/uninstaller.c"
codesign --force --sign - "$UNINSTALLER"

# The programs themselves must be built for the macOS that the package names.
for program in "$PKG_ROOT/Applications/ProIdentity Access.app/Contents/MacOS/"* "$UNINSTALLER/Contents/MacOS/ProIdentity Uninstaller" \
               "$PKG_ROOT/Library/ProIdentity/proidentity-daemon" "$PKG_ROOT/Library/ProIdentity/openvpn/openvpn"; do
    needs=$(otool -l "$program" | awk '$1 == "minos" { print $2; exit }')
    [ "$needs" = "$MIN_MACOS" ] || { echo "ERROR: $program is built for macOS '$needs', not $MIN_MACOS" >&2; exit 1; }
done

pkgbuild \
    --root             "$PKG_ROOT" \
    --component-plist  "$REPO_ROOT/installer/darwin/components.plist" \
    --scripts          "$SCRIPTS_DIR" \
    --identifier       "com.proitservices.proidentity.access.installer" \
    --version          "$VERSION" \
    --ownership        recommended \
    --install-location "/" \
    "$PKG_WORK/component.pkg"

# The outer package: without it, an older macOS or another processor would get programs
# that can't start.
cp "$REQUIREMENTS" "$PKG_WORK/requirements.plist"
/usr/libexec/PlistBuddy -c 'Add :arch array' -c "Add :arch:0 string $(uname -m)" "$PKG_WORK/requirements.plist"
productbuild --package "$PKG_WORK/component.pkg" --product "$PKG_WORK/requirements.plist" "$OUTPUT_PKG"
bash "$REPO_ROOT/installer/darwin/check_package.sh" "$OUTPUT_PKG" "$MIN_MACOS" "$(uname -m)"

# ── Done ──────────────────────────────────────────────────────────────────────
SIZE=$(du -sh "$OUTPUT_PKG" | cut -f1)
echo ""
echo "  Build complete"
echo "  $OUTPUT_PKG  ($SIZE)"
echo ""
echo "  Install:  sudo installer -pkg \"$OUTPUT_PKG\" -target /"
echo "  Or double-click the .pkg in Finder."
echo ""
