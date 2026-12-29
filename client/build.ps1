<#
.SYNOPSIS
    Full build: UI -> App -> Daemon -> MSI installer. Signing the update for the
    installed apps comes later, with relsign.

.PARAMETER Version
    Version string (default: read from wails.json)

.PARAMETER SkipUI
    Skip npm install + frontend build (reuse existing frontend/dist)

.PARAMETER SkipSign
    No Windows signature. Only such builds accept an unsigned installer as an update.

.PARAMETER TestKeys
    Build in the public test keys instead of the release keys. Never a release, so it
    needs -SkipSign. Without it the build stops if the release keys aren't in the
    finished service, or if a test key is.

.PARAMETER RDPHelper
    rdphelper.exe, as internal\remote\rdphelper\build.sh makes it on a Debian. It shows
    a Remote Desktop, in a closed box beside the app. Only with -SkipSign the build goes
    on without it: then the app has no Remote Desktop, and says so.

.PARAMETER BuildDate
    The date the app counts as its own (default: that of the commit)

.EXAMPLE
    .\build.ps1 -RDPHelper C:\path\rdphelper.exe
    .\build.ps1 -SkipSign
    .\build.ps1 -SkipSign -TestKeys -RDPHelper C:\path\rdphelper.exe

.NOTES
    Prerequisites:
      go    1.22+   https://go.dev/dl
      node  18+     https://nodejs.org
      wix   v4      dotnet tool install --global wix --version "4.*"
                    wix extension add WixToolset.UI.wixext --global
#>
param(
    [string]$Version,
    [switch]$SkipUI,
    # Authenticode-sign our own binaries + installer with Azure Artifact Signing.
    # On by default; -SkipSign produces an unsigned local build.
    [switch]$SkipSign,
    [switch]$TestKeys,
    [string]$RDPHelper,
    [string]$BuildDate,
    # Azure signing metadata JSON (endpoint/account/profile). Defaults to the
    # per-user guide file; override with $env:ARTIFACT_SIGNING_METADATA.
    [string]$SigningMetadata = $(if ($env:ARTIFACT_SIGNING_METADATA) { $env:ARTIFACT_SIGNING_METADATA } else { "$HOME\signing\proit.json" })
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$Root   = $PSScriptRoot
$BinDir = "$Root\build\bin"

if ($TestKeys -and -not $SkipSign) {
    Write-Host "  ERROR: anybody can sign updates for a build with the test keys, so it must not get our company's signature. Add -SkipSign." -ForegroundColor Red; exit 1
}
if (-not $RDPHelper -and -not $SkipSign) {
    Write-Host "  ERROR: -RDPHelper names no file. Without it the app has no Remote Desktop." -ForegroundColor Red; exit 1
}
if ($RDPHelper) { $RDPHelper = (Resolve-Path -LiteralPath $RDPHelper).Path }
# Remote management is a part of every app. The tag for the test keys counts in both programs.
$tags = if ($TestKeys) { "remote,relsigtest" } else { "remote" }
# The company installed apps expect in an installer's signature.
$Publisher = [regex]::Match((Get-Content "$Root\internal\daemon\authenticode_windows.go" -Raw), 'updatePublisher = "([^"]+)"').Groups[1].Value
if (-not $Publisher) { throw "updatePublisher not found in authenticode_windows.go" }

# ---------------------------------------------------------------------------
# Code signing (Azure Artifact Signing — PRO IT SERVICES s.r.o.)
# Signs only our own files (app exe, daemon exe, MSI). Third-party binaries
# (OpenVPN, OpenSSL, wintun, driver MSMs) keep their vendor signatures and are
# never re-signed.
# ---------------------------------------------------------------------------
function Resolve-SignTool {
    $c = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
    $kitBin = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
    if (Test-Path $kitBin) {
        $found = Get-ChildItem -Path $kitBin -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
                 Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
                 Sort-Object FullName -Descending | Select-Object -First 1
        if ($found) { return $found.FullName }
    }
    return $null
}

function Invoke-Sign {
    param([string[]]$Paths, [string]$Description = "ProIdentity Access")

    if ($SkipSign) {
        Write-Host "  [sign] skipped (-SkipSign): $([IO.Path]::GetFileName($Paths[0]))$(if ($Paths.Count -gt 1) { " +$($Paths.Count - 1)" })" -ForegroundColor DarkGray
        return
    }

    $signtool = Resolve-SignTool
    $dlib     = "$env:LOCALAPPDATA\Microsoft\MicrosoftArtifactSigningClientTools\Azure.CodeSigning.Dlib.dll"
    if (-not $signtool) {
        Write-Host "  ERROR: signtool.exe not found. Install the Windows SDK, or pass -SkipSign." -ForegroundColor Red; exit 1
    }
    if (-not (Test-Path $dlib)) {
        Write-Host "  ERROR: Azure signing dlib not found: $dlib" -ForegroundColor Red
        Write-Host "         winget install Microsoft.Azure.ArtifactSigningClientTools, or pass -SkipSign." -ForegroundColor Red; exit 1
    }
    if (-not (Test-Path $SigningMetadata)) {
        Write-Host "  ERROR: signing metadata not found: $SigningMetadata" -ForegroundColor Red
        Write-Host "         Set `$env:ARTIFACT_SIGNING_METADATA, or pass -SkipSign." -ForegroundColor Red; exit 1
    }
    foreach ($p in $Paths) {
        if (-not (Test-Path $p)) { Write-Host "  ERROR: cannot sign missing file: $p" -ForegroundColor Red; exit 1 }
    }

    Write-Host "  [sign] $([IO.Path]::GetFileName($Paths[0]))$(if ($Paths.Count -gt 1) { " +$($Paths.Count - 1)" })" -ForegroundColor Green
    & $signtool sign /v /fd SHA256 /tr http://timestamp.acs.microsoft.com /td SHA256 `
        /d $Description /dlib $dlib /dmdf $SigningMetadata @Paths
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  ERROR: signing failed (exit $LASTEXITCODE). Run 'az login' as the signer identity, or pass -SkipSign." -ForegroundColor Red; exit 1
    }
    foreach ($p in $Paths) {
        $sig = Get-AuthenticodeSignature -LiteralPath $p
        if ($sig.Status -ne 'Valid') {
            Write-Host "  ERROR: signature not Valid on $([IO.Path]::GetFileName($p)): $($sig.Status)" -ForegroundColor Red; exit 1
        }
        if ($sig.SignerCertificate.Subject -cnotmatch "(^|, )O=$([regex]::Escape($Publisher))(,|$)") {
            Write-Host "  ERROR: $([IO.Path]::GetFileName($p)) is not signed by $Publisher, so installed apps would refuse the update: $($sig.SignerCertificate.Subject)" -ForegroundColor Red; exit 1
        }
    }
}

# ---------------------------------------------------------------------------
# Version
# ---------------------------------------------------------------------------
if (-not $Version) {
    $Version = (Get-Content "$Root\wails.json" -Raw | ConvertFrom-Json).info.productVersion
}

if (-not $BuildDate) {
    $BuildDate = git -C $Root log -1 --format=%cI
    if ($LASTEXITCODE -ne 0 -or -not $BuildDate) {
        Write-Host "  ERROR: the date comes from the commit, and there is none. Build in a git checkout, or pass -BuildDate." -ForegroundColor Red; exit 1
    }
}

Write-Host ""
Write-Host "  ProIdentity Access  v$Version" -ForegroundColor Cyan
if ($TestKeys) { Write-Host "  TEST KEYS: not a release" -ForegroundColor Yellow }
Write-Host ""

# ---------------------------------------------------------------------------
# Prerequisites
# ---------------------------------------------------------------------------
$missing = $false
foreach ($t in @(
    @{ name="go";    hint="https://go.dev/dl" },
    @{ name="node";  hint="https://nodejs.org" },
    @{ name="npm";   hint="https://nodejs.org" },
    @{ name="wix";   hint='dotnet tool install --global wix --version "4.*"' }
)) {
    if (-not (Get-Command $t.name -ErrorAction SilentlyContinue)) {
        Write-Host "  [MISSING] $($t.name)  ->  $($t.hint)" -ForegroundColor Red
        $missing = $true
    }
}
if ($missing) { exit 1 }

# As one text: on a new PC there is none, and nothing "-notmatch" anything is nothing.
$extOut = "$(wix extension list --global)"
# Pinned to 4.0.6: wix 4 picks the newest cached version, and 5.x won't load.
if ($LASTEXITCODE -ne 0 -or ($extOut -notmatch "WixToolset\.UI\.wixext 4\.0\.6")) {
    Write-Host "  Installing WixToolset.UI.wixext..." -ForegroundColor Yellow
    wix extension add "WixToolset.UI.wixext/4.0.6" --global
    if ($LASTEXITCODE -ne 0) { exit 1 }
}
if ($extOut -notmatch "WixToolset\.Util\.wixext 4\.0\.6") {
    Write-Host "  Installing WixToolset.Util.wixext..." -ForegroundColor Yellow
    wix extension add "WixToolset.Util.wixext/4.0.6" --global
    if ($LASTEXITCODE -ne 0) { exit 1 }
}

# ---------------------------------------------------------------------------
# Step 0 -- Wintun DLL (embedded into daemon at compile time)
# ---------------------------------------------------------------------------
Write-Host "[0/4] Wintun" -ForegroundColor Green
& "$Root\tools\fetch-wintun.ps1"

# ---------------------------------------------------------------------------
# Step 1 -- Frontend (React + TypeScript)
# ---------------------------------------------------------------------------
if ($SkipUI) {
    Write-Host "[1/4] Frontend -- skipped (-SkipUI)" -ForegroundColor DarkGray
} else {
    Write-Host "[1/4] Frontend -- npm ci" -ForegroundColor Green
    Push-Location "$Root\frontend"
    npm ci --prefer-offline --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) { Pop-Location; exit 1 }

    Write-Host "[1/4] Frontend -- npm run build" -ForegroundColor Green
    $env:PROIDENTITY_REMOTE = "1"
    npm run build
    $rc = $LASTEXITCODE
    Remove-Item Env:\PROIDENTITY_REMOTE
    if ($rc -ne 0) { Pop-Location; exit 1 }
    Pop-Location
}
# Also a page that was built before: nothing from outside, and with its content policy.
Push-Location "$Root\frontend"
node tests/dist.mjs dist
$rc = $LASTEXITCODE
Pop-Location
if ($rc -ne 0) { exit 1 }

# ---------------------------------------------------------------------------
# Step 2 -- GUI app (Wails embeds the built frontend into the binary)
# ---------------------------------------------------------------------------
Write-Host "[2/4] App -- wails build (windows/amd64)" -ForegroundColor Green
Push-Location $Root
# -s skips the frontend build inside wails; step 1 already handled it
Remove-Item "$BinDir\ProIdentity.exe" -Force -ErrorAction SilentlyContinue
Remove-Item "$BinDir\ProIdentity Access.exe" -Force -ErrorAction SilentlyContinue
# Wails in the version of go.mod, not the one that happens to be installed: before 2.14 it
# can't read what Go 1.27 writes.
$wails = "github.com/wailsapp/wails/v2/cmd/wails@$(go list -m -f '{{.Version}}' github.com/wailsapp/wails/v2)"
# -trimpath keeps this computer's folder names out of the binaries. -skipbindings and -m: the
# generated files and go.mod stay as they are in git.
go run $wails build -platform windows/amd64 -s -m -skipbindings -trimpath -tags $tags -ldflags "-X wg-client/internal/update.Version=$Version"
if ($LASTEXITCODE -ne 0) { Pop-Location; exit 1 }
Pop-Location

if (-not (Test-Path "$BinDir\ProIdentity Access.exe")) {
    Write-Host "  ERROR: ProIdentity Access.exe not found in $BinDir" -ForegroundColor Red
    exit 1
}

# ---------------------------------------------------------------------------
# Step 3 -- Daemon
# ---------------------------------------------------------------------------
Write-Host "[3/4] Daemon -- go build (windows/amd64)" -ForegroundColor Green
Push-Location $Root
$env:GOOS   = "windows"
$env:GOARCH = "amd64"
$ldflags = "-s -w -X wg-client/internal/update.Version=$Version -X wg-client/internal/update.BuildDate=$BuildDate"
if ($SkipSign) { $ldflags += " -X wg-client/internal/update.UnsignedBuild=true" }
go build -trimpath -tags="$tags" -ldflags="$ldflags" -o "build\bin\ProIdentity Daemon.exe" .\cmd\daemon
$rc = $LASTEXITCODE
Remove-Item Env:\GOOS, Env:\GOARCH -ErrorAction SilentlyContinue
if ($rc -eq 0 -and -not $TestKeys) {
    # In the finished files, and before they get a signature.
    go run ./tools/relcheck "build\bin\ProIdentity Access.exe" "build\bin\ProIdentity Daemon.exe"
    $rc = $LASTEXITCODE
}
Pop-Location
if ($rc -ne 0) { exit 1 }

if (-not (Test-Path "$BinDir\ProIdentity Daemon.exe")) {
    Write-Host "  ERROR: daemon exe not found in $BinDir" -ForegroundColor Red
    exit 1
}

# ---------------------------------------------------------------------------
# Step 3b -- Sign our binaries (before packaging, so the MSI embeds signed exes)
# The daemon carries the embedded wintun DLL; signing the daemon covers it.
# ---------------------------------------------------------------------------
Write-Host "[3/4] Sign -- app + daemon" -ForegroundColor Green
$ours = @("$BinDir\ProIdentity Access.exe", "$BinDir\ProIdentity Daemon.exe")
Remove-Item "$BinDir\rdphelper.exe" -Force -ErrorAction SilentlyContinue
if ($RDPHelper) {
    Copy-Item -LiteralPath $RDPHelper -Destination "$BinDir\rdphelper.exe"
    $ours += "$BinDir\rdphelper.exe"
}
Invoke-Sign -Paths $ours

# ---------------------------------------------------------------------------
# Step 4 -- MSI installer
# ---------------------------------------------------------------------------
Write-Host "[4/4] Installer -- wix build (x64)" -ForegroundColor Green
$OutMsi = "$Root\build\ProIdentity-Access-$Version.msi"

# Bundled OpenVPN runtime + drivers (official, pinned, signature-checked).
& "$Root\tools\fetch-openvpn.ps1"
$OpenVPNDir = "$Root\build\third_party\openvpn-windows"

Push-Location "$Root\installer"
wix build "Product.wxs" `
    -ext WixToolset.UI.wixext/4.0.6 `
    -ext WixToolset.Util.wixext/4.0.6 `
    -d Version=$Version `
    -d OpenVPNDir=$OpenVPNDir `
    -d "RDPHelper=$(if ($RDPHelper) { 'yes' } else { 'no' })" `
    -arch x64 `
    -o $OutMsi
$rc = $LASTEXITCODE
Pop-Location
if ($rc -ne 0) { exit 1 }

# Sign the installer. Must happen before relsign signs it as an update, because that
# signature covers the Authenticode-signed bytes.
Write-Host "[4/4] Sign -- installer" -ForegroundColor Green
Invoke-Sign -Paths @($OutMsi)

# ---------------------------------------------------------------------------
# Done
# ---------------------------------------------------------------------------
$msiPath = Resolve-Path $OutMsi
$msiSize = "{0:N1} MB" -f ((Get-Item $msiPath).Length / 1MB)

Write-Host ""
Write-Host "  Build complete" -ForegroundColor Cyan
Write-Host "  $msiPath  ($msiSize)"
Write-Host ""
