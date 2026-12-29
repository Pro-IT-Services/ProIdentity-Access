<#
.SYNOPSIS
    Builds the app with remote management, to try it out: never a release. It runs beside the
    installed app, with settings, secrets and web view of its own (%APPDATA%\<Beside>), and
    without the VPN service. No installer and no signature.

.PARAMETER Beside
    Name of its folder, also shown in the title.
.PARAMETER TestServer
    File with the certificate of a test server. The app then trusts only this one on port 443.
.PARAMETER SoftwareKey
    Never asks for a real security key, but has one made of software that says yes by itself. Only
    servers and devices that were built with the tag softkey accept it.
.PARAMETER OneKey
    Several people may register the same security key, for somebody who has only one. Only with -TestServer.
.PARAMETER TestKeys
    It takes agents and installers signed with the public test keys, as the servers of tools/testrelease give them out. Only with -TestServer.
.PARAMETER TestPermits
    It takes free permits signed with a test key, server\remote\serverid\dev-permit-key.json. Only with -TestServer.
.PARAMETER RDPHelper
    rdphelper.exe, as rdphelper\build.sh makes it. It has to lie beside the app. Without it there is no
    Remote desktop, and the app says so.
#>
param([string]$Beside = "ProIdentity-Trial", [string]$TestServer, [switch]$SoftwareKey, [switch]$OneKey, [switch]$TestKeys, [switch]$TestPermits, [string]$RDPHelper)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$Root = (Resolve-Path "$PSScriptRoot\..\..").Path
$Exe  = "ProIdentity Access Remote.exe"
if ($Beside -notmatch '^[A-Za-z0-9-]+$') { throw "-Beside takes only letters, digits and dashes" }
$Flags = "-X main.beside=$Beside"
$Tags = if ($SoftwareKey) { "remote,trial,softkey" } else { "remote,trial" }
if ($TestKeys) {
    if (-not $TestServer) { throw "-TestKeys only with -TestServer: anybody can sign with these keys" }
    $Tags += ",relsigtest"
}
if ($TestPermits) {
    if (-not $TestServer) { throw "-TestPermits only with -TestServer" }
    $Tags += ",relsigdev"
}
if ($TestServer) { $Flags += " -X main.trustOnly=" + [Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path $TestServer).Path)) }

if ($OneKey) { $Flags += " -X main.oneKey=yes" }

function Invoke-Step([scriptblock]$Step) {
    & $Step
    if ($LASTEXITCODE -ne 0) { throw "failed: $Step" }
}

Push-Location "$Root\frontend"
try {
    $env:PROIDENTITY_REMOTE = "1"
    Invoke-Step { npm ci --prefer-offline --no-audit --no-fund }
    Invoke-Step { npm run build }
    Invoke-Step { node tests/dist.mjs dist }
    Set-Location $Root
    $wails = "github.com/wailsapp/wails/v2/cmd/wails@$(go list -m -f '{{.Version}}' github.com/wailsapp/wails/v2)"
    # -skipbindings: the generated files belong to every build, so they must not name this part.
    Invoke-Step { go run $wails build -platform windows/amd64 -s -skipbindings -trimpath -tags $Tags -ldflags $Flags -o $Exe }
} finally {
    Pop-Location
    Remove-Item Env:\PROIDENTITY_REMOTE -ErrorAction SilentlyContinue
    # Otherwise build.ps1 -SkipUI would put these pages into a normal build.
    Remove-Item "$Root\frontend\dist" -Recurse -Force -ErrorAction SilentlyContinue
}
if ($RDPHelper) { Copy-Item (Resolve-Path $RDPHelper).Path "$Root\build\bin\rdphelper.exe" -Force }
Write-Host "  $Root\build\bin\$Exe" -ForegroundColor Cyan
