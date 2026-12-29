<#
.SYNOPSIS
    Fetch wintun.dll, which is built into the Windows service.

.DESCRIPTION
    Without it neither the service nor its tests compile, so the build and the checks
    before a release both start this. The checksum is pinned, whether the file was just
    downloaded or was already here: wintun 0.14.1 amd64, signed by WireGuard LLC.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Dll = Join-Path $PSScriptRoot "..\internal\daemon\wintun_amd64.dll"
$Sha256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"

if (Test-Path $Dll) {
    Write-Host "  Wintun -- already present" -ForegroundColor DarkGray
} else {
    Write-Host "  Wintun -- downloading wintun-0.14.1.zip" -ForegroundColor Yellow
    $zip = "$env:TEMP\wintun-0.14.1.zip"
    $extract = "$env:TEMP\wintun-extract"
    Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $zip -UseBasicParsing
    Expand-Archive -Path $zip -DestinationPath $extract -Force
    Copy-Item "$extract\wintun\bin\amd64\wintun.dll" $Dll
    Remove-Item $zip, $extract -Recurse -Force
}
if ((Get-FileHash -LiteralPath $Dll -Algorithm SHA256).Hash.ToLower() -ne $Sha256) {
    throw "wintun.dll does not match the pinned hash: $Dll"
}
