# Builds the eight files of one release of the agent (relsig.AgentSystems) from this source, with its version (update.Version):
#
#	build.ps1 -Out FOLDER -RDPHelper rdphelper.exe [-Sign { param($files) ... }] [-SignMac { param($file) ... }] [-Tags relsigtest] [-Version 0.9.9]
#
# Sign is called with the two programs for Windows, and then with the MSI in which they lie: our company's signature. SignMac is
# the place for Apple's (codesign and notarization, both on a Mac); without it the programs have none.
# Then "update.Open" takes the folder, once the text of the release and its signatures lie in it, too. Tags and Version are for tests.
param(
	[Parameter(Mandatory)] [string]$Out,
	[Parameter(Mandatory)] [string]$RDPHelper,
	[scriptblock]$Sign,
	[scriptblock]$SignMac,
	[string]$Tags = '',
	[string]$Version = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$source = Split-Path $PSScriptRoot
$Out = [IO.Path]::GetFullPath($Out)

function Invoke-Tool([string]$Program, [string[]]$Words) {
	& $Program @Words
	if ($LASTEXITCODE -ne 0) { throw "$Program has ended with $LASTEXITCODE" }
}

if (-not $Version) { $Version = (Select-String -Path "$source\update\update.go" -Pattern '^var Version = "([0-9.]+)"$').Matches[0].Groups[1].Value }
if (Test-Path $Out) { throw "$Out is there already" }
$work = "$Out.work"
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory $Out, $work | Out-Null

$before = $env:GOOS, $env:GOARCH, $env:CGO_ENABLED
Push-Location $source
try {
	$env:CGO_ENABLED = '0'
	foreach ($s in 'linux-amd64', 'linux-arm64', 'darwin-amd64', 'darwin-arm64', 'windows-amd64') {
		$env:GOOS, $env:GOARCH = $s -split '-'
		$to = if ($s -eq 'windows-amd64') { "$work\agent.exe" } else { "$Out\agent-$Version-$s" }
		Invoke-Tool 'go' @('build', '-trimpath', "-tags=$Tags", '-ldflags', "-s -w -X proidentity/remote/update.Version=$Version", '-o', $to, './cmd/agent')
		if ($SignMac -and $s -like 'darwin-*') { & $SignMac $to }
	}
	Copy-Item $RDPHelper "$work\rdphelper.exe"
	Copy-Item "$source\notices\THIRD-PARTY-NOTICES.txt" $work
	if ($Sign) { & $Sign @("$work\agent.exe", "$work\rdphelper.exe") }
	$msi = "$Out\ProIdentity-Agent-$Version.msi"
	Invoke-Tool 'wix' @('build', "$PSScriptRoot\windows\agent.wxs", '-arch', 'x64', '-ext', 'WixToolset.Util.wixext/4.0.6', '-d', "Version=$Version", '-d', "Files=$work", '-pdbtype', 'none', '-o', $msi)
	if ($Sign) { & $Sign @($msi) }
	Copy-Item "$work\agent.exe" "$Out\agent-$Version-windows-amd64.exe"
	Copy-Item "$work\rdphelper.exe" "$Out\rdphelper-$Version-windows-amd64.exe"

	# The script names the programs as they are now, with their signatures.
	$env:GOOS, $env:GOARCH = $null, $null
	Invoke-Tool 'go' @('run', './installer/script', $Out, $Version)
} finally {
	Pop-Location
	$env:GOOS, $env:GOARCH, $env:CGO_ENABLED = $before
	Remove-Item $work -Recurse -Force
}
Get-ChildItem $Out | ForEach-Object { '{0,12:N0}  {1}' -f $_.Length, $_.Name }
