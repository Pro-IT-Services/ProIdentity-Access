# Adds this Windows PC to a server of ProIdentity Access. The Access app and the panel give the whole
# line, which loads this script and runs it in a PowerShell that was started as administrator:
#
#	iex "& { $(irm https://ADDRESS/api/v1/remote/agent/install?system=windows) } https://ADDRESS CODE"
#
# It loads the installer, and runs it only with our signature. To take the agent away again: "Installed apps" in Windows.
param([string]$Address, [string]$Code)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue' # otherwise the download is very slow

function Say-No([string]$Why) { Write-Host $Why -ForegroundColor Red }

$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
	Say-No 'Only an administrator can do this. Right-click Start, choose the entry with (Admin), and run the line there.'
	return
}
if ($Address -notmatch '^https://[A-Za-z0-9.-]+(:[0-9]+)?$' -or $Code -notmatch '^[0-9A-Za-z-]+$') { Say-No 'The address or the code is missing. Copy the whole line.'; return }

# In a folder that only administrators can change, so nothing else takes the place of the file after the check.
$exe = Join-Path $env:ProgramFiles 'ProIdentity Agent\agent.exe'
$before = Test-Path $exe
$dir = Join-Path $env:ProgramFiles "ProIdentity Agent Setup $([Guid]::NewGuid())"
$msi = Join-Path $dir 'ProIdentity-Agent.msi'
New-Item -ItemType Directory $dir | Out-Null
try {
	try {
		Invoke-WebRequest -UseBasicParsing "$Address/api/v1/remote/agent/program?system=windows-amd64-setup" -OutFile $msi
	} catch {
		Say-No "The installer can't be loaded: $($_.Exception.Message)"
		return
	}
	$signature = Get-AuthenticodeSignature $msi
	$names = if ($signature.SignerCertificate) { $signature.SignerCertificate.SubjectName.Format($true) -split '\r?\n' }
	if ($signature.Status -ne 'Valid' -or $names -notcontains 'O=@COMPANY@') {
		Say-No "The server has given an installer that isn't signed by @COMPANY@. Nothing was done. (Signature: $($signature.Status))"
		return
	}
	$word = ($Address -replace '^https://', '' -replace ':', '_') + "_$Code"
	$log = Join-Path $dir 'log.txt'
	$setup = Start-Process msiexec.exe -Wait -PassThru -ArgumentList '/i', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$log`"", "JOIN=$word"
	if ($setup.ExitCode -ne 0 -and $setup.ExitCode -ne 3010) {
		Say-No "Windows couldn't install the agent (error $($setup.ExitCode)):"
		Select-String -Path $log -Pattern '^agent: |WixQuietExec64?:  |Product: .* -- ' | ForEach-Object { Write-Host $_.Line }
		return
	}
} finally {
	Remove-Item $dir -Recurse -Force
}
if ($before) { # the same version again changes nothing, but the server may have moved
	& $exe setup $Address $Code
	if ($LASTEXITCODE -ne 0) { return }
}
Write-Host 'The agent runs. Now add this computer in the Access app. If the app shows a short code, it has to be this one:'
Write-Host ''
& $exe status wait
