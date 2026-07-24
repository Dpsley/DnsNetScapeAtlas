[CmdletBinding()]
param(
    [string]$InstallDirectory = (Join-Path $env:ProgramFiles "DnsNetScapeAtlas")
)

$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated PowerShell session."
}

$sourceDirectory = Split-Path -Parent $PSCommandPath
$sourceExe = Join-Path $sourceDirectory "atlas.exe"
$sourceConfig = Join-Path $sourceDirectory "atlas-agent.json"
if (-not (Test-Path -LiteralPath $sourceExe) -or -not (Test-Path -LiteralPath $sourceConfig)) {
    throw "atlas.exe and atlas-agent.json must be next to install-agent.ps1."
}

$taskName = "DnsNetScapeAtlas"
& schtasks.exe /End /TN $taskName 2>$null

New-Item -ItemType Directory -Path $InstallDirectory -Force | Out-Null
$targetExe = Join-Path $InstallDirectory "atlas.exe"
$targetConfig = Join-Path $InstallDirectory "atlas-agent.json"
Copy-Item -LiteralPath $sourceExe -Destination $targetExe -Force
if (-not (Test-Path -LiteralPath $targetConfig)) {
    Copy-Item -LiteralPath $sourceConfig -Destination $targetConfig
}

$taskCommand = '"{0}" run -config "{1}"' -f $targetExe, $targetConfig
& schtasks.exe /Create /TN $taskName /SC ONSTART /RU SYSTEM /RL HIGHEST /TR $taskCommand /F
if ($LASTEXITCODE -ne 0) {
    throw "Unable to create the DnsNetScapeAtlas scheduled task."
}
& schtasks.exe /Run /TN $taskName
if ($LASTEXITCODE -ne 0) {
    throw "The DnsNetScapeAtlas task was created but could not be started."
}

Write-Output "DnsNetScapeAtlas is running from $InstallDirectory."
