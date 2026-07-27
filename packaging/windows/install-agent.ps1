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
$targetExe = Join-Path $InstallDirectory "atlas.exe"
$targetConfig = Join-Path $InstallDirectory "atlas-agent.json"
$effectiveConfig = if (Test-Path -LiteralPath $targetConfig) {
    $targetConfig
} else {
    $sourceConfig
}

try {
    $config = Get-Content -Raw -LiteralPath $effectiveConfig | ConvertFrom-Json
} catch {
    throw "Unable to parse ${effectiveConfig}: $($_.Exception.Message)"
}
if ([string]::IsNullOrWhiteSpace([string]$config.metrics_url)) {
    throw "Set metrics_url in $effectiveConfig before installing the agent."
}

$existingTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($null -ne $existingTask) {
    Stop-ScheduledTask -InputObject $existingTask -ErrorAction SilentlyContinue
    for ($attempt = 0; $attempt -lt 50; $attempt++) {
        $existingTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        if ($null -eq $existingTask -or $existingTask.State -ne "Running") {
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if ($null -ne $existingTask -and $existingTask.State -eq "Running") {
        throw "Unable to stop the existing DnsNetScapeAtlas scheduled task."
    }
}

New-Item -ItemType Directory -Path $InstallDirectory -Force | Out-Null
Copy-Item -LiteralPath $sourceExe -Destination $targetExe -Force
if (-not (Test-Path -LiteralPath $targetConfig)) {
    Copy-Item -LiteralPath $sourceConfig -Destination $targetConfig
}

$action = New-ScheduledTaskAction `
    -Execute $targetExe `
    -Argument ('run -config "{0}"' -f $targetConfig) `
    -WorkingDirectory $InstallDirectory
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal `
    -UserId "SYSTEM" `
    -LogonType ServiceAccount `
    -RunLevel Highest

Register-ScheduledTask `
    -TaskName $taskName `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Force | Out-Null
Start-ScheduledTask -TaskName $taskName

for ($attempt = 0; $attempt -lt 50; $attempt++) {
    $installedTask = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
    if ($installedTask.State -eq "Running") {
        break
    }
    Start-Sleep -Milliseconds 100
}
if ($installedTask.State -ne "Running") {
    $taskInfo = Get-ScheduledTaskInfo -TaskName $taskName -ErrorAction SilentlyContinue
    $result = if ($null -ne $taskInfo) { $taskInfo.LastTaskResult } else { "unknown" }
    throw "DnsNetScapeAtlas exited during startup (task result: $result). Check $targetConfig and the Windows Event Log."
}

Write-Output "DnsNetScapeAtlas is running from $InstallDirectory."
