[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$taskName = "DnsNetScapeAtlas"
& schtasks.exe /End /TN $taskName 2>$null
& schtasks.exe /Delete /TN $taskName /F 2>$null

Write-Output "DnsNetScapeAtlas scheduled task was removed. The installation directory and JSON state were preserved."
