[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$taskName = "DnsNetScapeAtlas"

$task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($null -eq $task) {
    Write-Output "DnsNetScapeAtlas scheduled task is not installed."
    exit 0
}

Stop-ScheduledTask -InputObject $task -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false

Write-Output "DnsNetScapeAtlas scheduled task was removed. The installation directory and JSON state were preserved."
