# Read-only dbatools backup history collector.
#
# Launch with an absolute path, AllSigned policy and no profile:
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy AllSigned -File C:\redline\backup-dbatools.ps1 -SqlInstance db.example.invalid
#
# The account only reads backup history; it never restores or writes.
# Output is a compact JSON array of Database, BackupFinishDate and TotalSize.

[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [string]$SqlInstance
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$history = @(Get-DbaDbBackupHistory -SqlInstance $SqlInstance -ErrorAction Stop |
  Select-Object Database, BackupFinishDate, TotalSize)
ConvertTo-Json -InputObject $history -Depth 3 -Compress
