# Read-only HardeningKitty audit wrapper.
#
# Launch with an absolute path, AllSigned policy, no profile and a fixed
# PSModulePath:
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy AllSigned -File C:\redline\collect-hardeningkitty.ps1 -OutputFile C:\redline\hk.csv
#
# Only Mode Audit is accepted. No remediation mode exists in this wrapper.

[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [string]$OutputFile,
  [string]$ConfigPath = 'C:\ProgramData\HardeningKitty\hardeningkitty.csv',
  [ValidateSet('Audit')]
  [string]$Mode = 'Audit'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$env:PSModulePath = 'C:\Program Files\WindowsPowerShell\Modules;C:\Windows\System32\WindowsPowerShell\v1.0\Modules'

if ($Mode -ne 'Audit') {
  throw 'Only Audit mode is allowed'
}
if (-not [System.IO.Path]::IsPathRooted($ConfigPath) -or -not [System.IO.Path]::IsPathRooted($OutputFile)) {
  throw 'Absolute paths are required'
}

Import-Module HardeningKitty -ErrorAction Stop
Invoke-HardeningKitty -Mode Audit -File $ConfigPath -ReportFile $OutputFile
Get-Content -LiteralPath $OutputFile
