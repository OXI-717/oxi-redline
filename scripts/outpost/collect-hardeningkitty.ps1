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
# HardeningKitty writes its report only when the -Report switch is given, takes
# the path in -ReportFile and appends to an existing file. A pre-existing report
# would mix old rows into this audit, so the wrapper refuses to run over one and
# the operator picks a new name.
if (Test-Path -LiteralPath $OutputFile) {
  throw 'The report file must not exist before the audit'
}

Import-Module HardeningKitty -ErrorAction Stop
# All streams are discarded: stdout must carry the report and nothing else.
Invoke-HardeningKitty -Mode Audit -FileFindingList $ConfigPath -Report -ReportFile $OutputFile *> $null
Get-Content -LiteralPath $OutputFile
