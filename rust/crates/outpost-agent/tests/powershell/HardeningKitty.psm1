# Stub with the parameter set of the real Invoke-HardeningKitty: -Report is a
# switch, the path goes into -ReportFile, and progress is written to the host.
function Invoke-HardeningKitty {
  [CmdletBinding()]
  param(
    [String]$FileFindingList,
    [ValidateSet('Audit', 'Config', 'HailMary', 'GPO')][String]$Mode = 'Audit',
    [ValidateSet('GPO', 'Intune')][String]$Source = 'GPO',
    [Switch]$Log,
    [String]$LogFile,
    [Switch]$Report,
    [String]$ReportFile
  )
  Write-Output 'HardeningKitty banner'
  Write-Host '[*] Starting'
  if ($Report) {
    [pscustomobject]@{ ID = '1'; Name = 'first, rule'; Result = '0'; TestResult = 'Passed' } |
      Export-Csv -Path $ReportFile -Delimiter ',' -NoTypeInformation -Append
  }
}
