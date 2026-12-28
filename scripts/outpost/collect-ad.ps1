# Read-only Active Directory evidence collector.
#
# Launch with an absolute path, AllSigned policy, no profile and a fixed
# PSModulePath, for example:
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy AllSigned -File C:\redline\collect-ad.ps1
#
# Run it as an ordinary domain user or gMSA. Domain Admin is not required.
# Only Get-* cmdlets and read-only path helpers are used; no directory object,
# file or registry value is created, changed or removed.
#
# Output is one normalized line per finding, consumed by
# `outpost-agent check --module active-directory`.
#
# This script intentionally reads only the LAPS expiration timestamp and never
# requests the password attributes of the local administrator account.

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$env:PSModulePath = 'C:\Windows\System32\WindowsPowerShell\v1.0\Modules;C:\Program Files\WindowsPowerShell\Modules'

function Write-Evidence([string]$line) {
  Write-Output $line
}

$os = Get-CimInstance -ClassName Win32_OperatingSystem
if ($null -ne $os -and [string]$os.Caption -match 'Server') {
  $parts = ([string]$os.Version).Split('.')
  if ($parts.Length -ge 2 -and $parts[0] -eq '10' -and $parts[1] -eq '0') {
    Write-Evidence 'os windows-server-2022'
  } else {
    Write-Evidence 'os windows-server'
  }
} else {
  Write-Evidence 'os other'
}

try {
  $domain = Get-ADDomain -ErrorAction Stop
  Write-Evidence 'domain_joined yes'
} catch {
  Write-Evidence 'domain_joined no'
  exit 0
}

$groups = @(
  @{ Key = 'domain-admins'; Name = 'Domain Admins' },
  @{ Key = 'enterprise-admins'; Name = 'Enterprise Admins' },
  @{ Key = 'schema-admins'; Name = 'Schema Admins' },
  @{ Key = 'administrators'; Name = 'Administrators' },
  @{ Key = 'backup-operators'; Name = 'Backup Operators' }
)
foreach ($entry in $groups) {
  try {
    $members = @(Get-ADGroupMember -Identity $entry.Name -ErrorAction Stop)
    Write-Evidence ("privileged {0} {1}" -f $entry.Key, $members.Count)
  } catch {
    # The group may not exist in every domain or forest.
  }
}

$unconstrained = @(Get-ADObject -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=524288)' -ErrorAction SilentlyContinue)
Write-Evidence ("delegation unconstrained {0}" -f $unconstrained.Count)
$constrained = @(Get-ADObject -LDAPFilter '(msDS-AllowedToDelegateTo=*)' -ErrorAction SilentlyContinue)
Write-Evidence ("delegation constrained {0}" -f $constrained.Count)

$sysvol = "\\{0}\SYSVOL\{0}\Policies" -f $domain.DNSRoot
$gpoIndex = 0
$gpos = @(Get-GPO -All -ErrorAction SilentlyContinue)
foreach ($gpo in $gpos) {
  $gpoIndex++
  $reportPath = Join-Path -Path $sysvol -ChildPath (Join-Path -Path ([string]$gpo.Id) -ChildPath 'gpreport.xml')
  if (Test-Path -LiteralPath $reportPath) {
    $hash = (Get-FileHash -LiteralPath $reportPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Evidence ("gpo g{0:d4} {1}" -f $gpoIndex, $hash)
  }
}

$root = Get-ADRootDSE
$templates = @(Get-ADObject -SearchBase $root.configurationNamingContext -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties flags,msPKI-Certificate-Name-Flag,msPKI-Enrollment-Flag -ErrorAction SilentlyContinue)
$templateIndex = 0
foreach ($template in $templates) {
  $templateIndex++
  $nameFlag = 0
  if ($null -ne $template['msPKI-Certificate-Name-Flag']) {
    $nameFlag = [int]$template['msPKI-Certificate-Name-Flag']
  }
  $enrollFlag = 0
  if ($null -ne $template['msPKI-Enrollment-Flag']) {
    $enrollFlag = [int]$template['msPKI-Enrollment-Flag']
  }
  $suppliesSubject = ($nameFlag -band 0x1) -ne 0
  $managerApproval = ($enrollFlag -band 0x2) -ne 0
  if ($suppliesSubject -and -not $managerApproval) {
    Write-Evidence ("adcs t{0:d4} vulnerable" -f $templateIndex)
  } else {
    Write-Evidence ("adcs t{0:d4} safe" -f $templateIndex)
  }
}

$lanman = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ErrorAction SilentlyContinue
if ($null -ne $lanman) {
  $requireSigning = 0
  $enableSigning = 0
  if ($null -ne $lanman.RequireSecuritySignature) {
    $requireSigning = [int]$lanman.RequireSecuritySignature
  }
  if ($null -ne $lanman.EnableSecuritySignature) {
    $enableSigning = [int]$lanman.EnableSecuritySignature
  }
  if ($requireSigning -eq 1) {
    Write-Evidence 'smb_signing required'
  } elseif ($enableSigning -eq 1) {
    Write-Evidence 'smb_signing optional'
  } else {
    Write-Evidence 'smb_signing disabled'
  }
}

$ntds = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction SilentlyContinue
if ($null -ne $ntds) {
  $integrity = 0
  if ($null -ne $ntds.LDAPServerIntegrity) {
    $integrity = [int]$ntds.LDAPServerIntegrity
  }
  if ($integrity -ge 2) {
    Write-Evidence 'ldap_signing required'
  } elseif ($integrity -eq 1) {
    Write-Evidence 'ldap_signing optional'
  } else {
    Write-Evidence 'ldap_signing disabled'
  }
}

$computers = @(Get-ADComputer -Filter * -Properties ms-Mcs-AdmPwdExpirationTime -ErrorAction SilentlyContinue)
$totalComputers = $computers.Count
$coveredComputers = 0
$computerIndex = 0
foreach ($computer in $computers) {
  $expiration = $computer['ms-Mcs-AdmPwdExpirationTime']
  if ($null -eq $expiration -or [string]$expiration -eq '') {
    continue
  }
  $coveredComputers++
  $computerIndex++
  try {
    $utc = [DateTime]::FromFileTime([int64]$expiration).ToUniversalTime()
    $epoch = [DateTimeOffset]::new($utc).ToUnixTimeSeconds()
    Write-Evidence ("laps_expiration c{0:d5} {1}" -f $computerIndex, $epoch)
  } catch {
    # An unreadable timestamp still counts as a deployed computer.
  }
}
Write-Evidence ("laps_coverage {0} {1}" -f $coveredComputers, $totalComputers)
