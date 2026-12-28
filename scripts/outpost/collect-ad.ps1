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
# Drift-comparable facts (privileged group sizes, GPO content hashes) are
# emitted as `obs` lines: the receiver supplies matching `ref` lines, and the
# agent reports `no_data` when a reference is missing instead of a false pass.
#
# Every query runs with -ErrorAction Stop inside a try block: a query that
# fails (network, RSAT or rights) prints no line at all, so the module reports
# `no_data` for that fact instead of a clean result. Domain controllers are
# excluded from the delegation and LAPS coverage counts because unconstrained
# delegation is their normal state and their local administrator account is
# managed by the domain, not by legacy LAPS.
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

# Domain membership is decided locally: a failed domain query must not look
# like a machine that is simply not joined.
$computer = Get-CimInstance -ClassName Win32_ComputerSystem
if ($null -eq $computer -or -not $computer.PartOfDomain) {
  Write-Evidence 'domain_joined no'
  exit 0
}

try {
  $domain = Get-ADDomain -ErrorAction Stop
  Write-Evidence 'domain_joined yes'
} catch {
  # Joined, but the domain cannot be queried (network, RSAT or rights):
  # no line, so the module reports `no_data` for everything that follows.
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
    Write-Evidence ("obs privileged_{0} {1}" -f $entry.Key, $members.Count)
  } catch {
    # The group may not exist in every domain or forest: no line.
  }
}

try {
  $unconstrained = @(Get-ADObject -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=524288)' -ErrorAction Stop |
    Where-Object { $_.DistinguishedName -notlike '*OU=Domain Controllers,*' })
  Write-Evidence ("delegation unconstrained {0}" -f $unconstrained.Count)
} catch {
  # Access denied or the directory is unreachable: no line.
}
try {
  $constrained = @(Get-ADObject -LDAPFilter '(msDS-AllowedToDelegateTo=*)' -ErrorAction Stop |
    Where-Object { $_.DistinguishedName -notlike '*OU=Domain Controllers,*' })
  Write-Evidence ("delegation constrained {0}" -f $constrained.Count)
} catch {
}

# GPO content is compared through the real SYSVOL {GUID} folders: gpreport.xml
# only exists after Backup-GPO, while GPT.INI is present in every real GPO.
$sysvol = "\\{0}\SYSVOL\{0}\Policies" -f $domain.DNSRoot
try {
  $gpos = @(Get-GPO -All -ErrorAction Stop)
} catch {
  $gpos = @()
}
$gpoIndex = 0
foreach ($gpo in $gpos) {
  $gpoIndex++
  $guidPath = Join-Path -Path $sysvol -ChildPath ('{{{0}}}' -f ([string]$gpo.Id))
  $iniPath = Join-Path -Path $guidPath -ChildPath 'GPT.INI'
  if (Test-Path -LiteralPath $iniPath) {
    try {
      $hash = (Get-FileHash -LiteralPath $iniPath -Algorithm SHA256).Hash.ToLowerInvariant()
      Write-Evidence ("obs gpo_{0:d4} {1}" -f $gpoIndex, $hash)
    } catch {
    }
  }
}

try {
  $root = Get-ADRootDSE -ErrorAction Stop
  $templates = @(Get-ADObject -SearchBase $root.configurationNamingContext -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties msPKI-Certificate-Name-Flag,msPKI-Enrollment-Flag -ErrorAction Stop)
} catch {
  $templates = @()
}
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

try {
  $lanman = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ErrorAction Stop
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
} catch {
}

try {
  $ntds = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction Stop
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
} catch {
}

# Domain controllers are excluded: legacy LAPS never manages their local
# administrator account, so counting them would report a permanent gap.
$lapsComputers = @()
$lapsQueryOk = $false
try {
  $lapsComputers = @(Get-ADComputer -Filter * -Properties ms-Mcs-AdmPwdExpirationTime -ErrorAction Stop |
    Where-Object { $_.DistinguishedName -notlike '*OU=Domain Controllers,*' })
  $lapsQueryOk = $true
} catch {
}
if ($lapsQueryOk) {
  $totalComputers = $lapsComputers.Count
  $coveredComputers = 0
  $computerIndex = 0
  foreach ($computer in $lapsComputers) {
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
}
