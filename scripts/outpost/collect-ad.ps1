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
# A GPO is named by a digest of its GUID, so the name stays stable when other
# policies are added or removed and no directory identifier leaves the host.
#
# Every query runs with -ErrorAction Stop inside a try block: a query that
# fails (network, RSAT or rights) prints no line or an explicit `no_data` line,
# so the module never reports a clean result for that fact. Domain controllers are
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
  @{ Key = 'domain-admins'; Name = 'Domain Admins'; ForestOnly = $false },
  @{ Key = 'enterprise-admins'; Name = 'Enterprise Admins'; ForestOnly = $true },
  @{ Key = 'schema-admins'; Name = 'Schema Admins'; ForestOnly = $true },
  @{ Key = 'administrators'; Name = 'Administrators'; ForestOnly = $false },
  @{ Key = 'backup-operators'; Name = 'Backup Operators'; ForestOnly = $false }
)
foreach ($entry in $groups) {
  try {
    $members = @(Get-ADGroupMember -Identity $entry.Name -ErrorAction Stop)
    Write-Evidence ("obs privileged_{0} {1}" -f $entry.Key, $members.Count)
  } catch {
    # Forest-wide groups do not exist in a child domain. Anything else is a
    # failed query.
    if (-not ($entry.ForestOnly -and $_.Exception.GetType().Name -eq 'ADIdentityNotFoundException')) {
      Write-Evidence ("obs privileged_{0} no_data unavailable" -f $entry.Key)
    }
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
# only exists after Backup-GPO, while GPT.INI is present in every real GPO. The
# digest covers every file of the folder, because a direct edit in SYSVOL does
# not change the version number in GPT.INI.
$sha256 = [System.Security.Cryptography.SHA256]::Create()
function Get-TextDigest([string]$text) {
  -join ($sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text)) | ForEach-Object { $_.ToString('x2') })
}

$sysvol = "\\{0}\SYSVOL\{0}\Policies" -f $domain.DNSRoot
try {
  $gpos = @(Get-GPO -All -ErrorAction Stop)
} catch {
  $gpos = @()
  Write-Evidence 'obs gpo_inventory no_data unavailable'
}
foreach ($gpo in $gpos) {
  $guid = ([string]$gpo.Id).ToLowerInvariant()
  $name = 'gpo_{0}' -f (Get-TextDigest $guid).Substring(0, 16)
  try {
    $guidPath = '{0}\{{{1}}}' -f $sysvol, $guid
    if (-not (Test-Path -LiteralPath "$guidPath\GPT.INI")) {
      throw 'The policy folder is not readable'
    }
    $files = @(Get-ChildItem -LiteralPath $guidPath -Recurse -File -Force -ErrorAction Stop |
      Sort-Object -Property FullName)
    $manifest = @(foreach ($file in $files) {
      $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
      '{0} {1}' -f $hash, $file.FullName.Substring($guidPath.Length)
    })
    Write-Evidence ("obs {0} {1}" -f $name, (Get-TextDigest ($manifest -join "`n").ToLowerInvariant()))
  } catch {
    Write-Evidence ("obs {0} no_data unavailable" -f $name)
  }
}

# A template is reported as vulnerable only when all of this holds: the
# requester names the subject, no manager approval or extra signature is needed,
# the certificate can authenticate a client, and somebody outside the built-in
# administrators may enroll.
$authenticationUsages = @(
  '1.3.6.1.5.5.7.3.2',      # Client Authentication
  '1.3.6.1.5.2.3.4',        # PKINIT Client Authentication
  '1.3.6.1.4.1.311.20.2.2', # Smart Card Logon
  '2.5.29.37.0'             # Any Purpose
)
$enrollmentRights = @(
  '0e10c968-78fb-11d2-90d4-00c04f79dc55', # Certificate-Enrollment
  'a05b8cc2-17bc-4802-a710-e7c15ab866a2', # Certificate-AutoEnrollment
  '00000000-0000-0000-0000-000000000000'  # every extended right
)
function Test-PrivilegedSid([string]$sid) {
  # SYSTEM, Administrators, domain controllers, Domain and Enterprise Admins.
  return ($sid -in @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-9')) -or ($sid -match '^S-1-5-21-[0-9-]+-(512|516|519)$')
}
function Test-OpenEnrollment($template) {
  try {
    $rules = $template.nTSecurityDescriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    foreach ($rule in $rules) {
      if ([string]$rule.AccessControlType -ne 'Allow') { continue }
      if (([int]$rule.ActiveDirectoryRights -band 0x100) -eq 0) { continue } # ExtendedRight
      if ($enrollmentRights -notcontains [string]$rule.ObjectType) { continue }
      if (-not (Test-PrivilegedSid ([string]$rule.IdentityReference.Value))) { return $true }
    }
    return $false
  } catch {
    # An unreadable access list is not proof that enrollment is closed.
    return $true
  }
}

try {
  $root = Get-ADRootDSE -ErrorAction Stop
  $templates = @(Get-ADObject -SearchBase $root.configurationNamingContext -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties msPKI-Certificate-Name-Flag,msPKI-Enrollment-Flag,msPKI-RA-Signature,pKIExtendedKeyUsage,nTSecurityDescriptor -ErrorAction Stop)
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
  $signatures = 0
  if ($null -ne $template['msPKI-RA-Signature']) {
    $signatures = [int]$template['msPKI-RA-Signature']
  }
  $usages = @($template['pKIExtendedKeyUsage'] | Where-Object { $_ })
  # A certificate without any usage is accepted for every purpose.
  $authenticates = ($usages.Count -eq 0) -or (@($usages | Where-Object { $authenticationUsages -contains $_ }).Count -gt 0)
  $suppliesSubject = ($nameFlag -band 0x1) -ne 0
  $managerApproval = ($enrollFlag -band 0x2) -ne 0
  if ($suppliesSubject -and -not $managerApproval -and $signatures -eq 0 -and $authenticates -and (Test-OpenEnrollment $template)) {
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
