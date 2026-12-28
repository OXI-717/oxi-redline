# Stubs for the Active Directory cmdlets the collector calls. Synthetic data only.
param([string]$Collector, [ValidateSet('healthy', 'denied')][string]$Scenario)

$global:mockScenario = $Scenario
function Assert-Access { if ($global:mockScenario -eq 'denied') { Write-Error 'access denied' -ErrorAction Stop } }

function Get-CimInstance {
  [CmdletBinding()] param($ClassName)
  if ($ClassName -eq 'Win32_ComputerSystem') { return [pscustomobject]@{ PartOfDomain = $true } }
  [pscustomobject]@{ Caption = 'Microsoft Windows Server 2022 Standard'; Version = '10.0.20348' }
}
function Get-ADDomain { [CmdletBinding()] param() [pscustomobject]@{ DNSRoot = 'example.invalid' } }
function Get-ADRootDSE { [CmdletBinding()] param() [pscustomobject]@{ configurationNamingContext = 'CN=Configuration,DC=example,DC=invalid' } }
function Get-ADGroupMember { [CmdletBinding()] param($Identity) Assert-Access; 'first'; 'second' }

function New-Template($nameFlag, $usage, $sid) {
  $descriptor = [pscustomobject]@{ Rules = @([pscustomobject]@{
        AccessControlType     = 'Allow'
        ActiveDirectoryRights = 256
        ObjectType            = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
        IdentityReference     = [pscustomobject]@{ Value = $sid }
      }) }
  $descriptor | Add-Member -MemberType ScriptMethod -Name GetAccessRules -Value { $this.Rules }
  @{
    'msPKI-Certificate-Name-Flag' = $nameFlag
    'msPKI-Enrollment-Flag'       = 0
    'msPKI-RA-Signature'          = 0
    'pKIExtendedKeyUsage'         = $usage
    'nTSecurityDescriptor'        = $descriptor
  }
}

function Get-ADObject {
  [CmdletBinding()] param($LDAPFilter, $SearchBase, $Properties)
  Assert-Access
  if ($null -eq $SearchBase) { return }
  # 1: server certificate. 2: client logon open to every user (ESC1).
  # 3: client logon, administrators only. 4: no usage, administrators only.
  New-Template 1 @('1.3.6.1.5.5.7.3.1') 'S-1-5-11'
  New-Template 1 @('1.3.6.1.5.5.7.3.2') 'S-1-5-11'
  New-Template 1 @('1.3.6.1.5.5.7.3.2') 'S-1-5-21-1-2-3-512'
  New-Template 1 $null 'S-1-5-21-1-2-3-519'
}
function Get-GPO {
  [CmdletBinding()] param([switch]$All)
  Assert-Access
  [pscustomobject]@{ Id = [guid]'31b2f340-016d-11d2-945f-00c04fb984f9' }
}
function Test-Path { [CmdletBinding()] param($LiteralPath) $true }
function Get-ChildItem {
  [CmdletBinding()] param($LiteralPath, [switch]$Recurse, [switch]$File, [switch]$Force)
  [pscustomobject]@{ FullName = "$LiteralPath/GPT.INI" }
  [pscustomobject]@{ FullName = "$LiteralPath/Machine/Registry.pol" }
}
function Get-FileHash { [CmdletBinding()] param($LiteralPath, $Algorithm) [pscustomobject]@{ Hash = 'AB' * 32 } }
function Get-ItemProperty {
  [CmdletBinding()] param($Path)
  [pscustomobject]@{ RequireSecuritySignature = 1; EnableSecuritySignature = 1; LDAPServerIntegrity = 2 }
}
function Get-ADComputer { [CmdletBinding()] param($Filter, $Properties) Assert-Access }

& $Collector
