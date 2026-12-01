<#
.SYNOPSIS
  Azure + Entra tenant compromise sweep for Azure Cloud Shell (PowerShell). READ-ONLY unless you pass a remediation switch.

.DESCRIPTION
  Run once per tenant, signed in as a Global Administrator you trust (not a suspected account).
  It collects evidence into a timestamped folder under $HOME, zips it, and prints what looks wrong.

  What it checks
    1  Context: tenant, subscriptions (including Disabled ones), tooling checks
    1a Preflight: probes what this identity can read (Graph, logs, PIM, Resource Graph, activity log, root RBAC) so gaps are
       known up front. Results go to preflight_capabilities.csv and coverage.csv
    2  Entra: applications and service principals created in the window, credentials added to existing apps,
       third-party apps, OAuth consent grants, app role assignments, recycle bin, privileged directory role members
    3  Entra audit log (Application, Role, User, Policy, Directory, Group and Device categories), sign-ins from suspect IPs
    4  Azure RBAC: assignments at tenant root "/", all subscriptions, orphaned principals, new/privileged assignments
    5  Azure resources created in the window (Resource Graph change history, about 14 days), creators resolved,
       candidate attacker resource groups, Foundry / Cognitive Services accounts, soft-deleted accounts
    6  Key Vaults: access policies naming suspect or unresolvable principals, recent writes
    7  Automation accounts: runbooks created or modified in the window (code saved), jobs, webhooks, schedules, identity roles
    7b Azure resource exposure (Resource Graph): NSG rules open to the Internet, public IPs on NICs, Run Command resources, risky VM
       extensions, backup vaults with soft delete disabled. Results: azure_exposure_findings.csv and ioc_findings.csv
    8  Tenant policies: default app management policy, Conditional Access policies changed in the window or not enabled
    9  Indicators of compromise (read-only): rule-based detections over the audit log (federation changes, admin-added
       MFA methods, privileged role grants, consent, policy tampering), risky users and sign-ins, legacy-auth sign-ins,
       high-risk application permissions, long-lived secrets, federated app credentials, user consent settings,
       federated domains, trusted named locations, Azure defence-evasion operations, GPU/large VMs, suspicious runbook
       code, and matches against your own indicator list (-IocFile). Results: ioc_findings.csv, each tagged with a
       severity and a MITRE ATT&CK technique.
    3b Sign-ins: interactive, non-interactive and service principal sign-ins (up to -SignInDaysBack days). Learns home
       countries and a per-user baseline from the data before -Since. Section 9 then scores device-code sign-ins, token
       replay, MFA fatigue, password spray, impossible travel, unusual countries and more. Leads found this way are
       listed in suggested_seeds.txt and are never used for remediation.
    3c Privileged accounts and MFA: admins (active, PIM-eligible, via role-holding groups) with no or weak MFA, Temporary Access
       Passes, MFA methods or accounts added in the window, dormant or disabled admins, more than 4 Global Administrators, service
       principals holding an Entra admin role. Findings go to privileged_account_findings.csv and ioc_findings.csv. Reading
       authentication methods needs UserAuthenticationMethod.Read.All (usually -UseMgGraph); if it cannot be read the gap is
       recorded in coverage.csv and the other checks still run
    9b Pivot from leads (read-only): follows the leads from 9 for two rounds through sign-ins, audit rows and the Azure activity log, and
       writes pivot_from_leads.csv, pivot_accounts.csv, pivot_ips.csv, pivot_actions.csv and pivot_remediation.ps1 (every command commented
       out). Leads are suspicions: nothing is added to -SuspectIps or -SuspectIds and nothing is run
    9c Snapshot: writes snapshot/ (application and service principal credential metadata, privileged principals and role-holding group
       members, named locations, domains) from data already collected. No extra reads. Section 10 asks for a typed NOSNAPSHOT override if it cannot be written
    10 Optional remediation (each needs a typed confirmation): remove root-scope assignments; delete resources created
       by principals you named in -SuspectIds, then delete any resource group left empty and tag every group that still
       holds other resources (TenantIR-Review) for review; purge the soft-deleted Foundry accounts it deleted; remove
       your own elevation

  It never runs, deletes or disables anything unless you pass a switch. Items that need judgment (apps, grants,
  runbooks, Key Vault policies) are written to suggested_remediation.ps1 as COMMENTED commands. So are resource deletions,
  unless you pass -DeleteMaliciousResources.

.PARAMETER Since
  Start of the incident window. Date or ISO time, interpreted as UTC. Default: 14 days ago.
  For midnight Eastern on 2026-11-27 use 2026-11-27T05:00:00Z.

.PARAMETER SuspectIps      IPs known to be attacker infrastructure. Enables sign-in and audit matching.
.PARAMETER SuspectIds      Object IDs, app IDs or UPNs you have confirmed as attacker-controlled or compromised.
                           Resources and groups created by these are treated as attacker-created.
.PARAMETER GroupPatterns   Resource group name patterns to report as candidates, for example 'rg-k*','rg-claude*'. Reporting only:
                           a group is deleted only when it is empty and held resources created by a suspect.
.PARAMETER ProtectedGroups Resource group names that must never be deleted. Nothing inside them is deleted either; a protected
                           group that holds suspect-created resources is only tagged for review.
.PARAMETER TreatNewPrincipalsAsSuspect
                           Treat every app and service principal created in the window as a suspect creator.
                           Review the report first: legitimate onboarding creates new principals too.
.PARAMETER IocFile         Path to a text file of indicators, one per line (# starts a comment). IPv4/IPv6 addresses are also
                           treated as -SuspectIps. Every indicator (IP, object ID, UPN, domain, URL, hash, app name) is searched
                           for in the audit log, applications, service principals and saved runbook code.
.PARAMETER UseMgGraph      Send every Microsoft Graph read through Invoke-MgGraphRequest from an existing Connect-MgGraph session instead of
                           the Azure CLI token. Use it when the Azure CLI token lacks Graph permissions such as UserAuthenticationMethod.Read.All
                           or AuditLog signInActivity. Connect first, in the tenant you are investigating:
                             Connect-MgGraph -TenantId <tenant> -Scopes AuditLog.Read.All,Directory.Read.All,RoleManagement.Read.Directory,Policy.Read.All,IdentityRiskyUser.Read.All,IdentityRiskEvent.Read.All,UserAuthenticationMethod.Read.All,Application.Read.All
                           Azure Resource Manager and Resource Graph calls still use the Azure CLI.
.PARAMETER ElevateAccess   Gives your account User Access Administrator at "/" (needs Global Administrator).
.PARAMETER RemoveRootAssignments   Removes flagged root-scope assignments (suspect, orphaned, or service principals with Owner/Contributor/UAA).
.PARAMETER DeleteMaliciousResources
                           (Alias: DeleteResourceGroups.) Deletes resources that change history shows were created by a principal
                           you named in -SuspectIds. -TreatNewPrincipalsAsSuspect never qualifies. Then, for each resource group that
                           held such resources: deletes the group only if it is now empty, otherwise leaves it and tags it
                           TenantIR-Review. Skips protected, locked and managed groups and non-Enabled subscriptions. Saves an
                           inventory and snapshot first. Asks you to type DELETE.
.PARAMETER RemoveElevationWhenDone Removes your own User Access Administrator assignment at "/" at the end.

.EXAMPLE
  ./TenantIR_Script.ps1 -Since 2026-11-26
.EXAMPLE
  ./TenantIR_Script.ps1 -Since 2026-11-26 -SuspectIps 203.0.113.9 -SuspectIds 11111111-2222-3333-4444-555555555555
.EXAMPLE
  ./TenantIR_Script.ps1 -Since 2026-11-26 -ElevateAccess -RemoveRootAssignments -RemoveElevationWhenDone
.EXAMPLE
  ./TenantIR_Script.ps1 -Since 2026-11-26 -SuspectIds <ids> -DeleteMaliciousResources

  Permissions: Global Reader (or Security Reader + Reports Reader) for Entra data (admin authentication methods also need UserAuthenticationMethod.Read.All, see -UseMgGraph); Reader on subscriptions;
  Owner or User Access Administrator for role removal; Contributor/Owner for -DeleteMaliciousResources (deleting resources and groups, writing tags).
  Sections that lack permission report the error and the script continues.
#>
# Portions of the sign-in collection, baseline learning, sign-in detections and responder labelling in this file are
# adapted from probablybot/365-toolkit (scripts/tenant-breach-hunt/Invoke-TenantBreachHunt.ps1), used under the MIT License:
#
#   MIT License
#   Copyright (c) 2026 probablybot
#
#   Permission is hereby granted, free of charge, to any person obtaining a copy
#   of this software and associated documentation files (the "Software"), to deal
#   in the Software without restriction, including without limitation the rights
#   to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
#   copies of the Software, and to permit persons to whom the Software is
#   furnished to do so, subject to the following conditions:
#
#   The above copyright notice and this permission notice shall be included in all
#   copies or substantial portions of the Software.
#
#   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
#   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
#   FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
#   AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
#   LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
#   OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
#   SOFTWARE.
#
# Code that carries an "Adapted from probablybot/365-toolkit" comment below comes from that project.

[CmdletBinding()]
param(
  [string]$Since = (Get-Date).ToUniversalTime().AddDays(-14).ToString('yyyy-MM-ddTHH:mm:ssZ'),
  [string[]]$SuspectIps = @(),
  [string[]]$SuspectIds = @(),
  [string[]]$GroupPatterns = @(),
  [string[]]$ProtectedGroups = @(),
  [string]$IocFile = '',
  [string]$TimeZoneId = 'America/New_York',
  [int]$MaxAuditPages = 40,
  [string[]]$ResponderAccounts = @(),
  [string[]]$ResponderIps = @(),
  [string[]]$HomeCountries = @(),
  [ValidateRange(1, 30)][int]$SignInDaysBack = 30,
  [int]$MaxSignIns = 50000,
  [int]$FailedSignInThreshold = 25,
  [switch]$SkipSignIns,
  [switch]$UseMgGraph,
  [switch]$TreatNewPrincipalsAsSuspect,
  [switch]$ElevateAccess,
  [switch]$RemoveRootAssignments,
  [Alias('DeleteResourceGroups')]
  [switch]$DeleteMaliciousResources,
  [switch]$RemoveElevationWhenDone
)

$ErrorActionPreference = 'Continue'
$Graph = 'https://graph.microsoft.com/v1.0'
$Arm   = 'https://management.azure.com'
$State = @{
  Find    = [ordered]@{}
  Errors  = [System.Collections.Generic.List[string]]::new()
  Sug     = [System.Collections.Generic.List[string]]::new()
  Names   = @{}
  Live    = @{}
  Flagged = @{}
  NewIds  = @{}
  Subs    = @()
  Ioc       = [System.Collections.Generic.List[object]]::new()
  AuditRows = @()
  SiRows    = @()
  Apps      = @()
  Sps       = @()
  Mal       = @()
  MalGroups = @()
  Coverage  = [System.Collections.Generic.List[object]]::new()
  Priv      = @{}
  PrivUserIds = @{}
  NewCredAppIds = @{}
  Responders  = @{}
  ResponderIps = @{}
  SignIns   = @()
  SpSignIns = @()
  HomeSet   = @()
  Baseline  = @{}
  CommonIps = @{}
  LeadIps   = @{}
  LeadAccounts = @{}
  LastTruncated = $false
  SectionStatus = [ordered]@{}
  SectionNote   = ''
  Pre           = [System.Collections.Generic.List[object]]::new()
  ResolveFail   = 0
  PimRows       = @()
  DrRows        = @()
  PrivDetail    = @{}
  ActLog        = $null
  CredRows      = @()
  NewAppRows    = @()
  GrantRows     = @()
  GrantRiskRx   = ''
  RaRows        = @()
  CaPolicies    = @()
  Domains       = $null
  NamedLocations = $null
  SnapOk        = $false
  AuthMap       = @{}
  MfaPaths      = @{}
  SpCredRows    = @()
  Pivot         = $null
}
# Privileged roles. This is the ONE place the lists are defined; edit them here. Entra role names are matched as text
# (a role name that contains one of these also matches). Widening the Entra list marks more people as admins, which raises
# more sign-in findings to High, and also makes more directory role changes in the audit log High.
$PrivilegedEntraRoles = @(
  'Global Administrator', 'Privileged Role Administrator', 'Privileged Authentication Administrator', 'Authentication Administrator',
  'Application Administrator', 'Cloud Application Administrator', 'Conditional Access Administrator', 'Exchange Administrator',
  'SharePoint Administrator', 'Teams Administrator', 'Intune Administrator', 'User Administrator', 'Groups Administrator',
  'Security Administrator', 'Helpdesk Administrator', 'Password Administrator', 'Hybrid Identity Administrator', 'Directory Writers',
  'Billing Administrator', 'Compliance Administrator', 'Partner Tier1 Support', 'Partner Tier2 Support'
)
$PrivilegedEntraRegex = (@($PrivilegedEntraRoles | ForEach-Object { [regex]::Escape($_) }) -join '|')
# Azure roles that can change access or take over resources (exact names, used by sections 4 and 5).
$PrivilegedAzureRoles = @('Owner', 'Contributor', 'User Access Administrator', 'RBAC Administrator', 'Role Based Access Control Administrator')
# Roles for which a service principal at the tenant root is flagged REMOVE (and so can be deleted by -RemoveRootAssignments).
# This is deliberately NOT the wider list above: the wider list only detects and flags for review. Do not widen this one lightly.
$RemovableAzureRoles = @('Owner', 'Contributor', 'User Access Administrator')
$RunStartUtc = (Get-Date).ToUniversalTime()
$BoundParams = [ordered]@{}
foreach ($k in $PSBoundParameters.Keys) { $BoundParams[$k] = $PSBoundParameters[$k] }

# ---------------- setup ----------------
az config set extension.use_dynamic_install=yes_without_prompt extension.dynamic_install_allow_preview=true 2>$null | Out-Null
$SinceUtc = [datetimeoffset]::Parse($Since, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
$SinceIso = $SinceUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
$tz = [TimeZoneInfo]::FindSystemTimeZoneById($TimeZoneId)
$tenantId = (az account show --query tenantId -o tsv 2>$null)
$MgContext = $null
if ($UseMgGraph) {
  # -UseMgGraph needs a Connect-MgGraph session. Fail early and say exactly what to run.
  $mgCmd = 'Connect-MgGraph -TenantId <tenant> -Scopes AuditLog.Read.All,Directory.Read.All,RoleManagement.Read.Directory,Policy.Read.All,IdentityRiskyUser.Read.All,IdentityRiskEvent.Read.All,UserAuthenticationMethod.Read.All,Application.Read.All'
  if (-not (Get-Command Invoke-MgGraphRequest -ErrorAction SilentlyContinue) -or -not (Get-Command Get-MgContext -ErrorAction SilentlyContinue)) {
    throw "-UseMgGraph needs the Microsoft.Graph.Authentication module (Invoke-MgGraphRequest, Get-MgContext). Install it with: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser   then run: $mgCmd"
  }
  $MgContext = Get-MgContext
  if (-not $MgContext) { throw "-UseMgGraph needs an active Microsoft Graph session, and Get-MgContext returned none. Run: $mgCmd" }
  if ($tenantId -and $MgContext.TenantId -and "$($MgContext.TenantId)" -ne "$tenantId") {
    Write-Host "WARNING: Connect-MgGraph is signed in to tenant $($MgContext.TenantId) but Azure CLI is on tenant $tenantId. Graph data will come from the Connect-MgGraph tenant, Azure data from the Azure CLI tenant. Reconnect one of them so both match." -ForegroundColor Yellow
  }
  if (-not $tenantId) { $tenantId = "$($MgContext.TenantId)" }
  $mgNeed = @('AuditLog.Read.All', 'Directory.Read.All', 'RoleManagement.Read.Directory', 'Policy.Read.All', 'IdentityRiskyUser.Read.All', 'IdentityRiskEvent.Read.All', 'UserAuthenticationMethod.Read.All', 'Application.Read.All')
  $mgMissing = @($mgNeed | Where-Object { @($MgContext.Scopes) -notcontains $_ })
  if ($mgMissing.Count -gt 0) {
    Write-Host "NOTE: the Connect-MgGraph session does not list these scopes: $($mgMissing -join ', '). Checks that need them will be recorded as Missing in coverage.csv. (Scopes are not listed for app-only sessions.)" -ForegroundColor Yellow
  }
}
$GraphModeText = 'Azure CLI token (az rest)'
if ($UseMgGraph) { $GraphModeText = 'Microsoft Graph PowerShell (Invoke-MgGraphRequest), account ' + $MgContext.Account + ', tenant ' + $MgContext.TenantId }
$me = $null
if ($UseMgGraph) {
  # With -UseMgGraph the operator comes from the Connect-MgGraph session, so no Graph call uses the Azure CLI token.
  try { $me = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/me?$select=id,userPrincipalName' -OutputType PSObject -ErrorAction Stop } catch { $me = $null }
  if (-not $me -and $MgContext.Account) { $me = [pscustomobject]@{ id = $null; userPrincipalName = "$($MgContext.Account)" } }
} else {
  $me = az ad signed-in-user show -o json 2>$null | ConvertFrom-Json
}
$stamp = Get-Date -Format 'yyyyMMdd_HHmm'
$Out = Join-Path $HOME "TenantIR_${tenantId}_$stamp"
New-Item -ItemType Directory -Path $Out -Force | Out-Null
Start-Transcript -Path (Join-Path $Out 'transcript.txt') | Out-Null
foreach ($x in $SuspectIds) { if ($x) { $State.Flagged["$x".ToLower()] = 'SuspectIds parameter' } }
$IocTerms = @()
if ($IocFile) {
  if (Test-Path -LiteralPath $IocFile) {
    $IocTerms = @(Get-Content -LiteralPath $IocFile | ForEach-Object { "$_".Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') } | Sort-Object -Unique)
    # Only IPs are promoted to -SuspectIps. Other indicators are matched and reported but never drive remediation.
    $iocIps = @($IocTerms | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -or $_ -match '^[0-9a-fA-F]*:[0-9a-fA-F:]+$' })
    $SuspectIps = @(($SuspectIps + $iocIps) | Where-Object { $_ } | Sort-Object -Unique)
    Write-Host "IOC file: $($IocTerms.Count) indicator(s) loaded, $($iocIps.Count) IP(s) added to suspect IPs."
  } else { Write-Host "WARNING: -IocFile not found: $IocFile (continuing without it)" -ForegroundColor Yellow }
}

# ---------------- helpers ----------------
function ConvertTo-Local {
  param($Value)
  if ($Value) { try { [TimeZoneInfo]::ConvertTime([datetimeoffset]$Value, $tz).ToString('yyyy-MM-dd HH:mm') } catch { "$Value" } }
}
function Test-Since {
  param($Value)
  if (-not $Value) { return $false }
  try { return (([datetimeoffset]$Value).UtcDateTime -ge $SinceUtc) } catch { return $false }
}
function Test-Flagged {
  param($Id)
  if (-not $Id) { return $false }
  return $State.Flagged.ContainsKey("$Id".ToLower())
}
function Save-Csv {
  param([string]$Name, $Rows)
  $p = Join-Path $Out "$Name.csv"
  if (@($Rows).Count -gt 0) { $Rows | Export-Csv $p -NoTypeInformation } else { 'no rows' | Out-File ($p -replace '\.csv$', '.empty.txt') }
}
# ---- Microsoft Graph access. Every Graph read and POST goes through the three helpers below, so -UseMgGraph covers all of it.
# ---- Azure Resource Manager and Resource Graph calls are not Graph and stay on the Azure CLI.
# Appends '$name=value' parameters to a URL with the values URL-encoded (az rest does this itself; Invoke-MgGraphRequest does not).
function Join-GraphQuery {
  param([string]$Url, [string[]]$Params = @())
  if (-not $Params -or $Params.Count -eq 0) { return $Url }
  $q = foreach ($prm in $Params) {
    $i = $prm.IndexOf('=')
    if ($i -lt 1) { $prm } else { $prm.Substring(0, $i) + '=' + [uri]::EscapeDataString($prm.Substring($i + 1)) }
  }
  $sep = if ($Url.Contains('?')) { '&' } else { '?' }
  return $Url + $sep + ($q -join '&')
}
function Get-GraphPaged {
  param([string]$Url, [string[]]$Params = @(), [int]$MaxPages = 100)
  $items = New-Object System.Collections.Generic.List[object]
  $next = $null; $page = 0
  do {
    if ($UseMgGraph) {
      $uri = if ($next) { $next } else { Join-GraphQuery $Url $Params }
      try { $resp = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType PSObject -ErrorAction Stop }
      catch { $err = "$($_.Exception.Message)".Trim(); throw "Graph call failed: $Url :: $($err.Substring(0, [Math]::Min(300, $err.Length)))" }
      if ($null -eq $resp) { $resp = [pscustomobject]@{ value = @() } }
    } else {
      if ($next) { $azArgs = @('rest', '--method', 'get', '--url', $next) }
      else {
        $azArgs = @('rest', '--method', 'get', '--url', $Url)
        if ($Params.Count -gt 0) { $azArgs += '--url-parameters'; $azArgs += $Params }
      }
      $raw = & az @azArgs -o json 2>$null
      if ($LASTEXITCODE -ne 0 -or -not $raw) {
        $err = (& az @azArgs -o json 2>&1 | Out-String).Trim()
        throw "Graph call failed: $Url :: $($err.Substring(0, [Math]::Min(300, $err.Length)))"
      }
      $resp = ($raw | Out-String) | ConvertFrom-Json
    }
    foreach ($v in @($resp.value)) { $items.Add($v) }
    $next = $resp.'@odata.nextLink'; $page++
  } while ($next -and $page -lt $MaxPages)
  $State.LastTruncated = [bool]$next   # true when the page cap stopped the read before the end
  return $items
}
# One Graph GET (a single object, not a collection). Returns $null on any failure.
function Get-GraphOne {
  param([string]$Url)
  if ($UseMgGraph) {
    try { return (Invoke-MgGraphRequest -Method GET -Uri $Url -OutputType PSObject -ErrorAction Stop) } catch { return $null }
  }
  $raw = az rest --method get --url $Url -o json 2>$null
  if ($LASTEXITCODE -eq 0 -and $raw) { return (($raw | Out-String) | ConvertFrom-Json) }
}
# A Graph POST that only reads (directoryObjects/getByIds). Returns $null on failure.
function Invoke-GraphPost {
  param([string]$Url, $Body)
  if ($UseMgGraph) {
    try { return (Invoke-MgGraphRequest -Method POST -Uri $Url -Body ($Body | ConvertTo-Json -Depth 5) -ContentType 'application/json' -OutputType PSObject -ErrorAction Stop) } catch { return $null }
  }
  $tmp = Join-Path $Out 'ids_tmp.json'
  ($Body | ConvertTo-Json) | Set-Content $tmp
  $res = az rest --method post --uri $Url --headers "Content-Type=application/json" --body "@$tmp" -o json 2>$null | ConvertFrom-Json
  Remove-Item $tmp -ErrorAction SilentlyContinue
  return $res
}
function Invoke-ArgQuery {
  param([string]$Query)
  $rows = New-Object System.Collections.Generic.List[object]
  $skip = 0
  do {
    $raw = az graph query -q $Query --first 1000 --skip $skip --query "data" -o json 2>$null
    if ($LASTEXITCODE -ne 0) { throw "Resource Graph query failed (extension missing or no permission)" }
    $page = @(($raw | Out-String) | ConvertFrom-Json)
    foreach ($r in $page) { $rows.Add($r) }
    $skip += 1000
  } while ($page.Count -eq 1000)
  return $rows
}
function Get-ArmJson {
  param([string]$Path, [string]$ApiVersion = '2023-11-01')
  $raw = az rest --method get --url "${Arm}${Path}?api-version=$ApiVersion" -o json 2>$null
  if ($LASTEXITCODE -eq 0 -and $raw) { return (($raw | Out-String) | ConvertFrom-Json) }
}
function Resolve-Ids {
  param($Ids)
  $need = @(@($Ids) | Where-Object { $_ -and ("$_" -match '^[0-9a-fA-F-]{36}$') -and -not $State.Names.ContainsKey("$_".ToLower()) } | ForEach-Object { "$_".ToLower() } | Sort-Object -Unique)
  for ($i = 0; $i -lt $need.Count; $i += 100) {
    $chunk = @($need[$i..([Math]::Min($i + 99, $need.Count - 1))])
    $res = Invoke-GraphPost "$Graph/directoryObjects/getByIds" @{ ids = $chunk }
    if ($null -eq $res) { $State.ResolveFail = 1 + [int]$State.ResolveFail; continue }   # recorded in coverage.csv at the end
    foreach ($o in @($res.value)) {
      $State.Names[$o.id.ToLower()] = "$($o.'@odata.type'.Split('.')[-1]): $($o.displayName)$($o.userPrincipalName)"
      $State.Live[$o.id.ToLower()] = $o
    }
  }
}
function Resolve-Label {
  param($Id)
  if (-not $Id) { return '' }
  $k = "$Id".ToLower()
  if ($State.Names.ContainsKey($k)) { return $State.Names[$k] }
  if ($k -match '^[0-9a-f-]{36}$') { return 'UNRESOLVED (deleted or foreign principal?)' }
  return "$Id"
}
function Add-Ioc {
  param([string]$Severity, [string]$Category, [string]$Mitre = '', [string]$Indicator = '', [string]$Detail = '', [string]$Time = '', [string]$Who = '', [string]$Source = '')
  if ($Detail.Length -gt 400) { $Detail = $Detail.Substring(0, 400) + '...' }
  $State.Ioc.Add([pscustomobject]@{ Severity = $Severity; Category = $Category; Mitre = $Mitre; Time = $Time; Who = $Who; Indicator = $Indicator; Detail = $Detail; Source = $Source })
}
function ConvertTo-UtcDt {
  param($Value)
  if ($Value) { try { return ([datetimeoffset]$Value).UtcDateTime } catch { } }
  return $null
}
function Format-Utc {
  param($Value)
  $d = ConvertTo-UtcDt $Value
  if ($d) { return $d.ToString('yyyy-MM-dd HH:mm:ss') + 'Z' }
  return ''
}
# Records what a source covered, so an empty result can be told apart from "could not be checked".
function Add-Coverage {
  param([string]$Source, [string]$Status, [int]$Records = 0, [string]$Note = '', $Earliest = $null, [string]$From = '')
  $State.Coverage.Add([pscustomobject]@{ Source = $Source; RequestedFromUTC = $(if ($From) { $From } else { 'current state' }); EarliestRecordUTC = (Format-Utc $Earliest); Records = $Records; Status = $Status; Note = $Note })
}
# Azure Administrative activity log events (Succeeded and Failed) for every Enabled subscription, read ONCE and cached in $State.ActLog.
# Used by section 9 rule I and by the pivot in section 9b. Sections 5, 6 and 7 keep their own scoped reads (different subscription set,
# filters and caps), so their outputs are unchanged. --max-events applies before any filtering, so a raw count at the cap means the oldest events are missing.
function Get-ActivityLog {
  if ($null -ne $State.ActLog) { return $State.ActLog }
  $list = New-Object System.Collections.Generic.List[object]
  $enabled = @($State.Subs | Where-Object { $_.state -eq 'Enabled' })
  $fail = @(); $cap = @(); $okN = 0
  foreach ($sub in $enabled) {
    $raw = az monitor activity-log list --subscription $sub.id --start-time $SinceIso --max-events 5000 --query "[].{t:eventTimestamp,op:operationName.value,status:status.value,cat:category.value,caller:caller,ip:httpRequest.clientIpAddress,rid:resourceId,rg:resourceGroupName}" -o json 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $raw) { $fail += $sub.name; continue }
    $ev = @(($raw | Out-String) | ConvertFrom-Json)
    $okN++
    if ($ev.Count -ge 5000) { $cap += $sub.name }
    foreach ($x in $ev) {
      if ($x.cat -ne 'Administrative' -or ($x.status -ne 'Succeeded' -and $x.status -ne 'Failed')) { continue }
      $list.Add([pscustomobject]@{ Time = "$($x.t)"; TimeUtc = (ConvertTo-UtcDt $x.t); Op = "$($x.op)"; Status = "$($x.status)"; Caller = "$($x.caller)"; Ip = "$($x.ip)"; ResourceId = "$($x.rid)"; ResourceGroup = "$($x.rg)"; SubId = $sub.id; SubName = $sub.name })
    }
  }
  $note = @()
  if ($fail.Count -gt 0) { $note += "not readable for: $((@($fail | Select-Object -First 10)) -join ', ')$(if ($fail.Count -gt 10) { ' and more' })" }
  if ($cap.Count -gt 0) { $note += "hit the 5000-event cap (oldest events missing) for: $((@($cap | Select-Object -First 10)) -join ', ')$(if ($cap.Count -gt 10) { ' and more' })" }
  $nonEnabled = @($State.Subs | Where-Object { $_.state -ne 'Enabled' }).Count
  if ($nonEnabled -gt 0) { $note += "$nonEnabled non-Enabled subscription(s) are not read" }
  if ($enabled.Count -eq 0) { Add-Coverage 'Azure activity log (Administrative events, Enabled subscriptions)' 'Missing' -Note 'No Enabled subscription, so no Azure control-plane activity was read.' -From $SinceIso }
  else { Add-Coverage 'Azure activity log (Administrative events, Enabled subscriptions)' $(if ($okN -eq 0) { 'Missing' } elseif ($fail.Count -gt 0 -or $cap.Count -gt 0) { 'Partial' } else { 'OK' }) -Records $list.Count -Note ($note -join '; ') -From $SinceIso }
  $State.ActLog = $list
  return $State.ActLog
}
# Adapted from probablybot/365-toolkit (MIT, see header): responder actions are labelled, not reported as attacker activity.
function Test-Responder {
  param([string]$Actor, [string]$Ip)
  if ($Actor -and $State.Responders.ContainsKey($Actor.ToLower())) { return $true }
  if ($Ip -and $State.ResponderIps.ContainsKey($Ip)) { return $true }
  return $false
}
function Test-Privileged {
  param([string]$IdOrUpn)
  if (-not $IdOrUpn) { return $false }
  return $State.Priv.ContainsKey($IdOrUpn.ToLower())
}
# A lead is a suggestion for the next pass. It is never added to -SuspectIps/-SuspectIds and never drives remediation.
function Add-Lead {
  param([ValidateSet('Ip', 'Account')][string]$Kind, [string]$Value, [string]$Reason, [string]$Actor = '')
  if (-not $Value) { return }
  if ($Actor -and (Test-Responder $Actor '')) { return }
  if ($Kind -eq 'Ip') {
    if ($State.CommonIps.ContainsKey($Value) -or $State.ResponderIps.ContainsKey($Value)) { return }
    $t = $State.LeadIps
  } else {
    if ($State.Responders.ContainsKey($Value.ToLower())) { return }
    $t = $State.LeadAccounts
  }
  $k = $Value.ToLower()
  if (-not $t.ContainsKey($k)) { $t[$k] = [System.Collections.Generic.List[string]]::new() }
  if ($t[$k].Count -lt 4 -and -not $t[$k].Contains($Reason)) { $t[$k].Add($Reason) }
}
# One row per privileged principal (id -> Id, Type, Name, Upn, Enabled, Roles, Via), used by section 3c.
# Separate from $State.Priv, which section 3b and Test-Privileged keep using unchanged.
function Add-PrivDetail {
  param($Id, [string]$Type, [string]$Name, [string]$Upn, $Enabled, [string]$Role, [string]$Via)
  if (-not $Id) { return }
  $k = "$Id".ToLower()
  if (-not $State.PrivDetail.ContainsKey($k)) {
    $State.PrivDetail[$k] = [pscustomobject]@{ Id = "$Id"; Type = $Type; Name = $Name; Upn = $Upn; Enabled = $Enabled; Roles = [System.Collections.Generic.List[string]]::new(); Via = [System.Collections.Generic.List[string]]::new() }
  }
  $pd = $State.PrivDetail[$k]
  if ($Role -and -not $pd.Roles.Contains($Role)) { $pd.Roles.Add($Role) }
  if ($Via -and -not $pd.Via.Contains($Via)) { $pd.Via.Add($Via) }
}
# Adapted from probablybot/365-toolkit (MIT, see header).
function Get-DistanceKm {
  param([double]$Lat1, [double]$Lon1, [double]$Lat2, [double]$Lon2)
  $rad = [math]::PI / 180
  $dLat = ($Lat2 - $Lat1) * $rad; $dLon = ($Lon2 - $Lon1) * $rad
  $h = [math]::Sin($dLat / 2) * [math]::Sin($dLat / 2) + [math]::Cos($Lat1 * $rad) * [math]::Cos($Lat2 * $rad) * [math]::Sin($dLon / 2) * [math]::Sin($dLon / 2)
  return 2 * 6371 * [math]::Asin([math]::Min(1, [math]::Sqrt($h)))
}
# Unknown is treated as normal, so missing data never creates a finding on its own.
function Test-Home {
  param([string]$Country)
  return (-not $State.HomeSet.Count) -or (-not $Country) -or ($State.HomeSet -contains $Country)
}
function Test-InBaseline {
  param([string]$Upn, [string]$Country)
  $b = $State.Baseline[$Upn]
  if (-not $b -or $b['N'] -lt 10 -or -not $Country) { return $true }
  return $b.Countries.ContainsKey($Country)
}
function Format-Ips { param($Rows) return (@($Rows | ForEach-Object { $_.IP } | Where-Object { $_ } | Select-Object -Unique | Select-Object -First 8) -join ',') }
function Format-Apps { param($Rows) return (@($Rows | ForEach-Object { $_.App } | Where-Object { $_ } | Select-Object -Unique | Select-Object -First 5) -join ',') }
function ConvertTo-SignInRow {
  param($s, [string]$Type)
  [pscustomobject]@{
    Id = $s.id; Time = (ConvertTo-UtcDt $s.createdDateTime); Type = $Type; UPN = "$($s.userPrincipalName)".ToLower(); UserId = $s.userId
    App = $s.appDisplayName; Resource = $s.resourceDisplayName; IP = $s.ipAddress
    Country = $s.location.countryOrRegion; City = $s.location.city
    Lat = $s.location.geoCoordinates.latitude; Lon = $s.location.geoCoordinates.longitude
    ErrorCode = [int]$s.status.errorCode; ClientApp = $s.clientAppUsed; Protocol = $s.authenticationProtocol
    AuthReq = $s.authenticationRequirement; SessionId = $s.sessionId; DeviceId = $s.deviceDetail.deviceId
    Os = $s.deviceDetail.operatingSystem; UserAgent = $s.userAgent; Risk = $s.riskLevelDuringSignIn; CA = $s.conditionalAccessStatus
  }
}
function Get-SignInBatch {
  param([string]$EventType, [string]$Extra = '', [int]$Cap = 50000)
  $f = "createdDateTime ge $SignInIso and signInEventTypes/any(t: t eq '$EventType')"
  if ($Extra) { $f += " and $Extra" }
  $rows = @(Get-GraphPaged -Url 'https://graph.microsoft.com/beta/auditLogs/signIns' -Params @("`$filter=$f", '$top=999') -MaxPages ([int][math]::Ceiling($Cap / 999)))
  return @{ Rows = $rows; Capped = [bool]$State.LastTruncated }
}
# Records Ran / Failed / Skipped per section. A section sets $State.SectionNote before an early return to be recorded as Skipped.
# A failed section also gets a coverage row, so the failure is in coverage.csv and not only in errors.txt.
function Invoke-Section {
  param([string]$Title, [scriptblock]$Body)
  Write-Host "`n=== $Title ===" -ForegroundColor Cyan
  $State.SectionNote = ''
  try {
    & $Body
    $State.SectionStatus[$Title] = $(if ($State.SectionNote) { "Skipped: $($State.SectionNote)" } else { 'Ran' })
  }
  catch {
    $emsg = "$($_.Exception.Message)"
    Write-Host "SECTION FAILED: $emsg" -ForegroundColor Red
    $State.Errors.Add("$Title :: $emsg")
    $State.SectionStatus[$Title] = "Failed: $emsg"
    Add-Coverage "Section failed: $Title" 'Missing' -Note "The section stopped with an error: $emsg. Whatever it would have collected or detected is absent, so an empty result for it does not mean clean."
  }
}
# One probe result: written to preflight_capabilities.csv and, with the same Status vocabulary, to coverage.csv.
function Add-ProbeResult {
  param([string]$Name, [string]$Impact, [string]$Status, [string]$Detail = '')
  $State.Pre.Add([pscustomobject]@{ Capability = $Name; Status = $Status; Impact = $Impact; Detail = $Detail })
  Add-Coverage "Preflight: $Name" $Status -Note $(if ($Status -eq 'OK') { '' } else { "$Impact. $Detail".Trim() })
}
# Runs a read-only probe. Graph probes throw on failure (Get-GraphPaged); az probes set the exit code.
function Test-Probe {
  param([string]$Name, [string]$Impact, [scriptblock]$Body)
  $status = 'OK'; $detail = ''
  try {
    $global:LASTEXITCODE = 0
    $probeOut = (& $Body 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) { $status = 'Missing'; $detail = ($probeOut -replace '\s+', ' ').Trim() }
  } catch { $status = 'Missing'; $detail = ("$($_.Exception.Message)" -replace '\s+', ' ').Trim() }
  if ($detail.Length -gt 180) { $detail = $detail.Substring(0, 180) }
  Add-ProbeResult $Name $Impact $status $detail
}

$SignInSinceUtc = (Get-Date).ToUniversalTime().AddDays(-$SignInDaysBack)
if ($SinceUtc -lt $SignInSinceUtc) { $SignInSinceUtc = $SinceUtc }
$SignInIso = $SignInSinceUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
# Responders: you, plus anyone listed. Their resets, revocations and removals are labelled "Responder action" (Info), not attacker activity.
foreach ($r in (@($ResponderAccounts) + @($me.userPrincipalName))) { if ($r) { $State.Responders["$r".ToLower()] = 1 } }
foreach ($ip in $ResponderIps) { if ($ip) { $State.ResponderIps["$ip"] = 1 } }
# Evidence can hold user names, IPs and runbook code. Keep the folder private to this account.
try { if ($IsLinux -or $IsMacOS) { chmod 700 $Out } } catch { }

# =====================================================================
Invoke-Section '1. Context' {
  Write-Host "Tenant:          $tenantId"
  Write-Host "Signed in as:    $($me.userPrincipalName)  (object id $($me.id))"
  Write-Host "Window start:    $SinceIso UTC   (times shown in $TimeZoneId)"
  Write-Host "Responders:      $(@($State.Responders.Keys) -join ', ')   (their actions are labelled Info, not attacker activity)"
  if ($SinceUtc -lt (Get-Date).ToUniversalTime().AddDays(-14)) {
    Write-Host "NOTE: Resource Graph change history only covers about 14 days. Older creates will not appear in section 5." -ForegroundColor Yellow
  }
  $all = az account list --all --query "[].{id:id,name:name,state:state,tenantId:tenantId}" -o json | ConvertFrom-Json
  $State.Subs = @($all | Where-Object { $_.tenantId -eq $tenantId })
  $State.Subs | Format-Table -AutoSize
  Save-Csv 'subscriptions' $State.Subs
  $dis = @($State.Subs | Where-Object { $_.state -ne 'Enabled' })
  if ($dis.Count -gt 0) { Write-Host "NOTE: $($dis.Count) non-Enabled subscription(s). They are read-only: resources there cannot be deleted until reactivated." -ForegroundColor Yellow }
  Write-Host "Graph access:    $GraphModeText"
  $orgProbe = Get-GraphOne "$Graph/organization?`$select=id"
  if (-not $orgProbe) { Write-Host "WARNING: Microsoft Graph not reachable with this identity. Sections 2, 3, 8 will be limited." -ForegroundColor Yellow }
  $null = az graph query -q "resources | take 1" --query "count" -o tsv 2>$null
  if ($LASTEXITCODE -ne 0) { Write-Host "WARNING: Resource Graph unavailable. Sections 4-7 will be limited." -ForegroundColor Yellow }
  $State.Find['Subscriptions (non-Enabled)'] = $dis.Count
}

# =====================================================================
# Preflight: probe what this identity can read, so gaps are known up front and not mistaken for "clean".
# Graph probes use the same helpers as the rest of the script, so -UseMgGraph is honoured.
Invoke-Section '1a. Preflight: what this identity can read' {
  $firstSub = @($State.Subs | Where-Object { $_.state -eq 'Enabled' } | Select-Object -First 1)
  Test-Probe 'Microsoft Graph organization read' 'Sections 2, 3, 8, 9 (all Entra data)' { $null = Get-GraphPaged -Url "$Graph/organization" -Params @('$select=id') -MaxPages 1 }
  Test-Probe 'Entra directory audit log' 'Section 3 audit rules' { $null = Get-GraphPaged -Url "$Graph/auditLogs/directoryAudits" -Params @('$top=1') -MaxPages 1 }
  Test-Probe 'Entra sign-in log (needs P1)' 'Sections 3 and 3b sign-in checks' { $null = Get-GraphPaged -Url "$Graph/auditLogs/signIns" -Params @('$top=1') -MaxPages 1 }
  Test-Probe 'Directory roles' 'Privileged role holders in sections 2 and 3c' { $null = Get-GraphPaged -Url "$Graph/directoryRoles" -MaxPages 1 }
  Test-Probe 'PIM eligible assignments (needs P2)' 'Eligible admins in sections 2 and 3c' { $null = Get-GraphPaged -Url "$Graph/roleManagement/directory/roleEligibilitySchedules" -Params @('$top=1') -MaxPages 1 }
  if ($me.id) {
    Test-Probe 'Authentication methods (your own account only)' 'Admin MFA checks in 3c. This probes only your own account; the real result for admins is the 3c row in coverage.csv' { $null = Get-GraphPaged -Url "$Graph/users/$($me.id)/authentication/methods" -MaxPages 1 }
  } else { Add-ProbeResult 'Authentication methods (your own account only)' 'Admin MFA checks in 3c' 'Missing' 'Could not resolve your own object id, so nothing was probed.' }
  Test-Probe 'Conditional Access policies' 'Section 8' { $null = Get-GraphPaged -Url "$Graph/identity/conditionalAccess/policies" -Params @('$top=1') -MaxPages 1 }
  Test-Probe 'Identity Protection risky users (needs P2)' 'Risky-user findings in section 9' { $null = Get-GraphPaged -Url "$Graph/identityProtection/riskyUsers" -Params @('$top=1') -MaxPages 1 }
  Test-Probe 'Azure Resource Graph' 'Sections 4 to 7 and 9' { az graph query -q "resources | take 1" -o none }
  if ($firstSub.Count -gt 0) { Test-Probe "Azure activity log (first Enabled subscription: $($firstSub[0].name))" 'Sections 5, 6, 7 and 9 Azure activity rules' { az monitor activity-log list --subscription $firstSub[0].id --max-events 1 -o none } }
  else { Add-ProbeResult 'Azure activity log' 'Sections 5, 6, 7 and 9 Azure activity rules' 'Missing' 'No Enabled subscription in this tenant.' }
  Test-Probe 'Azure root scope RBAC (/) (expected to fail before -ElevateAccess)' 'Root-scope assignments in section 4. Section 4 records the final result' { az role assignment list --scope '/' -o none }
  $State.Pre | Format-Table Capability, Status, Detail -AutoSize -Wrap
  Save-Csv 'preflight_capabilities' @($State.Pre)
  $bad = @($State.Pre | Where-Object { $_.Status -ne 'OK' })
  if ($bad.Count -gt 0) { Write-Host "$($bad.Count) capability(ies) unavailable. Checks that depend on them will be incomplete, and an empty result there does not mean clean. See the coverage gaps at the end." -ForegroundColor Yellow }
  $State.Find['Preflight capabilities unavailable'] = $bad.Count
}

# =====================================================================
Invoke-Section '2. Entra applications, service principals, consent, recycle bin' {
  $apps = @(Get-GraphPaged -Url "$Graph/applications" -Params @('$select=id,appId,displayName,createdDateTime,signInAudience,passwordCredentials,keyCredentials', '$top=999'))
  Add-Coverage 'Entra applications' $(if ($State.LastTruncated) { 'Partial' } else { 'OK' }) -Records $apps.Count -Note $(if ($State.LastTruncated) { 'Page cap reached (100 pages of 999); later applications were not read.' } else { '' })
  $sps  = @(Get-GraphPaged -Url "$Graph/servicePrincipals" -Params @('$select=id,appId,displayName,createdDateTime,servicePrincipalType,appOwnerOrganizationId,accountEnabled,passwordCredentials,keyCredentials', '$top=999'))
  Add-Coverage 'Entra service principals' $(if ($State.LastTruncated) { 'Partial' } else { 'OK' }) -Records $sps.Count -Note $(if ($State.LastTruncated) { 'Page cap reached (100 pages of 999); later service principals were not read.' } else { '' })
  Write-Host "Applications: $($apps.Count)   Service principals: $($sps.Count)"
  $State.Apps = $apps; $State.Sps = $sps
  foreach ($sp in $sps)  { if ($sp.id) { $State.Names[$sp.id.ToLower()] = "servicePrincipal: $($sp.displayName)" }; if ($sp.appId) { $State.Names[$sp.appId.ToLower()] = "app: $($sp.displayName)" } }
  foreach ($ap in $apps) { if ($ap.id) { $State.Names[$ap.id.ToLower()] = "application: $($ap.displayName)" }; if ($ap.appId -and -not $State.Names.ContainsKey($ap.appId.ToLower())) { $State.Names[$ap.appId.ToLower()] = "app: $($ap.displayName)" } }

  $newApps = @($apps | Where-Object { Test-Since $_.createdDateTime })
  $newSps  = @($sps  | Where-Object { Test-Since $_.createdDateTime })
  foreach ($x in $newApps) { $State.NewIds[$x.id.ToLower()] = 1; $State.NewIds[$x.appId.ToLower()] = 1 }
  foreach ($x in $newSps)  { $State.NewIds[$x.id.ToLower()] = 1; if ($x.appId) { $State.NewIds[$x.appId.ToLower()] = 1 } }
  if ($TreatNewPrincipalsAsSuspect) { foreach ($k in $State.NewIds.Keys) { $State.Flagged[$k] = 'created in window' } }

  $newAppRows = $newApps | ForEach-Object { [pscustomobject]@{ CreatedLocal = (ConvertTo-Local $_.createdDateTime); Name = $_.displayName; AppId = $_.appId; ObjectId = $_.id; Audience = $_.signInAudience } }
  Write-Host "`nApplications CREATED in window: $($newApps.Count)" -ForegroundColor Yellow
  $newAppRows | Sort-Object CreatedLocal | Format-Table -AutoSize -Wrap
  Save-Csv 'apps_created_in_window' $newAppRows

  $newSpRows = $newSps | ForEach-Object {
    $third = ($_.appOwnerOrganizationId -and $tenantId -and $_.appOwnerOrganizationId -ne $tenantId)
    [pscustomobject]@{ CreatedLocal = (ConvertTo-Local $_.createdDateTime); Name = $_.displayName; AppId = $_.appId; ObjectId = $_.id; Type = $_.servicePrincipalType; ThirdParty = $third; Enabled = $_.accountEnabled }
  }
  Write-Host "Service principals CREATED in window: $($newSps.Count)  (ThirdParty = app owned by another tenant, e.g. consented SaaS)" -ForegroundColor Yellow
  $newSpRows | Sort-Object CreatedLocal | Format-Table -AutoSize -Wrap
  Save-Csv 'serviceprincipals_created_in_window' $newSpRows

  $credRows = foreach ($ap in $apps) {
    foreach ($c in (@($ap.passwordCredentials) + @($ap.keyCredentials))) {
      if ($c -and (Test-Since $c.startDateTime)) {
        [pscustomobject]@{ StartLocal = (ConvertTo-Local $c.startDateTime); App = $ap.displayName; AppId = $ap.appId; AppObjectId = $ap.id; CredentialName = $c.displayName; KeyId = $c.keyId; Ends = (ConvertTo-Local $c.endDateTime); AppCreatedInWindow = (Test-Since $ap.createdDateTime) }
        $State.Sug.Add("# az ad app credential delete --id $($ap.appId) --key-id $($c.keyId)   # $($ap.displayName), credential added $(ConvertTo-Local $c.startDateTime)")
      }
    }
  }
  foreach ($c in @($credRows)) { if ($c.AppId) { $State.NewCredAppIds["$($c.AppId)".ToLower()] = 1 } }
  Write-Host "Credentials (secrets/certificates) ADDED in window: $(@($credRows).Count)" -ForegroundColor Yellow
  $credRows | Sort-Object StartLocal | Format-Table -AutoSize -Wrap
  Save-Csv 'app_credentials_added_in_window' $credRows
  $State.CredRows = @($credRows | Where-Object { $_ }); $State.NewAppRows = @($newAppRows | Where-Object { $_ })   # reused by the promoted findings in section 9 (no re-read)

  foreach ($r in $newAppRows) { $State.Sug.Add("# az ad app delete --id $($r.AppId)   # app '$($r.Name)' created $($r.CreatedLocal)  (save details first: az ad app show --id $($r.AppId))") }

  $del = @()
  foreach ($t in 'servicePrincipal', 'application', 'user') {
    try {
      $d = @(Get-GraphPaged -Url "$Graph/directory/deletedItems/microsoft.graph.$t" -Params @('$top=200') -MaxPages 10)
      Add-Coverage "Recycle bin ($t)" $(if ($State.LastTruncated) { 'Partial' } else { 'OK' }) -Records $d.Count -Note $(if ($State.LastTruncated) { 'Page cap reached (10 pages of 200).' } else { '' })
      foreach ($o in $d) {
        $State.Names[$o.id.ToLower()] = "$t (IN RECYCLE BIN): $($o.displayName)$($o.userPrincipalName)"
        if ($o.appId -and -not $State.Names.ContainsKey($o.appId.ToLower())) { $State.Names[$o.appId.ToLower()] = "app (IN RECYCLE BIN): $($o.displayName)" }
        if (Test-Since $o.deletedDateTime) { $del += [pscustomobject]@{ DeletedLocal = (ConvertTo-Local $o.deletedDateTime); Type = $t; Name = "$($o.displayName)$($o.userPrincipalName)"; Id = $o.id; AppId = $o.appId; CreatedLocal = (ConvertTo-Local $o.createdDateTime) } }
      }
    } catch {
      Write-Host "  recycle bin ($t): $($_.Exception.Message)" -ForegroundColor DarkYellow
      Add-Coverage "Recycle bin ($t)" 'Missing' -Note 'Query failed. Items of this type deleted in the window, and names of deleted principals, may be missing, so some principals can show as UNRESOLVED.'
    }
  }
  Write-Host "Recycle bin items deleted in window: $($del.Count)  (restorable about 30 days; do not restore compromised apps without rotating their secrets)" -ForegroundColor Yellow
  $del | Sort-Object DeletedLocal | Format-Table -AutoSize -Wrap
  Save-Csv 'recycle_bin_deleted_in_window' $del

  $grants = @(Get-GraphPaged -Url "$Graph/oauth2PermissionGrants" -Params @('$top=999'))
  Add-Coverage 'OAuth consent grants' $(if ($State.LastTruncated) { 'Partial' } else { 'OK' }) -Records $grants.Count -Note $(if ($State.LastTruncated) { 'Page cap reached (100 pages of 999).' } else { '' })
  $risk = 'ReadWrite\.All|Directory\.AccessAsUser|user_impersonation|full_access|Mail\.(Read|Send)|Files\.Read(Write)?\.All|offline_access|Policy\.|RoleManagement|Application\.'
  $grantRows = foreach ($g in $grants) {
    $cname = Resolve-Label $g.clientId
    [pscustomobject]@{ Client = $cname; ClientId = $g.clientId; Resource = (Resolve-Label $g.resourceId); ConsentType = $g.consentType; Principal = $g.principalId; Scope = $g.scope
      ClientNewOrSuspect = ($State.NewIds.ContainsKey("$($g.clientId)".ToLower()) -or (Test-Flagged $g.clientId)); HighRiskScope = ("$($g.scope)" -match $risk); GrantId = $g.id }
  }
  Save-Csv 'oauth_consent_grants_all' $grantRows
  $State.GrantRows = @($grantRows | Where-Object { $_ }); $State.GrantRiskRx = $risk
  $flagGrants = @($grantRows | Where-Object { $_.ClientNewOrSuspect })
  Write-Host "OAuth consent grants: $($grantRows.Count) total, $($flagGrants.Count) for apps created in window or suspects" -ForegroundColor Yellow
  $flagGrants | Format-Table Client, ConsentType, Scope, HighRiskScope -AutoSize -Wrap
  foreach ($g in $flagGrants) { $State.Sug.Add("# az rest --method delete --url `"$Graph/oauth2PermissionGrants/$($g.GrantId)`"   # revoke consent for $($g.Client): $($g.Scope)") }

  $graphRoles = @{}
  try {
    $gsp = Get-GraphOne "$Graph/servicePrincipals(appId='00000003-0000-0000-c000-000000000000')?`$select=appRoles"
    foreach ($r in @($gsp.appRoles)) { $graphRoles[$r.id] = $r.value }
  } catch { }
  $targets = @($sps | Where-Object { $State.NewIds.ContainsKey("$($_.id)".ToLower()) -or (Test-Flagged $_.id) -or (Test-Flagged $_.appId) } | Select-Object -First 40)
  $roleRows = foreach ($sp in $targets) {
    try {
      foreach ($a in @(Get-GraphPaged -Url "$Graph/servicePrincipals/$($sp.id)/appRoleAssignments" -MaxPages 3)) {
        [pscustomobject]@{ Principal = $sp.displayName; Resource = $a.resourceDisplayName; Role = $(if ($graphRoles.ContainsKey($a.appRoleId)) { $graphRoles[$a.appRoleId] } else { $a.appRoleId }); GrantedLocal = (ConvertTo-Local $a.createdDateTime) }
      }
    } catch { }
  }
  Write-Host "Application permissions (app roles) held by new or suspect service principals: $(@($roleRows).Count)" -ForegroundColor Yellow
  $roleRows | Format-Table -AutoSize -Wrap
  Save-Csv 'app_role_assignments_new_or_suspect' $roleRows

  # ---- Directory role members (active/legacy view). Failures are reported, not swallowed. ----
  $dr = @(Get-GraphPaged -Url "$Graph/directoryRoles" -MaxPages 50)
  $drRows = foreach ($role in $dr) {
    try {
      foreach ($m in @(Get-GraphPaged -Url "$Graph/directoryRoles/$($role.id)/members" -MaxPages 50)) {
        [pscustomobject]@{ Role = $role.displayName; Member = "$($m.displayName) $($m.userPrincipalName)".Trim(); Upn = $m.userPrincipalName; Type = $m.'@odata.type'.Split('.')[-1]; ObjectId = $m.id; Flag = $(if ($m.'@odata.type' -notmatch 'user') { 'NON-USER MEMBER' } elseif ((Test-Flagged $m.id) -or (Test-Flagged $m.userPrincipalName)) { 'SUSPECT' } else { '' }) }
      }
    } catch {
      $msg = "Directory role member lookup failed for '$($role.displayName)': $($_.Exception.Message)"
      Write-Host "  $msg" -ForegroundColor Red
      $State.Errors.Add("2. role members :: $msg")
    }
  }
  Save-Csv 'directory_role_members' $drRows
  Write-Host "Directory role members (flagged only):" -ForegroundColor Yellow
  @($drRows | Where-Object { $_.Flag }) | Format-Table -AutoSize

  # ---- Entra role assignments via the role management API: includes PIM-eligible admins and
  #      assignments with start/end times. /directoryRoles/members cannot show eligible-only admins. ----
  $pimRows = @()
  $pimOk = @{ Active = $false; Eligible = $false }
  foreach ($kind in 'Active', 'Eligible') {
    $path = if ($kind -eq 'Active') { 'roleAssignmentScheduleInstances' } else { 'roleEligibilitySchedules' }
    try {
      $items = @(Get-GraphPaged -Url "$Graph/roleManagement/directory/$path" -Params @('$expand=principal,roleDefinition', '$top=500') -MaxPages 50)
      $pimOk[$kind] = $true
      Add-Coverage "Directory role assignments ($kind)" 'OK' -Records $items.Count
      foreach ($i in $items) {
        $pr = $i.principal
        $ptype = if ($pr.'@odata.type') { $pr.'@odata.type'.Split('.')[-1] } else { 'unknown' }
        $who = if ($pr) { "$($pr.displayName) $($pr.userPrincipalName)".Trim() } else { Resolve-Label $i.principalId }
        $start = if ($i.startDateTime) { $i.startDateTime } else { $i.createdDateTime }
        $flags = @()
        if ($ptype -ne 'user') { $flags += 'NON-USER' }
        if ((Test-Flagged $i.principalId) -or (Test-Flagged $pr.userPrincipalName)) { $flags += 'SUSPECT' }
        if (Test-Since $start) { $flags += 'NEW-IN-WINDOW' }
        if ($kind -eq 'Eligible' -and $flags.Count -gt 0) { $flags += 'ELIGIBLE-ONLY' }
        if (($i.scheduleInfo.expiration.type -eq 'noExpiration') -or ($kind -eq 'Eligible' -and $null -eq $i.endDateTime -and -not $i.scheduleInfo)) { $flags += 'NO-EXPIRY' }
        $pimRows += [pscustomobject]@{
          Kind = $kind; Role = $i.roleDefinition.displayName; Member = $who; Upn = $pr.userPrincipalName; Type = $ptype; ObjectId = $i.principalId
          AssignmentType = $i.assignmentType; MemberType = $i.memberType; StartLocal = (ConvertTo-Local $start); EndLocal = (ConvertTo-Local $i.endDateTime)
          DirectoryScope = $i.directoryScopeId; Flags = ($flags | Select-Object -Unique) -join ','
        }
      }
    } catch {
      $msg = "Role management query ($path) failed: $($_.Exception.Message). PIM-eligible admins may be missing. Needs RoleManagement.Read.Directory (or Global Reader / Security Reader) and, for eligibility, Entra ID P2 or Governance."
      Write-Host "  $msg" -ForegroundColor Red
      $State.Errors.Add("2. PIM :: $msg")
      Add-Coverage "Directory role assignments ($kind)" 'Missing' -Note 'Query failed. Needs RoleManagement.Read.Directory or Global/Security Reader; eligibility also needs Entra ID P2 or Governance.'
    }
  }
  Save-Csv 'directory_role_assignments_pim' $pimRows
  $State.PimRows = @($pimRows); $State.DrRows = @($drRows)   # reused by section 3c, so roles are not read twice

  # Remember who is privileged so later sections (sign-in analysis) can rank findings for admins.
  foreach ($x in (@($pimRows) + @($drRows))) {
    if (-not $x -or $x.Role -notmatch $PrivilegedEntraRegex -or $x.Type -ne 'user') { continue }
    if ($x.ObjectId) { $State.Priv["$($x.ObjectId)".ToLower()] = $x.Role; $State.PrivUserIds["$($x.ObjectId)".ToLower()] = 1 }
    if ($x.Upn) { $State.Priv["$($x.Upn)".ToLower()] = $x.Role }
  }

  # Unified, de-duplicated privileged account list: one row per principal with every role and how it is held.
  $privAcct = $pimRows | Where-Object { $_.Role -match $PrivilegedEntraRegex } | Group-Object ObjectId | ForEach-Object {
    $g = @($_.Group)
    [pscustomobject]@{
      Member = $g[0].Member; Type = $g[0].Type; ObjectId = $g[0].ObjectId
      ActiveRoles = (@($g | Where-Object { $_.Kind -eq 'Active' } | ForEach-Object { $_.Role } | Sort-Object -Unique) -join '; ')
      EligibleRoles = (@($g | Where-Object { $_.Kind -eq 'Eligible' } | ForEach-Object { $_.Role } | Sort-Object -Unique) -join '; ')
      Flags = (@($g | ForEach-Object { $_.Flags -split ',' } | Where-Object { $_ } | Sort-Object -Unique) -join ',')
    }
  }
  Save-Csv 'privileged_accounts' @($privAcct)
  Write-Host "Privileged accounts (all privileged roles, active and PIM-eligible): $(@($privAcct).Count)" -ForegroundColor Yellow
  @($privAcct) | Sort-Object Member | Format-Table Member, Type, ActiveRoles, EligibleRoles, Flags -AutoSize -Wrap
  $pimFlagged = @($pimRows | Where-Object { $_.Flags })
  Write-Host "Role assignments flagged (non-user, suspect, new in window, eligible-only): $($pimFlagged.Count)" -ForegroundColor Yellow
  $pimFlagged | Format-Table Kind, Role, Member, Type, StartLocal, Flags -AutoSize -Wrap
  foreach ($f in ($pimFlagged | Where-Object { $_.Flags -match 'SUSPECT|NEW-IN-WINDOW' })) {
    Add-Ioc -Severity $(if ($f.Flags -match 'SUSPECT' -or $f.Role -match $PrivilegedEntraRegex) { 'High' } else { 'Medium' }) -Category "Directory role assignment ($($f.Kind))" -Mitre 'T1098.003' -Indicator $f.Role -Time $f.StartLocal -Who $f.Member -Source 'directory_role_assignments_pim' -Detail "type=$($f.Type); flags=$($f.Flags); assignmentType=$($f.AssignmentType); end=$($f.EndLocal)"
  }
  $State.Find['Privileged accounts (active + eligible)']   = @($privAcct).Count
  $State.Find['PIM-eligible assignments to privileged roles'] = @($pimRows | Where-Object { $_.Kind -eq 'Eligible' -and $_.Role -match $PrivilegedEntraRegex }).Count
  $State.Find['New apps in window']                = $newApps.Count
  $State.Find['New service principals in window']  = $newSps.Count
  $State.Find['  of which third-party']            = @($newSpRows | Where-Object { $_.ThirdParty }).Count
  $State.Find['Credentials added in window']       = @($credRows).Count
  $State.Find['Consent grants for new/suspect apps'] = $flagGrants.Count
  $State.Find['Non-user directory role members']   = @($drRows | Where-Object { $_.Flag -eq 'NON-USER MEMBER' }).Count
}

# =====================================================================
Invoke-Section '3. Entra audit log and sign-ins' {
  $flt = "activityDateTime ge $SinceIso and (category eq 'ApplicationManagement' or category eq 'RoleManagement' or category eq 'UserManagement' or category eq 'Policy' or category eq 'DirectoryManagement' or category eq 'GroupManagement' or category eq 'Device')"
  $events = @(Get-GraphPaged -Url "$Graph/auditLogs/directoryAudits" -Params @("`$filter=$flt", '$top=500') -MaxPages $MaxAuditPages)
  Write-Host "Audit events retrieved: $($events.Count)"
  $auditCapped = ($events.Count -ge ($MaxAuditPages * 500))
  if ($auditCapped) { Write-Host "WARNING: hit the page cap. Raise -MaxAuditPages or narrow -Since." -ForegroundColor Yellow }
  $firstEv = @($events | Sort-Object activityDateTime | Select-Object -First 1)
  Add-Coverage 'Entra directory audit log' $(if ($auditCapped) { 'Partial' } else { 'OK' }) -Records $events.Count -Note $(if ($auditCapped) { "Page cap reached ($MaxAuditPages pages). Raise -MaxAuditPages or narrow -Since." } else { '' }) -Earliest $firstEv[0].activityDateTime -From $SinceIso
  $events | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $Out 'entra_audit_raw.json')
  $rows = foreach ($e in $events) {
    $u = $e.initiatedBy.user; $a = $e.initiatedBy.app
    $by = if ($u) { "$($u.userPrincipalName)" } elseif ($a) { "app: $($a.displayName)" } else { '' }
    $ip = if ($u) { "$($u.ipAddress)" } else { '' }
    $ids = @(@($e.targetResources | ForEach-Object { $_.id }) + @($a.servicePrincipalId, $a.appId, $u.id)) | Where-Object { $_ }
    $touch = @($ids | Where-Object { Test-Flagged $_ })
    $changes = ((@($e.targetResources | ForEach-Object { $_.modifiedProperties } | Where-Object { $_ } | ForEach-Object { "$($_.displayName)=$($_.newValue)" }) -join '; ') -replace '\s+', ' ')
    if ($changes.Length -gt 600) { $changes = $changes.Substring(0, 600) + '...' }
    [pscustomobject]@{
      TimeLocal = (ConvertTo-Local $e.activityDateTime); TimeUtc = "$($e.activityDateTime)"; Category = $e.category; Activity = $e.activityDisplayName; Result = $e.result
      InitiatedBy = $by; IP = $ip; SuspectIp = [bool]($ip -and ($SuspectIps -contains $ip)); TouchesSuspect = ($touch.Count -gt 0)
      Targets = (($e.targetResources | ForEach-Object { "$($_.displayName)|$($_.id)|$($_.type)" }) -join '; ')
      Changes = $changes
    }
  }
  $rows = @($rows | Sort-Object TimeUtc)
  Save-Csv 'entra_audit' $rows
  $show = @('TimeLocal', 'Activity', 'Result', 'InitiatedBy', 'IP', 'Targets')
  Write-Host "`nTop activities:" -ForegroundColor Yellow
  $rows | Group-Object Activity | Sort-Object Count -Descending | Select-Object -First 20 | Format-Table Count, Name -AutoSize
  $persist = 'Add service principal|Add application|credential|Certificates and secrets|Consent to application|delegated permission grant|app role assignment|member to role|member from role|eligible|owner|Update policy|conditional access|named location|Add policy|security info|Strong Authentication|multifactor|Reset (user )?password|Enable account|Disable account|federat|domain'
  $pers = @($rows | Where-Object { $_.Activity -match $persist })
  Write-Host "Persistence/identity-type events: $($pers.Count)  (first 80 shown; full list in entra_audit.csv)" -ForegroundColor Yellow
  $pers | Select-Object -First 80 | Format-Table $show -AutoSize -Wrap
  Write-Host "`nDELETE / RESTORE events:" -ForegroundColor Yellow
  @($rows | Where-Object { $_.Activity -match 'Delete|Restore|Remove service principal|Hard Delete' -and $_.Category -eq 'ApplicationManagement' }) | Format-Table $show -AutoSize -Wrap
  Write-Host "Events touching suspect principals:" -ForegroundColor Yellow
  @($rows | Where-Object { $_.TouchesSuspect }) | Format-Table $show -AutoSize -Wrap
  Write-Host "Events from suspect IPs:" -ForegroundColor Yellow
  @($rows | Where-Object { $_.SuspectIp }) | Format-Table $show -AutoSize -Wrap
  Write-Host "`nWho changed applications/roles, from which IP (look for addresses you do not recognise):" -ForegroundColor Yellow
  $rows | Where-Object { $_.Category -in 'ApplicationManagement', 'RoleManagement' -and $_.IP } | Group-Object InitiatedBy, IP |
    ForEach-Object { [pscustomobject]@{ Count = $_.Count; Who_IP = $_.Name; First = ($_.Group | Select-Object -First 1).TimeLocal; Last = ($_.Group | Select-Object -Last 1).TimeLocal } } |
    Sort-Object Count -Descending | Select-Object -First 25 | Format-Table -AutoSize

  $siRows = @()
  foreach ($ip in $SuspectIps) {
    try {
      $si = @(Get-GraphPaged -Url "$Graph/auditLogs/signIns" -Params @("`$filter=ipAddress eq '$ip' and createdDateTime ge $SinceIso", '$top=200') -MaxPages 5)
      Add-Coverage "Sign-ins from suspect IP $ip" $(if ($State.LastTruncated) { 'Partial' } else { 'OK' }) -Records $si.Count -Note $(if ($State.LastTruncated) { 'Page cap reached (5 pages of 200).' } else { '' }) -From $SinceIso
      foreach ($s in $si) { $siRows += [pscustomobject]@{ TimeLocal = (ConvertTo-Local $s.createdDateTime); User = $s.userPrincipalName; App = $s.appDisplayName; Resource = $s.resourceDisplayName; IP = $s.ipAddress; ErrorCode = $s.status.errorCode; CA = $s.conditionalAccessStatus; City = $s.location.city; Country = $s.location.countryOrRegion } }
    } catch {
      Write-Host "  sign-ins for ${ip}: $($_.Exception.Message)" -ForegroundColor DarkYellow
      Add-Coverage "Sign-ins from suspect IP $ip" 'Missing' -Note 'Query failed. Needs Entra ID P1 and AuditLog.Read.All.' -From $SinceIso
    }
  }
  if ($SuspectIps.Count -gt 0) {
    Write-Host "Sign-ins from suspect IPs: $($siRows.Count)  (ErrorCode 0 = success)" -ForegroundColor Yellow
    $siRows | Sort-Object TimeLocal | Format-Table -AutoSize
    Save-Csv 'signins_from_suspect_ips' $siRows
    foreach ($u in ($siRows | Where-Object { $_.ErrorCode -eq 0 -and $_.User } | Select-Object -ExpandProperty User -Unique)) {
      $State.Sug.Add("# az rest --method post --url `"$Graph/users/$u/revokeSignInSessions`"   # successful sign-in from suspect IP; also reset password and re-register MFA")
    }
  }
  $State.AuditRows = $rows
  $State.SiRows    = $siRows
  $State.Find['Audit events (window)']               = $rows.Count
  $State.Find['Persistence-type audit events']       = $pers.Count
  $State.Find['Audit events from suspect IPs']       = @($rows | Where-Object { $_.SuspectIp }).Count
  $State.Find['Successful sign-ins from suspect IPs'] = @($siRows | Where-Object { $_.ErrorCode -eq 0 }).Count
}

# =====================================================================
Invoke-Section '3b. Sign-ins: collection, home countries and per-user baseline' {
  if ($SkipSignIns) { $State.SectionNote = '-SkipSignIns'; Add-Coverage 'Sign-ins' 'Skipped' -Note 'Skipped with -SkipSignIns.' -From $SignInIso; return }
  $byId = @{}
  foreach ($type in 'interactiveUser', 'nonInteractiveUser') {
    try {
      Write-Host "Pulling $type sign-ins (cap $MaxSignIns)..."
      $b = Get-SignInBatch $type '' $MaxSignIns
    } catch {
      $msg = "$($_.Exception.Message)"
      Write-Host "  $type sign-ins unavailable: $msg" -ForegroundColor Red
      $State.Errors.Add("3b. sign-ins ($type) :: $msg")
      Add-Coverage "Sign-ins ($type)" 'Missing' -Note 'Needs Entra ID P1 and AuditLog.Read.All (Reports Reader, Security Reader or Global Reader).' -From $SignInIso
      continue
    }
    $earliest = $null
    foreach ($s in $b.Rows) {
      $row = ConvertTo-SignInRow $s $type
      $byId[$row.Id] = $row
      if ($row.Time -and (-not $earliest -or $row.Time -lt $earliest)) { $earliest = $row.Time }
    }
    if ($b.Capped) {
      # Adapted from probablybot/365-toolkit (MIT, see header): when capped, still pull privileged users in full.
      foreach ($id in @($State.PrivUserIds.Keys | Select-Object -First 50)) {
        try { foreach ($s in (Get-SignInBatch $type "userId eq '$id'" 20000).Rows) { $r2 = ConvertTo-SignInRow $s $type; $byId[$r2.Id] = $r2 } } catch { }
      }
    }
    Add-Coverage "Sign-ins ($type)" $(if ($b.Capped) { 'Partial' } else { 'OK' }) -Records @($b.Rows).Count -Note $(if ($b.Capped) { "Capped at $MaxSignIns; oldest data missing. Up to 50 privileged users pulled in full. Raise -MaxSignIns or narrow -SignInDaysBack." } else { '' }) -Earliest $earliest -From $SignInIso
  }
  $State.SignIns = @($byId.Values | Sort-Object Time)
  $State.SignInsByUser = @{}
  foreach ($s in $State.SignIns) {
    if (-not $s.UPN) { continue }
    if (-not $State.SignInsByUser.ContainsKey($s.UPN)) { $State.SignInsByUser[$s.UPN] = [System.Collections.Generic.List[object]]::new() }
    $State.SignInsByUser[$s.UPN].Add($s)
  }

  # Responder IPs: where responder accounts signed in successfully in the last 24 hours
  $now = (Get-Date).ToUniversalTime()
  foreach ($s in $State.SignIns) {
    if ($s.ErrorCode -eq 0 -and $s.IP -and $State.Responders.ContainsKey($s.UPN) -and $s.Time -ge $now.AddHours(-24)) { $State.ResponderIps[$s.IP] = 1 }
  }

  # Adapted from probablybot/365-toolkit (MIT, see header): home countries are learned from successful interactive sign-ins.
  $okInt = @($State.SignIns | Where-Object { $_.ErrorCode -eq 0 -and $_.Type -eq 'interactiveUser' -and $_.Country })
  if ($HomeCountries.Count -gt 0) { $State.HomeSet = @($HomeCountries | ForEach-Object { $_.ToUpper() }) }
  elseif ($okInt.Count -gt 0) {
    $State.HomeSet = @($okInt | Group-Object Country | Sort-Object Count -Descending | Where-Object { $_.Count / $okInt.Count -ge 0.05 } | Select-Object -First 5 | ForEach-Object { $_.Name })
    if (-not $State.HomeSet.Count) { $State.HomeSet = @(($okInt | Group-Object Country | Sort-Object Count -Descending | Select-Object -First 1).Name) }
  }
  if ($HomeCountries.Count -eq 0 -and $okInt.Count -lt 50) { Add-Coverage 'Home-country learning' 'Partial' -Records $okInt.Count -Note 'Fewer than 50 successful interactive sign-ins. Learned home countries are low confidence; consider -HomeCountries.' -From $SignInIso }

  # Per-user baseline: what each user did BEFORE the incident window (-Since). Users with fewer than 10 baseline sign-ins are not judged.
  foreach ($s in $State.SignIns) {
    if ($s.ErrorCode -ne 0 -or -not $s.UPN -or $s.Time -ge $SinceUtc) { continue }
    if (-not $State.Baseline.ContainsKey($s.UPN)) { $State.Baseline[$s.UPN] = @{ Countries = @{}; Ips = @{}; N = 0 } }
    $bl = $State.Baseline[$s.UPN]; $bl['N'] = $bl['N'] + 1
    if ($s.Country) { $bl.Countries[$s.Country] = $true }
    if ($s.IP) { $bl.Ips[$s.IP] = $true }
  }
  if ($State.Baseline.Count -eq 0) { Add-Coverage 'Per-user sign-in baseline' 'Partial' -Note "No sign-ins before -Since ($SinceIso) were retained, so nobody is judged against a personal baseline. Only home-country and behaviour checks apply." -From $SignInIso }
  # IPs in the normal history of 3 or more users (office or VPN egress) are never turned into leads.
  $ipUsers = @{}
  foreach ($k in @($State.Baseline.Keys)) { foreach ($ip in @($State.Baseline[$k].Ips.Keys)) { $ipUsers[$ip] = 1 + [int]$ipUsers[$ip] } }
  foreach ($ip in @($ipUsers.Keys)) { if ($ipUsers[$ip] -ge 3) { $State.CommonIps[$ip] = 1 } }

  Save-Csv 'entra_signins' @($State.SignIns | Select-Object @{ n = 'TimeUtc'; e = { Format-Utc $_.Time } }, * -ExcludeProperty Time)
  Write-Host "$($State.SignIns.Count) interactive and non-interactive sign-ins; home countries: $($State.HomeSet -join ', '); responder IPs: $(@($State.ResponderIps.Keys).Count); shared IPs: $($State.CommonIps.Count)"
  $State.Find['Sign-ins collected'] = $State.SignIns.Count

  # Service principal sign-ins show whether an app credential is actually being used.
  try {
    $b = Get-SignInBatch 'servicePrincipal' '' 20000
    $State.SpSignIns = @(foreach ($s in $b.Rows) {
        [pscustomobject]@{ Time = (ConvertTo-UtcDt $s.createdDateTime); App = $(if ($s.servicePrincipalName) { $s.servicePrincipalName } else { $s.appDisplayName }); AppId = "$($s.appId)".ToLower()
                           SpId = "$($s.servicePrincipalId)".ToLower(); IP = $s.ipAddress; Country = $s.location.countryOrRegion; Resource = $s.resourceDisplayName; ErrorCode = [int]$s.status.errorCode } })
    Add-Coverage 'Sign-ins (service principal)' $(if ($b.Capped) { 'Partial' } else { 'OK' }) -Records $State.SpSignIns.Count -Note $(if ($b.Capped) { 'Capped at 20000.' } else { '' }) -From $SignInIso
    Save-Csv 'entra_serviceprincipal_signins' @($State.SpSignIns | Select-Object @{ n = 'TimeUtc'; e = { Format-Utc $_.Time } }, * -ExcludeProperty Time)
  } catch {
    Write-Host "  service principal sign-ins unavailable: $($_.Exception.Message)" -ForegroundColor Red
    $State.Errors.Add("3b. sign-ins (servicePrincipal) :: $($_.Exception.Message)")
    Add-Coverage 'Sign-ins (service principal)' 'Missing' -Note 'Needs Entra ID P1 and AuditLog.Read.All.' -From $SignInIso
  }
}

# =====================================================================
# Adapted from the earlier TenantIR v1 section 3b (privileged accounts and MFA). Reads only; findings go through Add-Ioc.
# Severities follow the Breach Hunt CHECKS.md. Two notes where this script already grades something nearby:
#  - 'Admin with no MFA method' (High) is about registration state. The sign-in rule 'Admin interactive sign-in without MFA'
#    (Medium, section 9) is about an observed single-factor sign-in, so it is a different check and keeps its own grade.
#  - 'Admin account created in window' (High) covers only accounts that hold a privileged role. The audit rule 'New user or
#    guest account' (Medium, section 9) covers every new user and is unchanged.
Invoke-Section '3c. Privileged accounts and MFA' {
  # ---- Who is privileged: the active and PIM-eligible role rows from section 2 (not re-read), plus members of role-holding groups ----
  $State.PrivDetail = @{}
  $privRowsIn = @((@($State.PimRows) + @($State.DrRows)) | Where-Object { $_ -and $_.Role -match $PrivilegedEntraRegex })
  foreach ($x in $privRowsIn) {
    $via = if ($x.PSObject.Properties['Kind']) { "$($x.Kind)".ToLower() } else { 'active' }
    Add-PrivDetail $x.ObjectId $x.Type $x.Member $x.Upn $null $x.Role $via
  }
  if ($State.PrivDetail.Count -eq 0) {
    $State.SectionNote = 'no privileged role holders were collected in section 2'
    Write-Host "No privileged role holders were collected in section 2, so this section has nothing to check." -ForegroundColor Yellow
    Add-Coverage 'Privileged accounts and MFA (section 3c)' 'Missing' -Note 'No privileged role holders were collected in section 2 (see its coverage rows), so admin MFA, dormancy and service principal checks did not run.'
    return
  }
  $groupRows = @($State.PrivDetail.Values | Where-Object { $_.Type -eq 'group' })
  $grpFail = @()
  foreach ($g in $groupRows) {
    try {
      $gm = @(Get-GraphPaged -Url "$Graph/groups/$($g.Id)/transitiveMembers/microsoft.graph.user" -Params @('$select=id,displayName,userPrincipalName,accountEnabled', '$top=999') -MaxPages 5)
      foreach ($m in $gm) { foreach ($role in @($g.Roles)) { Add-PrivDetail $m.id 'user' "$($m.displayName)" "$($m.userPrincipalName)" $m.accountEnabled $role "group: $($g.Name)" } }
    } catch {
      $grpFail += $g.Name
      Write-Host "  members of role-holding group '$($g.Name)': $($_.Exception.Message)" -ForegroundColor DarkYellow
    }
  }
  if ($groupRows.Count -gt 0) {
    Add-Coverage 'Privileged role-holding groups (members expanded)' $(if ($grpFail.Count -gt 0) { 'Partial' } else { 'OK' }) -Records $groupRows.Count -Note $(if ($grpFail.Count -gt 0) { "Members could not be read for: $($grpFail -join ', '). Admins who hold a role only through those groups are not checked." } else { '' })
  }

  $privAll  = @($State.PrivDetail.Values)
  $userAll  = @($privAll | Where-Object { $_.Type -eq 'user' })
  $spAll    = @($privAll | Where-Object { $_.Type -eq 'servicePrincipal' })
  $userCap  = 200
  # Users who hold a role directly are checked first when the cap applies.
  $users = @((@($userAll | Where-Object { $_.Via -contains 'active' -or $_.Via -contains 'eligible' }) + @($userAll | Where-Object { -not ($_.Via -contains 'active' -or $_.Via -contains 'eligible') })) | Select-Object -First $userCap)
  Write-Host "Privileged principals: $($privAll.Count) ($($userAll.Count) users, $($spAll.Count) service principals, $($groupRows.Count) role-holding groups)"
  Add-Coverage 'Privileged accounts and MFA (section 3c)' $(if ($userAll.Count -gt $userCap) { 'Partial' } else { 'OK' }) -Records $privAll.Count -Note $(if ($userAll.Count -gt $userCap) { "Only the first $userCap of $($userAll.Count) privileged users were checked for account details and MFA methods." } else { '' })

  $F = New-Object System.Collections.Generic.List[object]
  # IsEvent marks findings about something that happened in the window (not standing posture): those are downgraded to Info
  # when the account is a responder, like the sign-in rules.
  function Add-AdminFinding {
    param([string]$Sev, [string]$Check, [string]$Mitre, [string]$Who, [string]$Detail, $Time = $null, [bool]$IsEvent = $false)
    $cat = $Check
    if ($IsEvent -and (Test-Responder $Who '')) { $Sev = 'Info'; $cat = "Responder activity: $Check" }
    $tl = "$(ConvertTo-Local $Time)"
    $F.Add([pscustomobject]@{ Severity = $Sev; Check = $cat; Account = $Who; Time = $tl; Detail = $Detail })
    Add-Ioc -Severity $Sev -Category $cat -Mitre $Mitre -Indicator $Check -Time $tl -Who $Who -Source 'privileged_account_findings' -Detail $Detail
  }

  # ---- Account details: created, password changed, enabled, last sign-in ----
  $detailOf = @{}; $detailFail = 0; $siaRead = 0
  foreach ($u in $users) {
    $dt = Get-GraphOne "$Graph/users/$($u.Id)?`$select=id,accountEnabled,createdDateTime,lastPasswordChangeDateTime,signInActivity"
    if ($dt) { $siaRead++ } else { $dt = Get-GraphOne "$Graph/users/$($u.Id)?`$select=id,accountEnabled,createdDateTime,lastPasswordChangeDateTime" }
    if ($dt) { $detailOf[$u.Id.ToLower()] = $dt; $u.Enabled = $dt.accountEnabled } else { $detailFail++ }
  }
  if ($users.Count -gt 0) {
    Add-Coverage 'Privileged account details (created, password, enabled)' $(if ($detailFail -eq $users.Count) { 'Missing' } elseif ($detailFail -gt 0) { 'Partial' } else { 'OK' }) -Records ($users.Count - $detailFail) -Note $(if ($detailFail -gt 0) { "$detailFail of $($users.Count) admin accounts could not be read (needs User.Read.All or Directory.Read.All). Created, password, disabled and dormant checks are missing for them." } else { '' })
    Add-Coverage 'Admin last sign-in (signInActivity)' $(if ($siaRead -eq 0) { 'Missing' } elseif ($siaRead -lt $users.Count) { 'Partial' } else { 'OK' }) -Records $siaRead -Note $(if ($siaRead -lt $users.Count) { 'signInActivity could not be read for some or all admins (needs AuditLog.Read.All and Entra ID P1; the Azure CLI token often lacks it, try -UseMgGraph). The dormant-admin check is incomplete.' } else { '' })
  }

  # ---- Authentication methods: stop after 3 consecutive failures, the rest of the section still runs ----
  $authMap = @{}; $authRaw = @(); $authFails = 0; $authStopped = $false; $authErrs = 0; $authLastErr = ''
  foreach ($u in $users) {
    try {
      $ms = @(Get-GraphPaged -Url "$Graph/users/$($u.Id)/authentication/methods" -MaxPages 2)
      $list = @(foreach ($m in $ms) {
          $mtype = "$($m.'@odata.type')" -replace '^#microsoft\.graph\.', '' -replace 'AuthenticationMethod$', ''
          $mdetail = @($m.phoneType, $m.phoneNumber, $m.emailAddress, $m.displayName, $m.model, $(if ($m.lifetimeInMinutes) { "lifetime=$($m.lifetimeInMinutes)m usable=$($m.isUsable)" })) | Where-Object { $_ }
          [pscustomobject]@{ Type = $mtype; Id = $m.id; Created = $m.createdDateTime; Detail = ($mdetail -join ' ') }
        })
      $authMap[$u.Id.ToLower()] = $list
      $authRaw += [pscustomobject]@{ UserId = $u.Id; Upn = $u.Upn; Roles = ($u.Roles -join ', '); Methods = $list }
      $authFails = 0
    } catch {
      $authFails++; $authErrs++; $authLastErr = "$($_.Exception.Message)"
      if ($authFails -ge 3) { $authStopped = $true; break }
    }
  }
  if ($authRaw.Count -gt 0) { ConvertTo-Json -InputObject @($authRaw) -Depth 8 | Set-Content (Join-Path $Out 'admin_auth_methods.json') }
  $State.AuthMap = $authMap   # kept for the pivot plan in section 9b (no re-read)
  if ($users.Count -gt 0) {
    if ($authStopped) {
      if ($authLastErr.Length -gt 200) { $authLastErr = $authLastErr.Substring(0, 200) }
      Write-Host "COVERAGE GAP: admin authentication methods could not be read (3 failures in a row). No-MFA, weak-MFA, Temporary Access Pass and new-method checks are incomplete." -ForegroundColor Yellow
      Add-Coverage 'Admin authentication methods' 'Missing' -Records $authMap.Count -Note "Stopped after 3 consecutive failures; read $($authMap.Count) of $($users.Count) admins. Needs UserAuthenticationMethod.Read.All (and an Authentication Administrator, Global Reader or similar role). Run Connect-MgGraph -Scopes UserAuthenticationMethod.Read.All and re-run with -UseMgGraph. Last error: $authLastErr"
    } elseif ($authErrs -gt 0) {
      Add-Coverage 'Admin authentication methods' 'Partial' -Records $authMap.Count -Note "$authErrs of $($users.Count) admins could not be read (needs UserAuthenticationMethod.Read.All). Their MFA state is unknown."
    } else {
      Add-Coverage 'Admin authentication methods' 'OK' -Records $authMap.Count
    }
  }

  $strong = 'microsoftAuthenticator|fido2|windowsHelloForBusiness|softwareOath|hardwareOath|platformCredential'
  $weak   = 'phone|email'
  $mfaPaths = @{ microsoftAuthenticator = 'microsoftAuthenticatorMethods'; fido2 = 'fido2Methods'; windowsHelloForBusiness = 'windowsHelloForBusinessMethods'; phone = 'phoneMethods'; email = 'emailMethods'; softwareOath = 'softwareOathMethods' }
  $State.MfaPaths = $mfaPaths
  $dormantBefore = (Get-Date).ToUniversalTime().AddDays(-60)

  foreach ($u in $users) {
    $who = if ($u.Upn) { $u.Upn } else { $u.Name }
    $roleTxt = ($u.Roles -join ', ')
    $dt = $detailOf[$u.Id.ToLower()]
    if ($dt) {
      if (Test-Since $dt.createdDateTime) { Add-AdminFinding 'High' 'Admin account created in window' 'T1136.003' $who "$roleTxt; created $(ConvertTo-Local $dt.createdDateTime). Persistence account? Check who created it in entra_audit.csv" $dt.createdDateTime $true }
      if ($dt.accountEnabled -eq $false) { Add-AdminFinding 'Low' 'Disabled account still privileged' '' $who $roleTxt }
      if (Test-Since $dt.lastPasswordChangeDateTime) { Add-AdminFinding 'Medium' 'Admin password changed in window' 'T1098' $who "$roleTxt; $(ConvertTo-Local $dt.lastPasswordChangeDateTime). Could be a responder reset, confirm who did it" $dt.lastPasswordChangeDateTime $true }
      $last = $dt.signInActivity.lastSuccessfulSignInDateTime
      if (-not $last) { $last = $dt.signInActivity.lastSignInDateTime }
      $lastUtc = ConvertTo-UtcDt $last
      if ($lastUtc -and $lastUtc -lt $dormantBefore -and $dt.accountEnabled -ne $false) {
        Add-AdminFinding 'Medium' 'Dormant admin (no sign-in 60+ days)' 'T1078.004' $who "$roleTxt; last sign-in $(ConvertTo-Local $last). A common place to hide"
      }
    }
    if ($authMap.ContainsKey($u.Id.ToLower())) {
      $ms = @($authMap[$u.Id.ToLower()])
      $types = @($ms | ForEach-Object { $_.Type })
      $hasStrong = [bool]@($types | Where-Object { $_ -match "^($strong)" }).Count
      $hasWeak   = [bool]@($types | Where-Object { $_ -match "^($weak)" }).Count
      if (-not $hasStrong -and -not $hasWeak) { Add-AdminFinding 'High' 'Admin with no MFA method' 'T1078.004' $who "$roleTxt; only: $($types -join ', ')" }
      elseif (-not $hasStrong) { Add-AdminFinding 'Medium' 'Admin with phone or email MFA only' 'T1078.004' $who "$roleTxt; methods: $($types -join ', ')" }
      foreach ($m in $ms) {
        if ($m.Type -eq 'temporaryAccessPass') {
          Add-AdminFinding 'High' 'Temporary Access Pass exists on admin' 'T1556.006' $who "$($m.Detail) created $(ConvertTo-Local $m.Created). Attackers use a TAP to register their own MFA" $m.Created $true
          $State.Sug.Add("# az rest --method delete --url `"$Graph/users/$($u.Id)/authentication/temporaryAccessPassMethods/$($m.Id)`"   # Temporary Access Pass on admin $who. Confirm with the user first, then reset the password and revoke sessions")
        } elseif ($m.Created -and (Test-Since $m.Created)) {
          Add-AdminFinding 'High' 'MFA method registered in window (admin)' 'T1556.006' $who "$($m.Type) $($m.Detail) registered $(ConvertTo-Local $m.Created)" $m.Created $true
          $mpath = $mfaPaths[$m.Type]
          if ($mpath) { $State.Sug.Add("# az rest --method delete --url `"$Graph/users/$($u.Id)/authentication/$mpath/$($m.Id)`"   # $($m.Type) registered $(ConvertTo-Local $m.Created) on admin $who. Confirm with the user first, then reset the password and revoke sessions") }
        }
      }
    }
  }

  # ---- Tenant-wide: Global Administrator count (all privileged users, including via groups and PIM eligibility) ----
  $gaCount = @($userAll | Where-Object { $_.Roles -contains 'Global Administrator' }).Count
  if ($gaCount -gt 4) { Add-AdminFinding 'Medium' 'More than 4 Global Administrators' '' '(tenant)' "$gaCount user Global Administrators (active, eligible or via groups). Fewer is a smaller attack surface" }

  # ---- Service principals holding an Entra admin role. Owner tenant comes from the service principals already read in section 2. ----
  $spById = @{}; foreach ($sp0 in @($State.Sps)) { if ($sp0.id) { $spById["$($sp0.id)".ToLower()] = $sp0 } }
  foreach ($sp in $spAll) {
    $d = $spById[$sp.Id.ToLower()]
    if (-not $d) { $d = Get-GraphOne "$Graph/servicePrincipals/$($sp.Id)?`$select=id,displayName,appId,appOwnerOrganizationId" }   # only when section 2 did not list it
    $third = ($d -and $d.appOwnerOrganizationId -and $tenantId -and "$($d.appOwnerOrganizationId)" -ne "$tenantId")
    $spWho = if ($sp.Name) { $sp.Name } elseif ($d) { "$($d.displayName)" } else { $sp.Id }
    $ownerTxt = if ($third) { "owned by ANOTHER tenant ($($d.appOwnerOrganizationId)): survives every user reset" } elseif ($d) { 'owned by this tenant' } else { 'owner tenant unknown (service principal not found)' }
    Add-AdminFinding $(if ($third) { 'High' } else { 'Medium' }) 'Service principal holds an Entra admin role' 'T1098.003' $spWho "$($sp.Roles -join ', '); $ownerTxt; appId $($d.appId); objectId $($sp.Id)"
  }

  $order = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
  $rows = @($F | Sort-Object @{ Expression = { $order["$($_.Severity)"] } }, Check, Account)
  Save-Csv 'privileged_account_findings' $rows
  Write-Host "`nPrivileged account findings: High $(@($rows | Where-Object { $_.Severity -eq 'High' }).Count), Medium $(@($rows | Where-Object { $_.Severity -eq 'Medium' }).Count), Low $(@($rows | Where-Object { $_.Severity -eq 'Low' }).Count), Info $(@($rows | Where-Object { $_.Severity -eq 'Info' }).Count)" -ForegroundColor Yellow
  $rows | Format-Table Severity, Check, Account, Detail -AutoSize -Wrap
  $State.Find['Privileged principals checked (3c)']   = $privAll.Count
  $State.Find['Admin findings: High']                 = @($rows | Where-Object { $_.Severity -eq 'High' }).Count
  $State.Find['Admin findings: Medium']               = @($rows | Where-Object { $_.Severity -eq 'Medium' }).Count
  $State.Find['Admins with no MFA method']            = @($rows | Where-Object { $_.Check -like '*Admin with no MFA method' }).Count
  $State.Find['MFA methods registered on admins in window'] = @($rows | Where-Object { $_.Check -like '*MFA method registered*' }).Count
  $State.Find['Temporary Access Passes on admins']    = @($rows | Where-Object { $_.Check -like '*Temporary Access Pass*' }).Count
}

# =====================================================================
Invoke-Section '4. Azure RBAC (tenant root and all subscriptions)' {
  if ($ElevateAccess) {
    $c = Read-Host "Type ELEVATE to give $($me.userPrincipalName) User Access Administrator at '/' (Global Administrator required)"
    if ($c -ceq 'ELEVATE') {
      az rest --method post --url "/providers/Microsoft.Authorization/elevateAccess?api-version=2016-07-01" 2>&1 | Out-Null
      Write-Host "Elevation requested. Waiting for it to take effect..."
      Start-Sleep -Seconds 25
    } else { Write-Host "Elevation skipped." }
  }
  $rootRaw = az role assignment list --scope "/" -o json 2>$null
  if ($LASTEXITCODE -ne 0) {
    Write-Host "Cannot read assignments at '/'. A Global Admin must elevate (re-run with -ElevateAccess, then restart Cloud Shell if it still fails)." -ForegroundColor Yellow
    $State.Find['Root scope readable'] = 'NO'
    Add-Coverage 'Azure RBAC at tenant root (/)' 'Missing' -Note 'Cannot read assignments at /. A Global Administrator must run with -ElevateAccess (then restart Cloud Shell if it still fails). Root-scope backdoors are not checked.'
  } else {
    $State.Find['Root scope readable'] = 'yes'
    $root = @(($rootRaw | Out-String) | ConvertFrom-Json)
    Add-Coverage 'Azure RBAC at tenant root (/)' 'OK' -Records $root.Count
    Resolve-Ids ($root | ForEach-Object { $_.principalId })
    $State.Root = foreach ($r in $root) {
      $label = Resolve-Label $r.principalId
      $orphan = ($label -like 'UNRESOLVED*')
      $isMe = ($me -and $r.principalId -eq $me.id)
      $priv = ($r.roleDefinitionName -in $PrivilegedAzureRoles)
      $removable = ($r.roleDefinitionName -in $RemovableAzureRoles)   # REMOVE is decided with the three-role list only
      $flag = if ($isMe) { 'YOUR ELEVATION' } elseif ((Test-Flagged $r.principalId) -or $orphan -or ($r.principalType -eq 'ServicePrincipal' -and $removable)) { 'REMOVE' } elseif ($r.principalType -eq 'ServicePrincipal' -and $priv) { 'REVIEW (service principal)' } elseif ($priv) { 'REVIEW (elevated user?)' } else { '' }
      [pscustomobject]@{ Flag = $flag; Principal = $label; PrincipalId = $r.principalId; Type = $r.principalType; Role = $r.roleDefinitionName; AssignmentId = $r.id }
    }
    Write-Host "Assignments at tenant root '/': $(@($State.Root).Count)" -ForegroundColor Yellow
    $State.Root | Format-Table Flag, Principal, Type, Role -AutoSize -Wrap
    Save-Csv 'rbac_root_scope' $State.Root
    $State.Find['Root-scope assignments flagged REMOVE'] = @($State.Root | Where-Object { $_.Flag -eq 'REMOVE' }).Count
    $State.Find['Root-scope assignments to REVIEW']      = @($State.Root | Where-Object { $_.Flag -like 'REVIEW*' }).Count
  }

  $ra = Invoke-ArgQuery "authorizationresources | where type =~ 'microsoft.authorization/roleassignments' | extend rdGuid = tolower(tostring(split(tostring(properties.roleDefinitionId),'/')[-1])) | join kind=leftouter (authorizationresources | where type =~ 'microsoft.authorization/roledefinitions' | project rdGuid = tolower(name), roleName = tostring(properties.roleName)) on rdGuid | project roleName, principalId = tostring(properties.principalId), principalType = tostring(properties.principalType), scope = tostring(properties.scope), createdOn = tostring(properties.createdOn), createdBy = tostring(properties.createdBy), id"
  Add-Coverage 'Azure role assignments (Resource Graph, all subscriptions)' 'OK' -Records @($ra).Count
  Resolve-Ids (@($ra | ForEach-Object { $_.principalId }) + @($ra | ForEach-Object { $_.createdBy }))
  $raRows = foreach ($a in $ra) {
    $label = Resolve-Label $a.principalId
    $new = (Test-Since $a.createdOn)
    $priv = ($a.roleName -in $PrivilegedAzureRoles)
    $flags = @()
    if ($new) { $flags += 'NEW' }
    if ($label -like 'UNRESOLVED*') { $flags += 'ORPHAN' }
    if ($a.principalType -eq 'ServicePrincipal' -and $priv) { $flags += 'SP-PRIVILEGED' }
    if (Test-Flagged $a.principalId) { $flags += 'SUSPECT' }
    [pscustomobject]@{ Flags = ($flags -join ','); CreatedLocal = (ConvertTo-Local $a.createdOn); Role = $a.roleName; Principal = $label; PrincipalId = $a.principalId; Type = $a.principalType; Scope = $a.scope; CreatedBy = (Resolve-Label $a.createdBy); AssignmentId = $a.id }
  }
  Save-Csv 'rbac_all_subscriptions' $raRows
  $State.RaRows = @($raRows | Where-Object { $_ })
  $flagged = @($raRows | Where-Object { $_.Flags -and ($_.Flags -match 'NEW|SUSPECT|ORPHAN' -or $_.Flags -match 'SP-PRIVILEGED') })
  Write-Host "`nRole assignments across subscriptions: $(@($raRows).Count) total, $($flagged.Count) flagged (NEW in window, ORPHAN, SP-PRIVILEGED, SUSPECT). First 80:" -ForegroundColor Yellow
  $flagged | Sort-Object CreatedLocal | Select-Object -First 80 | Format-Table Flags, CreatedLocal, Role, Principal, Scope, CreatedBy -AutoSize -Wrap
  foreach ($f in ($flagged | Where-Object { $_.Flags -match 'SUSPECT|ORPHAN' } | Select-Object -First 100)) { $State.Sug.Add("# az role assignment delete --ids `"$($f.AssignmentId)`"   # $($f.Flags): $($f.Role) for $($f.Principal) at $($f.Scope)") }
  $State.Find['Azure role assignments created in window'] = @($raRows | Where-Object { $_.Flags -match 'NEW' }).Count
  $State.Find['Azure role assignments to orphaned principals'] = @($raRows | Where-Object { $_.Flags -match 'ORPHAN' }).Count
  $State.Find['Service principals with privileged Azure roles'] = @($raRows | Where-Object { $_.Flags -match 'SP-PRIVILEGED' }).Count
}

# =====================================================================
Invoke-Section '5. Azure resources created in the window and candidate resource groups' {
  $chg = @(Invoke-ArgQuery "resourcechanges | extend t=todatetime(properties.changeAttributes.timestamp), ct=tostring(properties.changeType), id=tostring(properties.targetResourceId), rtype=tostring(properties.targetResourceType), changedBy=tostring(properties.changeAttributes.changedBy) | where t >= datetime($SinceIso) and ct == 'Create' | project t, id, subscriptionId=tostring(split(id,'/')[2]), rg=tostring(split(id,'/')[4]), rtype, changedBy | order by t asc")
  Write-Host "Resources created in window (per change history): $($chg.Count)"
  $chgShort = ($SinceUtc -lt (Get-Date).ToUniversalTime().AddDays(-14))
  Add-Coverage 'Azure resource change history (Resource Graph)' $(if ($chgShort) { 'Partial' } else { 'OK' }) -Records $chg.Count -Note $(if ($chgShort) { 'Change history only covers about 14 days. Resources created before that are not listed.' } else { '' }) -From $SinceIso
  Resolve-Ids ($chg | ForEach-Object { $_.changedBy })
  $chg | ForEach-Object { Add-Member -InputObject $_ -NotePropertyName Creator -NotePropertyValue (Resolve-Label $_.changedBy) -Force; Add-Member -InputObject $_ -NotePropertyName CreatedLocal -NotePropertyValue (ConvertTo-Local $_.t) -Force }
  Save-Csv 'resources_created_in_window' ($chg | Select-Object CreatedLocal, subscriptionId, rg, rtype, id, changedBy, Creator)
  $creators = $chg | Group-Object changedBy | ForEach-Object {
    $first = $_.Group | Select-Object -First 1
    [pscustomobject]@{ Flag = $(if (Test-Flagged $_.Name) { 'SUSPECT' } elseif ($first.Creator -like 'UNRESOLVED*') { 'UNRESOLVED' } elseif ($State.NewIds.ContainsKey("$($_.Name)".ToLower())) { 'NEW APP' } else { '' })
      Creator = $first.Creator; CreatorId = $_.Name; Creates = $_.Count; Types = (($_.Group | Group-Object rtype | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join '; ')
      FirstLocal = ($_.Group | Select-Object -First 1).CreatedLocal; LastLocal = ($_.Group | Select-Object -Last 1).CreatedLocal }
  }
  Write-Host "`nCreators of resources in window (SUSPECT / UNRESOLVED / NEW APP rows deserve a look):" -ForegroundColor Yellow
  $creators | Sort-Object Creates -Descending | Format-Table Flag, Creator, CreatorId, Creates, Types, FirstLocal, LastLocal -AutoSize -Wrap
  Save-Csv 'resource_creators' $creators

  $rgs = @(Invoke-ArgQuery "resourcecontainers | where type =~ 'microsoft.resources/subscriptions/resourcegroups' | project subscriptionId, name, location, managedBy=tostring(managedBy)")
  $counts = @{}
  Invoke-ArgQuery "resources | summarize n=count() by subscriptionId, resourceGroup" | ForEach-Object { $counts["$($_.subscriptionId)/$($_.resourceGroup)".ToLower()] = [int]$_.n }
  $flaggedCreates = @{}
  foreach ($c in $chg) { if (Test-Flagged $c.changedBy) { $k = "$($c.subscriptionId)/$($c.rg)".ToLower(); $flaggedCreates[$k] = 1 + [int]$flaggedCreates[$k] } }
  $rgWrites = @{}; $locked = @{}; $rgLogFail = @()
  foreach ($s in $State.Subs) {
    $ev = az monitor activity-log list --subscription $s.id --start-time $SinceIso --max-events 5000 --query "[?operationName.value=='Microsoft.Resources/subscriptions/resourceGroups/write' && status.value=='Succeeded'].{rg:resourceGroupName,caller:caller,time:eventTimestamp}" -o json 2>$null | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { $rgLogFail += $s.name }
    foreach ($x in @($ev)) { $k = "$($s.id)/$($x.rg)".ToLower(); if (-not $rgWrites.ContainsKey($k)) { $rgWrites[$k] = @() }; $rgWrites[$k] += $x }
    $lk = az lock list --subscription $s.id -o json 2>$null | ConvertFrom-Json
    foreach ($l in @($lk)) { if ($l.id -match '/resourceGroups/([^/]+)') { $locked["$($s.id)/$($Matches[1])".ToLower()] = $true } }
  }
  Add-Coverage 'Azure activity log: resource group creators (section 5)' $(if ($rgLogFail.Count -gt 0) { 'Partial' } else { 'OK' }) -Records $rgWrites.Count -Note $(if ($rgLogFail.Count -gt 0) { "Not readable for subscription(s): $($rgLogFail -join ', '). 'Group created by suspect' cannot be judged there. Records = resource groups with a create event." } else { 'Records = resource groups with a create event.' }) -From $SinceIso
  $stateOf = @{}; foreach ($s in $State.Subs) { $stateOf[$s.id] = $s.state }
  $subName = @{}; foreach ($s in $State.Subs) { $subName[$s.id] = $s.name }
  $cand = New-Object System.Collections.Generic.List[object]
  $partial = New-Object System.Collections.Generic.List[string]
  foreach ($g in $rgs) {
    $k = "$($g.subscriptionId)/$($g.name)".ToLower()
    if ($ProtectedGroups -contains $g.name -or $g.managedBy) { continue }
    $reasons = @()
    if ($GroupPatterns | Where-Object { $g.name -like $_ }) { $reasons += 'name pattern' }
    $callers = @($rgWrites[$k] | ForEach-Object { $_.caller })
    if ($callers | Where-Object { Test-Flagged $_ }) { $reasons += 'group created by suspect' }
    $n = [int]$counts[$k]; $fc = [int]$flaggedCreates[$k]
    if ($n -gt 0 -and $fc -ge $n) { $reasons += 'all resources created by suspect' }
    if ($reasons.Count -gt 0) {
      $cand.Add([pscustomobject]@{ Subscription = $subName[$g.subscriptionId]; SubId = $g.subscriptionId; State = $stateOf[$g.subscriptionId]; RG = $g.name; Location = $g.location; Resources = $n; Locked = [bool]$locked[$k]; Reason = ($reasons -join '; ') })
    } elseif ($fc -gt 0) { $partial.Add($k) }
  }
  $State.Cand = @($cand)
  Write-Host "`nCANDIDATE attacker resource groups: $($State.Cand.Count)  (Disabled subscriptions are read-only and cannot be cleaned yet)" -ForegroundColor Yellow
  $State.Cand | Sort-Object Subscription, RG | Format-Table Subscription, State, RG, Location, Resources, Locked, Reason -AutoSize -Wrap
  Save-Csv 'candidate_resource_groups' $State.Cand
  $partRows = @($chg | Where-Object { (Test-Flagged $_.changedBy) -and ($partial -contains "$($_.subscriptionId)/$($_.rg)".ToLower()) })
  Write-Host "Individual resources created by suspects inside OTHER (legitimate) groups: $($partRows.Count)  - review, do not delete the group" -ForegroundColor Yellow
  $partRows | Format-Table CreatedLocal, rg, rtype, Creator -AutoSize -Wrap
  Save-Csv 'resources_to_review_in_other_groups' ($partRows | Select-Object CreatedLocal, subscriptionId, rg, rtype, id, Creator)

  # "Malicious" = created by a principal you named in -SuspectIds, per Resource Graph change history. The broad
  # -TreatNewPrincipalsAsSuspect heuristic never qualifies. Deletion happens only in section 10, behind -DeleteMaliciousResources.
  $malAll = @($chg | Where-Object { $State.Flagged["$($_.changedBy)".ToLower()] -eq 'SuspectIds parameter' -and $_.id -match '/providers/' -and $_.id -notmatch '/providers/Microsoft\.Authorization/' -and $_.id -notmatch "'" -and $_.rtype -notlike '*/resourcegroups' } | Sort-Object id -Unique)
  $present = @{}
  for ($i = 0; $i -lt $malAll.Count; $i += 100) {
    $chunk = @($malAll[$i..([Math]::Min($i + 99, $malAll.Count - 1))])
    $idList = ($chunk | ForEach-Object { "'$($_.id)'" }) -join ','
    foreach ($r in @(Invoke-ArgQuery "resources | where id in~ ($idList) | project id")) { $present["$($r.id)".ToLower()] = 1 }
  }
  $managed = @{}; $rgExists = @{}
  foreach ($g in $rgs) { $gk = "$($g.subscriptionId)/$($g.name)".ToLower(); $rgExists[$gk] = $true; if ($g.managedBy) { $managed[$gk] = $true } }
  $malRows = foreach ($m in $malAll) {
    $k = "$($m.subscriptionId)/$($m.rg)".ToLower()
    $skip = @()
    if (-not $present.ContainsKey("$($m.id)".ToLower())) { $skip += 'not found in Resource Graph (already deleted, or a child of another resource)' }
    if ($stateOf[$m.subscriptionId] -ne 'Enabled') { $skip += 'subscription not Enabled (read-only)' }
    if ($ProtectedGroups -contains $m.rg) { $skip += 'protected group' }
    if ($locked[$k]) { $skip += 'locked group' }
    if ($managed[$k]) { $skip += 'managed group' }
    [pscustomobject]@{ Eligible = ($skip.Count -eq 0); SkipReason = ($skip -join '; '); Subscription = $subName[$m.subscriptionId]; SubId = $m.subscriptionId; State = $stateOf[$m.subscriptionId]; RG = $m.rg; Type = $m.rtype; Id = $m.id; Creator = $m.Creator; CreatedLocal = $m.CreatedLocal }
  }
  $State.Mal = @($malRows | Where-Object { $_ })   # not @($malRows): @($null) would be a one-element array
  $State.MalGroups = @($State.Mal | Group-Object { "$($_.SubId)/$($_.RG)".ToLower() } | Where-Object { $rgExists.ContainsKey($_.Name) } | ForEach-Object {
    $f = $_.Group | Select-Object -First 1
    $k = $_.Name
    $nElig = @($_.Group | Where-Object { $_.Eligible }).Count
    $tot = [int]$counts[$k]
    $prot = ($ProtectedGroups -contains $f.RG)
    $pred = if ($f.State -ne 'Enabled') { 'SKIP (subscription not Enabled)' }
            elseif ($prot -or $managed[$k]) { 'TAG ONLY (protected or managed group)' }
            elseif ($locked[$k]) { 'TAG FOR REVIEW (group is locked)' }
            elseif ($tot -le $nElig) { 'DELETE (will be empty)' }
            else { 'TAG FOR REVIEW (other resources remain)' }
    [pscustomobject]@{ Subscription = $f.Subscription; SubId = $f.SubId; State = $f.State; RG = $f.RG; MaliciousResources = $_.Group.Count; Eligible = $nElig; ResourcesNow = $tot; Protected = $prot; Locked = [bool]$locked[$k]; Managed = [bool]$managed[$k]; Prediction = $pred }
  })
  Write-Host "`nSUSPECT-CREATED resources (created by -SuspectIds principals): $($State.Mal.Count); eligible for deletion with -DeleteMaliciousResources: $(@($State.Mal | Where-Object { $_.Eligible }).Count)" -ForegroundColor Yellow
  $State.Mal | Sort-Object Subscription, RG, Type | Format-Table Eligible, RG, Type, Creator, SkipReason -AutoSize -Wrap
  Save-Csv 'malicious_resources' $State.Mal
  Write-Host "Resource groups that held such resources: $($State.MalGroups.Count). Predicted outcome of -DeleteMaliciousResources (re-checked live when it runs):" -ForegroundColor Yellow
  $State.MalGroups | Sort-Object Subscription, RG | Format-Table Subscription, RG, MaliciousResources, Eligible, ResourcesNow, Prediction -AutoSize -Wrap
  Save-Csv 'malicious_resource_group_plan' $State.MalGroups
  foreach ($m in @($State.Mal | Where-Object { $_.Eligible })) { $State.Sug.Add("# az resource delete --ids `"$($m.Id)`"   # created by suspect $($m.Creator) at $($m.CreatedLocal)") }
  foreach ($g in $State.MalGroups) {
    if ($g.Prediction -like 'DELETE*') { $State.Sug.Add("# az group delete --subscription $($g.SubId) --name $($g.RG) --yes   # ONLY if the group is empty after the resource deletes above") }
    elseif ($g.Prediction -like 'TAG*') { $State.Sug.Add("# az tag update --resource-id /subscriptions/$($g.SubId)/resourceGroups/$($g.RG) --operation Merge --tags `"TenantIR-Review=Suspect-created resources found; review before use or deletion`"") }
  }

  $cog = @(Invoke-ArgQuery "resources | where type =~ 'microsoft.cognitiveservices/accounts' | project name, resourceGroup, subscriptionId, kind, location, sku=tostring(sku.name)")
  Save-Csv 'cognitive_foundry_accounts' $cog
  Write-Host "`nFoundry / Cognitive Services accounts in tenant: $($cog.Count)  (new ones the owner does not recognise indicate model-abuse sprawl)" -ForegroundColor Yellow
  $cog | Group-Object subscriptionId, kind | Sort-Object Count -Descending | Select-Object -First 15 | Format-Table Count, Name -AutoSize
  $softRows = @()
  foreach ($s in @($State.Subs | Where-Object { $_.state -eq 'Enabled' })) {
    $d = az cognitiveservices account list-deleted --subscription $s.id -o json 2>$null | ConvertFrom-Json
    foreach ($a in @($d)) { $softRows += [pscustomobject]@{ Subscription = $s.name; SubId = $s.id; Name = $a.name; Location = $a.location; Id = $a.id } }
  }
  Save-Csv 'cognitive_soft_deleted' $softRows
  Write-Host "Soft-deleted Cognitive Services accounts (still reserve names until purged): $($softRows.Count)"
  $State.SoftDeleted = $softRows
  $State.Find['Resources created in window']          = $chg.Count
  $State.Find['Creators flagged SUSPECT/UNRESOLVED/NEW'] = @($creators | Where-Object { $_.Flag }).Count
  $State.Find['Candidate resource groups']            = $State.Cand.Count
  $State.Find['  of which in non-Enabled subscriptions'] = @($State.Cand | Where-Object { $_.State -ne 'Enabled' }).Count
  $State.Find['Suspect resources in legitimate groups'] = $partRows.Count
  $State.Find['Suspect-created resources (-SuspectIds)'] = $State.Mal.Count
  $State.Find['  eligible for -DeleteMaliciousResources'] = @($State.Mal | Where-Object { $_.Eligible }).Count
  $State.Find['Groups that held suspect-created resources'] = $State.MalGroups.Count
  $State.Find['Foundry/Cognitive accounts (total)']   = $cog.Count
}

# =====================================================================
Invoke-Section '6. Key Vaults' {
  $kvs = @(Invoke-ArgQuery "resources | where type =~ 'microsoft.keyvault/vaults' | project name, id, resourceGroup, subscriptionId, rbac=tostring(properties.enableRbacAuthorization), policies=properties.accessPolicies")
  Write-Host "Key vaults: $($kvs.Count)"
  Resolve-Ids ($kvs | ForEach-Object { $_.policies | ForEach-Object { $_.objectId } })
  $rows = @()
  foreach ($v in $kvs) {
    foreach ($p in @($v.policies)) {
      $label = Resolve-Label $p.objectId
      $flag = if (Test-Flagged $p.objectId) { 'SUSPECT' } elseif ($label -like 'UNRESOLVED*') { 'ORPHAN' } else { '' }
      $rows += [pscustomobject]@{ Flag = $flag; Vault = $v.name; RG = $v.resourceGroup; Principal = $label; ObjectId = $p.objectId; Secrets = ($p.permissions.secrets -join ','); Keys = ($p.permissions.keys -join ','); Certs = ($p.permissions.certificates -join ',') }
      if ($flag) { $State.Sug.Add("# az keyvault delete-policy --name $($v.name) --object-id $($p.objectId)   # $flag access policy ($label); then restore the legitimate app's policy") }
    }
  }
  Save-Csv 'keyvault_access_policies' $rows
  Write-Host "Flagged access policies (suspect or unresolvable principal):" -ForegroundColor Yellow
  @($rows | Where-Object { $_.Flag }) | Format-Table -AutoSize -Wrap
  $ops = @(); $kvLogFail = 0; $kvLogCap = 0
  foreach ($v in ($kvs | Select-Object -First 40)) {
    $ev = az monitor activity-log list --subscription $v.subscriptionId --resource-id $v.id --start-time $SinceIso --max-events 500 --query "[].{t:eventTimestamp,op:operationName.localizedValue,status:status.value,caller:caller,ip:httpRequest.clientIpAddress}" -o json 2>$null | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { $kvLogFail++ } elseif (@($ev).Count -ge 500) { $kvLogCap++ }
    foreach ($e in @($ev)) { if ($e.op -match 'Write|Update|Delete|Policy|Secret|Key') { $ops += [pscustomobject]@{ Vault = $v.name; TimeLocal = (ConvertTo-Local $e.t); Operation = $e.op; Status = $e.status; Caller = (Resolve-Label $e.caller); IP = $e.ip } } }
  }
  Save-Csv 'keyvault_activity_in_window' $ops
  $kvNote = @()
  if ($kvs.Count -gt 40) { $kvNote += "only the first 40 of $($kvs.Count) vaults were checked" }
  if ($kvLogFail -gt 0) { $kvNote += "$kvLogFail vault(s) not readable" }
  if ($kvLogCap -gt 0) { $kvNote += "$kvLogCap vault(s) hit the 500-event cap" }
  Add-Coverage 'Key Vault management activity log' $(if ($kvNote.Count -gt 0) { 'Partial' } else { 'OK' }) -Records $ops.Count -Note ($kvNote -join '; ') -From $SinceIso
  Write-Host "Key Vault management operations in window: $($ops.Count) (first 40)" -ForegroundColor Yellow
  $ops | Sort-Object TimeLocal | Select-Object -First 40 | Format-Table -AutoSize -Wrap
  $State.Find['Key Vault policies flagged'] = @($rows | Where-Object { $_.Flag }).Count
}

# =====================================================================
Invoke-Section '7. Automation accounts and runbooks' {
  $accts = @(); $acctListFail = @(); $autoLogFail = 0; $autoLogCap = 0
  foreach ($s in @($State.Subs | Where-Object { $_.state -eq 'Enabled' })) {
    $r = az resource list --subscription $s.id --resource-type Microsoft.Automation/automationAccounts -o json 2>$null | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { $acctListFail += $s.name }
    foreach ($a in @($r)) { $accts += [pscustomobject]@{ Name = $a.name; Id = $a.id; RG = $a.resourceGroup; SubId = $s.id } }
  }
  Write-Host "Automation accounts: $($accts.Count)"
  Add-Coverage 'Automation account discovery' $(if ($acctListFail.Count -gt 0) { 'Partial' } else { 'OK' }) -Records $accts.Count -Note $(if ($acctListFail.Count -gt 0) { "Could not list resources in subscription(s): $($acctListFail -join ', '). Runbooks there were not checked." } else { '' })
  $flaggedRb = 0
  foreach ($a in $accts) {
    Write-Host "`n--- $($a.Name) (RG $($a.RG)) ---" -ForegroundColor Yellow
    $acct = Get-ArmJson $a.Id
    Write-Host "Identity: $($acct.identity.type)  principalId: $($acct.identity.principalId)"
    $pids = @(); if ($acct.identity.principalId) { $pids += $acct.identity.principalId }
    if ($acct.identity.userAssignedIdentities) { $acct.identity.userAssignedIdentities.PSObject.Properties | ForEach-Object { $pids += $_.Value.principalId } }
    foreach ($pr in $pids) {
      Write-Host "Roles held by identity ${pr}:"
      Invoke-ArgQuery "authorizationresources | where type =~ 'microsoft.authorization/roleassignments' | where tostring(properties.principalId) =~ '$pr' | extend rdGuid = tolower(tostring(split(tostring(properties.roleDefinitionId),'/')[-1])) | join kind=leftouter (authorizationresources | where type =~ 'microsoft.authorization/roledefinitions' | project rdGuid = tolower(name), roleName = tostring(properties.roleName)) on rdGuid | project roleName, scope = tostring(properties.scope), createdOn = tostring(properties.createdOn)" | Format-Table -AutoSize -Wrap
    }
    $rbList = Get-ArmJson "$($a.Id)/runbooks"
    $rbRows = foreach ($rb in @($rbList.value)) {
      $new = (Test-Since $rb.properties.creationTime) -or (Test-Since $rb.properties.lastModifiedTime)
      [pscustomobject]@{ Flag = $(if ($new) { 'CREATED/MODIFIED IN WINDOW' } else { '' }); Name = $rb.name; State = $rb.properties.state; Type = $rb.properties.runbookType; CreatedLocal = (ConvertTo-Local $rb.properties.creationTime); ModifiedLocal = (ConvertTo-Local $rb.properties.lastModifiedTime); Jobs = $rb.properties.jobCount; Id = $rb.id }
    }
    $rbRows | Format-Table Flag, Name, State, Type, CreatedLocal, ModifiedLocal, Jobs -AutoSize -Wrap
    Save-Csv "automation_$($a.Name)_runbooks" $rbRows
    foreach ($rb in @($rbRows | Where-Object { $_.Flag })) {
      $flaggedRb++
      $code = az rest --method get --url "${Arm}$($rb.Id)/content?api-version=2023-11-01" 2>$null
      if (-not $code) { $code = az rest --method get --url "${Arm}$($rb.Id)/draft/content?api-version=2023-11-01" 2>$null }
      $code | Out-File (Join-Path $Out "runbook_$($a.Name)_$($rb.Name).txt")
      Write-Host "`nRunbook '$($rb.Name)' code saved (NEVER run it). First 40 lines:" -ForegroundColor Yellow
      ($code | Out-String).Split("`n") | Select-Object -First 40
      $State.Sug.Add("# az rest --method delete --url `"${Arm}$($rb.Id)?api-version=2023-11-01`"   # runbook '$($rb.Name)' created/modified in window; saved code first")
    }
    $jobs = az rest --method get --url "${Arm}$($a.Id)/jobs" --url-parameters "api-version=2023-11-01" "`$filter=properties/startTime ge $SinceIso" -o json 2>$null | ConvertFrom-Json
    $jobRows = foreach ($j in @($jobs.value)) { [pscustomobject]@{ Runbook = $j.properties.runbook.name; Status = $j.properties.status; StartLocal = (ConvertTo-Local $j.properties.startTime); RunOn = $j.properties.runOn; JobId = $j.name } }
    Write-Host "Jobs in window: $(@($jobRows).Count)"; $jobRows | Sort-Object StartLocal | Format-Table -AutoSize
    Save-Csv "automation_$($a.Name)_jobs" $jobRows
    foreach ($kind in 'credentials', 'certificates', 'connections', 'variables', 'schedules', 'webhooks', 'hybridRunbookWorkerGroups') {
      $res = Get-ArmJson "$($a.Id)/$kind"
      $nm = @($res.value | ForEach-Object { $_.name })
      Write-Host ("  {0}: {1} {2}" -f $kind, $nm.Count, ($nm -join ', '))
      if ($kind -eq 'webhooks' -and $nm.Count -gt 0) { $State.Sug.Add("# Webhooks on automation account $($a.Name) ($($nm -join ', ')): a webhook URL lets anyone start a runbook without signing in. Delete any you do not recognise.") }
    }
    $act = az monitor activity-log list --subscription $a.SubId --resource-group $a.RG --start-time $SinceIso --max-events 2000 --query "[].{t:eventTimestamp,op:operationName.localizedValue,status:status.value,caller:caller,ip:httpRequest.clientIpAddress,res:resourceId}" -o json 2>$null | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { $autoLogFail++ } elseif (@($act).Count -ge 2000) { $autoLogCap++ }
    $actRows = @($act | Where-Object { $_.op -match 'Automation|runbook|job|webhook|credential|certificate|variable' } | ForEach-Object { [pscustomobject]@{ TimeLocal = (ConvertTo-Local $_.t); Operation = $_.op; Status = $_.status; Caller = (Resolve-Label $_.caller); IP = $_.ip; Resource = ($_.res -split '/')[-1] } })
    Write-Host "Automation operations in the activity log (window): $($actRows.Count)"
    $actRows | Sort-Object TimeLocal | Format-Table -AutoSize -Wrap
    Save-Csv "automation_$($a.Name)_activitylog" $actRows
  }
  if ($accts.Count -gt 0) {
    $autoNote = @()
    if ($autoLogFail -gt 0) { $autoNote += "$autoLogFail account resource group(s) not readable" }
    if ($autoLogCap -gt 0) { $autoNote += "$autoLogCap account resource group(s) hit the 2000-event cap" }
    Add-Coverage 'Automation activity log' $(if ($autoNote.Count -gt 0) { 'Partial' } else { 'OK' }) -Note ($autoNote -join '; ') -From $SinceIso
  }
  $State.Find['Runbooks created/modified in window'] = $flaggedRb
}

# =====================================================================
Invoke-Section '8. Tenant policies (app management, Conditional Access)' {
  try {
    $amp = Get-GraphOne "$Graph/policies/defaultAppManagementPolicy"
    if ($amp) { Add-Coverage 'Default app management policy' 'OK' -Records 1 }
    else { Add-Coverage 'Default app management policy' 'Missing' -Note 'Could not be read. Needs Policy.Read.All. Whether password restrictions were weakened is unknown.' }
    $amp | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Out 'default_app_management_policy.json')
    $pw = @($amp.applicationRestrictions.passwordCredentials)
    $weak = (-not $amp.isEnabled) -or ($pw.Count -eq 0) -or (@($pw | Where-Object { $_.state -eq 'enabled' }).Count -eq 0)
    Write-Host "Default app management policy: isEnabled=$($amp.isEnabled); password credential restrictions defined: $($pw.Count)"
    if ($weak) { Write-Host "WEAK: no enforced password-credential restrictions. Attackers loosen this to add long-lived secrets. Compare with the audit log (Update policy) and restore." -ForegroundColor Yellow }
    $State.Find['App management policy weak/unrestricted'] = $weak
  } catch { Write-Host "App management policy: $($_.Exception.Message)" -ForegroundColor DarkYellow }
  $ca = @(Get-GraphPaged -Url "$Graph/identity/conditionalAccess/policies" -MaxPages 5)
  Add-Coverage 'Conditional Access policies' $(if ($State.LastTruncated) { 'Partial' } else { 'OK' }) -Records $ca.Count -Note $(if ($State.LastTruncated) { 'Page cap reached (5 pages).' } else { '' })
  $caRows = foreach ($p in $ca) { [pscustomobject]@{ Flag = $(if (Test-Since $p.modifiedDateTime) { 'MODIFIED IN WINDOW' } elseif ($p.state -ne 'enabled') { 'NOT ENABLED' } else { '' }); Name = $p.displayName; State = $p.state; ModifiedLocal = (ConvertTo-Local $p.modifiedDateTime); CreatedLocal = (ConvertTo-Local $p.createdDateTime); Id = $p.id } }
  $ca | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $Out 'conditional_access_policies.json')
  Save-Csv 'conditional_access_policies' $caRows
  $State.CaPolicies = @($ca | Where-Object { $_ })
  Write-Host "Conditional Access policies: $($ca.Count). Flagged:" -ForegroundColor Yellow
  @($caRows | Where-Object { $_.Flag }) | Sort-Object ModifiedLocal | Format-Table Flag, Name, State, ModifiedLocal -AutoSize -Wrap
  Write-Host "Compare every MODIFIED row with entra_audit.csv (who changed it) and conditional_access_policies.json (current settings)."
  $State.Find['Conditional Access policies modified in window'] = @($caRows | Where-Object { $_.Flag -eq 'MODIFIED IN WINDOW' }).Count
  $State.Find['Conditional Access policies not enabled']        = @($caRows | Where-Object { $_.State -ne 'enabled' }).Count
}

# =====================================================================
# Current-state exposure that gives an attacker reach or persistence. Ported from the earlier TenantIR v1 section 7b (Resource Graph checks).
# Reads only. Findings go through Add-Ioc, so this runs before section 9 writes ioc_findings.csv. Severities follow the Breach Hunt CHECKS.md.
# Note: the Run Command RESOURCE is High here (CHECKS.md), while section 9 grades the Run Command ACTIVITY Medium (main's earlier grade).
# They are different checks: one is a leftover resource, the other an event in the window.
# True when a port expression opens SSH (22), RDP (3389), SMB (445), WinRM (5985, 5986) or all ports ('*' or a range that spans one of them).
function Test-SensitivePorts {
  param([string]$Text)
  if (-not $Text) { return $false }
  $sensPorts = 22, 3389, 445, 5985, 5986
  foreach ($tok in [regex]::Matches($Text, '[0-9]+-[0-9]+|[0-9]+|\*')) {
    $tv = $tok.Value
    if ($tv -eq '*') { return $true }
    $rangeHit = [regex]::Match($tv, '^(\d+)-(\d+)$')
    if ($rangeHit.Success) {
      $lo = [long]$rangeHit.Groups[1].Value; $hi = [long]$rangeHit.Groups[2].Value
      if (@($sensPorts | Where-Object { $_ -ge $lo -and $_ -le $hi }).Count -gt 0) { return $true }
    }
    elseif ($sensPorts -contains [int][long]$tv) { return $true }
  }
  return $false
}
Invoke-Section '7b. Azure resource exposure' {
  $exp = New-Object System.Collections.Generic.List[object]
  function Add-Exposure {
    param([string]$Sev, [string]$Check, [string]$Mitre, [string]$Name, $Rg, $SubId, [string]$Detail, [string]$ResId = '')
    $exp.Add([pscustomobject]@{ Severity = $Sev; Check = $Check; Name = $Name; ResourceGroup = "$Rg"; SubscriptionId = "$SubId"; Detail = $Detail; Id = $ResId })
    Add-Ioc -Severity $Sev -Category $Check -Mitre $Mitre -Indicator $Name -Who '' -Source 'azure_exposure_findings' -Detail "rg=$Rg; sub=$SubId; $Detail; id=$ResId"
  }
  # Each query has its own try/catch, so one failure leaves a Missing row in coverage.csv and the others still run.
  try {
    $nsg = @(Invoke-ArgQuery "resources | where type =~ 'microsoft.network/networksecuritygroups' | mv-expand rule = properties.securityRules | extend access=tostring(rule.properties.access), dir=tostring(rule.properties.direction), src=tostring(rule.properties.sourceAddressPrefix), srcs=tostring(rule.properties.sourceAddressPrefixes), dport=tostring(rule.properties.destinationPortRange), dports=tostring(rule.properties.destinationPortRanges) | where access =~ 'Allow' and dir =~ 'Inbound' and (src in~ ('*','0.0.0.0/0','Internet','any') or srcs contains '0.0.0.0/0' or srcs contains 'Internet') | project name, resourceGroup, subscriptionId, rule=tostring(rule.name), dport, dports, src, priority=toint(rule.properties.priority)")
    foreach ($n in $nsg) {
      $ports = "$($n.dport) $($n.dports)".Trim()
      $sens = Test-SensitivePorts $ports
      Add-Exposure $(if ($sens) { 'High' } else { 'Medium' }) $(if ($sens) { 'NSG allows Internet inbound on RDP, SSH, SMB, WinRM or all ports' } else { 'NSG allows Internet inbound' }) 'T1133' $n.name $n.resourceGroup $n.subscriptionId "rule $($n.rule) priority $($n.priority) ports $ports from $($n.src)$($n.srcs)"
      if ($sens) { $State.Sug.Add("# az network nsg rule delete --subscription $($n.subscriptionId) --resource-group $($n.resourceGroup) --nsg-name $($n.name) --name $($n.rule)   # Internet-open sensitive port ($ports). Confirm it is not intended first") }
    }
    Add-Coverage 'Azure Resource Graph: NSG rules open to the Internet' 'OK' -Records @($nsg).Count -Note 'Records = custom inbound allow rules from the Internet or any source.'
  } catch { Add-Coverage 'Azure Resource Graph: NSG rules open to the Internet' 'Missing' -Note "Query failed: $($_.Exception.Message). Internet-exposed management ports are not checked." }
  try {
    $pip = @(Invoke-ArgQuery "resources | where type =~ 'microsoft.network/networkinterfaces' | mv-expand ipc = properties.ipConfigurations | where isnotempty(ipc.properties.publicIPAddress.id) | project name, resourceGroup, subscriptionId, pip=tostring(ipc.properties.publicIPAddress.id), vm=tostring(properties.virtualMachine.id)")
    foreach ($p in $pip) { Add-Exposure 'Medium' 'Public IP attached to a NIC' 'T1133' $p.name $p.resourceGroup $p.subscriptionId "public ip $($p.pip); vm $($p.vm)" $p.pip }
    Add-Coverage 'Azure Resource Graph: public IPs on network interfaces' 'OK' -Records @($pip).Count
  } catch { Add-Coverage 'Azure Resource Graph: public IPs on network interfaces' 'Missing' -Note "Query failed: $($_.Exception.Message). Internet-reachable VMs are not listed." }
  try {
    $rcr = @(Invoke-ArgQuery "resources | where type =~ 'microsoft.compute/virtualmachines/runcommands' | project name, resourceGroup, subscriptionId, id, state=tostring(properties.provisioningState)")
    foreach ($r in $rcr) {
      Add-Exposure 'High' 'Run Command resource exists on a VM' 'T1651' $r.name $r.resourceGroup $r.subscriptionId "state $($r.state)" $r.id
      $State.Sug.Add("# az resource delete --ids `"$($r.id)`"   # VM Run Command resource. Save its script first: az resource show --ids `"$($r.id)`"")
    }
    Add-Coverage 'Azure Resource Graph: VM Run Command resources' 'OK' -Records @($rcr).Count
  } catch { Add-Coverage 'Azure Resource Graph: VM Run Command resources' 'Missing' -Note "Query failed: $($_.Exception.Message). Leftover Run Command scripts are not listed." }
  try {
    $vmx = @(Invoke-ArgQuery "resources | where type =~ 'microsoft.compute/virtualmachines/extensions' | extend et=tostring(properties.type) | where et in~ ('VMAccessAgent','VMAccessForLinux','VMAccessExtension','CustomScriptExtension','CustomScript','RunCommandWindows','RunCommandLinux') | project name, resourceGroup, subscriptionId, id, et")
    foreach ($x in $vmx) { Add-Exposure 'Medium' 'VMAccess, Custom Script or RunCommand extension present' 'T1651' $x.name $x.resourceGroup $x.subscriptionId $x.et $x.id }
    Add-Coverage 'Azure Resource Graph: risky VM extensions' 'OK' -Records @($vmx).Count
  } catch { Add-Coverage 'Azure Resource Graph: risky VM extensions' 'Missing' -Note "Query failed: $($_.Exception.Message). VMAccess, Custom Script and RunCommand extensions are not listed." }
  try {
    $bkv = @(Invoke-ArgQuery "resources | where type in~ ('microsoft.recoveryservices/vaults','microsoft.dataprotection/backupvaults') | extend sd=tostring(coalesce(properties.securitySettings.softDeleteSettings.softDeleteState, properties.securitySettings.softDeleteSettings.state)) | where sd in~ ('Disabled','Off') | project name, resourceGroup, subscriptionId, id, sd")
    foreach ($v in $bkv) { Add-Exposure 'High' 'Backup vault with soft delete disabled' 'T1490' $v.name $v.resourceGroup $v.subscriptionId "soft delete $($v.sd)" $v.id }
    Add-Coverage 'Azure Resource Graph: backup vault soft delete' 'OK' -Records @($bkv).Count -Note 'Only vaults where soft delete is explicitly Disabled are reported. Vaults that do not expose the setting are not judged.'
  } catch { Add-Coverage 'Azure Resource Graph: backup vault soft delete' 'Missing' -Note "Query failed: $($_.Exception.Message). Backup vaults with soft delete disabled are not listed." }
  $expSev = @{ High = 0; Medium = 1 }
  $expRows = @($exp | Sort-Object @{ Expression = { $expSev["$($_.Severity)"] } }, Check, Name)
  Save-Csv 'azure_exposure_findings' $expRows
  Write-Host "Azure resource exposure findings: High $(@($expRows | Where-Object { $_.Severity -eq 'High' }).Count), Medium $(@($expRows | Where-Object { $_.Severity -eq 'Medium' }).Count). First 60 (all in azure_exposure_findings.csv):" -ForegroundColor Yellow
  $expRows | Select-Object -First 60 | Format-Table Severity, Check, Name, ResourceGroup, Detail -AutoSize -Wrap
  $State.Find['Azure exposure findings: High']   = @($expRows | Where-Object { $_.Severity -eq 'High' }).Count
  $State.Find['Azure exposure findings: Medium'] = @($expRows | Where-Object { $_.Severity -eq 'Medium' }).Count
}

# =====================================================================
Invoke-Section '9. Indicators of compromise (read-only detections)' {

  # ---- A. Entra audit log rules (first matching rule wins; only successful events) ----
  # Severity policy: existing rules keep the grade this script always gave them. New rules follow the Breach Hunt CHECKS.md,
  # except where this script already grades an analogous check lower, in which case the analog is followed. Deviations:
  #  - 'Authentication methods policy' is added to the existing 'Policy or Conditional Access change' rule (Medium, High on
  #    delete or disable) next to security defaults, which main already grades Medium; CHECKS.md says High.
  #  - 'Conditional Access policy' changes stay Medium (CHECKS.md says High) because main graded them Medium before.
  #  - 'Cross-tenant access setting changed' is High as in CHECKS.md; main also grades its analog 'Add partner to company' High.
  #  - 'Temporary Access Pass created' is High as in CHECKS.md; main grades the analog 'Admin changed a user's MFA methods' High.
  #  - Generic 'group membership added' (Low in CHECKS.md) is not reported at all, to keep noise down; only role-holding groups are.
  # Rule fields: Esc = text in the activity or changed values that raises the grade to High; PrivEsc = High when a target is a
  # privileged account; Need = 'Group' (only fires when a target is a role-holding group from 3c) or 'Priv' (only fires when a
  # target is a privileged account). A rule whose Need is not met is skipped, so a later rule can still match.
  $auditRules = @(
    @{ Sev = 'High';   Cat = 'Federation / domain trust change';        Mitre = 'T1484.002'; Rx = 'Set domain authentication|Set federation settings|Add unverified domain|Add verified domain|Set DirSyncEnabled|Add partner to company' }
    @{ Sev = 'High';   Cat = 'Federated identity credential on app';    Mitre = 'T1098.001'; Rx = 'federated identity credential|federatedIdentityCredential' }
    @{ Sev = 'High';   Cat = 'Temporary Access Pass created';           Mitre = 'T1556.006'; Rx = 'Temporary Access Pass|temporaryAccessPass' }
    @{ Sev = 'High';   Cat = 'Admin changed a user''s MFA methods';     Mitre = 'T1556.006'; Rx = 'Admin registered security info|Admin updated security info|Admin deleted security info|Update StrongAuthenticationMethod|Disable Strong Authentication'; PrivEsc = $true }
    @{ Sev = 'Medium'; Cat = 'Credential added to app or service principal'; Mitre = 'T1098.001'; Rx = 'Add service principal credentials|Update application . Certificates and secrets management|Add key credential|Add password' }
    @{ Sev = 'Medium'; Cat = 'Directory role membership change';       Mitre = 'T1098.003'; Rx = 'Add (eligible |scoped )?member to role'; Esc = $PrivilegedEntraRegex }
    @{ Sev = 'High';   Cat = 'Member added to a role-holding group';    Mitre = 'T1098.003'; Rx = '^Add member to group$'; Need = 'Group' }
    @{ Sev = 'Medium'; Cat = 'Consent or application permission grant'; Mitre = 'T1528';     Rx = 'Consent to application|Add delegated permission grant|Add app role assignment' }
    @{ Sev = 'High';   Cat = 'Cross-tenant access setting changed';     Mitre = 'T1484.002'; Rx = 'cross-tenant|cross tenant' }
    @{ Sev = 'Medium'; Cat = 'Policy or Conditional Access change';     Mitre = 'T1556.009'; Rx = 'conditional access policy|Update authorization policy|Update policy|Delete policy|Add policy|Update security defaults|named location|authentication methods? policy|authenticationMethodsPolicy'; Esc = 'Delete|disabled|enabledForReportingButNotEnforced' }
    @{ Sev = 'Medium'; Cat = 'Admin password reset';                    Mitre = 'T1098';     Rx = 'Reset password \(by admin\)|Reset user password|Change user password'; PrivEsc = $true }
    @{ Sev = 'Medium'; Cat = 'Device registered or ownership changed'; Mitre = 'T1098.005'; Rx = '^(Add|Register) device|^Update device|registered (owner|users?) to device|Device registration'; PrivEsc = $true }
    @{ Sev = 'Medium'; Cat = 'Account restored or enabled';             Mitre = 'T1098';     Rx = '^(Restore user|Enable account)'; PrivEsc = $true }
    @{ Sev = 'Medium'; Cat = 'New user or guest account';               Mitre = 'T1136.003'; Rx = '^Add user$|Invite external user'; PrivEsc = $true }
    @{ Sev = 'Medium'; Cat = 'Owner added to app or service principal'; Mitre = 'T1098';     Rx = 'Add owner to (application|service principal)' }
    @{ Sev = 'Medium'; Cat = 'App registration or service principal created'; Mitre = 'T1136.003'; Rx = '^Add (application|service principal)$' }
    @{ Sev = 'Medium'; Cat = 'Application or service principal deleted'; Mitre = 'T1070';    Rx = '^((Hard )?Delete (application|service principal)|Remove service principal)$' }
    @{ Sev = 'High';   Cat = 'Update user on a privileged account';     Mitre = 'T1098';     Rx = '^Update user$'; Need = 'Priv' }
    @{ Sev = 'High';   Cat = 'Security info or password change on a privileged account'; Mitre = 'T1556.006'; Rx = 'security info|Reset password \(self-service\)|Change password \(self-service\)'; Need = 'Priv' }
  )
  # Which targets of an audit row are privileged? Uses the privileged principals collected in sections 2 and 3c (not re-read).
  # User: a target that is a privileged user (direct, PIM-eligible or through a role-holding group). Group: the name of a role-holding group target.
  function Get-AuditTargetPriv {
    param($Row)
    $userHit = ''; $groupHit = ''
    foreach ($tgt in @("$($Row.Targets)" -split '; ')) {
      $parts = @($tgt -split '\|')
      $tgtName = "$($parts[0])"; $tgtId = $(if ($parts.Count -gt 1) { "$($parts[1])" } else { '' })
      foreach ($key in @($tgtId, $tgtName)) {
        if (-not $key) { continue }
        $pdHit = $State.PrivDetail[$key.ToLower()]
        if ($pdHit -and $pdHit.Type -eq 'group') { if (-not $groupHit) { $groupHit = "$($pdHit.Name)" } }
        elseif (($pdHit -and $pdHit.Type -eq 'user') -or (Test-Privileged $key)) { if (-not $userHit) { $userHit = $key } }
      }
    }
    return [pscustomobject]@{ User = [bool]$userHit; Group = $groupHit }
  }
  if ($State.PrivDetail.Count -eq 0 -and $State.Priv.Count -eq 0) {
    Add-Coverage 'Audit rules: privileged-target escalation' 'Partial' -Note 'No privileged principals were collected (sections 2 and 3c), so audit events on privileged accounts and role-holding groups are graded as for ordinary targets and the privileged-only rules cannot fire.'
  }
  foreach ($r in $State.AuditRows) {
    if ($r.Result -ne 'success') { continue }
    $tg = $null
    foreach ($rule in $auditRules) {
      if ($r.Activity -notmatch $rule.Rx) { continue }
      if ($rule.Need -or $rule.PrivEsc) { if ($null -eq $tg) { $tg = Get-AuditTargetPriv $r } }
      if ($rule.Need -eq 'Group' -and -not $tg.Group) { continue }
      if ($rule.Need -eq 'Priv' -and -not $tg.User) { continue }
      $sev = $rule.Sev; $why = @()
      if ($rule.Need -eq 'Group') { $why += "role-holding group: $($tg.Group)" }
      if ($rule.PrivEsc -and $tg.User) { $sev = 'High'; $why += 'target is a privileged account' }
      if ($rule.Esc -and ("$($r.Activity) $($r.Changes)" -match $rule.Esc)) { $sev = 'High'; $why += 'high-impact change' }
      if ($r.SuspectIp)      { $sev = 'High'; $why += 'from suspect IP' }
      if ($r.TouchesSuspect) { $sev = 'High'; $why += 'touches suspect principal' }
      $cat = $rule.Cat
      if (Test-Responder $r.InitiatedBy $r.IP) { $sev = 'Info'; $cat = "Responder action: $($rule.Cat)"; $why = @('actor is a responder') }
      Add-Ioc -Severity $sev -Category $cat -Mitre $rule.Mitre -Indicator $r.Activity -Time $r.TimeLocal -Who $r.InitiatedBy -Source 'entra_audit' `
        -Detail ("ip=$($r.IP); targets=$($r.Targets); changes=$($r.Changes); $($why -join ', ')")
      break
    }
  }

  # ---- B. Sign-ins from suspect IPs (collected in section 3) ----
  foreach ($s in @($State.SiRows | Where-Object { $_.ErrorCode -eq 0 })) {
    Add-Ioc -Severity 'High' -Category 'Successful sign-in from suspect IP' -Mitre 'T1078.004' -Indicator $s.IP -Time $s.TimeLocal -Who $s.User -Source 'signins_from_suspect_ips' -Detail "app=$($s.App); resource=$($s.Resource); CA=$($s.CA); $($s.City) $($s.Country)"
  }

  # ---- C. Identity Protection (needs Entra ID P2 and IdentityRiskEvent.Read.All) ----
  try {
    $rd = @(Get-GraphPaged -Url "$Graph/identityProtection/riskDetections" -Params @("`$filter=detectedDateTime ge $SinceIso", '$top=200') -MaxPages 10)
    $rdCapped = [bool]$State.LastTruncated
    foreach ($d in $rd) {
      $sev = switch ("$($d.riskLevel)") { 'high' { 'High' } 'medium' { 'Medium' } default { 'Low' } }
      $rdCat = 'Identity Protection risk detection'
      $rdResp = Test-Responder "$($d.userPrincipalName)" "$($d.ipAddress)"
      if ($rdResp) { $sev = 'Info'; $rdCat = "Responder activity: $rdCat" }
      elseif ("$($d.riskLevel)" -eq 'high') { Add-Lead Account "$($d.userPrincipalName)" "Identity Protection high-risk detection: $($d.riskEventType)" }
      Add-Ioc -Severity $sev -Category $rdCat -Mitre 'T1078.004' -Indicator $d.riskEventType -Time (ConvertTo-Local $d.detectedDateTime) -Who $d.userPrincipalName -Source 'risk_detections' -Detail "ip=$($d.ipAddress); state=$($d.riskState); $($d.location.city) $($d.location.countryOrRegion)"
    }
    Save-Csv 'risk_detections' ($rd | ForEach-Object { [pscustomobject]@{ TimeLocal = (ConvertTo-Local $_.detectedDateTime); User = $_.userPrincipalName; Type = $_.riskEventType; Level = $_.riskLevel; State = $_.riskState; IP = $_.ipAddress; City = $_.location.city; Country = $_.location.countryOrRegion } })
    Write-Host "Identity Protection risk detections in window: $($rd.Count)"
    Add-Coverage 'Identity Protection risk detections' $(if ($rdCapped) { 'Partial' } else { 'OK' }) -Records $rd.Count -Note $(if ($rdCapped) { 'Page cap reached (10 pages of 200).' } else { '' }) -From $SinceIso
  } catch { Write-Host "  risk detections unavailable (needs Entra ID P2 and a reader role): $($_.Exception.Message)" -ForegroundColor DarkYellow; Add-Coverage 'Identity Protection risk detections' 'Missing' -Note 'Needs Entra ID P2 and IdentityRiskEvent.Read.All.' -From $SinceIso }
  try {
    $ru = @(Get-GraphPaged -Url "$Graph/identityProtection/riskyUsers" -Params @("`$filter=riskState eq 'atRisk' or riskState eq 'confirmedCompromised'", '$top=200') -MaxPages 5)
    Add-Coverage 'Identity Protection risky users' $(if ($State.LastTruncated) { 'Partial' } else { 'OK' }) -Records $ru.Count -Note $(if ($State.LastTruncated) { 'Page cap reached (5 pages of 200).' } else { '' })
    foreach ($u in $ru) {
      $sev = if ($u.riskState -eq 'confirmedCompromised' -or $u.riskLevel -eq 'high') { 'High' } else { 'Medium' }
      $ruCat = 'Risky user'
      $ruResp = Test-Responder "$($u.userPrincipalName)" ''
      if ($ruResp) { $sev = 'Info'; $ruCat = "Responder activity: $ruCat" }
      elseif ($u.riskState -eq 'confirmedCompromised' -or $u.riskLevel -eq 'high') { Add-Lead Account "$($u.userPrincipalName)" "Identity Protection: $($u.riskState)/$($u.riskLevel)" }
      Add-Ioc -Severity $sev -Category $ruCat -Mitre 'T1078.004' -Indicator "$($u.riskState)/$($u.riskLevel)" -Time (ConvertTo-Local $u.riskLastUpdatedDateTime) -Who $u.userPrincipalName -Source 'risky_users' -Detail "risk detail=$($u.riskDetail)"
      if ($u.riskState -eq 'confirmedCompromised') { $State.Sug.Add("# az rest --method post --url `"$Graph/users/$($u.userPrincipalName)/revokeSignInSessions`"   # confirmedCompromised in Identity Protection; also reset password and re-register MFA") }
    }
    Write-Host "Risky users (atRisk or confirmedCompromised): $($ru.Count)"
  } catch {
    Write-Host "  risky users unavailable: $($_.Exception.Message)" -ForegroundColor DarkYellow
    Add-Coverage 'Identity Protection risky users' 'Missing' -Note 'Needs Entra ID P2 and IdentityRiskyUser.Read.All. An empty risky-user list here does not mean no user is at risk.'
  }

  # ---- E. Application permissions actually granted, with the highest-impact roles ----
  $hiRisk = 'Directory\.ReadWrite\.All|RoleManagement\.ReadWrite|Application\.ReadWrite\.All|AppRoleAssignment\.ReadWrite\.All|Mail\.ReadWrite|Mail\.Send|MailboxSettings\.ReadWrite|Files\.ReadWrite\.All|Sites\.FullControl\.All|User\.ReadWrite\.All|Policy\.ReadWrite|Group\.ReadWrite\.All|full_access_as_app|Exchange\.ManageAsApp|EWS\.AccessAsUser\.All|UserAuthenticationMethod\.ReadWrite\.All|PrivilegedAccess\.ReadWrite'
  $resApps = [ordered]@{ '00000003-0000-0000-c000-000000000000' = 'Microsoft Graph'; '00000002-0000-0ff1-ce00-000000000000' = 'Exchange Online' }
  $spById = @{}; foreach ($sp in $State.Sps) { $spById["$($sp.id)".ToLower()] = $sp }
  $hiAppIds = @{}
  $permRows = @(); $permFail = @()
  foreach ($k in $resApps.Keys) {
    try {
      $rsp = Get-GraphOne "$Graph/servicePrincipals(appId='$k')?`$select=id,appRoles"
      if (-not $rsp.id) { $permFail += $resApps[$k]; continue }
      $roleName = @{}; foreach ($rr in @($rsp.appRoles)) { $roleName["$($rr.id)"] = $rr.value }
      foreach ($a in @(Get-GraphPaged -Url "$Graph/servicePrincipals/$($rsp.id)/appRoleAssignedTo" -Params @('$top=999') -MaxPages 20)) {
        $role = if ($roleName.ContainsKey("$($a.appRoleId)")) { $roleName["$($a.appRoleId)"] } else { "$($a.appRoleId)" }
        if ($role -notmatch $hiRisk) { continue }
        $pid2 = "$($a.principalId)".ToLower()
        if ($spById.ContainsKey($pid2) -and $spById[$pid2].appId) { $hiAppIds["$($spById[$pid2].appId)".ToLower()] = 1 }
        $granted = Test-Since $a.createdDateTime
        $newish = ($State.NewIds.ContainsKey($pid2) -or (Test-Flagged $pid2))
        $sev = if ($granted -or $newish) { 'High' } else { 'Low' }
        $permRows += [pscustomobject]@{ Severity = $sev; Principal = $a.principalDisplayName; PrincipalId = $a.principalId; Resource = $resApps[$k]; Role = $role; GrantedLocal = (ConvertTo-Local $a.createdDateTime); GrantedInWindow = $granted; NewOrSuspectPrincipal = $newish }
        Add-Ioc -Severity $sev -Category 'High-impact application permission' -Mitre 'T1098.003' -Indicator "$($resApps[$k]): $role" -Time (ConvertTo-Local $a.createdDateTime) -Who $a.principalDisplayName -Source 'app_high_risk_permissions' -Detail "granted in window=$granted; new or suspect principal=$newish; principal id=$($a.principalId)"
      }
    } catch { Write-Host "  app permissions ($($resApps[$k])): $($_.Exception.Message)" -ForegroundColor DarkYellow; $permFail += $resApps[$k] }
  }
  Add-Coverage 'Application permissions on Microsoft Graph and Exchange Online' $(if ($permFail.Count -gt 0) { 'Partial' } else { 'OK' }) -Records $permRows.Count -Note $(if ($permFail.Count -gt 0) { "Could not read: $($permFail -join ', '). Needs Application.Read.All. Records = high-impact assignments found." } else { 'Records = high-impact assignments found.' })
  Save-Csv 'app_high_risk_permissions' $permRows
  Write-Host "High-impact application permissions held: $($permRows.Count) ($(@($permRows | Where-Object { $_.Severity -eq 'High' }).Count) granted in window or to new/suspect principals)"

  # ---- F. Long-lived secrets (attackers set far-future expiry, especially if the app management policy was weakened) ----
  foreach ($ap in $State.Apps) {
    foreach ($c in (@($ap.passwordCredentials) + @($ap.keyCredentials))) {
      if (-not $c) { continue }
      try { $days = (([datetimeoffset]$c.endDateTime) - ([datetimeoffset]$c.startDateTime)).TotalDays } catch { continue }
      if ($days -gt 730) {
        $new = Test-Since $c.startDateTime
        Add-Ioc -Severity $(if ($new) { 'High' } else { 'Low' }) -Category 'Long-lived app credential (over 2 years)' -Mitre 'T1098.001' -Indicator $ap.displayName -Time (ConvertTo-Local $c.startDateTime) -Who $ap.appId -Source 'applications' -Detail "lifetime=$([int]$days) days; credential '$($c.displayName)'; keyId=$($c.keyId); added in window=$new"
      }
    }
  }

  # ---- G. Federated identity credentials (a login path that needs no secret) on apps worth a look ----
  $fedAll = @($State.Apps | Where-Object { $State.NewIds.ContainsKey("$($_.id)".ToLower()) -or (Test-Flagged $_.id) -or (Test-Flagged $_.appId) -or $hiAppIds.ContainsKey("$($_.appId)".ToLower()) })
  $fedTargets = @($fedAll | Select-Object -First 80)
  $fedCount = 0; $fedFail = 0
  foreach ($ap in $fedTargets) {
    try {
      $fic = Get-GraphOne "$Graph/applications/$($ap.id)/federatedIdentityCredentials"
      if (-not $fic) { $fedFail++ }
      foreach ($f in @($fic.value)) {
        $fedCount++
        $hot = ($State.NewIds.ContainsKey("$($ap.id)".ToLower()) -or (Test-Flagged $ap.id) -or (Test-Flagged $ap.appId))
        Add-Ioc -Severity $(if ($hot) { 'High' } else { 'Medium' }) -Category 'Federated identity credential on app' -Mitre 'T1098.001' -Indicator $ap.displayName -Who $ap.appId -Source 'applications' -Detail "issuer=$($f.issuer); subject=$($f.subject); name=$($f.name). Confirm the issuer and subject belong to you."
      }
    } catch { }
  }
  Write-Host "Federated identity credentials found on $($fedTargets.Count) inspected app(s): $fedCount"
  $fedNote = @()
  if ($fedAll.Count -gt 80) { $fedNote += "only the first 80 of $($fedAll.Count) candidate apps were inspected" }
  if ($fedFail -gt 0) { $fedNote += "$fedFail app(s) could not be read" }
  Add-Coverage 'Federated identity credentials on apps' $(if ($fedNote.Count -gt 0) { 'Partial' } else { 'OK' }) -Records $fedTargets.Count -Note ($fedNote -join '; ')

  # ---- H. Tenant configuration ----
  try {
    $authz = Get-GraphOne "$Graph/policies/authorizationPolicy"
    if ($authz) { Add-Coverage 'Authorization policy (user consent)' 'OK' -Records 1 }
    else { Add-Coverage 'Authorization policy (user consent)' 'Missing' -Note 'Could not be read. Needs Policy.Read.All. Whether users can consent to any app is unknown.' }
    $assigned = @($authz.defaultUserRolePermissions.permissionGrantPoliciesAssigned)
    if (@($assigned | Where-Object { "$_" -match 'microsoft-user-default-legacy' }).Count -gt 0) {
      Add-Ioc -Severity 'Medium' -Category 'Users can consent to any app' -Mitre 'T1528' -Indicator 'permissionGrantPoliciesAssigned' -Source 'authorizationPolicy' -Detail 'Legacy user consent policy is assigned: any user can grant any app access to their data. Restrict to verified publishers and low-risk permissions.'
    }
  } catch { Write-Host "  authorization policy: $($_.Exception.Message)" -ForegroundColor DarkYellow }
  try {
    $domList = @(Get-GraphPaged -Url "$Graph/domains" -MaxPages 5)
    Add-Coverage 'Domains' 'OK' -Records $domList.Count
    $State.Domains = $domList   # kept for the snapshot in section 9c (no re-read)
    foreach ($d in $domList) {
      if ($d.authenticationType -eq 'Federated') {
        Add-Ioc -Severity 'Medium' -Category 'Federated domain' -Mitre 'T1484.002' -Indicator $d.id -Source 'domains' -Detail 'Sign-in for this domain is delegated to an external identity provider. Confirm the issuer is yours; a rogue federation trust allows forged tokens for any user.'
      }
    }
  } catch {
    Write-Host "  domains: $($_.Exception.Message)" -ForegroundColor DarkYellow
    Add-Coverage 'Domains' 'Missing' -Note 'Could not be read. Federated domains (a forged-token path) are not checked.'
  }
  try {
    $nlList = @(Get-GraphPaged -Url "$Graph/identity/conditionalAccess/namedLocations" -MaxPages 5)
    Add-Coverage 'Conditional Access named locations' $(if ($State.LastTruncated) { 'Partial' } else { 'OK' }) -Records $nlList.Count -Note $(if ($State.LastTruncated) { 'Page cap reached (5 pages).' } else { '' })
    $State.NamedLocations = $nlList   # kept for the snapshot in section 9c (no re-read)
    foreach ($n in $nlList) {
      $changed = (Test-Since $n.modifiedDateTime) -or (Test-Since $n.createdDateTime)
      if (-not $changed) { continue }
      $rng = (@($n.ipRanges | ForEach-Object { $_.cidrAddress }) -join ', ')
      Add-Ioc -Severity $(if ($n.isTrusted) { 'High' } else { 'Medium' }) -Category 'Named location created or changed' -Mitre 'T1556.009' -Indicator $n.displayName -Time (ConvertTo-Local $n.modifiedDateTime) -Source 'namedLocations' -Detail "trusted=$($n.isTrusted); ranges=$rng. A trusted location can exempt an attacker IP address from MFA."
    }
  } catch {
    Write-Host "  named locations: $($_.Exception.Message)" -ForegroundColor DarkYellow
    Add-Coverage 'Conditional Access named locations' 'Missing' -Note 'Could not be read. New trusted locations that exempt an attacker IP from MFA are not checked.'
  }

  # ---- I. Azure control-plane: defence evasion, code execution, key access (activity log) ----
  # Read once through Get-ActivityLog (Administrative events, Succeeded and Failed). Failed attempts are reported with
  # "(failed attempt)" in the category. First matching rule wins. Existing rules keep their grade. Grades of the new rules follow the
  # Breach Hunt CHECKS.md, except where this script already grades an analog lower:
  #  - VM Run Command and VM extension writes stay Medium (CHECKS.md says High) because main graded 'Command run on a VM' Medium.
  #  - NSG rule writes stay Low (main); NSG and rule deletes are added to that Low rule. Only public IP, NIC and Bastion changes are Medium.
  $azRules = @(
    @{ Sev = 'High';   Cat = 'Elevate access to root scope';         Mitre = 'T1098.003'; Rx = 'Microsoft\.Authorization/elevateAccess' }
    @{ Sev = 'High';   Cat = 'Role assignment written or deleted';   Mitre = 'T1098.003'; Rx = 'Microsoft\.Authorization/roleAssignments/(write|delete)' }
    @{ Sev = 'High';   Cat = 'Diagnostic setting or alert deleted'; Mitre = 'T1562.008'; Rx = 'Microsoft\.Insights/diagnosticSettings/delete|Microsoft\.Insights/(activityLogAlerts|metricAlerts|scheduledQueryRules)/delete|Microsoft\.OperationalInsights/workspaces/delete' }
    @{ Sev = 'High';   Cat = 'Disk or snapshot export (SAS URL created)'; Mitre = 'T1530'; Rx = 'Microsoft\.Compute/(disks|snapshots)/beginGetAccess/action' }
    @{ Sev = 'High';   Cat = 'Backup restored or deleted, or vault security changed'; Mitre = 'T1490'; Rx = 'Microsoft\.RecoveryServices/.*(restore/action|protectedItems/delete|vaults/delete|backupconfig/write)' }
    @{ Sev = 'Medium'; Cat = 'Defender for Cloud setting changed';   Mitre = 'T1562.001'; Rx = 'Microsoft\.Security/(securityContacts/delete|pricings/write|autoProvisioningSettings/write|workspaceSettings/write)' }
    @{ Sev = 'Medium'; Cat = 'Policy assignment or lock removed';    Mitre = 'T1562';     Rx = 'Microsoft\.Authorization/(policyAssignments|locks)/delete' }
    @{ Sev = 'Medium'; Cat = 'Command run on a VM';                  Mitre = 'T1651';     Rx = 'Microsoft\.Compute/virtualMachines/(runCommand/action|runCommands/write|extensions/write)' }
    @{ Sev = 'Medium'; Cat = 'Storage account keys or SAS requested'; Mitre = 'T1552';    Rx = '/(listKeys|listAccountSas|listServiceSas|regenerateKey)/action' }
    @{ Sev = 'Medium'; Cat = 'Key Vault access policy written';      Mitre = 'T1098';     Rx = 'Microsoft\.KeyVault/vaults/accessPolicies/write' }
    @{ Sev = 'Low';    Cat = 'Network security group rule written'; Mitre = 'T1562.007'; Rx = 'Microsoft\.Network/networkSecurityGroups/(securityRules/)?(write|delete)' }
    @{ Sev = 'Medium'; Cat = 'Public IP, network interface or Bastion changed'; Mitre = 'T1562.007'; Rx = 'Microsoft\.Network/(publicIPAddresses|networkInterfaces|bastionHosts)/(write|delete)' }
    @{ Sev = 'Medium'; Cat = 'Automation runbook, job, webhook, schedule or Logic App written'; Mitre = 'T1059'; Rx = 'Microsoft\.Automation/automationAccounts/(runbooks|jobs|webhooks|schedules)/|Microsoft\.Logic/workflows/write' }
    @{ Sev = 'Medium'; Cat = 'Managed identity or federated credential written'; Mitre = 'T1098.001'; Rx = 'Microsoft\.ManagedIdentity/userAssignedIdentities(/federatedIdentityCredentials)?/write' }
    @{ Sev = 'Low';    Cat = 'VM created, changed or deleted';      Mitre = 'T1578';     Rx = 'Microsoft\.Compute/virtualMachines/(write|delete)' }
    @{ Sev = 'Low';    Cat = 'Resource group written';               Mitre = 'T1578';     Rx = 'Microsoft\.Resources/subscriptions/resourceGroups/write' }
  )
  $azAll = @(Get-ActivityLog)
  $azMatched = New-Object System.Collections.Generic.List[object]
  foreach ($e in $azAll) {
    foreach ($rule in $azRules) {
      if ("$($e.Op)" -notmatch $rule.Rx) { continue }
      $azMatched.Add([pscustomobject]@{ E = $e; Rule = $rule })
      break
    }
  }
  Resolve-Ids ($azMatched | ForEach-Object { $_.E.Caller })
  $azHits = 0; $elevSeen = @{}
  foreach ($h in $azMatched) {
    $e = $h.E; $rule = $h.Rule
    $sev = $rule.Sev; $why = ''; $cat = $rule.Cat
    if ($e.Status -eq 'Failed') { $cat = "$cat (failed attempt)" }
    if ((Test-Flagged $e.Caller) -or ($e.Ip -and ($SuspectIps -contains $e.Ip))) { $sev = 'High'; $why = '; caller or IP is suspect' }
    # Responder actions (for example your own role removals) are labelled Info, like the audit and sign-in rules.
    if (Test-Responder $e.Caller $e.Ip) { $sev = 'Info'; $cat = "Responder action: $cat"; $why = '; actor is a responder' }
    Add-Ioc -Severity $sev -Category $cat -Mitre $rule.Mitre -Indicator $e.Op -Time (ConvertTo-Local $e.Time) -Who (Resolve-Label $e.Caller) -Source "activity log: $($e.SubName)" -Detail "ip=$($e.Ip); resource=$($e.ResourceId); status=$($e.Status)$why"
    if ("$($e.Op)" -match 'elevateAccess') { $elevSeen["$($e.Caller)|$($e.Time)".ToLower()] = 1 }
    $azHits++
  }
  Write-Host "Azure control-plane indicator events: $azHits"

  # ---- I2. Tenant-level elevateAccess events (not visible in any subscription's log). Needs Reader at root, so usually needs -ElevateAccess first.
  # [UNVERIFIED against a live tenant] Reads microsoft.insights/eventtypes/management/values for Microsoft.Authorization, up to 10 pages.
  try {
    $elevUrl = "$Arm/providers/microsoft.insights/eventtypes/management/values?api-version=2015-04-01&`$filter=" + [uri]::EscapeDataString("eventTimestamp ge '$SinceIso' and resourceProvider eq 'Microsoft.Authorization'")
    $elevPage = 0; $elevRead = 0; $elevNew = 0
    do {
      $elevRaw = az rest --method get --url $elevUrl -o json 2>$null
      if ($LASTEXITCODE -ne 0 -or -not $elevRaw) { throw 'the tenant-level activity log could not be read (needs Reader at the root scope; run with -ElevateAccess as a Global Administrator)' }
      $elevResp = ($elevRaw | Out-String) | ConvertFrom-Json
      foreach ($ee in @($elevResp.value)) {
        $elevRead++
        $eStatus = "$($ee.status.value)"
        if ("$($ee.operationName.value)" -notmatch 'elevateAccess' -or ($eStatus -ne 'Succeeded' -and $eStatus -ne 'Failed')) { continue }
        $eIp = "$($ee.httpRequest.clientIpAddress)"
        if ($elevSeen.ContainsKey("$($ee.caller)|$($ee.eventTimestamp)".ToLower())) { continue }
        $eCat = 'Elevate access to root scope'
        if ($eStatus -eq 'Failed') { $eCat = "$eCat (failed attempt)" }
        $eSev = 'High'
        if (Test-Responder "$($ee.caller)" $eIp) { $eSev = 'Info'; $eCat = "Responder action: $eCat" }
        Add-Ioc -Severity $eSev -Category $eCat -Mitre 'T1098.003' -Indicator "$($ee.operationName.value)" -Time (ConvertTo-Local $ee.eventTimestamp) -Who "$($ee.caller)" -Source 'activity log: tenant level' -Detail "ip=$eIp; status=$eStatus; resource=$($ee.resourceId)"
        $elevNew++
      }
      $elevUrl = $elevResp.nextLink; $elevPage++
    } while ($elevUrl -and $elevPage -lt 10)
    Add-Coverage 'Azure tenant-level activity log (elevateAccess)' $(if ($elevUrl) { 'Partial' } else { 'OK' }) -Records $elevRead -Note $(if ($elevUrl) { 'Page cap reached (10 pages); older Microsoft.Authorization events were not read.' } else { '' }) -From $SinceIso
    $State.Find['elevateAccess events reported (tenant level)'] = $elevNew
  } catch {
    Write-Host "  elevateAccess events: $($_.Exception.Message)" -ForegroundColor DarkYellow
    Add-Coverage 'Azure tenant-level activity log (elevateAccess)' 'Missing' -Note "$($_.Exception.Message). Elevations of access to the tenant root are not checked here." -From $SinceIso
  }

  # ---- J. GPU and very large VMs created in the window (resource hijacking) ----
  try {
    $vm = @(Invoke-ArgQuery "resources | where type =~ 'microsoft.compute/virtualmachines' | extend size=tostring(properties.hardwareProfile.vmSize), created=todatetime(properties.timeCreated) | where created >= datetime($SinceIso) | where size startswith 'Standard_N' or toint(extract('^Standard_[A-Za-z]+([0-9]+)', 1, size)) >= 32 | project name, resourceGroup, subscriptionId, size, location, created=tostring(created), id")
    foreach ($v in $vm) {
      Add-Ioc -Severity 'Medium' -Category 'GPU or very large VM created in window' -Mitre 'T1496' -Indicator "$($v.name) ($($v.size))" -Time (ConvertTo-Local $v.created) -Source 'resource graph' -Detail "rg=$($v.resourceGroup); sub=$($v.subscriptionId); location=$($v.location); id=$($v.id)"
    }
    Write-Host "GPU or very large VMs created in window: $($vm.Count)"
  } catch {
    Write-Host "  VM sizes: $($_.Exception.Message)" -ForegroundColor DarkYellow
    Add-Coverage 'Azure Resource Graph: GPU or very large VMs' 'Missing' -Note 'Query failed. Resource hijacking by new GPU or large VMs is not checked.'
  }

  # ---- K. Saved runbook code: static pattern scan (text only, nothing is executed) ----
  $rbFiles = @(Get-ChildItem -Path $Out -Filter 'runbook_*.txt' -ErrorAction SilentlyContinue)
  $rbPatterns = @(
    @{ Sev = 'High';   Cat = 'Cryptominer reference';              Mitre = 'T1496';     Rx = 'xmrig|stratum\+tcp|minexmr|nanopool|supportxmr|cryptonight|monero|coinhive|ethminer' }
    @{ Sev = 'High';   Cat = 'Exfiltration or C2 service';         Mitre = 'T1567';     Rx = 'pastebin\.com|transfer\.sh|ngrok|discord(app)?\.com/api/webhooks|api\.telegram\.org|webhook\.site|requestbin|interact\.sh|burpcollaborator' }
    @{ Sev = 'High';   Cat = 'Creates identities or credentials';  Mitre = 'T1098.001'; Rx = 'New-AzADServicePrincipal|New-AzADAppCredential|New-MgApplication|New-MgServicePrincipal|Add-MgApplicationPassword|az ad (app|sp) (create|credential)' }
    @{ Sev = 'High';   Cat = 'Grants roles';                       Mitre = 'T1098.003'; Rx = 'New-AzRoleAssignment|az role assignment create|New-MgRoleManagement|Add-MgDirectoryRoleMember' }
    @{ Sev = 'Medium'; Cat = 'Reads secrets or keys';              Mitre = 'T1552';     Rx = 'Get-AzKeyVaultSecret|az keyvault secret (show|list)|Get-AzStorageAccountKey|az storage account keys list' }
    @{ Sev = 'Medium'; Cat = 'Downloads content';                  Mitre = 'T1105';     Rx = 'Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile|Start-BitsTransfer|\bwget\b|\bcurl\b' }
    @{ Sev = 'Medium'; Cat = 'Obfuscation or dynamic execution';   Mitre = 'T1027';     Rx = 'FromBase64String|-EncodedCommand|Invoke-Expression|\biex\b' }
    @{ Sev = 'Medium'; Cat = 'URL with a raw IP address';          Mitre = 'T1071';     Rx = 'https?://[0-9]{1,3}(\.[0-9]{1,3}){3}' }
    @{ Sev = 'Medium'; Cat = 'Runs commands on VMs';              Mitre = 'T1651';     Rx = 'Invoke-AzVMRunCommand|az vm run-command' }
  )
  foreach ($f in $rbFiles) {
    foreach ($p in $rbPatterns) {
      $m = Select-String -Path $f.FullName -Pattern $p.Rx | Select-Object -First 1
      if ($m) {
        $line = "$($m.Line)".Trim(); if ($line.Length -gt 160) { $line = $line.Substring(0, 160) + '...' }
        Add-Ioc -Severity $p.Sev -Category "Runbook code: $($p.Cat)" -Mitre $p.Mitre -Indicator $f.Name -Source $f.Name -Detail "line $($m.LineNumber): $line"
      }
    }
  }
  Write-Host "Saved runbooks scanned: $($rbFiles.Count)"

  # ---- L. Your own indicator list (-IocFile) ----
  foreach ($t in $IocTerms) {
    $esc = [regex]::Escape($t)
    $rx = if ($t -match '^[0-9.]+$') { "(?<![0-9.])$esc(?![0-9.])" } else { $esc }
    foreach ($r in $State.AuditRows) {
      if ("$($r.IP) $($r.InitiatedBy) $($r.Targets) $($r.Changes)" -match $rx) {
        Add-Ioc -Severity 'High' -Category 'IOC list match: audit log' -Mitre '' -Indicator $t -Time $r.TimeLocal -Who $r.InitiatedBy -Source 'entra_audit' -Detail "$($r.Activity); result=$($r.Result); ip=$($r.IP); targets=$($r.Targets)"
      }
    }
    foreach ($o in (@($State.Apps) + @($State.Sps))) {
      if ("$($o.displayName) $($o.appId) $($o.id)" -match $rx) {
        Add-Ioc -Severity 'High' -Category 'IOC list match: application or service principal' -Indicator $t -Time (ConvertTo-Local $o.createdDateTime) -Who $o.displayName -Source 'applications / servicePrincipals' -Detail "appId=$($o.appId); objectId=$($o.id)"
      }
    }
    foreach ($f in $rbFiles) {
      $m = Select-String -Path $f.FullName -Pattern $rx | Select-Object -First 1
      if ($m) { Add-Ioc -Severity 'High' -Category 'IOC list match: runbook code' -Indicator $t -Source $f.Name -Detail "line $($m.LineNumber)" }
    }
  }
  if ($IocTerms.Count -gt 0) { Write-Host "IOC list: searched $($IocTerms.Count) indicator(s) across audit events, apps, service principals and runbook code." }

  # ---- M. Sign-in behaviour (collected in section 3b) ----
  # Adapted from probablybot/365-toolkit tenant-breach-hunt (MIT License, see file header): the detection ideas, thresholds and
  # error-code lists below (device code, token replay, unusual country, impossible travel, MFA fatigue, spray, failure-then-success).
  # Findings from responder accounts or IPs are downgraded to Info. Leads go to suggested_seeds.txt, never to remediation.
  function Add-SiIoc {
    param([string]$Sev, [string]$Cat, [string]$Mitre, [string]$Ind, $Time, [string]$Upn, [string]$Ip, [string]$Detail)
    if (Test-Responder $Upn $Ip) { $Sev = 'Info'; $Cat = "Responder activity: $Cat" }
    Add-Ioc -Severity $Sev -Category $Cat -Mitre $Mitre -Indicator $Ind -Time (ConvertTo-Local $Time) -Who $Upn -Source 'entra_signins' -Detail "ip=$Ip; $Detail"
  }
  if ($State.SignIns.Count -gt 0) {
    $win  = @($State.SignIns | Where-Object { $_.Time -ge $SinceUtc })
    $ok   = @($win | Where-Object { $_.ErrorCode -eq 0 -and $_.UPN })
    $fail = @($win | Where-Object { $_.ErrorCode -ne 0 })
    $toolUa = 'python-requests|python/|aiohttp|axios|node-fetch|go-http-client|okhttp|curl/|wget/|libwww|httpclient'
    Write-Host "Sign-in analysis: $($win.Count) sign-ins in window ($($ok.Count) successful, $($fail.Count) failed); home countries: $($State.HomeSet -join ', ')"

    # Device code flow: a common token-phishing method (also used by CLI tools and shared devices).
    $ok | Where-Object { $_.Protocol -eq 'deviceCode' } | Group-Object UPN, IP | ForEach-Object {
      $x = @($_.Group | Sort-Object Time); $f = $x[0]
      Add-SiIoc 'High' 'Device code sign-in' 'T1528' $f.App $f.Time $f.UPN $f.IP "$($f.City),$($f.Country) count=$($x.Count). Used in token phishing; also used legitimately by CLI tools."
      if (-not (Test-Home $f.Country) -or -not (Test-InBaseline $f.UPN $f.Country)) { Add-Lead Ip $f.IP "device code sign-in for $($f.UPN) from unusual location" $f.UPN; Add-Lead Account $f.UPN 'device code sign-in from unusual location' }
    }

    # One session ID used from several countries: stolen token or cookie.
    $ok | Where-Object { $_.SessionId } | Group-Object SessionId | ForEach-Object {
      $countries = @($_.Group | ForEach-Object { $_.Country } | Where-Object { $_ } | Select-Object -Unique)
      if ($countries.Count -lt 2) { return }
      $x = @($_.Group | Sort-Object Time); $f = $x[0]
      Add-SiIoc 'High' 'One session used from several countries (token replay)' 'T1539' "session $($_.Name)" $f.Time $f.UPN '' "countries=$($countries -join ','); ips=$(Format-Ips $x)"
      Add-Lead Account $f.UPN 'session token used from several countries'
      foreach ($s in $x) { if (-not (Test-Home $s.Country) -or -not (Test-InBaseline $s.UPN $s.Country)) { Add-Lead Ip $s.IP "replayed session of $($s.UPN) ($($s.Country))" $s.UPN } }
    }

    # Successful sign-ins that Microsoft scored as risky.
    $ok | Where-Object { $_.Risk -in 'high', 'medium' } | Group-Object UPN, IP | ForEach-Object {
      $x = @($_.Group | Sort-Object Time); $f = $x[0]
      Add-SiIoc $(if ($f.Risk -eq 'high') { 'High' } else { 'Medium' }) "Successful sign-in with $($f.Risk) risk" 'T1078.004' $f.App $f.Time $f.UPN $f.IP "$($f.Country) count=$($x.Count)"
      if ($f.Risk -eq 'high') { Add-Lead Ip $f.IP "high-risk successful sign-in for $($f.UPN)" $f.UPN; Add-Lead Account $f.UPN 'high-risk successful sign-in' }
    }

    # Unusual country: outside learned home countries, or first seen for this user in the incident window.
    $ok | Where-Object { $_.Country -and (-not (Test-Home $_.Country) -or -not (Test-InBaseline $_.UPN $_.Country)) } | Group-Object UPN, Country | ForEach-Object {
      $x = @($_.Group | Sort-Object Time); $f = $x[0]
      $outsideHome = -not (Test-Home $f.Country); $newForUser = -not (Test-InBaseline $f.UPN $f.Country)
      $why = @(); if ($outsideHome) { $why += 'outside home countries' }; if ($newForUser) { $why += 'new for this user since the baseline' }
      Add-SiIoc $(if ((Test-Privileged $f.UPN) -and $outsideHome) { 'High' } else { 'Medium' }) "Successful sign-in from unusual country ($($why -join '; '))" 'T1078.004' $f.Country $f.Time $f.UPN $f.IP "ips=$(Format-Ips $x); apps=$(Format-Apps $x); count=$($x.Count)"
    }

    # Admins signing in interactively without MFA.
    $ok | Where-Object { $_.Type -eq 'interactiveUser' -and $_.AuthReq -eq 'singleFactorAuthentication' -and (Test-Privileged $_.UPN) } | Group-Object UPN, App | ForEach-Object {
      $x = @($_.Group | Sort-Object Time); $f = $x[0]
      Add-SiIoc 'Medium' 'Admin interactive sign-in without MFA' 'T1078.004' $f.App $x[-1].Time $f.UPN $f.IP "count=$($x.Count); ips=$(Format-Ips $x)"
    }

    # Scripted or tool user agents used by token-theft kits.
    $ok | Where-Object { $_.UserAgent -match $toolUa } | Group-Object UPN, UserAgent | ForEach-Object {
      $x = @($_.Group | Sort-Object Time); $f = $x[0]
      Add-SiIoc $(if (Test-Privileged $f.UPN) { 'High' } else { 'Medium' }) 'Sign-in from a scripting or tool user agent' 'T1078.004' $f.UserAgent $f.Time $f.UPN $f.IP "count=$($x.Count); apps=$(Format-Apps $x)"
    }

    # Impossible travel between consecutive successful sign-ins in different countries (over 1000 km/h, 500 km or more).
    foreach ($upn in @($State.SignInsByUser.Keys)) {
      $pts = @($State.SignInsByUser[$upn] | Where-Object { $_.ErrorCode -eq 0 -and $null -ne $_.Lat -and $null -ne $_.Lon -and $_.IP -and $_.Country })
      $hits = [System.Collections.Generic.List[string]]::new(); $firstHit = $null
      for ($i = 1; $i -lt $pts.Count; $i++) {
        $p1 = $pts[$i - 1]; $p2 = $pts[$i]
        if ($p2.Time -lt $SinceUtc -or $p1.IP -eq $p2.IP -or $p1.Country -eq $p2.Country) { continue }
        $km = Get-DistanceKm $p1.Lat $p1.Lon $p2.Lat $p2.Lon
        if ($km -lt 500) { continue }
        $hrs = [math]::Max(0.05, ($p2.Time - $p1.Time).TotalHours)
        if ($km / $hrs -gt 1000) {
          if (-not $firstHit) { $firstHit = $p2 }
          if ($hits.Count -lt 3) { $hits.Add("$($p1.Country)->$($p2.Country) $([int]$km) km in $([math]::Round($hrs, 1)) h ($($p1.IP) -> $($p2.IP))") }
        }
      }
      if ($firstHit) { Add-SiIoc $(if (Test-Privileged $upn) { 'High' } else { 'Medium' }) 'Impossible travel between successful sign-ins' 'T1078.004' ($hits -join ' | ') $firstHit.Time $upn $firstHit.IP 'Non-interactive sign-ins and VPNs can cause false positives.' }
    }

    # Correct password but MFA not completed, from somewhere the user has never succeeded from.
    $fail | Where-Object { @(50074, 50076, 500121) -contains $_.ErrorCode -and $_.UPN -and $_.IP } | Where-Object {
      $known = $State.Baseline.ContainsKey($_.UPN) -and $State.Baseline[$_.UPN].Ips.ContainsKey($_.IP)
      (-not $known) -and ((-not (Test-Home $_.Country)) -or (-not (Test-InBaseline $_.UPN $_.Country)))
    } | Group-Object UPN, IP | ForEach-Object {
      $x = @($_.Group | Sort-Object Time); $f = $x[0]
      $denied = @($x | Where-Object { $_.ErrorCode -eq 500121 }).Count
      $sev = if ($denied -gt 0 -or $x.Count -ge 3) { 'High' } else { 'Medium' }
      Add-SiIoc $sev 'Correct password, MFA not completed, from unfamiliar location' 'T1110' $f.App $f.Time $f.UPN $f.IP "$($f.City),$($f.Country) attempts=$($x.Count); MFA denied=$denied. The password is likely known to someone else."
      if ($sev -eq 'High') { Add-Lead Ip $f.IP "correct password for $($f.UPN), MFA not completed" $f.UPN; Add-Lead Account $f.UPN 'password appears compromised' }
    }

    # MFA fatigue: 5 or more MFA denials within an hour.
    $fail | Where-Object { $_.ErrorCode -eq 500121 -and $_.UPN } | Group-Object UPN | ForEach-Object {
      $u = $_.Name; $t = @($_.Group | Sort-Object Time); $j = 0; $burst = $null
      for ($i = 0; $i -lt $t.Count; $i++) {
        while (($t[$i].Time - $t[$j].Time) -gt [timespan]::FromMinutes(60)) { $j++ }
        if (($i - $j + 1) -ge 5) { $burst = $t[$i]; break }
      }
      if ($burst) {
        Add-SiIoc 'High' 'MFA fatigue: 5+ MFA failures within an hour' 'T1621' $u $burst.Time $u $burst.IP "ips=$(Format-Ips $t)"
        Add-Lead Account $u 'repeated MFA prompts (push fatigue)'
        $after = @($State.SignInsByUser[$u] | Where-Object { $_.ErrorCode -eq 0 -and $_.Time -gt $burst.Time -and $_.Time -lt $burst.Time.AddHours(2) }) | Select-Object -First 1
        if ($after -and -not (Test-InBaseline $u $after.Country)) {
          Add-SiIoc 'High' 'Success shortly after MFA fatigue burst' 'T1621' $after.App $after.Time $u $after.IP $after.Country
          Add-Lead Ip $after.IP "success after MFA fatigue for $u" $u
        }
      }
    }

    # Password spray, brute force, and success after a failure burst.
    $credFail = @($fail | Where-Object { $_.ErrorCode -in 50126, 50053, 50057, 50055, 50034 })
    $credFail | Where-Object { $_.IP } | Group-Object IP | ForEach-Object {
      $users = @($_.Group | ForEach-Object { $_.UPN } | Where-Object { $_ } | Select-Object -Unique)
      if ($users.Count -ge 10) {
        $t = @($_.Group | Sort-Object Time)
        Add-SiIoc 'High' 'Password spray from one IP' 'T1110.003' $_.Name $t[0].Time '' $_.Name "$($users.Count) accounts targeted; $($_.Count) failures"
        Add-Lead Ip $_.Name "password spray against $($users.Count) accounts"
      }
    }
    $credFail | Where-Object { $_.UPN } | Group-Object UPN | ForEach-Object {
      $u = $_.Name; $t = @($_.Group | Sort-Object Time)
      if ($t.Count -ge $FailedSignInThreshold) { Add-SiIoc 'Medium' 'Repeated failed sign-ins (brute force or lockout)' 'T1110' $u $t[0].Time $u '' "failures=$($t.Count); ips=$(Format-Ips $t)" }
      if ($t.Count -ge 10) {
        $after = @($State.SignInsByUser[$u] | Where-Object { $_.ErrorCode -eq 0 -and $_.Time -gt $t[-1].Time -and $_.Time -lt $t[-1].Time.AddHours(2) }) | Select-Object -First 1
        $knownIp = $after -and $State.Baseline.ContainsKey($u) -and $State.Baseline[$u].Ips.ContainsKey("$($after.IP)")
        if ($after -and (-not (Test-Home $after.Country) -or -not (Test-InBaseline $u $after.Country) -or -not $knownIp)) {
          Add-SiIoc 'High' 'Success shortly after failure burst' 'T1110' $after.App $after.Time $u $after.IP "$($t.Count) failures, then success from $($after.Country)"
          Add-Lead Ip $after.IP "success after failure burst for $u" $u; Add-Lead Account $u 'success after failure burst'
        }
      }
    }

    # Blocked by Conditional Access from outside home countries: shows who is being targeted.
    $fail | Where-Object { $_.ErrorCode -eq 53003 -and $_.UPN -and -not (Test-Home $_.Country) } | Group-Object UPN | ForEach-Object {
      $t = @($_.Group | Sort-Object Time)
      Add-SiIoc 'Low' 'Blocked by Conditional Access from outside home countries' 'T1078.004' $_.Name $t[0].Time $_.Name '' "attempts=$($t.Count); ips=$(Format-Ips $t)"
    }
  } else { Write-Host "Sign-in analysis skipped: no sign-ins were collected (see coverage.csv)." -ForegroundColor DarkYellow }

  # ---- D. Successful legacy-protocol sign-ins (bypass MFA), from the sign-ins collected in 3b (no separate query) ----
  # Medium as before; High when from outside the home countries (CHECKS.md). Outside-home IPs become leads. Responder sign-ins are labelled Info.
  if ($State.SignIns.Count -gt 0) {
    $legacyApps = @('IMAP4', 'POP3', 'Authenticated SMTP', 'Other clients', 'Exchange ActiveSync', 'Exchange Web Services')
    $ls = @($State.SignIns | Where-Object { $_.Time -ge $SinceUtc -and $_.ErrorCode -eq 0 -and $legacyApps -contains "$($_.ClientApp)" })
    $legacyGroups = @($ls | Group-Object UPN, IP, ClientApp | Sort-Object @{ Expression = { if (Test-Home ($_.Group | Select-Object -First 1).Country) { 1 } else { 0 } } })
    foreach ($lg in ($legacyGroups | Select-Object -First 100)) {
      $x = @($lg.Group | Sort-Object Time); $f = $x[0]
      $outside = -not (Test-Home $f.Country)
      Add-SiIoc $(if ($outside) { 'High' } else { 'Medium' }) 'Legacy-protocol sign-in succeeded' 'T1078.004' $f.ClientApp $f.Time $f.UPN $f.IP "$($f.City) $($f.Country); count=$($x.Count)$(if ($outside) { '; outside home countries' })"
      if ($outside) { Add-Lead Ip $f.IP "legacy-protocol sign-in ($($f.ClientApp)) for $($f.UPN) from $($f.Country)" $f.UPN }
    }
    $siCov = @($State.Coverage | Where-Object { $_.Source -eq 'Sign-ins (interactiveUser)' -or $_.Source -eq 'Sign-ins (nonInteractiveUser)' })
    $siCovBad = ($siCov.Count -lt 2) -or (@($siCov | Where-Object { $_.Status -ne 'OK' }).Count -gt 0)
    $legacyNote = @('Derived from the sign-ins collected in section 3b.')
    if ($siCovBad) { $legacyNote += 'Sign-in collection was partial (see the sign-in rows), so some legacy sign-ins may be missing.' }
    if ($legacyGroups.Count -gt 100) { $legacyNote += "Only the first 100 of $($legacyGroups.Count) user, IP and protocol groups were reported (outside-home first)." }
    Add-Coverage 'Legacy-protocol sign-ins' $(if ($siCovBad -or $legacyGroups.Count -gt 100) { 'Partial' } else { 'OK' }) -Records $ls.Count -Note ($legacyNote -join ' ') -From $SignInIso
    Write-Host "Successful legacy-protocol sign-ins in window: $($ls.Count)"
  } else {
    Add-Coverage 'Legacy-protocol sign-ins' $(if ($SkipSignIns) { 'Skipped' } else { 'Missing' }) -Note $(if ($SkipSignIns) { 'Skipped with -SkipSignIns. Successful IMAP, POP, SMTP, EWS and ActiveSync sign-ins are not checked.' } else { 'No sign-ins were collected (see the sign-in rows in coverage.csv). Successful IMAP, POP, SMTP, EWS and ActiveSync sign-ins are not checked.' }) -From $SignInIso
  }

  # Service principal sign-ins: is an app credential added in the window being used?
  if ($State.SpSignIns.Count -gt 0) {
    $State.SpSignIns | Where-Object { $_.Time -ge $SinceUtc -and $_.ErrorCode -eq 0 -and $State.NewCredAppIds.ContainsKey($_.AppId) } | Group-Object AppId, IP | ForEach-Object {
      $x = @($_.Group | Sort-Object Time); $f = $x[0]
      Add-SiIoc 'High' 'App with a credential added in the window is signing in' 'T1078.004' $f.App $f.Time $f.AppId $f.IP "$($f.Country); resource=$($f.Resource); count=$($x.Count). Check whether this is the legitimate workload."
      if (-not (Test-Home $f.Country)) { Add-Lead Ip $f.IP "new app credential used by $($f.App) from $($f.Country)" }
    }
    $State.SpSignIns | Where-Object { $_.Time -ge $SinceUtc -and $_.ErrorCode -eq 0 -and $_.Country -and -not (Test-Home $_.Country) } | Group-Object AppId, Country | ForEach-Object {
      $x = @($_.Group | Sort-Object Time); $f = $x[0]
      $sp = $spById["$($f.SpId)"]
      if ($sp -and $sp.appOwnerOrganizationId -eq $tenantId) {
        Add-SiIoc 'Medium' 'Tenant-owned app signing in from outside home countries' 'T1078.004' $f.App $f.Time $f.AppId $f.IP "$($f.Country); ips=$(Format-Ips $x); count=$($x.Count)"
      }
    }
  }

  # ---- N. Observations the earlier sections wrote only to CSV, promoted to findings ----
  # Every finding below comes from a row in a CSV that already exists (named in Source). The existing CSVs and section counts are unchanged.
  # Per category only the first 50 become findings; the rest stay in the CSV and coverage.csv notes the cap. Responder-caused items are skipped
  # where the audit log shows who did it. Where the audit rules in A already reported the same event (app created, Conditional Access policy
  # changed), it is not reported a second time. Microsoft's own tenants are not treated as third parties. Severities follow CHECKS.md, except
  # that a modified Conditional Access policy is Medium (the audit rule for policy changes is Medium in this script).
  try {
    function Publish-Promoted {
      param([string]$Name, $Items, [string]$Csv)
      $promoted = @($Items | Where-Object { $_ })
      foreach ($it in ($promoted | Select-Object -First 50)) {
        Add-Ioc -Severity $it.Sev -Category $it.Cat -Mitre $it.Mitre -Indicator $it.Ind -Time $it.Time -Who $it.Who -Source $Csv -Detail $it.Detail
      }
      if ($promoted.Count -gt 50) { Add-Coverage "Promoted findings: $Name" 'Partial' -Records $promoted.Count -Note "Only the first 50 of $($promoted.Count) were reported as findings. The rest are in $Csv.csv only." }
    }
    function Test-ResponderText {
      param([string]$Text)
      if (-not $Text) { return $false }
      $tl = $Text.ToLower()
      foreach ($rk in @($State.Responders.Keys)) { if ($tl.Contains("$rk")) { return $true } }
      return $false
    }
    $msTenants = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')
    function Test-ThirdPartySp {
      param($Sp)
      return [bool]($Sp -and $Sp.appOwnerOrganizationId -and $tenantId -and ("$($Sp.appOwnerOrganizationId)" -ne "$tenantId") -and ($msTenants -notcontains "$($Sp.appOwnerOrganizationId)".ToLower()))
    }
    # Which audit events already cover an object, and who did them.
    $auditSeen = @{}
    foreach ($ar in $State.AuditRows) {
      if ($ar.Result -ne 'success') { continue }
      $akind = ''
      if ($ar.Activity -match '^Add (application|service principal)$') { $akind = 'created' }
      elseif ($ar.Activity -match 'conditional access policy') { $akind = 'ca' }
      elseif ($ar.Activity -match 'credential|Certificates and secrets|Add password') { $akind = 'cred' }
      if (-not $akind) { continue }
      foreach ($gm in [regex]::Matches("$($ar.Targets)", '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')) {
        $auditSeen["$akind|$($gm.Value.ToLower())"] = [bool](Test-Responder $ar.InitiatedBy $ar.IP)
      }
    }

    # 1. Role assignments at the tenant root (rbac_root_scope.csv). Your own elevation is skipped.
    $c1 = foreach ($ra in @($State.Root)) {
      if (-not $ra -or $ra.Flag -eq 'YOUR ELEVATION') { continue }
      $raLive = $State.Live["$($ra.PrincipalId)".ToLower()]
      if ((Test-Responder "$($raLive.userPrincipalName)" '') -or (Test-ResponderText "$($ra.Principal)")) { continue }
      [pscustomobject]@{ Sev = 'High'; Cat = 'Role assignment at tenant root scope'; Mitre = 'T1098.003'; Ind = "$($ra.Role)"; Time = ''; Who = "$($ra.Principal)"; Detail = "type=$($ra.Type); flag=$($ra.Flag); assignment=$($ra.AssignmentId)" }
    }
    Publish-Promoted 'root-scope role assignments' $c1 'rbac_root_scope'

    # 2 and 3. Privileged Azure roles granted in the window, and privileged roles held by deleted or foreign principals (rbac_all_subscriptions.csv).
    $c2 = foreach ($ra in @($State.RaRows)) {
      if (-not $ra -or "$($ra.Flags)" -notmatch 'NEW' -or $PrivilegedAzureRoles -notcontains "$($ra.Role)") { continue }
      if (Test-ResponderText "$($ra.CreatedBy)") { continue }
      [pscustomobject]@{ Sev = 'High'; Cat = 'Privileged Azure role assigned in window'; Mitre = 'T1098.003'; Ind = "$($ra.Role)"; Time = "$($ra.CreatedLocal)"; Who = "$($ra.Principal)"; Detail = "scope=$($ra.Scope); createdBy=$($ra.CreatedBy); flags=$($ra.Flags); assignment=$($ra.AssignmentId)" }
    }
    Publish-Promoted 'privileged Azure roles assigned in window' $c2 'rbac_all_subscriptions'
    $c3 = foreach ($ra in @($State.RaRows)) {
      if (-not $ra -or "$($ra.Flags)" -notmatch 'ORPHAN' -or $PrivilegedAzureRoles -notcontains "$($ra.Role)") { continue }
      [pscustomobject]@{ Sev = 'Medium'; Cat = 'Privileged Azure role held by a deleted or foreign principal'; Mitre = 'T1098.003'; Ind = "$($ra.Role)"; Time = "$($ra.CreatedLocal)"; Who = "$($ra.Principal)"; Detail = "scope=$($ra.Scope); flags=$($ra.Flags); assignment=$($ra.AssignmentId)" }
    }
    Publish-Promoted 'privileged Azure roles on orphaned principals' $c3 'rbac_all_subscriptions'

    # 4. Credentials added in the window: app registrations (app_credentials_added_in_window.csv) and service principals (read with the
    #    service principals in section 2; written to the new serviceprincipal_credentials_added_in_window.csv).
    $spCredRows = foreach ($sp in @($State.Sps)) {
      foreach ($cr in (@($sp.passwordCredentials) + @($sp.keyCredentials))) {
        if ($cr -and (Test-Since $cr.startDateTime)) {
          [pscustomobject]@{ StartLocal = (ConvertTo-Local $cr.startDateTime); ServicePrincipal = $sp.displayName; AppId = $sp.appId; SpObjectId = $sp.id; CredentialName = $cr.displayName; KeyId = $cr.keyId; Ends = (ConvertTo-Local $cr.endDateTime); ThirdParty = (Test-ThirdPartySp $sp); SpCreatedInWindow = (Test-Since $sp.createdDateTime) }
        }
      }
    }
    Save-Csv 'serviceprincipal_credentials_added_in_window' $spCredRows
    $State.SpCredRows = @($spCredRows | Where-Object { $_ })
    $c4 = @()
    foreach ($cr in @($State.CredRows)) {
      $ck = 'cred|' + "$($cr.AppObjectId)".ToLower()
      if ($auditSeen[$ck] -eq $true) { continue }
      $c4 += [pscustomobject]@{ Sev = 'High'; Cat = 'Credential added to app registration in window'; Mitre = 'T1098.001'; Ind = "$($cr.App)"; Time = "$($cr.StartLocal)"; Who = "$($cr.AppId)"; Detail = "credential '$($cr.CredentialName)'; keyId=$($cr.KeyId); ends=$($cr.Ends); app created in window=$($cr.AppCreatedInWindow)" }
    }
    foreach ($cr in @($spCredRows | Where-Object { $_ })) {
      $ck = 'cred|' + "$($cr.SpObjectId)".ToLower()
      if ($auditSeen[$ck] -eq $true) { continue }
      $c4 += [pscustomobject]@{ Sev = 'High'; Cat = 'Credential added to service principal in window'; Mitre = 'T1098.001'; Ind = "$($cr.ServicePrincipal)"; Time = "$($cr.StartLocal)"; Who = "$($cr.AppId)"; Detail = "credential '$($cr.CredentialName)'; keyId=$($cr.KeyId); ends=$($cr.Ends); third-party=$($cr.ThirdParty)" }
    }
    Publish-Promoted 'credentials added in window' $c4 'app_credentials_added_in_window'

    # 5. App registrations created in the window (apps_created_in_window.csv), unless the audit rules already reported the create.
    $c5 = foreach ($na in @($State.NewAppRows)) {
      if ($auditSeen.ContainsKey('created|' + "$($na.ObjectId)".ToLower())) { continue }
      [pscustomobject]@{ Sev = 'Medium'; Cat = 'App registration created in window'; Mitre = 'T1136.003'; Ind = "$($na.Name)"; Time = "$($na.CreatedLocal)"; Who = "$($na.AppId)"; Detail = "objectId=$($na.ObjectId); audience=$($na.Audience)" }
    }
    Publish-Promoted 'app registrations created in window' $c5 'apps_created_in_window'

    # 6. Third-party apps holding a high-impact application permission (app_high_risk_permissions.csv). Rows section E already graded High
    #    (granted in the window, or a new or suspect principal) are not repeated; the Low inventory row stays as it was.
    $c6 = foreach ($pr in @($permRows | Where-Object { $_ })) {
      if ($pr.Severity -eq 'High') { continue }
      if (-not (Test-ThirdPartySp $spById["$($pr.PrincipalId)".ToLower()])) { continue }
      [pscustomobject]@{ Sev = 'Medium'; Cat = 'Third-party app holds a high-impact application permission'; Mitre = 'T1098.003'; Ind = "$($pr.Resource): $($pr.Role)"; Time = "$($pr.GrantedLocal)"; Who = "$($pr.Principal)"; Detail = "principal id=$($pr.PrincipalId); owned by another tenant" }
    }
    Publish-Promoted 'third-party apps with high-impact application permissions' $c6 'app_high_risk_permissions'

    # 7. Third-party apps with high-risk delegated scopes (oauth_consent_grants_all.csv): one finding per app and consent type.
    #    A scope list that is only offline_access is not treated as high risk.
    $c7 = foreach ($gg in (@($State.GrantRows | Where-Object { $_ -and $_.HighRiskScope }) | Group-Object { "$($_.ClientId)|$($_.ConsentType)".ToLower() })) {
      $g1 = $gg.Group[0]
      $scopeText = (@($gg.Group | ForEach-Object { "$($_.Scope)" -split ' ' } | Where-Object { $_ -and $_ -ne 'offline_access' } | Select-Object -Unique) -join ' ')
      if (-not $scopeText -or $scopeText -notmatch $State.GrantRiskRx) { continue }
      if (-not (Test-ThirdPartySp $spById["$($g1.ClientId)".ToLower()])) { continue }
      [pscustomobject]@{ Sev = $(if ("$($g1.ConsentType)" -eq 'AllPrincipals') { 'High' } else { 'Medium' }); Cat = 'Third-party app with high-risk delegated scopes'; Mitre = 'T1528'; Ind = "$($g1.Client)"; Time = ''; Who = "$($g1.ClientId)"; Detail = "consent type=$($g1.ConsentType); grants=$($gg.Count); scopes=$scopeText; resource=$($g1.Resource)" }
    }
    Publish-Promoted 'third-party apps with high-risk delegated scopes' @($c7 | Sort-Object @{ Expression = { if ($_.Sev -eq 'High') { 0 } else { 1 } } }) 'oauth_consent_grants_all'

    # 8. Non-user holders of directory roles (directory_role_members.csv). Service principals in a privileged role are already reported by
    #    section 3c, so only the rest (groups, or service principals in other roles) are added here.
    $c8 = foreach ($dm in @($State.DrRows | Where-Object { $_ -and $_.Flag -eq 'NON-USER MEMBER' })) {
      if ($dm.Type -eq 'servicePrincipal' -and "$($dm.Role)" -match $PrivilegedEntraRegex) { continue }
      [pscustomobject]@{ Sev = 'Medium'; Cat = 'Non-user holder of a directory role'; Mitre = 'T1098.003'; Ind = "$($dm.Role)"; Time = ''; Who = "$($dm.Member)"; Detail = "type=$($dm.Type); objectId=$($dm.ObjectId)" }
    }
    Publish-Promoted 'non-user directory role holders' $c8 'directory_role_members'

    # 9. Conditional Access policies (conditional_access_policies.csv/json): modified in the window, not enabled, enforced with exclusions.
    $c9m = @(); $c9n = @(); $c9x = @()
    foreach ($cp in @($State.CaPolicies)) {
      if (-not $cp) { continue }
      $cpUsers = $cp.conditions.users
      $exN = @($cpUsers.excludeUsers | Where-Object { $_ }).Count + @($cpUsers.excludeGroups | Where-Object { $_ }).Count + @($cpUsers.excludeRoles | Where-Object { $_ }).Count + $(if ($cpUsers.excludeGuestsOrExternalUsers) { 1 } else { 0 })
      if ((Test-Since $cp.modifiedDateTime) -and -not $auditSeen.ContainsKey('ca|' + "$($cp.id)".ToLower())) {
        $c9m += [pscustomobject]@{ Sev = 'Medium'; Cat = 'Conditional Access policy modified in window'; Mitre = 'T1556.009'; Ind = "$($cp.displayName)"; Time = (ConvertTo-Local $cp.modifiedDateTime); Who = ''; Detail = "state=$($cp.state); policy id=$($cp.id). Compare with conditional_access_policies.json and entra_audit.csv" }
      }
      if ("$($cp.state)" -ne 'enabled') {
        $c9n += [pscustomobject]@{ Sev = 'Low'; Cat = 'Conditional Access policy not enabled'; Mitre = 'T1556.009'; Ind = "$($cp.displayName)"; Time = (ConvertTo-Local $cp.modifiedDateTime); Who = ''; Detail = "state=$($cp.state); policy id=$($cp.id)" }
      } elseif ($exN -gt 0) {
        $c9x += [pscustomobject]@{ Sev = 'Low'; Cat = 'Conditional Access policy enforced with exclusions'; Mitre = 'T1556.009'; Ind = "$($cp.displayName)"; Time = (ConvertTo-Local $cp.modifiedDateTime); Who = ''; Detail = "$exN excluded user, group or role entries; policy id=$($cp.id). Confirm each exclusion is intended" }
      }
    }
    Publish-Promoted 'Conditional Access policies modified in window' $c9m 'conditional_access_policies'
    Publish-Promoted 'Conditional Access policies not enabled' $c9n 'conditional_access_policies'
    Publish-Promoted 'Conditional Access policies with exclusions' $c9x 'conditional_access_policies'
  } catch {
    Write-Host "  promoting collected observations to findings: $($_.Exception.Message)" -ForegroundColor DarkYellow
    $State.Errors.Add("9. promoted findings :: $($_.Exception.Message)")
    Add-Coverage 'Promoted findings (root scope, role assignments, credentials, apps, consent, role holders, Conditional Access)' 'Partial' -Note "Stopped with an error: $($_.Exception.Message). Some of these observations are in their CSV files only."
  }

  # Leads for the next pass. Never applied automatically.
  $seedLines = @('# Leads from sign-in analysis. NOT applied automatically and never used for remediation.',
    '# Review each one. If you confirm it, re-run with: -SuspectIps <ips> -SuspectIds <accounts>', '')
  $seedLines += '# IPs'
  foreach ($k in ($State.LeadIps.Keys | Sort-Object)) { $seedLines += "$k    # $($State.LeadIps[$k] -join '; ')" }
  $seedLines += ''; $seedLines += '# Accounts'
  foreach ($k in ($State.LeadAccounts.Keys | Sort-Object)) { $seedLines += "$k    # $($State.LeadAccounts[$k] -join '; ')" }
  if ($State.CommonIps.Count -gt 0) { $seedLines += ''; $seedLines += '# Shared IPs (in 3+ users baselines, e.g. office or VPN). Never turned into leads:'; foreach ($k in ($State.CommonIps.Keys | Sort-Object | Select-Object -First 50)) { $seedLines += "# $k" } }
  $seedLines | Set-Content (Join-Path $Out 'suggested_seeds.txt')
  Write-Host "Leads for the next pass: $($State.LeadIps.Count) IP(s), $($State.LeadAccounts.Count) account(s) -> suggested_seeds.txt (not applied)." -ForegroundColor Yellow
  $State.Find['Leads: IPs (suggested_seeds.txt)']      = $State.LeadIps.Count
  $State.Find['Leads: accounts (suggested_seeds.txt)'] = $State.LeadAccounts.Count

  # ---- Report ----
  $order = @{ 'High' = 0; 'Medium' = 1; 'Low' = 2; 'Info' = 3 }
  $ioc = @($State.Ioc | Sort-Object @{ Expression = { $order["$($_.Severity)"] } }, Time)
  Save-Csv 'ioc_findings' $ioc
  Write-Host "`nIOC findings by category (all severities; full detail in ioc_findings.csv):" -ForegroundColor Yellow
  $ioc | Group-Object Severity, Category | Sort-Object { $order[($_.Group | Select-Object -First 1).Severity] }, Count | ForEach-Object {
    $f = $_.Group | Select-Object -First 1
    [pscustomobject]@{ Severity = $f.Severity; Category = $f.Category; Mitre = $f.Mitre; Count = $_.Count }
  } | Format-Table -AutoSize -Wrap
  Write-Host "HIGH and MEDIUM findings (first 100):" -ForegroundColor Yellow
  $ioc | Where-Object { $_.Severity -in 'High', 'Medium' } | Select-Object -First 100 | Format-Table Severity, Category, Time, Who, Indicator -AutoSize -Wrap
  $State.Find['IOC findings: High']   = @($ioc | Where-Object { $_.Severity -eq 'High' }).Count
  $State.Find['IOC findings: Medium'] = @($ioc | Where-Object { $_.Severity -eq 'Medium' }).Count
  $State.Find['IOC findings: Low (inventory)'] = @($ioc | Where-Object { $_.Severity -eq 'Low' }).Count
  $State.Find['IOC findings: Info (responder actions)'] = @($ioc | Where-Object { $_.Severity -eq 'Info' }).Count
}

# =====================================================================
# Pivot from leads. READ-ONLY. Turns the leads from section 9 (suggested_seeds.txt: $State.LeadIps and $State.LeadAccounts) into an
# evidence-linked investigation and a REVIEWABLE remediation plan. It uses only data already collected (sign-ins, audit rows, the cached Azure
# activity log, 3c authentication methods) and calls no remediation. Leads are suspicions, not verdicts: nothing here is added to $State.Flagged,
# -SuspectIps or -SuspectIds, and every command in pivot_remediation.ps1 is written commented out.
# Two rounds only. Round 1: each lead IP (successful sign-ins make accounts suspected-compromised), then each lead or suspected account
# (what it changed, its sign-ins from unusual places). Round 2: the IP pass again, only for IPs found in round 1.
Invoke-Section '9b. Pivot from leads (read-only; a reviewable plan, nothing is applied)' {
  $leadIpKeys = @($State.LeadIps.Keys | Sort-Object)
  $leadAcctKeys = @($State.LeadAccounts.Keys | Sort-Object)
  $actLog = @($State.ActLog)   # cache only: this section makes no reads of its own
  $gapNotes = New-Object System.Collections.Generic.List[string]
  if ($null -eq $State.ActLog) { $gapNotes.Add('the Azure activity log was not collected (section 9 did not reach it), so no Azure operations were pivoted') }
  if ($State.SignIns.Count -eq 0) { $gapNotes.Add($(if ($SkipSignIns) { 'sign-ins were skipped (-SkipSignIns), so no IP or account pivot from sign-ins was possible' } else { 'no sign-ins were collected, so no IP or account pivot from sign-ins was possible' })) }
  if (@($State.AuditRows).Count -eq 0) { $gapNotes.Add('no Entra audit events were collected') }
  if ($actLog.Count -eq 0) { $gapNotes.Add('no Azure activity log events were collected') }
  if ($State.SpSignIns.Count -eq 0) { $gapNotes.Add('no service principal sign-ins were collected') }
  $capNotes = New-Object System.Collections.Generic.List[string]

  # ---- indexes over data already in memory ----
  $siByIp = @{}; $siByUser = @{}; $auditByIp = @{}; $auditByActor = @{}; $azByIp = @{}; $azByCaller = @{}; $spByIp = @{}
  function Add-PivotIndex {
    param($Table, [string]$Key, $Item)
    if (-not $Key) { return }
    $kk = $Key.ToLower()
    if (-not $Table.ContainsKey($kk)) { $Table[$kk] = New-Object System.Collections.Generic.List[object] }
    $Table[$kk].Add($Item)
  }
  function Get-PivotIdx {
    param($Table, [string]$Key)
    if ($Key -and $Table.ContainsKey($Key.ToLower())) { return @($Table[$Key.ToLower()]) }
    return @()
  }
  foreach ($x in $State.SignIns) { if ($x.Time -ge $SinceUtc) { Add-PivotIndex $siByIp "$($x.IP)" $x; Add-PivotIndex $siByUser "$($x.UPN)" $x } }
  foreach ($x in $State.AuditRows) { Add-PivotIndex $auditByIp "$($x.IP)" $x; Add-PivotIndex $auditByActor "$($x.InitiatedBy)" $x }
  foreach ($x in $actLog) { Add-PivotIndex $azByIp "$($x.Ip)" $x; Add-PivotIndex $azByCaller "$($x.Caller)" $x }
  foreach ($x in $State.SpSignIns) { if ($x.Time -ge $SinceUtc -and $x.ErrorCode -eq 0) { Add-PivotIndex $spByIp "$($x.IP)" $x } }
  $respIpSet = @{}; foreach ($k in @($State.ResponderIps.Keys)) { $respIpSet["$k".ToLower()] = 1 }
  $sharedSet = @{}; foreach ($k in @($State.CommonIps.Keys)) { $sharedSet["$k".ToLower()] = 1 }
  $privUpnSet = @{}; $privIdByUpn = @{}
  foreach ($pd in @($State.PrivDetail.Values)) { if ($pd.Upn) { $privUpnSet["$($pd.Upn)".ToLower()] = 1; $privIdByUpn["$($pd.Upn)".ToLower()] = "$($pd.Id)" } }
  $iocByWho = @{}
  foreach ($f0 in @($State.Ioc)) { if ($f0.Who) { Add-PivotIndex $iocByWho "$($f0.Who)" $f0 } }

  # ---- evidence rows, suspected accounts, IP records ----
  $pv = @{ N = 0; Rows = (New-Object System.Collections.Generic.List[object]); RespSkipped = 0 }
  $suspects = @{}; $ipInfo = @{}; $ipDone = @{}; $newIps = @{}; $leadApps = @{}
  function Add-PivotRow {
    param([int]$Round, [string]$LeadType, [string]$Lead, [string]$Source, $Time, [string]$Account, [string]$Ip, [string]$Detail)
    $pv.N = 1 + [int]$pv.N
    $ref = 'P-{0:0000}' -f $pv.N
    $dt = ConvertTo-UtcDt $Time
    $pv.Rows.Add([pscustomobject]@{ Round = $Round; LeadType = $LeadType; Lead = $Lead; Source = $Source; TimeUtc = $(if ($dt) { $dt.ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }); Account = $Account; IP = $Ip; Detail = $Detail; EvidenceRef = $ref })
    return $ref
  }
  function Add-Suspect {
    param([string]$Upn, [string]$Reason, [string]$Ref, $Time, [switch]$IsLead, [switch]$FromIp)
    if (-not $Upn) { return }
    $sk = $Upn.ToLower()
    if ($State.Responders.ContainsKey($sk)) { return }
    if (-not $suspects.ContainsKey($sk)) { $suspects[$sk] = [pscustomobject]@{ Upn = $Upn; Reasons = (New-Object System.Collections.Generic.List[string]); Refs = (New-Object System.Collections.Generic.List[string]); Earliest = $null; IsLead = $false; FromIp = $false } }
    $so = $suspects[$sk]
    if ($IsLead) { $so.IsLead = $true }
    if ($FromIp) { $so.FromIp = $true }
    if ($Reason -and $so.Reasons.Count -lt 6 -and -not $so.Reasons.Contains($Reason)) { $so.Reasons.Add($Reason) }
    if ($Ref -and -not $so.Refs.Contains($Ref)) { $so.Refs.Add($Ref) }
    $sd = ConvertTo-UtcDt $Time
    if ($sd -and (-not $so.Earliest -or $sd -lt $so.Earliest)) { $so.Earliest = $sd }
  }
  function Get-IpInfo {
    param([string]$Ip)
    $ik = $Ip.ToLower()
    if (-not $ipInfo.ContainsKey($ik)) { $ipInfo[$ik] = [pscustomobject]@{ Ip = $Ip; Reasons = (New-Object System.Collections.Generic.List[string]); Accounts = (New-Object System.Collections.Generic.List[string]); Shared = [bool]$sharedSet.ContainsKey($ik); Pivoted = $false; Round = 0 } }
    return $ipInfo[$ik]
  }

  # ---- one IP pass: sign-ins, audit changes, Azure activity and app sign-ins from the IP ----
  function Invoke-IpPass {
    param([string]$Ip, [int]$Round, [string]$Why)
    $ipl = $Ip.ToLower()
    if ($respIpSet.ContainsKey($ipl)) { $pv.RespSkipped = 1 + [int]$pv.RespSkipped; return }   # responder IPs are excluded
    $info = Get-IpInfo $Ip
    if ($Why -and $info.Reasons.Count -lt 4 -and -not $info.Reasons.Contains($Why)) { $info.Reasons.Add($Why) }
    if ($sharedSet.ContainsKey($ipl)) { return }   # shared (office or VPN egress): listed as 'shared, not pivoted'
    if ($ipDone.ContainsKey($ipl)) { return }
    $ipDone[$ipl] = $Round; $info.Pivoted = $true; $info.Round = $Round
    $sis = @(Get-PivotIdx $siByIp $Ip)
    $okSi = @($sis | Where-Object { $_.ErrorCode -eq 0 -and $_.UPN })
    $badSi = @($sis | Where-Object { $_.ErrorCode -ne 0 })
    $groups = @($okSi | Group-Object UPN, App)
    if ($groups.Count -gt 100) { $capNotes.Add("successful sign-in groups from $Ip (first 100 of $($groups.Count))") }
    foreach ($g in ($groups | Select-Object -First 100)) {
      $sx = @($g.Group | Sort-Object Time); $sf = $sx[0]
      $ref = Add-PivotRow $Round 'IP' $Ip 'SignIn' $sf.Time $sf.UPN $Ip "success; app=$($sf.App); client=$($sf.ClientApp); $($sf.City) $($sf.Country); count=$($sx.Count)"
      if (-not $info.Accounts.Contains($sf.UPN)) { $info.Accounts.Add($sf.UPN) }
      Add-Suspect $sf.UPN "successful sign-in from lead IP $Ip (round $Round)" $ref $sf.Time -FromIp
    }
    if ($badSi.Count -gt 0) {
      $codes = (@($badSi | Group-Object ErrorCode | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Name)x$($_.Count)" }) -join ',')
      $nAcc = @($badSi | ForEach-Object { $_.UPN } | Where-Object { $_ } | Select-Object -Unique).Count
      $null = Add-PivotRow $Round 'IP' $Ip 'SignIn' (@($badSi | Sort-Object Time)[0].Time) '' $Ip "failed sign-ins=$($badSi.Count); accounts=$nAcc; error codes=$codes"
    }
    $aud = @(Get-PivotIdx $auditByIp $Ip | Sort-Object { ConvertTo-UtcDt $_.TimeUtc })
    if ($aud.Count -gt 50) { $capNotes.Add("audit changes from $Ip (first 50 of $($aud.Count))") }
    foreach ($ax in ($aud | Select-Object -First 50)) { $null = Add-PivotRow $Round 'IP' $Ip 'Audit' $ax.TimeUtc "$($ax.InitiatedBy)" $Ip "$($ax.Activity) ($($ax.Result)); targets=$($ax.Targets)" }
    $azr = @(Get-PivotIdx $azByIp $Ip | Sort-Object TimeUtc)
    if ($azr.Count -gt 50) { $capNotes.Add("Azure operations from $Ip (first 50 of $($azr.Count))") }
    foreach ($zx in ($azr | Select-Object -First 50)) { $null = Add-PivotRow $Round 'IP' $Ip 'Azure' $zx.TimeUtc "$($zx.Caller)" $Ip "$($zx.Op) ($($zx.Status)); resource=$($zx.ResourceId)" }
    foreach ($ag in @(@(Get-PivotIdx $spByIp $Ip) | Group-Object AppId | Select-Object -First 50)) {
      $apx = @($ag.Group | Sort-Object Time); $apf = $apx[0]
      $ref = Add-PivotRow $Round 'IP' $Ip 'AppSignIn' $apf.Time "$($apf.App)" $Ip "app sign-in succeeded; appId=$($apf.AppId); servicePrincipalId=$($apf.SpId); resource=$($apf.Resource); $($apf.Country); count=$($apx.Count)"
      if (-not $leadApps.ContainsKey("$($apf.AppId)")) { $leadApps["$($apf.AppId)"] = New-Object System.Collections.Generic.List[string] }
      $leadApps["$($apf.AppId)"].Add($ref)
    }
  }

  # ---- one account pass: what it changed in Entra and Azure, and its sign-ins from places outside home or its baseline ----
  function Invoke-AccountPass {
    param([string]$Upn, [int]$Round)
    $aud = @(Get-PivotIdx $auditByActor $Upn | Sort-Object { ConvertTo-UtcDt $_.TimeUtc })
    if ($aud.Count -gt 50) { $capNotes.Add("audit changes by $Upn (first 50 of $($aud.Count))") }
    foreach ($ax in ($aud | Select-Object -First 50)) {
      $ref = Add-PivotRow $Round 'Account' $Upn 'Audit' $ax.TimeUtc $Upn "$($ax.IP)" "$($ax.Activity) ($($ax.Result)); targets=$($ax.Targets)"
      Add-Suspect $Upn '' $ref $ax.TimeUtc
    }
    $azr = @(Get-PivotIdx $azByCaller $Upn | Sort-Object TimeUtc)
    if ($azr.Count -gt 50) { $capNotes.Add("Azure operations by $Upn (first 50 of $($azr.Count))") }
    foreach ($zx in ($azr | Select-Object -First 50)) {
      $ref = Add-PivotRow $Round 'Account' $Upn 'Azure' $zx.TimeUtc $Upn "$($zx.Ip)" "$($zx.Op) ($($zx.Status)); resource=$($zx.ResourceId)"
      Add-Suspect $Upn '' $ref $zx.TimeUtc
    }
    $odd = @(Get-PivotIdx $siByUser $Upn | Where-Object { $_.ErrorCode -eq 0 -and $_.IP -and $_.Country -and (-not (Test-Home $_.Country) -or -not (Test-InBaseline $_.UPN $_.Country)) })
    $newForAccount = 0
    foreach ($og in @($odd | Group-Object IP)) {
      $ox = @($og.Group | Sort-Object Time); $of = $ox[0]
      $whyOdd = @(); if (-not (Test-Home $of.Country)) { $whyOdd += 'outside home countries' }; if (-not (Test-InBaseline $of.UPN $of.Country)) { $whyOdd += 'new country for this user' }
      $ref = Add-PivotRow $Round 'Account' $Upn 'SignIn' $of.Time $Upn $of.IP "success from $($of.Country) ($($whyOdd -join '; ')); app=$($of.App); count=$($ox.Count)"
      Add-Suspect $Upn '' $ref $of.Time
      $oipl = "$($of.IP)".ToLower()
      if ($respIpSet.ContainsKey($oipl) -or $ipDone.ContainsKey($oipl) -or $newIps.ContainsKey($oipl)) { continue }
      if ($sharedSet.ContainsKey($oipl)) {
        $sinfo = Get-IpInfo $of.IP
        if ($sinfo.Reasons.Count -lt 4) { $sinfo.Reasons.Add("used by suspected account $Upn") }
      } elseif ($newForAccount -lt 10) { $newIps[$oipl] = "used by suspected account $Upn from $($of.Country)"; $newForAccount++ } else { $capNotes.Add("new IPs for $Upn (first 10 pivoted)") }
    }
  }

  # ---- round 1: lead IPs, then lead and suspected accounts ----
  foreach ($leadIp in $leadIpKeys) { Invoke-IpPass $leadIp 1 ("lead: " + (@($State.LeadIps[$leadIp]) -join '; ')) }
  foreach ($leadAcct in $leadAcctKeys) { Add-Suspect $leadAcct ("lead: " + (@($State.LeadAccounts[$leadAcct]) -join '; ')) '' $null -IsLead }
  foreach ($sk in @($suspects.Keys | Sort-Object)) { Invoke-AccountPass $suspects[$sk].Upn 1 }
  # ---- round 2: only IPs that round 1 found and that were not already pivoted ----
  $round2 = @($newIps.Keys | Sort-Object | Where-Object { -not $ipDone.ContainsKey($_) })
  if ($round2.Count -gt 50) { $capNotes.Add("round 2 IPs (first 50 of $($round2.Count))"); $round2 = @($round2 | Select-Object -First 50) }
  foreach ($r2ip in $round2) { Invoke-IpPass $r2ip 2 $newIps[$r2ip] }
  Write-Host "Pivot: $($leadIpKeys.Count) lead IP(s), $($leadAcctKeys.Count) lead account(s); round 2 pivoted $($round2.Count) new IP(s); $($suspects.Count) suspected account(s); $($pv.Rows.Count) evidence row(s)."
  if ($pv.RespSkipped -gt 0) { Write-Host "  $($pv.RespSkipped) responder IP reference(s) were excluded." }

  # ---- ranked accounts ----
  $acctRows = @(foreach ($sk in @($suspects.Keys)) {
      $so = $suspects[$sk]
      $nHigh = 0; $nMed = 0; $nLow = 0
      foreach ($f1 in @(Get-PivotIdx $iocByWho $so.Upn)) { switch ("$($f1.Severity)") { 'High' { $nHigh++ } 'Medium' { $nMed++ } 'Low' { $nLow++ } } }
      $isPriv = [bool]((Test-Privileged $so.Upn) -or $privUpnSet.ContainsKey($sk))
      $score = 10 * $nHigh + 3 * $nMed + $nLow
      if ($so.IsLead -or $so.FromIp) { $score += 15 }
      if ($isPriv) { $score = $score * 1.5 }
      [pscustomobject]@{ Score = [math]::Round($score, 1); Account = $so.Upn; Privileged = $isPriv; EarliestUtc = $(if ($so.Earliest) { $so.Earliest.ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' })
        Findings = "High $nHigh, Medium $nMed, Low $nLow"; Reasons = ($so.Reasons -join '; '); EvidenceRefs = (@($so.Refs | Select-Object -First 12) -join ','); ActionIds = '' }
    })
  $acctRows = @($acctRows | Sort-Object @{ Expression = { $_.Score }; Descending = $true }, Account)

  # ---- action plan (text only) ----
  $actions = New-Object System.Collections.Generic.List[object]
  function Add-PivotAction {
    param([string]$Target, [string]$TargetType, [string]$Action, [string]$Risk, [string]$Command, [string]$Refs)
    $aid = 'A-{0:000}' -f ($actions.Count + 1)
    $actions.Add([pscustomobject]@{ ActionId = $aid; Target = $Target; TargetType = $TargetType; Action = $Action; Risk = $Risk; Command = $Command; EvidenceRefs = $Refs })
    return $aid
  }
  foreach ($ar in $acctRows) {
    $u = $ar.Account; $uk = $u.ToLower(); $refs = $ar.EvidenceRefs; $ids = New-Object System.Collections.Generic.List[string]
    $ids.Add((Add-PivotAction $u 'Account' 'Revoke all sign-in sessions' 'Low' "az rest --method post --url `"$Graph/users/$u/revokeSignInSessions`"" $refs))
    $ids.Add((Add-PivotAction $u 'Account' 'Require a password reset' 'Low' "NOTE: reset the password for $u in the Entra admin center (Users > Reset password) and require a change at next sign-in. Do this after the sessions are revoked." $refs))
    $uid = $privIdByUpn[$uk]
    if ($uid -and $State.AuthMap.ContainsKey($uid.ToLower())) {
      foreach ($mm in @($State.AuthMap[$uid.ToLower()])) {
        $isTap = ($mm.Type -eq 'temporaryAccessPass')
        if (-not $isTap -and -not ($mm.Created -and (Test-Since $mm.Created))) { continue }
        $mpath = $(if ($isTap) { 'temporaryAccessPassMethods' } else { $State.MfaPaths[$mm.Type] })
        if ($mpath) { $ids.Add((Add-PivotAction $u 'Account' "Remove $($mm.Type) method (registered $(ConvertTo-Local $mm.Created))" 'Medium' "az rest --method delete --url `"$Graph/users/$uid/authentication/$mpath/$($mm.Id)`"" $refs)) }
        else { $ids.Add((Add-PivotAction $u 'Account' "Review $($mm.Type) method (registered $(ConvertTo-Local $mm.Created))" 'Low' "NOTE: no delete path is known for this method type. Review it in the Entra admin center (Users > $u > Authentication methods)." $refs)) }
      }
    } else {
      $ids.Add((Add-PivotAction $u 'Account' 'List authentication methods, then remove any the user did not register' 'Low' "az rest --method get --url `"$Graph/users/$u/authentication/methods`"" $refs))
    }
    $ids.Add((Add-PivotAction $u 'Account' 'Disable the account (PATCH accountEnabled to false)' 'Medium' "az ad user update --id $u --account-enabled false" $refs))
    foreach ($rb in @($State.RaRows | Where-Object { $_ -and "$($_.Flags)" -match 'NEW' -and "$($_.CreatedBy)".ToLower().Contains($uk) } | Select-Object -First 20)) {
      $ids.Add((Add-PivotAction $u 'Account' "Delete Azure role assignment it created: $($rb.Role) for $($rb.Principal) at $($rb.Scope)" 'High' "az role assignment delete --ids `"$($rb.AssignmentId)`"" $refs))
    }
    $ar.ActionIds = ($ids -join ',')
  }
  # App credentials added in the window by an app that signed in from a lead IP.
  foreach ($appId in @($leadApps.Keys | Sort-Object)) {
    $appRefs = (@($leadApps[$appId] | Select-Object -First 10) -join ',')
    foreach ($cr in @($State.CredRows | Where-Object { $_ -and "$($_.AppId)".ToLower() -eq $appId })) {
      $null = Add-PivotAction "$($cr.App) ($($cr.AppId))" 'App' "Delete credential added $($cr.StartLocal) (app registration)" 'High' "az ad app credential delete --id $($cr.AppId) --key-id $($cr.KeyId)" $appRefs
    }
    foreach ($cr in @($State.SpCredRows | Where-Object { $_ -and "$($_.AppId)".ToLower() -eq $appId })) {
      $null = Add-PivotAction "$($cr.ServicePrincipal) ($($cr.AppId))" 'App' "Delete credential added $($cr.StartLocal) (service principal)" 'High' "az ad sp credential delete --id $($cr.AppId) --key-id $($cr.KeyId)" $appRefs
    }
  }
  # Lead and round-2 IPs: how to block them. No Conditional Access policy is created by this script.
  $ipRows = @(foreach ($ik in @($ipInfo.Keys | Sort-Object)) {
      $io = $ipInfo[$ik]
      $seen = @($pv.Rows | Where-Object { $_.IP -and "$($_.IP)".ToLower() -eq $ik -and $_.TimeUtc } | ForEach-Object { $_.TimeUtc } | Sort-Object)
      $irefs = (@($pv.Rows | Where-Object { $_.IP -and "$($_.IP)".ToLower() -eq $ik } | Select-Object -First 12 | ForEach-Object { $_.EvidenceRef }) -join ',')
      $aid2 = ''
      if ($io.Pivoted) {
        $cidr = $(if ($ik.Contains(':')) { '/128' } else { '/32' })
        $aid2 = Add-PivotAction $io.Ip 'IP' 'Block the IP in a Conditional Access named location' 'Medium' "NOTE: add $($io.Ip)$cidr to a Conditional Access named location (Entra admin center > Protection > Conditional Access > Named locations), then block that location in a policy you have reviewed. A block can lock out legitimate users who share this address. This script does not create or change policies." $irefs
      }
      [pscustomobject]@{ IP = $io.Ip; Reasons = ($io.Reasons -join '; '); AccountsSucceeded = ($io.Accounts -join '; '); FirstSeenUtc = $(if ($seen.Count -gt 0) { $seen[0] } else { '' }); LastSeenUtc = $(if ($seen.Count -gt 0) { $seen[-1] } else { '' })
        Shared = $io.Shared; Pivoted = $(if ($io.Pivoted) { "Yes (round $($io.Round))" } else { 'No: shared, not pivoted' }); EvidenceRefs = $irefs; ActionId = $aid2 }
    })

  # ---- outputs ----
  Save-Csv 'pivot_from_leads' @($pv.Rows)
  Save-Csv 'pivot_accounts' $acctRows
  Save-Csv 'pivot_ips' $ipRows
  Save-Csv 'pivot_actions' @($actions)
  # The only code that writes pivot_remediation.ps1: every line of every command goes through ConvertTo-CommentLines, so each starts with '#'.
  function ConvertTo-CommentLines {
    param([string]$Text)
    # Split on every kind of line break (including a lone CR and the Unicode separators) so no part of a command can start a new, uncommented line.
    return @(("$Text" -split '\r\n|[\r\n\u0085\u2028\u2029]') | ForEach-Object { "# $_" })
  }
  $plan = New-Object System.Collections.Generic.List[string]
  foreach ($hl in @('PIVOT REMEDIATION PLAN - generated by TenantIR_Script.ps1',
      'REVIEW EVERY LINE. NOTHING HERE HAS BEEN RUN. Generated from leads, which are suspicions not verdicts.',
      'Every command below is commented out on purpose. Confirm each target with the customer, save evidence first, and remove the leading # only for lines you have decided to run.',
      'To let the opt-in removals in TenantIR_Script.ps1 act on accounts you have CONFIRMED, re-run with -SuspectIds taken from pivot_accounts.csv. Leads are never applied automatically.',
      'Evidence: each action lists EvidenceRefs (P-0001 ...). Look them up in pivot_from_leads.csv.')) { foreach ($ln in (ConvertTo-CommentLines $hl)) { $plan.Add($ln) } }
  foreach ($act in $actions) {
    $plan.Add('#')
    foreach ($ln in (ConvertTo-CommentLines "$($act.ActionId)  [$($act.TargetType)] $($act.Target)  Risk: $($act.Risk)  Evidence: $($act.EvidenceRefs)")) { $plan.Add($ln) }
    foreach ($ln in (ConvertTo-CommentLines "$($act.Action)")) { $plan.Add($ln) }
    foreach ($ln in (ConvertTo-CommentLines "$($act.Command)")) { $plan.Add($ln) }
  }
  $plan | Set-Content (Join-Path $Out 'pivot_remediation.ps1')

  Write-Host "`nAccounts to look at first (score = 10 per High finding, 3 per Medium, 1 per Low, +15 if tied to a lead, x1.5 if privileged):" -ForegroundColor Yellow
  if ($acctRows.Count -gt 0) { $acctRows | Select-Object -First 15 | Format-Table Score, Account, Privileged, EarliestUtc, Findings, Reasons -AutoSize -Wrap } else { Write-Host '  none' }
  $shared = @($ipRows | Where-Object { $_.Shared })
  if ($shared.Count -gt 0) { Write-Host "Shared IPs seen in the leads (not pivoted): $(($shared | ForEach-Object { $_.IP }) -join ', ')" }
  Write-Host "Pivot actions (all commented out in pivot_remediation.ps1): $($actions.Count). Nothing was run. Leads were not added to -SuspectIps or -SuspectIds." -ForegroundColor Yellow

  # ---- coverage, so an empty pivot is not read as clean ----
  $pivNote = @()
  if ($gapNotes.Count -gt 0) { $pivNote += "Data not available: $($gapNotes -join '; '). An empty or short pivot does not mean clean." }
  if ($capNotes.Count -gt 0) { $pivNote += "Capped: $((@($capNotes | Select-Object -First 8)) -join '; ')$(if ($capNotes.Count -gt 8) { ' and more' })." }
  if ($leadIpKeys.Count -eq 0 -and $leadAcctKeys.Count -eq 0) { $pivNote += 'There were no leads to pivot from.' }
  Add-Coverage 'Pivot from leads (section 9b)' $(if ($gapNotes.Count -gt 0 -or $capNotes.Count -gt 0) { 'Partial' } else { 'OK' }) -Records $suspects.Count -Note ($pivNote -join ' ')
  $State.Pivot = [ordered]@{
    files = @('pivot_from_leads.csv', 'pivot_accounts.csv', 'pivot_ips.csv', 'pivot_actions.csv', 'pivot_remediation.ps1')
    leadIps = $leadIpKeys.Count; leadAccounts = $leadAcctKeys.Count; round2Ips = $round2.Count; suspectedAccounts = $suspects.Count
    evidenceRows = $pv.Rows.Count; actions = $actions.Count; note = 'Leads are suspicions, not verdicts. Nothing was added to -SuspectIps or -SuspectIds and nothing was run.'
  }
  $State.Find['Pivot: suspected accounts (leads, not verdicts)'] = $suspects.Count
  $State.Find['Pivot: IPs pivoted (round 1 and 2)'] = $ipDone.Count
  $State.Find['Pivot: commented actions in pivot_remediation.ps1'] = $actions.Count
}

# =====================================================================
# Slim snapshot of the state remediation could change, written from data ALREADY collected in this run. It makes no Graph or Azure call.
# Credential METADATA only (ids, names, dates): secret values are never read. admin_auth_methods.json is written by section 3c and referenced here.
Invoke-Section '9c. Snapshot of state before cleanup (from data already collected)' {
  $snapDir = Join-Path $Out 'snapshot'
  New-Item -ItemType Directory -Path $snapDir -Force -ErrorAction Stop | Out-Null
  $snapCounts = [ordered]@{}
  $snapMissing = New-Object System.Collections.Generic.List[string]
  function Write-SnapItem {
    param([string]$Name, $Data, [string]$WhyMissing)
    if ($null -eq $Data) { $snapMissing.Add("${Name}: $WhyMissing"); return }
    try {
      ConvertTo-Json -InputObject @($Data) -Depth 8 | Set-Content -LiteralPath (Join-Path $snapDir "$Name.json") -Encoding UTF8 -ErrorAction Stop
      $snapCounts[$Name] = @($Data).Count
    } catch { $snapMissing.Add("${Name}: could not be written ($($_.Exception.Message))") }
  }
  function ConvertTo-CredMeta {
    param($Creds)
    return @($Creds | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ KeyId = $_.keyId; Name = $_.displayName; Type = $_.type; Usage = $_.usage; Start = "$($_.startDateTime)"; End = "$($_.endDateTime)" } })
  }
  $appSnap = $null
  if (@($State.Apps).Count -gt 0) {
    $appSnap = @($State.Apps | ForEach-Object { [pscustomobject]@{ Id = $_.id; AppId = $_.appId; Name = $_.displayName; Created = "$($_.createdDateTime)"; Audience = $_.signInAudience; PasswordCredentials = (ConvertTo-CredMeta $_.passwordCredentials); KeyCredentials = (ConvertTo-CredMeta $_.keyCredentials) } })
  }
  Write-SnapItem 'applications' $appSnap 'section 2 collected no applications'
  $spSnap = $null
  if (@($State.Sps).Count -gt 0) {
    $spSnap = @($State.Sps | ForEach-Object { [pscustomobject]@{ Id = $_.id; AppId = $_.appId; Name = $_.displayName; Created = "$($_.createdDateTime)"; Type = $_.servicePrincipalType; OwnerTenant = $_.appOwnerOrganizationId; Enabled = $_.accountEnabled; PasswordCredentials = (ConvertTo-CredMeta $_.passwordCredentials); KeyCredentials = (ConvertTo-CredMeta $_.keyCredentials) } })
  }
  Write-SnapItem 'service_principals' $spSnap 'section 2 collected no service principals'
  $privSnap = $null; $grpSnap = $null
  if ($State.PrivDetail.Count -gt 0) {
    $privSnap = @($State.PrivDetail.Values | ForEach-Object { [pscustomobject]@{ Id = $_.Id; Type = $_.Type; Name = $_.Name; Upn = $_.Upn; Enabled = $_.Enabled; Roles = @($_.Roles); Via = @($_.Via) } })
    $grpSnap = @($State.PrivDetail.Values | Where-Object { $_.Type -eq 'group' } | ForEach-Object {
        $gTag = "group: $($_.Name)"
        [pscustomobject]@{ GroupId = $_.Id; Group = $_.Name; Roles = @($_.Roles); Members = @($State.PrivDetail.Values | Where-Object { $_.Via -contains $gTag } | ForEach-Object { [pscustomobject]@{ Id = $_.Id; Upn = $_.Upn; Name = $_.Name } }) }
      })
  }
  Write-SnapItem 'privileged_principals' $privSnap 'section 3c collected no privileged principals'
  Write-SnapItem 'role_holding_group_members' $grpSnap 'section 3c collected no privileged principals'
  Write-SnapItem 'named_locations' $State.NamedLocations 'not read (Conditional Access named locations, section 9 block H)'
  Write-SnapItem 'domains' $State.Domains 'not read (domains, section 9 block H)'
  $savedElsewhere = @('admin_auth_methods.json', 'conditional_access_policies.json') | Where-Object { Test-Path -LiteralPath (Join-Path $Out $_) }
  if (-not (Test-Path -LiteralPath (Join-Path $Out 'admin_auth_methods.json'))) { $snapMissing.Add('admin_auth_methods.json: not written (admin authentication methods could not be read in section 3c)') }
  $snapManifest = [ordered]@{
    capturedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    note = 'Built from data collected earlier in this run. No additional reads. Credential metadata only; secret values are never read.'
    counts = $snapCounts
    savedElsewhereInThisFolder = @($savedElsewhere)
    notAvailable = @($snapMissing)
  }
  $snapManifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $snapDir '_manifest.json') -Encoding UTF8 -ErrorAction Stop
  $State.SnapOk = $true
  Write-Host "Snapshot written to snapshot/ ($($snapCounts.Count) item(s); not available: $($snapMissing.Count))."
  foreach ($m in $snapMissing) { Write-Host "  not in snapshot: $m" -ForegroundColor DarkYellow }
  if ($snapMissing.Count -gt 0) { Add-Coverage 'Snapshot (snapshot/)' 'Partial' -Records $snapCounts.Count -Note "Items not available: $($snapMissing -join '; ')" }
  $State.Find['Snapshot items written (snapshot/)'] = $snapCounts.Count
}

# =====================================================================
Invoke-Section '10. Remediation (only with switches)' {
  if (-not ($RemoveRootAssignments -or $DeleteMaliciousResources -or $RemoveElevationWhenDone)) {
    Write-Host "No remediation switches passed. Nothing was changed."
    $State.SectionNote = 'no remediation switches passed'
    return
  }
  # Refuse only if the snapshot folder could not be written at all. Items missing from it do not block (see snapshot/_manifest.json).
  if (-not $State.SnapOk) {
    Write-Host "The snapshot folder could not be written, so the current state is not saved before changes." -ForegroundColor Red
    $c = Read-Host "Type NOSNAPSHOT to continue with changes anyway, or press Enter to cancel"
    if ($c -cne 'NOSNAPSHOT') { Write-Host "Cancelled. Nothing was changed."; $State.SectionNote = 'snapshot could not be written; remediation cancelled'; return }
  }
  if ($RemoveRootAssignments) {
    $rm = @($State.Root | Where-Object { $_.Flag -eq 'REMOVE' })
    Write-Host "`nRoot-scope assignments flagged REMOVE: $($rm.Count)" -ForegroundColor Yellow
    $rm | Format-Table Principal, Type, Role -AutoSize -Wrap
    if ($rm.Count -gt 0) {
      $c = Read-Host "Type REMOVE to delete these $($rm.Count) root-scope role assignments"
      if ($c -ceq 'REMOVE') { foreach ($r in $rm) { az role assignment delete --ids $r.AssignmentId; Write-Host "Removed: $($r.Role) for $($r.Principal)" } } else { Write-Host "Cancelled." }
    }
    $rv = @($State.Root | Where-Object { $_.Flag -like 'REVIEW*' })
    if ($rv.Count -gt 0) { Write-Host "Root-scope assignments left for MANUAL review (elevated users, or service principals with RBAC Administrator):"; $rv | Format-Table Principal, Role -AutoSize }
  }
  if ($DeleteMaliciousResources) {
    $elig  = @($State.Mal | Where-Object { $_.Eligible })
    $skipM = @($State.Mal | Where-Object { -not $_.Eligible })
    if ($TreatNewPrincipalsAsSuspect) { Write-Host "`nNote: -TreatNewPrincipalsAsSuspect does not widen deletion. Only principals named in -SuspectIds count as malicious." -ForegroundColor Yellow }
    if ($SuspectIds.Count -eq 0) { Write-Host "`nNo -SuspectIds were given, so no resource is classed as malicious. Nothing to delete." -ForegroundColor Yellow }
    Write-Host "`nResources to DELETE (created by -SuspectIds principals): $($elig.Count)   Skipped: $($skipM.Count)" -ForegroundColor Yellow
    $elig | Sort-Object Subscription, RG, Type | Format-Table Subscription, RG, Type, Creator, CreatedLocal -AutoSize -Wrap
    if ($skipM.Count -gt 0) { Write-Host "Skipped, with reasons:"; $skipM | Format-Table RG, Type, SkipReason -AutoSize -Wrap }
    Write-Host "Resource groups that held these resources (the outcome is re-checked live after the deletes):" -ForegroundColor Yellow
    $State.MalGroups | Sort-Object Subscription, RG | Format-Table Subscription, RG, MaliciousResources, ResourcesNow, Prediction -AutoSize -Wrap
    if ($elig.Count -gt 0 -or $State.MalGroups.Count -gt 0) {
      $c = Read-Host "Type DELETE to permanently delete these $($elig.Count) resources, delete groups left empty, and tag groups that still hold other resources for review"
      if ($c -ceq 'DELETE') {
        # Evidence first: inventory and a full property snapshot of everything about to be deleted.
        if ($elig.Count -gt 0) {
          Save-Csv 'deleted_resources_inventory' $elig
          $snap = @()
          for ($i = 0; $i -lt $elig.Count; $i += 100) {
            $chunk = @($elig[$i..([Math]::Min($i + 99, $elig.Count - 1))])
            $idList = ($chunk | ForEach-Object { "'$($_.Id)'" }) -join ','
            $snap += @(Invoke-ArgQuery "resources | where id in~ ($idList)")
          }
          $snap | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $Out 'deleted_resources_snapshot.json')
          Write-Host "Saved an inventory and a property snapshot of $($snap.Count) resource(s) before deleting."
        }

        # Delete in passes. Dependencies (a NIC in use by a VM, for example) fail on the first pass and succeed once the
        # dependent resource is gone, so retry until a pass makes no progress.
        $results = @{}; $lastErr = @{}
        $pending = @($elig | Sort-Object { $_.Id.Length } -Descending)
        for ($pass = 1; $pass -le 4 -and $pending.Count -gt 0; $pass++) {
          Write-Host "Delete pass ${pass}: $($pending.Count) resource(s)"
          $failed = @()
          foreach ($r in $pending) {
            $err = (az resource delete --ids $r.Id 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -eq 0) { $results[$r.Id] = 'Deleted'; Write-Host "  Deleted: $($r.Type)  $($r.Id)" }
            elseif ($err -match 'ResourceNotFound|ResourceGroupNotFound|could not be found|was not found') { $results[$r.Id] = 'Already gone' }
            else { $failed += $r; $lastErr[$r.Id] = $err }
          }
          $progress = ($failed.Count -lt $pending.Count)
          $pending = @($failed)
          if (-not $progress) { break }
        }
        foreach ($r in $pending) {
          $msg = "$($lastErr[$r.Id])"; if ($msg.Length -gt 200) { $msg = $msg.Substring(0, 200) + '...' }
          $results[$r.Id] = "FAILED: $msg"
        }
        $resRows = foreach ($r in $elig) { [pscustomobject]@{ Subscription = $r.Subscription; RG = $r.RG; Type = $r.Type; Id = $r.Id; Result = $results[$r.Id] } }
        Save-Csv 'resource_deletion_results' $resRows
        $nDel = @($resRows | Where-Object { $_.Result -eq 'Deleted' }).Count
        $nFail = @($resRows | Where-Object { $_.Result -like 'FAILED*' }).Count
        Write-Host "Resources deleted: $nDel   already gone: $(@($resRows | Where-Object { $_.Result -eq 'Already gone' }).Count)   failed: $nFail" -ForegroundColor $(if ($nFail -gt 0) { 'Red' } else { 'Green' })
        if ($nFail -gt 0) { $resRows | Where-Object { $_.Result -like 'FAILED*' } | Format-Table RG, Type, Result -AutoSize -Wrap }
        $State.Find['Suspect resources deleted'] = $nDel
        $State.Find['Suspect resource deletions that FAILED'] = $nFail

        # A soft-deleted Foundry / Cognitive Services account keeps its name reserved. Purge only the ones this run just deleted.
        $delCog = @($elig | Where-Object { $results[$_.Id] -eq 'Deleted' -and $_.Type -like 'microsoft.cognitiveservices/accounts' })
        if ($delCog.Count -gt 0) {
          foreach ($sub in @($State.Subs | Where-Object { $_.state -eq 'Enabled' })) {
            $d = az cognitiveservices account list-deleted --subscription $sub.id -o json 2>$null | ConvertFrom-Json
            foreach ($a in @($d)) {
              $rgName = ($a.id -split '/resourceGroups/')[1].Split('/')[0]
              if (@($delCog | Where-Object { $_.SubId -eq $sub.id -and $_.RG -eq $rgName -and (($_.Id -split '/')[-1] -eq $a.name) }).Count -gt 0) {
                az cognitiveservices account purge --subscription $sub.id --name $a.name --resource-group $rgName --location $a.location
                Write-Host "Purged soft-deleted account: $($a.name)"
              }
            }
          }
        }

        # Resource groups: delete only if empty now; otherwise leave the group and tag it for review.
        $when = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
        $outc = @()
        foreach ($g in $State.MalGroups) {
          $rid = "/subscriptions/$($g.SubId)/resourceGroups/$($g.RG)"
          $action = ''; $left = ''
          if ($g.State -ne 'Enabled') { $action = 'SKIPPED: subscription not Enabled (read-only)' }
          else {
            $exists = (az group exists --subscription $g.SubId --name $g.RG -o tsv 2>$null)
            if ("$exists" -eq 'false') { $action = 'Group no longer exists' }
            else {
              $leftRaw = az resource list --subscription $g.SubId --resource-group $g.RG --query "length(@)" -o tsv 2>$null
              if ($LASTEXITCODE -ne 0 -or "$leftRaw" -notmatch '^\d+$') { $action = 'REVIEW: could not list remaining resources, so the group was neither deleted nor tagged' }
              else {
                $left = [int]$leftRaw
                $deletedHere = @($elig | Where-Object { $_.SubId -eq $g.SubId -and $_.RG -eq $g.RG -and $results[$_.Id] -eq 'Deleted' }).Count
                if ($left -eq 0 -and -not $g.Protected -and -not $g.Managed -and -not $g.Locked) {
                  $err = (az group delete --subscription $g.SubId --name $g.RG --yes 2>&1 | Out-String).Trim()
                  if ($LASTEXITCODE -eq 0) { $action = 'DELETED (was empty)' } else { $action = "DELETE FAILED: $($err.Substring(0, [Math]::Min(150, $err.Length)))" }
                } else {
                  $why = if ($left -eq 0) { ' The group is empty but protected, locked or managed, so it was kept.' } else { '' }
                  $note = "Suspect-created resources found by TenantIR on $when; $deletedHere deleted, $left remain.$why Review before use or deletion."
                  $err = (az tag update --resource-id $rid --operation Merge --tags "TenantIR-Review=$note" 2>&1 | Out-String).Trim()
                  if ($LASTEXITCODE -eq 0) { $action = 'TAGGED for review' } else { $action = "TAG FAILED (review manually): $($err.Substring(0, [Math]::Min(150, $err.Length)))" }
                }
              }
            }
          }
          $outc += [pscustomobject]@{ Subscription = $g.Subscription; RG = $g.RG; SuspectResourcesHeld = $g.MaliciousResources; RemainingAfterDeletes = $left; Outcome = $action }
          Write-Host "  $($g.Subscription) / $($g.RG): $action"
        }
        Save-Csv 'resource_group_outcomes' $outc
        $review = @($outc | Where-Object { $_.Outcome -notlike 'DELETED*' -and $_.Outcome -ne 'Group no longer exists' })
        Save-Csv 'groups_flagged_for_review' $review
        Write-Host "`nResource group outcomes:" -ForegroundColor Yellow
        $outc | Sort-Object Subscription, RG | Format-Table Subscription, RG, SuspectResourcesHeld, RemainingAfterDeletes, Outcome -AutoSize -Wrap
        if ($review.Count -gt 0) { Write-Host "FLAGGED FOR REVIEW: $($review.Count) group(s). Tagged groups carry the tag 'TenantIR-Review'. List: groups_flagged_for_review.csv" -ForegroundColor Yellow }
        $State.Find['Groups deleted (empty)']        = @($outc | Where-Object { $_.Outcome -like 'DELETED*' }).Count
        $State.Find['Groups tagged for review']      = @($outc | Where-Object { $_.Outcome -like 'TAGGED*' }).Count
        $State.Find['Groups needing manual review (skipped or failed)'] = @($outc | Where-Object { $_.Outcome -like 'SKIPPED*' -or $_.Outcome -like 'REVIEW*' -or $_.Outcome -like '*FAILED*' }).Count
      } else { Write-Host "Cancelled." }
    }
  }
  if ($RemoveElevationWhenDone -and $me -and $me.id) {
    Write-Host "`nRemoving your own User Access Administrator assignment at '/'..." -ForegroundColor Yellow
    az role assignment delete --assignee $me.id --role "User Access Administrator" --scope "/"
    Write-Host "Also set 'Access management for Azure resources' to No in Entra (Identity > Overview > Properties)."
  }
}

# =====================================================================
# Coverage first: what could not be checked matters more than what was found.
if ([int]$State.ResolveFail -gt 0) {
  Add-Coverage 'Directory object name resolution (getByIds)' 'Partial' -Note "$($State.ResolveFail) batch(es) of principal IDs could not be resolved. Some principals may be labelled UNRESOLVED or ORPHAN only because the lookup failed. Needs Directory.Read.All."
}
$NotCovered = 'Exchange mailbox rules and forwarding; Unified Audit Log (mail read, file downloads); SharePoint; Teams; Defender XDR alerts; endpoints; on-prem AD'
Save-Csv 'coverage' @($State.Coverage)
$gaps = @($State.Coverage | Where-Object { $_.Status -ne 'OK' })
$gapRows = @($gaps | Select-Object Source, Status, Records, Note) + @([pscustomobject]@{ Source = 'Not covered by this script'; Status = 'Out of scope'; Records = ''; Note = "$NotCovered. Check these separately." })
Write-Host "`nCOVERAGE GAPS (an empty result for these does NOT mean clean; full list in coverage.csv):" -ForegroundColor Yellow
if ($gaps.Count -eq 0) { Write-Host "  None. Every source this script reads was readable." }
$gapRows | Format-Table Source, Status, Records, Note -AutoSize -Wrap
Write-Host "`n=== SUMMARY ===" -ForegroundColor Green
$sum = $State.Find.GetEnumerator() | ForEach-Object { [pscustomobject]@{ Finding = $_.Key; Value = $_.Value } }
$sum | Format-Table -AutoSize
$secText = ($State.SectionStatus.GetEnumerator() | ForEach-Object { "  {0,-80} {1}" -f $_.Key, $_.Value }) -join "`n"
$sumText = "COVERAGE GAPS (an empty result for these does NOT mean clean; full list in coverage.csv)`n" +
  $(if ($gaps.Count -eq 0) { "  None. Every source this script reads was readable.`n" } else { ($gapRows | Format-Table Source, Status, Records, Note -AutoSize -Wrap | Out-String -Width 200) }) +
  "`nNOT COVERED BY THIS SCRIPT: $NotCovered. Check these separately.`n`nSECTION STATUS`n$secText`n`nFINDINGS`n" + ($sum | Out-String)
$sumText | Set-Content (Join-Path $Out 'SUMMARY.txt')
if ($State.Errors.Count -gt 0) {
  Write-Host "Sections with errors (permissions are the usual cause):" -ForegroundColor Yellow
  $State.Errors | ForEach-Object { Write-Host "  $_" }
  $State.Errors | Set-Content (Join-Path $Out 'errors.txt')
}
$hdr = @('# SUGGESTED REMEDIATION - generated by TenantIR_Script.ps1', '# REVIEW EVERY LINE. NOTHING HERE HAS BEEN RUN. Every command is commented out on purpose.', '# Save evidence first (the CSV and JSON files in this folder). Confirm each item with the customer before deleting.', '')
($hdr + $State.Sug) | Set-Content (Join-Path $Out 'suggested_remediation.ps1')
Write-Host "`nSuggested (commented) remediation commands: $($State.Sug.Count) lines in suggested_remediation.ps1"
Write-Host @"

Next steps to consider manually (not automated):
  - Reset passwords, revoke sessions and re-register MFA for every account that appears with a suspect IP.
  - Delete attacker apps in the recycle bin permanently once evidence is saved; rotate secrets of any app whose credentials were exposed.
  - Review app management policy and Conditional Access against the audit log before trusting them again.
  - Treat the evidence folder as sensitive: it can contain runbook code and identifiers. Download it, then delete it from Cloud Shell.
"@
Stop-Transcript | Out-Null

# Chain of custody: run manifest and SHA-256 of every file in the evidence folder (taken before the zip is made).
$manifest = [ordered]@{
  tool = 'TenantIR_Script.ps1'
  scriptSha256 = $(try { (Get-FileHash -Algorithm SHA256 -LiteralPath $PSCommandPath).Hash } catch { '' })
  startedUtc = $RunStartUtc.ToString('yyyy-MM-ddTHH:mm:ssZ'); finishedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  operator = "$($me.userPrincipalName)"; operatorObjectId = "$($me.id)"; tenantId = "$tenantId"
  windowStartUtc = $SinceIso; signInWindowStartUtc = $SignInIso; timeZone = $TimeZoneId
  parameters = $BoundParams
  responders = @($State.Responders.Keys); homeCountries = @($State.HomeSet)
  powershell = $PSVersionTable.PSVersion.ToString()
  graphMode = $GraphModeText; useMgGraph = [bool]$UseMgGraph
  mgGraphAccount = $(if ($MgContext) { [string]$MgContext.Account } else { '' }); mgGraphTenantId = $(if ($MgContext) { [string]$MgContext.TenantId } else { '' })
  mgGraphScopes = $(if ($MgContext) { @($MgContext.Scopes) } else { @() })
  pivot = $State.Pivot
  coverageGaps = @($State.Coverage | Where-Object { $_.Status -ne 'OK' } | ForEach-Object { "$($_.Source): $($_.Status)" })
  notCovered = $NotCovered; sectionStatus = $State.SectionStatus
  errors = @($State.Errors); findings = $State.Find
}
$manifest | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $Out 'run_manifest.json') -Encoding UTF8
$hashFile = Join-Path $Out 'hashes.sha256'
Remove-Item $hashFile -ErrorAction SilentlyContinue
Get-ChildItem -Path $Out -Recurse -File | Where-Object { $_.FullName -ne $hashFile } | Sort-Object FullName | ForEach-Object {
  "{0}  {1}" -f (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLower(), $_.FullName.Substring($Out.Length).TrimStart('\', '/')
} | Set-Content $hashFile -Encoding ASCII
Write-Host "Run manifest: run_manifest.json   Hashes: hashes.sha256 (SHA-256 of every evidence file)"
Compress-Archive -Path $Out -DestinationPath "$Out.zip" -Force
Write-Host "`nEvidence: $Out.zip  (Cloud Shell > Manage files > Download, then delete it from Cloud Shell)" -ForegroundColor Green
