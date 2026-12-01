<#
.SYNOPSIS
  Azure + Entra tenant compromise sweep for Azure Cloud Shell (PowerShell). READ-ONLY unless you pass a remediation switch.

.DESCRIPTION
  Run once per tenant, signed in as a Global Administrator you trust (not a suspected account).
  It collects evidence into a timestamped folder under $HOME, zips it, and prints what looks wrong.

  What it checks
    1  Context: tenant, subscriptions (including Disabled ones), tooling checks
    2  Entra: applications and service principals created in the window, credentials added to existing apps,
       third-party apps, OAuth consent grants, app role assignments, recycle bin, privileged directory role members
    3  Entra audit log (Application, Role, User, Policy categories), sign-ins from suspect IPs
    4  Azure RBAC: assignments at tenant root "/", all subscriptions, orphaned principals, new/privileged assignments
    5  Azure resources created in the window (Resource Graph change history, about 14 days), creators resolved,
       candidate attacker resource groups, Foundry / Cognitive Services accounts, soft-deleted accounts
    6  Key Vaults: access policies naming suspect or unresolvable principals, recent writes
    7  Automation accounts: runbooks created or modified in the window (code saved), jobs, webhooks, schedules, identity roles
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

  Permissions: Global Reader (or Security Reader + Reports Reader) for Entra data; Reader on subscriptions;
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
}
$RunStartUtc = (Get-Date).ToUniversalTime()
$BoundParams = [ordered]@{}
foreach ($k in $PSBoundParameters.Keys) { $BoundParams[$k] = $PSBoundParameters[$k] }

# ---------------- setup ----------------
az config set extension.use_dynamic_install=yes_without_prompt extension.dynamic_install_allow_preview=true 2>$null | Out-Null
$SinceUtc = [datetimeoffset]::Parse($Since, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
$SinceIso = $SinceUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
$tz = [TimeZoneInfo]::FindSystemTimeZoneById($TimeZoneId)
$tenantId = (az account show --query tenantId -o tsv 2>$null)
$me = az ad signed-in-user show -o json 2>$null | ConvertFrom-Json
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
function Get-GraphPaged {
  param([string]$Url, [string[]]$Params = @(), [int]$MaxPages = 100)
  $items = New-Object System.Collections.Generic.List[object]
  $next = $null; $page = 0
  do {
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
    foreach ($v in @($resp.value)) { $items.Add($v) }
    $next = $resp.'@odata.nextLink'; $page++
  } while ($next -and $page -lt $MaxPages)
  $State.LastTruncated = [bool]$next   # true when the page cap stopped the read before the end
  return $items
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
    $tmp = Join-Path $Out 'ids_tmp.json'
    (@{ ids = $chunk } | ConvertTo-Json) | Set-Content $tmp
    $res = az rest --method post --uri "$Graph/directoryObjects/getByIds" --headers "Content-Type=application/json" --body "@$tmp" -o json 2>$null | ConvertFrom-Json
    foreach ($o in @($res.value)) {
      $State.Names[$o.id.ToLower()] = "$($o.'@odata.type'.Split('.')[-1]): $($o.displayName)$($o.userPrincipalName)"
      $State.Live[$o.id.ToLower()] = $o
    }
  }
  Remove-Item (Join-Path $Out 'ids_tmp.json') -ErrorAction SilentlyContinue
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
function Invoke-Section {
  param([string]$Title, [scriptblock]$Body)
  Write-Host "`n=== $Title ===" -ForegroundColor Cyan
  try { & $Body }
  catch {
    Write-Host "SECTION FAILED: $($_.Exception.Message)" -ForegroundColor Red
    $State.Errors.Add("$Title :: $($_.Exception.Message)")
  }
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
  $null = az rest --method get --url "$Graph/organization?`$select=id" -o json 2>$null
  if ($LASTEXITCODE -ne 0) { Write-Host "WARNING: Microsoft Graph not reachable with this identity. Sections 2, 3, 8 will be limited." -ForegroundColor Yellow }
  $null = az graph query -q "resources | take 1" --query "count" -o tsv 2>$null
  if ($LASTEXITCODE -ne 0) { Write-Host "WARNING: Resource Graph unavailable. Sections 4-7 will be limited." -ForegroundColor Yellow }
  $State.Find['Subscriptions (non-Enabled)'] = $dis.Count
}

# =====================================================================
Invoke-Section '2. Entra applications, service principals, consent, recycle bin' {
  $apps = @(Get-GraphPaged -Url "$Graph/applications" -Params @('$select=id,appId,displayName,createdDateTime,signInAudience,passwordCredentials,keyCredentials', '$top=999'))
  $sps  = @(Get-GraphPaged -Url "$Graph/servicePrincipals" -Params @('$select=id,appId,displayName,createdDateTime,servicePrincipalType,appOwnerOrganizationId,accountEnabled', '$top=999'))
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

  foreach ($r in $newAppRows) { $State.Sug.Add("# az ad app delete --id $($r.AppId)   # app '$($r.Name)' created $($r.CreatedLocal)  (save details first: az ad app show --id $($r.AppId))") }

  $del = @()
  foreach ($t in 'servicePrincipal', 'application', 'user') {
    try {
      $d = @(Get-GraphPaged -Url "$Graph/directory/deletedItems/microsoft.graph.$t" -Params @('$top=200') -MaxPages 10)
      foreach ($o in $d) {
        $State.Names[$o.id.ToLower()] = "$t (IN RECYCLE BIN): $($o.displayName)$($o.userPrincipalName)"
        if ($o.appId -and -not $State.Names.ContainsKey($o.appId.ToLower())) { $State.Names[$o.appId.ToLower()] = "app (IN RECYCLE BIN): $($o.displayName)" }
        if (Test-Since $o.deletedDateTime) { $del += [pscustomobject]@{ DeletedLocal = (ConvertTo-Local $o.deletedDateTime); Type = $t; Name = "$($o.displayName)$($o.userPrincipalName)"; Id = $o.id; AppId = $o.appId; CreatedLocal = (ConvertTo-Local $o.createdDateTime) } }
      }
    } catch { Write-Host "  recycle bin ($t): $($_.Exception.Message)" -ForegroundColor DarkYellow }
  }
  Write-Host "Recycle bin items deleted in window: $($del.Count)  (restorable about 30 days; do not restore compromised apps without rotating their secrets)" -ForegroundColor Yellow
  $del | Sort-Object DeletedLocal | Format-Table -AutoSize -Wrap
  Save-Csv 'recycle_bin_deleted_in_window' $del

  $grants = @(Get-GraphPaged -Url "$Graph/oauth2PermissionGrants" -Params @('$top=999'))
  $risk = 'ReadWrite\.All|Directory\.AccessAsUser|user_impersonation|full_access|Mail\.(Read|Send)|Files\.Read(Write)?\.All|offline_access|Policy\.|RoleManagement|Application\.'
  $grantRows = foreach ($g in $grants) {
    $cname = Resolve-Label $g.clientId
    [pscustomobject]@{ Client = $cname; ClientId = $g.clientId; Resource = (Resolve-Label $g.resourceId); ConsentType = $g.consentType; Principal = $g.principalId; Scope = $g.scope
      ClientNewOrSuspect = ($State.NewIds.ContainsKey("$($g.clientId)".ToLower()) -or (Test-Flagged $g.clientId)); HighRiskScope = ("$($g.scope)" -match $risk); GrantId = $g.id }
  }
  Save-Csv 'oauth_consent_grants_all' $grantRows
  $flagGrants = @($grantRows | Where-Object { $_.ClientNewOrSuspect })
  Write-Host "OAuth consent grants: $($grantRows.Count) total, $($flagGrants.Count) for apps created in window or suspects" -ForegroundColor Yellow
  $flagGrants | Format-Table Client, ConsentType, Scope, HighRiskScope -AutoSize -Wrap
  foreach ($g in $flagGrants) { $State.Sug.Add("# az rest --method delete --url `"$Graph/oauth2PermissionGrants/$($g.GrantId)`"   # revoke consent for $($g.Client): $($g.Scope)") }

  $graphRoles = @{}
  try {
    $gsp = az rest --method get --url "$Graph/servicePrincipals(appId='00000003-0000-0000-c000-000000000000')?`$select=appRoles" -o json 2>$null | ConvertFrom-Json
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
  $privPat = 'Global Administrator|Privileged Role Administrator|Privileged Authentication Administrator|Application Administrator|Cloud Application Administrator|Exchange Administrator|User Administrator|Authentication Administrator|Security Administrator|Conditional Access Administrator|Hybrid Identity Administrator|Partner Tier\d Support|Helpdesk Administrator|Password Administrator'

  # Remember who is privileged so later sections (sign-in analysis) can rank findings for admins.
  foreach ($x in (@($pimRows) + @($drRows))) {
    if (-not $x -or $x.Role -notmatch $privPat -or $x.Type -ne 'user') { continue }
    if ($x.ObjectId) { $State.Priv["$($x.ObjectId)".ToLower()] = $x.Role; $State.PrivUserIds["$($x.ObjectId)".ToLower()] = 1 }
    if ($x.Upn) { $State.Priv["$($x.Upn)".ToLower()] = $x.Role }
  }

  # Unified, de-duplicated privileged account list: one row per principal with every role and how it is held.
  $privAcct = $pimRows | Where-Object { $_.Role -match $privPat } | Group-Object ObjectId | ForEach-Object {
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
    Add-Ioc -Severity $(if ($f.Flags -match 'SUSPECT' -or $f.Role -match $privPat) { 'High' } else { 'Medium' }) -Category "Directory role assignment ($($f.Kind))" -Mitre 'T1098.003' -Indicator $f.Role -Time $f.StartLocal -Who $f.Member -Source 'directory_role_assignments_pim' -Detail "type=$($f.Type); flags=$($f.Flags); assignmentType=$($f.AssignmentType); end=$($f.EndLocal)"
  }
  $State.Find['Privileged accounts (active + eligible)']   = @($privAcct).Count
  $State.Find['PIM-eligible assignments to privileged roles'] = @($pimRows | Where-Object { $_.Kind -eq 'Eligible' -and $_.Role -match $privPat }).Count
  $State.Find['New apps in window']                = $newApps.Count
  $State.Find['New service principals in window']  = $newSps.Count
  $State.Find['  of which third-party']            = @($newSpRows | Where-Object { $_.ThirdParty }).Count
  $State.Find['Credentials added in window']       = @($credRows).Count
  $State.Find['Consent grants for new/suspect apps'] = $flagGrants.Count
  $State.Find['Non-user directory role members']   = @($drRows | Where-Object { $_.Flag -eq 'NON-USER MEMBER' }).Count
}

# =====================================================================
Invoke-Section '3. Entra audit log and sign-ins' {
  $flt = "activityDateTime ge $SinceIso and (category eq 'ApplicationManagement' or category eq 'RoleManagement' or category eq 'UserManagement' or category eq 'Policy')"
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
      foreach ($s in $si) { $siRows += [pscustomobject]@{ TimeLocal = (ConvertTo-Local $s.createdDateTime); User = $s.userPrincipalName; App = $s.appDisplayName; Resource = $s.resourceDisplayName; IP = $s.ipAddress; ErrorCode = $s.status.errorCode; CA = $s.conditionalAccessStatus; City = $s.location.city; Country = $s.location.countryOrRegion } }
    } catch { Write-Host "  sign-ins for ${ip}: $($_.Exception.Message)" -ForegroundColor DarkYellow }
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
  if ($SkipSignIns) { Add-Coverage 'Sign-ins' 'Skipped' -Note 'Skipped with -SkipSignIns.' -From $SignInIso; return }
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
  } else {
    $State.Find['Root scope readable'] = 'yes'
    $root = @(($rootRaw | Out-String) | ConvertFrom-Json)
    Resolve-Ids ($root | ForEach-Object { $_.principalId })
    $State.Root = foreach ($r in $root) {
      $label = Resolve-Label $r.principalId
      $orphan = ($label -like 'UNRESOLVED*')
      $isMe = ($me -and $r.principalId -eq $me.id)
      $priv = ($r.roleDefinitionName -in 'Owner', 'Contributor', 'User Access Administrator')
      $flag = if ($isMe) { 'YOUR ELEVATION' } elseif ((Test-Flagged $r.principalId) -or $orphan -or ($r.principalType -eq 'ServicePrincipal' -and $priv)) { 'REMOVE' } elseif ($priv) { 'REVIEW (elevated user?)' } else { '' }
      [pscustomobject]@{ Flag = $flag; Principal = $label; PrincipalId = $r.principalId; Type = $r.principalType; Role = $r.roleDefinitionName; AssignmentId = $r.id }
    }
    Write-Host "Assignments at tenant root '/': $(@($State.Root).Count)" -ForegroundColor Yellow
    $State.Root | Format-Table Flag, Principal, Type, Role -AutoSize -Wrap
    Save-Csv 'rbac_root_scope' $State.Root
    $State.Find['Root-scope assignments flagged REMOVE'] = @($State.Root | Where-Object { $_.Flag -eq 'REMOVE' }).Count
    $State.Find['Root-scope assignments to REVIEW']      = @($State.Root | Where-Object { $_.Flag -like 'REVIEW*' }).Count
  }

  $ra = Invoke-ArgQuery "authorizationresources | where type =~ 'microsoft.authorization/roleassignments' | extend rdGuid = tolower(tostring(split(tostring(properties.roleDefinitionId),'/')[-1])) | join kind=leftouter (authorizationresources | where type =~ 'microsoft.authorization/roledefinitions' | project rdGuid = tolower(name), roleName = tostring(properties.roleName)) on rdGuid | project roleName, principalId = tostring(properties.principalId), principalType = tostring(properties.principalType), scope = tostring(properties.scope), createdOn = tostring(properties.createdOn), createdBy = tostring(properties.createdBy), id"
  Resolve-Ids (@($ra | ForEach-Object { $_.principalId }) + @($ra | ForEach-Object { $_.createdBy }))
  $raRows = foreach ($a in $ra) {
    $label = Resolve-Label $a.principalId
    $new = (Test-Since $a.createdOn)
    $priv = ($a.roleName -in 'Owner', 'Contributor', 'User Access Administrator')
    $flags = @()
    if ($new) { $flags += 'NEW' }
    if ($label -like 'UNRESOLVED*') { $flags += 'ORPHAN' }
    if ($a.principalType -eq 'ServicePrincipal' -and $priv) { $flags += 'SP-PRIVILEGED' }
    if (Test-Flagged $a.principalId) { $flags += 'SUSPECT' }
    [pscustomobject]@{ Flags = ($flags -join ','); CreatedLocal = (ConvertTo-Local $a.createdOn); Role = $a.roleName; Principal = $label; PrincipalId = $a.principalId; Type = $a.principalType; Scope = $a.scope; CreatedBy = (Resolve-Label $a.createdBy); AssignmentId = $a.id }
  }
  Save-Csv 'rbac_all_subscriptions' $raRows
  $flagged = @($raRows | Where-Object { $_.Flags -and ($_.Flags -match 'NEW|SUSPECT|ORPHAN' -or $_.Flags -match 'SP-PRIVILEGED') })
  Write-Host "`nRole assignments across subscriptions: $(@($raRows).Count) total, $($flagged.Count) flagged (NEW in window, ORPHAN, SP-PRIVILEGED, SUSPECT). First 80:" -ForegroundColor Yellow
  $flagged | Sort-Object CreatedLocal | Select-Object -First 80 | Format-Table Flags, CreatedLocal, Role, Principal, Scope, CreatedBy -AutoSize -Wrap
  foreach ($f in ($flagged | Where-Object { $_.Flags -match 'SUSPECT|ORPHAN' } | Select-Object -First 100)) { $State.Sug.Add("# az role assignment delete --ids `"$($f.AssignmentId)`"   # $($f.Flags): $($f.Role) for $($f.Principal) at $($f.Scope)") }
  $State.Find['Azure role assignments created in window'] = @($raRows | Where-Object { $_.Flags -match 'NEW' }).Count
  $State.Find['Azure role assignments to orphaned principals'] = @($raRows | Where-Object { $_.Flags -match 'ORPHAN' }).Count
  $State.Find['Service principals with Owner/Contributor/UAA'] = @($raRows | Where-Object { $_.Flags -match 'SP-PRIVILEGED' }).Count
}

# =====================================================================
Invoke-Section '5. Azure resources created in the window and candidate resource groups' {
  $chg = @(Invoke-ArgQuery "resourcechanges | extend t=todatetime(properties.changeAttributes.timestamp), ct=tostring(properties.changeType), id=tostring(properties.targetResourceId), rtype=tostring(properties.targetResourceType), changedBy=tostring(properties.changeAttributes.changedBy) | where t >= datetime($SinceIso) and ct == 'Create' | project t, id, subscriptionId=tostring(split(id,'/')[2]), rg=tostring(split(id,'/')[4]), rtype, changedBy | order by t asc")
  Write-Host "Resources created in window (per change history): $($chg.Count)"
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
  $rgWrites = @{}; $locked = @{}
  foreach ($s in $State.Subs) {
    $ev = az monitor activity-log list --subscription $s.id --start-time $SinceIso --max-events 5000 --query "[?operationName.value=='Microsoft.Resources/subscriptions/resourceGroups/write' && status.value=='Succeeded'].{rg:resourceGroupName,caller:caller,time:eventTimestamp}" -o json 2>$null | ConvertFrom-Json
    foreach ($x in @($ev)) { $k = "$($s.id)/$($x.rg)".ToLower(); if (-not $rgWrites.ContainsKey($k)) { $rgWrites[$k] = @() }; $rgWrites[$k] += $x }
    $lk = az lock list --subscription $s.id -o json 2>$null | ConvertFrom-Json
    foreach ($l in @($lk)) { if ($l.id -match '/resourceGroups/([^/]+)') { $locked["$($s.id)/$($Matches[1])".ToLower()] = $true } }
  }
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
  $ops = @()
  foreach ($v in ($kvs | Select-Object -First 40)) {
    $ev = az monitor activity-log list --subscription $v.subscriptionId --resource-id $v.id --start-time $SinceIso --max-events 500 --query "[].{t:eventTimestamp,op:operationName.localizedValue,status:status.value,caller:caller,ip:httpRequest.clientIpAddress}" -o json 2>$null | ConvertFrom-Json
    foreach ($e in @($ev)) { if ($e.op -match 'Write|Update|Delete|Policy|Secret|Key') { $ops += [pscustomobject]@{ Vault = $v.name; TimeLocal = (ConvertTo-Local $e.t); Operation = $e.op; Status = $e.status; Caller = (Resolve-Label $e.caller); IP = $e.ip } } }
  }
  Save-Csv 'keyvault_activity_in_window' $ops
  Write-Host "Key Vault management operations in window: $($ops.Count) (first 40)" -ForegroundColor Yellow
  $ops | Sort-Object TimeLocal | Select-Object -First 40 | Format-Table -AutoSize -Wrap
  $State.Find['Key Vault policies flagged'] = @($rows | Where-Object { $_.Flag }).Count
}

# =====================================================================
Invoke-Section '7. Automation accounts and runbooks' {
  $accts = @()
  foreach ($s in @($State.Subs | Where-Object { $_.state -eq 'Enabled' })) {
    $r = az resource list --subscription $s.id --resource-type Microsoft.Automation/automationAccounts -o json 2>$null | ConvertFrom-Json
    foreach ($a in @($r)) { $accts += [pscustomobject]@{ Name = $a.name; Id = $a.id; RG = $a.resourceGroup; SubId = $s.id } }
  }
  Write-Host "Automation accounts: $($accts.Count)"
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
    $actRows = @($act | Where-Object { $_.op -match 'Automation|runbook|job|webhook|credential|certificate|variable' } | ForEach-Object { [pscustomobject]@{ TimeLocal = (ConvertTo-Local $_.t); Operation = $_.op; Status = $_.status; Caller = (Resolve-Label $_.caller); IP = $_.ip; Resource = ($_.res -split '/')[-1] } })
    Write-Host "Automation operations in the activity log (window): $($actRows.Count)"
    $actRows | Sort-Object TimeLocal | Format-Table -AutoSize -Wrap
    Save-Csv "automation_$($a.Name)_activitylog" $actRows
  }
  $State.Find['Runbooks created/modified in window'] = $flaggedRb
}

# =====================================================================
Invoke-Section '8. Tenant policies (app management, Conditional Access)' {
  try {
    $amp = az rest --method get --url "$Graph/policies/defaultAppManagementPolicy" -o json 2>$null | ConvertFrom-Json
    $amp | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Out 'default_app_management_policy.json')
    $pw = @($amp.applicationRestrictions.passwordCredentials)
    $weak = (-not $amp.isEnabled) -or ($pw.Count -eq 0) -or (@($pw | Where-Object { $_.state -eq 'enabled' }).Count -eq 0)
    Write-Host "Default app management policy: isEnabled=$($amp.isEnabled); password credential restrictions defined: $($pw.Count)"
    if ($weak) { Write-Host "WEAK: no enforced password-credential restrictions. Attackers loosen this to add long-lived secrets. Compare with the audit log (Update policy) and restore." -ForegroundColor Yellow }
    $State.Find['App management policy weak/unrestricted'] = $weak
  } catch { Write-Host "App management policy: $($_.Exception.Message)" -ForegroundColor DarkYellow }
  $ca = @(Get-GraphPaged -Url "$Graph/identity/conditionalAccess/policies" -MaxPages 5)
  $caRows = foreach ($p in $ca) { [pscustomobject]@{ Flag = $(if (Test-Since $p.modifiedDateTime) { 'MODIFIED IN WINDOW' } elseif ($p.state -ne 'enabled') { 'NOT ENABLED' } else { '' }); Name = $p.displayName; State = $p.state; ModifiedLocal = (ConvertTo-Local $p.modifiedDateTime); CreatedLocal = (ConvertTo-Local $p.createdDateTime); Id = $p.id } }
  $ca | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $Out 'conditional_access_policies.json')
  Save-Csv 'conditional_access_policies' $caRows
  Write-Host "Conditional Access policies: $($ca.Count). Flagged:" -ForegroundColor Yellow
  @($caRows | Where-Object { $_.Flag }) | Sort-Object ModifiedLocal | Format-Table Flag, Name, State, ModifiedLocal -AutoSize -Wrap
  Write-Host "Compare every MODIFIED row with entra_audit.csv (who changed it) and conditional_access_policies.json (current settings)."
  $State.Find['Conditional Access policies modified in window'] = @($caRows | Where-Object { $_.Flag -eq 'MODIFIED IN WINDOW' }).Count
  $State.Find['Conditional Access policies not enabled']        = @($caRows | Where-Object { $_.State -ne 'enabled' }).Count
}

# =====================================================================
Invoke-Section '9. Indicators of compromise (read-only detections)' {
  $privRoles = 'Global Administrator|Privileged Role Administrator|Privileged Authentication Administrator|Application Administrator|Cloud Application Administrator|Exchange Administrator|User Administrator|Authentication Administrator|Security Administrator|Conditional Access Administrator|Hybrid Identity Administrator|Partner Tier\d Support|Helpdesk Administrator|Password Administrator'

  # ---- A. Entra audit log rules (first matching rule wins; only successful events) ----
  $auditRules = @(
    @{ Sev = 'High';   Cat = 'Federation / domain trust change';        Mitre = 'T1484.002'; Rx = 'Set domain authentication|Set federation settings|Add unverified domain|Add verified domain|Set DirSyncEnabled|Add partner to company' }
    @{ Sev = 'High';   Cat = 'Federated identity credential on app';    Mitre = 'T1098.001'; Rx = 'federated identity credential|federatedIdentityCredential' }
    @{ Sev = 'High';   Cat = 'Admin changed a user''s MFA methods';     Mitre = 'T1556.006'; Rx = 'Admin registered security info|Admin updated security info|Admin deleted security info|Update StrongAuthenticationMethod|Disable Strong Authentication' }
    @{ Sev = 'Medium'; Cat = 'Credential added to app or service principal'; Mitre = 'T1098.001'; Rx = 'Add service principal credentials|Update application . Certificates and secrets management|Add key credential|Add password' }
    @{ Sev = 'Medium'; Cat = 'Directory role membership change';       Mitre = 'T1098.003'; Rx = 'Add (eligible |scoped )?member to role'; Esc = $privRoles }
    @{ Sev = 'Medium'; Cat = 'Consent or application permission grant'; Mitre = 'T1528';     Rx = 'Consent to application|Add delegated permission grant|Add app role assignment' }
    @{ Sev = 'Medium'; Cat = 'Policy or Conditional Access change';     Mitre = 'T1556.009'; Rx = 'conditional access policy|Update authorization policy|Update policy|Delete policy|Add policy|Update security defaults|named location'; Esc = 'Delete|disabled|enabledForReportingButNotEnforced' }
    @{ Sev = 'Medium'; Cat = 'Admin password reset';                    Mitre = 'T1098';     Rx = 'Reset password \(by admin\)|Reset user password|Change user password' }
    @{ Sev = 'Medium'; Cat = 'New user or guest account';               Mitre = 'T1136.003'; Rx = '^Add user$|Invite external user' }
    @{ Sev = 'Medium'; Cat = 'Owner added to app or service principal'; Mitre = 'T1098';     Rx = 'Add owner to (application|service principal)' }
  )
  foreach ($r in $State.AuditRows) {
    if ($r.Result -ne 'success') { continue }
    foreach ($rule in $auditRules) {
      if ($r.Activity -notmatch $rule.Rx) { continue }
      $sev = $rule.Sev; $why = @()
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
    foreach ($d in $rd) {
      $sev = switch ("$($d.riskLevel)") { 'high' { 'High' } 'medium' { 'Medium' } default { 'Low' } }
      Add-Ioc -Severity $sev -Category 'Identity Protection risk detection' -Mitre 'T1078.004' -Indicator $d.riskEventType -Time (ConvertTo-Local $d.detectedDateTime) -Who $d.userPrincipalName -Source 'risk_detections' -Detail "ip=$($d.ipAddress); state=$($d.riskState); $($d.location.city) $($d.location.countryOrRegion)"
    }
    Save-Csv 'risk_detections' ($rd | ForEach-Object { [pscustomobject]@{ TimeLocal = (ConvertTo-Local $_.detectedDateTime); User = $_.userPrincipalName; Type = $_.riskEventType; Level = $_.riskLevel; State = $_.riskState; IP = $_.ipAddress; City = $_.location.city; Country = $_.location.countryOrRegion } })
    Write-Host "Identity Protection risk detections in window: $($rd.Count)"
    Add-Coverage 'Identity Protection risk detections' 'OK' -Records $rd.Count -From $SinceIso
  } catch { Write-Host "  risk detections unavailable (needs Entra ID P2 and a reader role): $($_.Exception.Message)" -ForegroundColor DarkYellow; Add-Coverage 'Identity Protection risk detections' 'Missing' -Note 'Needs Entra ID P2 and IdentityRiskEvent.Read.All.' -From $SinceIso }
  try {
    $ru = @(Get-GraphPaged -Url "$Graph/identityProtection/riskyUsers" -Params @("`$filter=riskState eq 'atRisk' or riskState eq 'confirmedCompromised'", '$top=200') -MaxPages 5)
    foreach ($u in $ru) {
      $sev = if ($u.riskState -eq 'confirmedCompromised' -or $u.riskLevel -eq 'high') { 'High' } else { 'Medium' }
      Add-Ioc -Severity $sev -Category 'Risky user' -Mitre 'T1078.004' -Indicator "$($u.riskState)/$($u.riskLevel)" -Time (ConvertTo-Local $u.riskLastUpdatedDateTime) -Who $u.userPrincipalName -Source 'risky_users' -Detail "risk detail=$($u.riskDetail)"
      if ($u.riskState -eq 'confirmedCompromised') { $State.Sug.Add("# az rest --method post --url `"$Graph/users/$($u.userPrincipalName)/revokeSignInSessions`"   # confirmedCompromised in Identity Protection; also reset password and re-register MFA") }
    }
    Write-Host "Risky users (atRisk or confirmedCompromised): $($ru.Count)"
  } catch { Write-Host "  risky users unavailable: $($_.Exception.Message)" -ForegroundColor DarkYellow }

  # ---- D. Successful legacy-protocol sign-ins (bypass MFA) ----
  try {
    $legacy = "clientAppUsed eq 'IMAP4' or clientAppUsed eq 'POP3' or clientAppUsed eq 'Authenticated SMTP' or clientAppUsed eq 'Other clients' or clientAppUsed eq 'Exchange ActiveSync' or clientAppUsed eq 'Exchange Web Services'"
    $ls = @(Get-GraphPaged -Url "$Graph/auditLogs/signIns" -Params @("`$filter=createdDateTime ge $SinceIso and status/errorCode eq 0 and ($legacy)", '$top=200') -MaxPages 10)
    $ls | Group-Object userPrincipalName, ipAddress, clientAppUsed | Select-Object -First 100 | ForEach-Object {
      $f = $_.Group | Select-Object -First 1
      Add-Ioc -Severity 'Medium' -Category 'Legacy-protocol sign-in succeeded' -Mitre 'T1078.004' -Indicator $f.clientAppUsed -Time (ConvertTo-Local $f.createdDateTime) -Who $f.userPrincipalName -Source 'signIns' -Detail "ip=$($f.ipAddress); $($f.location.city) $($f.location.countryOrRegion); count=$($_.Count)"
    }
    Write-Host "Successful legacy-protocol sign-ins in window: $($ls.Count)"
  } catch { Write-Host "  legacy sign-in query: $($_.Exception.Message)" -ForegroundColor DarkYellow }

  # ---- E. Application permissions actually granted, with the highest-impact roles ----
  $hiRisk = 'Directory\.ReadWrite\.All|RoleManagement\.ReadWrite|Application\.ReadWrite\.All|AppRoleAssignment\.ReadWrite\.All|Mail\.ReadWrite|Mail\.Send|MailboxSettings\.ReadWrite|Files\.ReadWrite\.All|Sites\.FullControl\.All|User\.ReadWrite\.All|Policy\.ReadWrite|Group\.ReadWrite\.All|full_access_as_app|Exchange\.ManageAsApp|EWS\.AccessAsUser\.All|UserAuthenticationMethod\.ReadWrite\.All|PrivilegedAccess\.ReadWrite'
  $resApps = [ordered]@{ '00000003-0000-0000-c000-000000000000' = 'Microsoft Graph'; '00000002-0000-0ff1-ce00-000000000000' = 'Exchange Online' }
  $spById = @{}; foreach ($sp in $State.Sps) { $spById["$($sp.id)".ToLower()] = $sp }
  $hiAppIds = @{}
  $permRows = @()
  foreach ($k in $resApps.Keys) {
    try {
      $rsp = az rest --method get --url "$Graph/servicePrincipals(appId='$k')?`$select=id,appRoles" -o json 2>$null | ConvertFrom-Json
      if (-not $rsp.id) { continue }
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
    } catch { Write-Host "  app permissions ($($resApps[$k])): $($_.Exception.Message)" -ForegroundColor DarkYellow }
  }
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
  $fedTargets = @($State.Apps | Where-Object { $State.NewIds.ContainsKey("$($_.id)".ToLower()) -or (Test-Flagged $_.id) -or (Test-Flagged $_.appId) -or $hiAppIds.ContainsKey("$($_.appId)".ToLower()) } | Select-Object -First 80)
  $fedCount = 0
  foreach ($ap in $fedTargets) {
    try {
      $fic = az rest --method get --url "$Graph/applications/$($ap.id)/federatedIdentityCredentials" -o json 2>$null | ConvertFrom-Json
      foreach ($f in @($fic.value)) {
        $fedCount++
        $hot = ($State.NewIds.ContainsKey("$($ap.id)".ToLower()) -or (Test-Flagged $ap.id) -or (Test-Flagged $ap.appId))
        Add-Ioc -Severity $(if ($hot) { 'High' } else { 'Medium' }) -Category 'Federated identity credential on app' -Mitre 'T1098.001' -Indicator $ap.displayName -Who $ap.appId -Source 'applications' -Detail "issuer=$($f.issuer); subject=$($f.subject); name=$($f.name). Confirm the issuer and subject belong to you."
      }
    } catch { }
  }
  Write-Host "Federated identity credentials found on $($fedTargets.Count) inspected app(s): $fedCount"

  # ---- H. Tenant configuration ----
  try {
    $authz = az rest --method get --url "$Graph/policies/authorizationPolicy" -o json 2>$null | ConvertFrom-Json
    $assigned = @($authz.defaultUserRolePermissions.permissionGrantPoliciesAssigned)
    if (@($assigned | Where-Object { "$_" -match 'microsoft-user-default-legacy' }).Count -gt 0) {
      Add-Ioc -Severity 'Medium' -Category 'Users can consent to any app' -Mitre 'T1528' -Indicator 'permissionGrantPoliciesAssigned' -Source 'authorizationPolicy' -Detail 'Legacy user consent policy is assigned: any user can grant any app access to their data. Restrict to verified publishers and low-risk permissions.'
    }
  } catch { Write-Host "  authorization policy: $($_.Exception.Message)" -ForegroundColor DarkYellow }
  try {
    foreach ($d in @(Get-GraphPaged -Url "$Graph/domains" -MaxPages 5)) {
      if ($d.authenticationType -eq 'Federated') {
        Add-Ioc -Severity 'Medium' -Category 'Federated domain' -Mitre 'T1484.002' -Indicator $d.id -Source 'domains' -Detail 'Sign-in for this domain is delegated to an external identity provider. Confirm the issuer is yours; a rogue federation trust allows forged tokens for any user.'
      }
    }
  } catch { Write-Host "  domains: $($_.Exception.Message)" -ForegroundColor DarkYellow }
  try {
    foreach ($n in @(Get-GraphPaged -Url "$Graph/identity/conditionalAccess/namedLocations" -MaxPages 5)) {
      $changed = (Test-Since $n.modifiedDateTime) -or (Test-Since $n.createdDateTime)
      if (-not $changed) { continue }
      $rng = (@($n.ipRanges | ForEach-Object { $_.cidrAddress }) -join ', ')
      Add-Ioc -Severity $(if ($n.isTrusted) { 'High' } else { 'Medium' }) -Category 'Named location created or changed' -Mitre 'T1556.009' -Indicator $n.displayName -Time (ConvertTo-Local $n.modifiedDateTime) -Source 'namedLocations' -Detail "trusted=$($n.isTrusted); ranges=$rng. A trusted location can exempt an attacker IP address from MFA."
    }
  } catch { Write-Host "  named locations: $($_.Exception.Message)" -ForegroundColor DarkYellow }

  # ---- I. Azure control-plane: defence evasion, code execution, key access (activity log) ----
  $azRules = @(
    @{ Sev = 'High';   Cat = 'Diagnostic setting or alert deleted';  Mitre = 'T1562.008'; Rx = 'Microsoft\.Insights/diagnosticSettings/delete|Microsoft\.Insights/(activityLogAlerts|metricAlerts|scheduledQueryRules)/delete' }
    @{ Sev = 'Medium'; Cat = 'Defender for Cloud setting changed';   Mitre = 'T1562.001'; Rx = 'Microsoft\.Security/(securityContacts/delete|pricings/write|autoProvisioningSettings/write|workspaceSettings/write)' }
    @{ Sev = 'Medium'; Cat = 'Policy assignment or lock removed';    Mitre = 'T1562';     Rx = 'Microsoft\.Authorization/(policyAssignments|locks)/delete' }
    @{ Sev = 'Medium'; Cat = 'Command run on a VM';                  Mitre = 'T1651';     Rx = 'Microsoft\.Compute/virtualMachines/(runCommand/action|runCommands/write|extensions/write)' }
    @{ Sev = 'Medium'; Cat = 'Storage account keys or SAS requested'; Mitre = 'T1552';    Rx = '/(listKeys|listAccountSas|listServiceSas|regenerateKey)/action' }
    @{ Sev = 'Medium'; Cat = 'Key Vault access policy written';      Mitre = 'T1098';     Rx = 'Microsoft\.KeyVault/vaults/accessPolicies/write' }
    @{ Sev = 'Low';    Cat = 'Network security group rule written'; Mitre = 'T1562.007'; Rx = 'Microsoft\.Network/networkSecurityGroups/(securityRules/)?write' }
  )
  $azHits = 0
  foreach ($s in $State.Subs) {
    $ev = @(az monitor activity-log list --subscription $s.id --start-time $SinceIso --max-events 5000 --query "[?status.value=='Succeeded'].{op:operationName.value,t:eventTimestamp,caller:caller,ip:httpRequest.clientIpAddress,res:resourceId}" -o json 2>$null | ConvertFrom-Json)
    Resolve-Ids ($ev | ForEach-Object { $_.caller })
    foreach ($e in $ev) {
      foreach ($rule in $azRules) {
        if ("$($e.op)" -notmatch $rule.Rx) { continue }
        $sev = $rule.Sev; $why = ''
        if ((Test-Flagged $e.caller) -or ($e.ip -and ($SuspectIps -contains $e.ip))) { $sev = 'High'; $why = '; caller or IP is suspect' }
        Add-Ioc -Severity $sev -Category $rule.Cat -Mitre $rule.Mitre -Indicator $e.op -Time (ConvertTo-Local $e.t) -Who (Resolve-Label $e.caller) -Source "activity log: $($s.name)" -Detail "ip=$($e.ip); resource=$($e.res)$why"
        $azHits++
        break
      }
    }
  }
  Write-Host "Azure control-plane indicator events: $azHits"

  # ---- J. GPU and very large VMs created in the window (resource hijacking) ----
  try {
    $vm = @(Invoke-ArgQuery "resources | where type =~ 'microsoft.compute/virtualmachines' | extend size=tostring(properties.hardwareProfile.vmSize), created=todatetime(properties.timeCreated) | where created >= datetime($SinceIso) | where size startswith 'Standard_N' or toint(extract('^Standard_[A-Za-z]+([0-9]+)', 1, size)) >= 32 | project name, resourceGroup, subscriptionId, size, location, created=tostring(created), id")
    foreach ($v in $vm) {
      Add-Ioc -Severity 'Medium' -Category 'GPU or very large VM created in window' -Mitre 'T1496' -Indicator "$($v.name) ($($v.size))" -Time (ConvertTo-Local $v.created) -Source 'resource graph' -Detail "rg=$($v.resourceGroup); sub=$($v.subscriptionId); location=$($v.location); id=$($v.id)"
    }
    Write-Host "GPU or very large VMs created in window: $($vm.Count)"
  } catch { Write-Host "  VM sizes: $($_.Exception.Message)" -ForegroundColor DarkYellow }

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
Invoke-Section '10. Remediation (only with switches)' {
  if (-not ($RemoveRootAssignments -or $DeleteMaliciousResources -or $RemoveElevationWhenDone)) {
    Write-Host "No remediation switches passed. Nothing was changed."
    return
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
    if ($rv.Count -gt 0) { Write-Host "Root-scope assignments left for MANUAL review (elevated users):"; $rv | Format-Table Principal, Role -AutoSize }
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
  if ($RemoveElevationWhenDone -and $me) {
    Write-Host "`nRemoving your own User Access Administrator assignment at '/'..." -ForegroundColor Yellow
    az role assignment delete --assignee $me.id --role "User Access Administrator" --scope "/"
    Write-Host "Also set 'Access management for Azure resources' to No in Entra (Identity > Overview > Properties)."
  }
}

# =====================================================================
Write-Host "`n=== SUMMARY ===" -ForegroundColor Green
$sum = $State.Find.GetEnumerator() | ForEach-Object { [pscustomobject]@{ Finding = $_.Key; Value = $_.Value } }
$sum | Format-Table -AutoSize
$sum | Out-String | Set-Content (Join-Path $Out 'SUMMARY.txt')
Save-Csv 'coverage' @($State.Coverage)
$gaps = @($State.Coverage | Where-Object { $_.Status -ne 'OK' })
if ($gaps.Count -gt 0) {
  Write-Host "`nCOVERAGE GAPS (an empty result for these does NOT mean clean; full list in coverage.csv):" -ForegroundColor Yellow
  $gaps | Format-Table Source, Status, Records, Note -AutoSize -Wrap
}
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
  coverageGaps = @($State.Coverage | Where-Object { $_.Status -ne 'OK' } | ForEach-Object { "$($_.Source): $($_.Status)" })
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
