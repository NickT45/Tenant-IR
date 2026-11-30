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
    9  Optional remediation (each needs a typed confirmation): remove root-scope assignments, delete candidate
       resource groups and purge soft-deleted Foundry accounts, remove your own elevation

  It never runs, deletes or disables anything unless you pass a switch. Items that need judgment (apps, grants,
  runbooks, Key Vault policies, individual resources) are written to suggested_remediation.ps1 as COMMENTED commands.

.PARAMETER Since
  Start of the incident window. Date or ISO time, interpreted as UTC. Default: 14 days ago.
  For midnight Eastern on 2026-11-27 use 2026-11-27T05:00:00Z.

.PARAMETER SuspectIps      IPs known to be attacker infrastructure. Enables sign-in and audit matching.
.PARAMETER SuspectIds      Object IDs, app IDs or UPNs you have confirmed as attacker-controlled or compromised.
                           Resources and groups created by these are treated as attacker-created.
.PARAMETER GroupPatterns   Resource group name patterns to treat as candidates, for example 'rg-k*','rg-claude*'.
.PARAMETER ProtectedGroups Resource group names that must never be deleted by this script.
.PARAMETER TreatNewPrincipalsAsSuspect
                           Treat every app and service principal created in the window as a suspect creator.
                           Review the report first: legitimate onboarding creates new principals too.
.PARAMETER ElevateAccess   Gives your account User Access Administrator at "/" (needs Global Administrator).
.PARAMETER RemoveRootAssignments   Removes flagged root-scope assignments (suspect, orphaned, or service principals with Owner/Contributor/UAA).
.PARAMETER DeleteResourceGroups    Deletes candidate resource groups in Enabled subscriptions after you type DELETE.
.PARAMETER RemoveElevationWhenDone Removes your own User Access Administrator assignment at "/" at the end.

.EXAMPLE
  ./TenantIR_Script_v1.ps1 -Since 2026-11-26
.EXAMPLE
  ./TenantIR_Script_v1.ps1 -Since 2026-11-26 -SuspectIps 203.0.113.9 -SuspectIds 11111111-2222-3333-4444-555555555555
.EXAMPLE
  ./TenantIR_Script_v1.ps1 -Since 2026-11-26 -ElevateAccess -RemoveRootAssignments -RemoveElevationWhenDone
.EXAMPLE
  ./TenantIR_Script_v1.ps1 -Since 2026-11-26 -SuspectIds <ids> -GroupPatterns 'rg-k*' -DeleteResourceGroups

  Permissions: Global Reader (or Security Reader + Reports Reader) for Entra data; Reader on subscriptions;
  Owner or User Access Administrator for role removal; Contributor/Owner for resource group deletion.
  Sections that lack permission report the error and the script continues.
#>
[CmdletBinding()]
param(
  [string]$Since = (Get-Date).ToUniversalTime().AddDays(-14).ToString('yyyy-MM-ddTHH:mm:ssZ'),
  [string[]]$SuspectIps = @(),
  [string[]]$SuspectIds = @(),
  [string[]]$GroupPatterns = @(),
  [string[]]$ProtectedGroups = @(),
  [string]$TimeZoneId = 'America/New_York',
  [int]$MaxAuditPages = 40,
  [switch]$TreatNewPrincipalsAsSuspect,
  [switch]$ElevateAccess,
  [switch]$RemoveRootAssignments,
  [switch]$DeleteResourceGroups,
  [switch]$RemoveElevationWhenDone
)

$ErrorActionPreference = 'Continue'
$Graph = 'https://graph.microsoft.com/v1.0'
$Arm   = 'https://management.azure.com'
$S = @{
  Find    = [ordered]@{}
  Errors  = [System.Collections.Generic.List[string]]::new()
  Sug     = [System.Collections.Generic.List[string]]::new()
  Names   = @{}
  Live    = @{}
  Flagged = @{}
  NewIds  = @{}
  Subs    = @()
}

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
foreach ($x in $SuspectIds) { if ($x) { $S.Flagged["$x".ToLower()] = 'SuspectIds parameter' } }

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
  return $S.Flagged.ContainsKey("$Id".ToLower())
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
  $need = @(@($Ids) | Where-Object { $_ -and ("$_" -match '^[0-9a-fA-F-]{36}$') -and -not $S.Names.ContainsKey("$_".ToLower()) } | ForEach-Object { "$_".ToLower() } | Sort-Object -Unique)
  for ($i = 0; $i -lt $need.Count; $i += 100) {
    $chunk = @($need[$i..([Math]::Min($i + 99, $need.Count - 1))])
    $tmp = Join-Path $Out 'ids_tmp.json'
    (@{ ids = $chunk } | ConvertTo-Json) | Set-Content $tmp
    $res = az rest --method post --uri "$Graph/directoryObjects/getByIds" --headers "Content-Type=application/json" --body "@$tmp" -o json 2>$null | ConvertFrom-Json
    foreach ($o in @($res.value)) {
      $S.Names[$o.id.ToLower()] = "$($o.'@odata.type'.Split('.')[-1]): $($o.displayName)$($o.userPrincipalName)"
      $S.Live[$o.id.ToLower()] = $o
    }
  }
  Remove-Item (Join-Path $Out 'ids_tmp.json') -ErrorAction SilentlyContinue
}
function Resolve-Label {
  param($Id)
  if (-not $Id) { return '' }
  $k = "$Id".ToLower()
  if ($S.Names.ContainsKey($k)) { return $S.Names[$k] }
  if ($k -match '^[0-9a-f-]{36}$') { return 'UNRESOLVED (deleted or foreign principal?)' }
  return "$Id"
}
function Invoke-Section {
  param([string]$Title, [scriptblock]$Body)
  Write-Host "`n=== $Title ===" -ForegroundColor Cyan
  try { & $Body }
  catch {
    Write-Host "SECTION FAILED: $($_.Exception.Message)" -ForegroundColor Red
    $S.Errors.Add("$Title :: $($_.Exception.Message)")
  }
}

# =====================================================================
Invoke-Section '1. Context' {
  Write-Host "Tenant:          $tenantId"
  Write-Host "Signed in as:    $($me.userPrincipalName)  (object id $($me.id))"
  Write-Host "Window start:    $SinceIso UTC   (times shown in $TimeZoneId)"
  if ($SinceUtc -lt (Get-Date).ToUniversalTime().AddDays(-14)) {
    Write-Host "NOTE: Resource Graph change history only covers about 14 days. Older creates will not appear in section 5." -ForegroundColor Yellow
  }
  $all = az account list --all --query "[].{id:id,name:name,state:state,tenantId:tenantId}" -o json | ConvertFrom-Json
  $S.Subs = @($all | Where-Object { $_.tenantId -eq $tenantId })
  $S.Subs | Format-Table -AutoSize
  Save-Csv 'subscriptions' $S.Subs
  $dis = @($S.Subs | Where-Object { $_.state -ne 'Enabled' })
  if ($dis.Count -gt 0) { Write-Host "NOTE: $($dis.Count) non-Enabled subscription(s). They are read-only: resources there cannot be deleted until reactivated." -ForegroundColor Yellow }
  $null = az rest --method get --url "$Graph/organization?`$select=id" -o json 2>$null
  if ($LASTEXITCODE -ne 0) { Write-Host "WARNING: Microsoft Graph not reachable with this identity. Sections 2, 3, 8 will be limited." -ForegroundColor Yellow }
  $null = az graph query -q "resources | take 1" --query "count" -o tsv 2>$null
  if ($LASTEXITCODE -ne 0) { Write-Host "WARNING: Resource Graph unavailable. Sections 4-7 will be limited." -ForegroundColor Yellow }
  $S.Find['Subscriptions (non-Enabled)'] = $dis.Count
}

# =====================================================================
Invoke-Section '2. Entra applications, service principals, consent, recycle bin' {
  $apps = @(Get-GraphPaged -Url "$Graph/applications" -Params @('$select=id,appId,displayName,createdDateTime,signInAudience,passwordCredentials,keyCredentials', '$top=999'))
  $sps  = @(Get-GraphPaged -Url "$Graph/servicePrincipals" -Params @('$select=id,appId,displayName,createdDateTime,servicePrincipalType,appOwnerOrganizationId,accountEnabled', '$top=999'))
  Write-Host "Applications: $($apps.Count)   Service principals: $($sps.Count)"
  foreach ($sp in $sps)  { if ($sp.id) { $S.Names[$sp.id.ToLower()] = "servicePrincipal: $($sp.displayName)" }; if ($sp.appId) { $S.Names[$sp.appId.ToLower()] = "app: $($sp.displayName)" } }
  foreach ($ap in $apps) { if ($ap.id) { $S.Names[$ap.id.ToLower()] = "application: $($ap.displayName)" }; if ($ap.appId -and -not $S.Names.ContainsKey($ap.appId.ToLower())) { $S.Names[$ap.appId.ToLower()] = "app: $($ap.displayName)" } }

  $newApps = @($apps | Where-Object { Test-Since $_.createdDateTime })
  $newSps  = @($sps  | Where-Object { Test-Since $_.createdDateTime })
  foreach ($x in $newApps) { $S.NewIds[$x.id.ToLower()] = 1; $S.NewIds[$x.appId.ToLower()] = 1 }
  foreach ($x in $newSps)  { $S.NewIds[$x.id.ToLower()] = 1; if ($x.appId) { $S.NewIds[$x.appId.ToLower()] = 1 } }
  if ($TreatNewPrincipalsAsSuspect) { foreach ($k in $S.NewIds.Keys) { $S.Flagged[$k] = 'created in window' } }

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
        $S.Sug.Add("# az ad app credential delete --id $($ap.appId) --key-id $($c.keyId)   # $($ap.displayName), credential added $(ConvertTo-Local $c.startDateTime)")
      }
    }
  }
  Write-Host "Credentials (secrets/certificates) ADDED in window: $(@($credRows).Count)" -ForegroundColor Yellow
  $credRows | Sort-Object StartLocal | Format-Table -AutoSize -Wrap
  Save-Csv 'app_credentials_added_in_window' $credRows

  foreach ($r in $newAppRows) { $S.Sug.Add("# az ad app delete --id $($r.AppId)   # app '$($r.Name)' created $($r.CreatedLocal)  (save details first: az ad app show --id $($r.AppId))") }

  $del = @()
  foreach ($t in 'servicePrincipal', 'application', 'user') {
    try {
      $d = @(Get-GraphPaged -Url "$Graph/directory/deletedItems/microsoft.graph.$t" -Params @('$top=200') -MaxPages 10)
      foreach ($o in $d) {
        $S.Names[$o.id.ToLower()] = "$t (IN RECYCLE BIN): $($o.displayName)$($o.userPrincipalName)"
        if ($o.appId -and -not $S.Names.ContainsKey($o.appId.ToLower())) { $S.Names[$o.appId.ToLower()] = "app (IN RECYCLE BIN): $($o.displayName)" }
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
      ClientNewOrSuspect = ($S.NewIds.ContainsKey("$($g.clientId)".ToLower()) -or (Test-Flagged $g.clientId)); HighRiskScope = ("$($g.scope)" -match $risk); GrantId = $g.id }
  }
  Save-Csv 'oauth_consent_grants_all' $grantRows
  $flagGrants = @($grantRows | Where-Object { $_.ClientNewOrSuspect })
  Write-Host "OAuth consent grants: $($grantRows.Count) total, $($flagGrants.Count) for apps created in window or suspects" -ForegroundColor Yellow
  $flagGrants | Format-Table Client, ConsentType, Scope, HighRiskScope -AutoSize -Wrap
  foreach ($g in $flagGrants) { $S.Sug.Add("# az rest --method delete --url `"$Graph/oauth2PermissionGrants/$($g.GrantId)`"   # revoke consent for $($g.Client): $($g.Scope)") }

  $graphRoles = @{}
  try {
    $gsp = az rest --method get --url "$Graph/servicePrincipals(appId='00000003-0000-0000-c000-000000000000')?`$select=appRoles" -o json 2>$null | ConvertFrom-Json
    foreach ($r in @($gsp.appRoles)) { $graphRoles[$r.id] = $r.value }
  } catch { }
  $targets = @($sps | Where-Object { $S.NewIds.ContainsKey("$($_.id)".ToLower()) -or (Test-Flagged $_.id) -or (Test-Flagged $_.appId) } | Select-Object -First 40)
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

  $dr = @(Get-GraphPaged -Url "$Graph/directoryRoles" -MaxPages 5)
  $drRows = foreach ($role in $dr) {
    try {
      foreach ($m in @(Get-GraphPaged -Url "$Graph/directoryRoles/$($role.id)/members" -MaxPages 3)) {
        [pscustomobject]@{ Role = $role.displayName; Member = "$($m.displayName) $($m.userPrincipalName)".Trim(); Type = $m.'@odata.type'.Split('.')[-1]; ObjectId = $m.id; Flag = $(if ($m.'@odata.type' -notmatch 'user') { 'NON-USER MEMBER' } elseif ((Test-Flagged $m.id) -or (Test-Flagged $m.userPrincipalName)) { 'SUSPECT' } else { '' }) }
      }
    } catch { }
  }
  Save-Csv 'directory_role_members' $drRows
  Write-Host "Directory role members (flagged only):" -ForegroundColor Yellow
  @($drRows | Where-Object { $_.Flag }) | Format-Table -AutoSize
  $S.Find['New apps in window']                = $newApps.Count
  $S.Find['New service principals in window']  = $newSps.Count
  $S.Find['  of which third-party']            = @($newSpRows | Where-Object { $_.ThirdParty }).Count
  $S.Find['Credentials added in window']       = @($credRows).Count
  $S.Find['Consent grants for new/suspect apps'] = $flagGrants.Count
  $S.Find['Non-user directory role members']   = @($drRows | Where-Object { $_.Flag -eq 'NON-USER MEMBER' }).Count
}

# =====================================================================
Invoke-Section '3. Entra audit log and sign-ins' {
  $flt = "activityDateTime ge $SinceIso and (category eq 'ApplicationManagement' or category eq 'RoleManagement' or category eq 'UserManagement' or category eq 'Policy')"
  $events = @(Get-GraphPaged -Url "$Graph/auditLogs/directoryAudits" -Params @("`$filter=$flt", '$top=500') -MaxPages $MaxAuditPages)
  Write-Host "Audit events retrieved: $($events.Count)"
  if ($events.Count -ge ($MaxAuditPages * 500)) { Write-Host "WARNING: hit the page cap. Raise -MaxAuditPages or narrow -Since." -ForegroundColor Yellow }
  $events | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $Out 'entra_audit_raw.json')
  $rows = foreach ($e in $events) {
    $u = $e.initiatedBy.user; $a = $e.initiatedBy.app
    $by = if ($u) { "$($u.userPrincipalName)" } elseif ($a) { "app: $($a.displayName)" } else { '' }
    $ip = if ($u) { "$($u.ipAddress)" } else { '' }
    $ids = @(@($e.targetResources | ForEach-Object { $_.id }) + @($a.servicePrincipalId, $a.appId, $u.id)) | Where-Object { $_ }
    $touch = @($ids | Where-Object { Test-Flagged $_ })
    [pscustomobject]@{
      TimeLocal = (ConvertTo-Local $e.activityDateTime); TimeUtc = "$($e.activityDateTime)"; Category = $e.category; Activity = $e.activityDisplayName; Result = $e.result
      InitiatedBy = $by; IP = $ip; SuspectIp = [bool]($ip -and ($SuspectIps -contains $ip)); TouchesSuspect = ($touch.Count -gt 0)
      Targets = (($e.targetResources | ForEach-Object { "$($_.displayName)|$($_.id)|$($_.type)" }) -join '; ')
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
      $S.Sug.Add("# az rest --method post --url `"$Graph/users/$u/revokeSignInSessions`"   # successful sign-in from suspect IP; also reset password and re-register MFA")
    }
  }
  $S.Find['Audit events (window)']               = $rows.Count
  $S.Find['Persistence-type audit events']       = $pers.Count
  $S.Find['Audit events from suspect IPs']       = @($rows | Where-Object { $_.SuspectIp }).Count
  $S.Find['Successful sign-ins from suspect IPs'] = @($siRows | Where-Object { $_.ErrorCode -eq 0 }).Count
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
    $S.Find['Root scope readable'] = 'NO'
  } else {
    $S.Find['Root scope readable'] = 'yes'
    $root = @(($rootRaw | Out-String) | ConvertFrom-Json)
    Resolve-Ids ($root | ForEach-Object { $_.principalId })
    $S.Root = foreach ($r in $root) {
      $label = Resolve-Label $r.principalId
      $orphan = ($label -like 'UNRESOLVED*')
      $isMe = ($me -and $r.principalId -eq $me.id)
      $priv = ($r.roleDefinitionName -in 'Owner', 'Contributor', 'User Access Administrator')
      $flag = if ($isMe) { 'YOUR ELEVATION' } elseif ((Test-Flagged $r.principalId) -or $orphan -or ($r.principalType -eq 'ServicePrincipal' -and $priv)) { 'REMOVE' } elseif ($priv) { 'REVIEW (elevated user?)' } else { '' }
      [pscustomobject]@{ Flag = $flag; Principal = $label; PrincipalId = $r.principalId; Type = $r.principalType; Role = $r.roleDefinitionName; AssignmentId = $r.id }
    }
    Write-Host "Assignments at tenant root '/': $(@($S.Root).Count)" -ForegroundColor Yellow
    $S.Root | Format-Table Flag, Principal, Type, Role -AutoSize -Wrap
    Save-Csv 'rbac_root_scope' $S.Root
    $S.Find['Root-scope assignments flagged REMOVE'] = @($S.Root | Where-Object { $_.Flag -eq 'REMOVE' }).Count
    $S.Find['Root-scope assignments to REVIEW']      = @($S.Root | Where-Object { $_.Flag -like 'REVIEW*' }).Count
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
  foreach ($f in ($flagged | Where-Object { $_.Flags -match 'SUSPECT|ORPHAN' } | Select-Object -First 100)) { $S.Sug.Add("# az role assignment delete --ids `"$($f.AssignmentId)`"   # $($f.Flags): $($f.Role) for $($f.Principal) at $($f.Scope)") }
  $S.Find['Azure role assignments created in window'] = @($raRows | Where-Object { $_.Flags -match 'NEW' }).Count
  $S.Find['Azure role assignments to orphaned principals'] = @($raRows | Where-Object { $_.Flags -match 'ORPHAN' }).Count
  $S.Find['Service principals with Owner/Contributor/UAA'] = @($raRows | Where-Object { $_.Flags -match 'SP-PRIVILEGED' }).Count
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
    [pscustomobject]@{ Flag = $(if (Test-Flagged $_.Name) { 'SUSPECT' } elseif ($first.Creator -like 'UNRESOLVED*') { 'UNRESOLVED' } elseif ($S.NewIds.ContainsKey("$($_.Name)".ToLower())) { 'NEW APP' } else { '' })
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
  foreach ($s in $S.Subs) {
    $ev = az monitor activity-log list --subscription $s.id --start-time $SinceIso --max-events 5000 --query "[?operationName.value=='Microsoft.Resources/subscriptions/resourceGroups/write' && status.value=='Succeeded'].{rg:resourceGroupName,caller:caller,time:eventTimestamp}" -o json 2>$null | ConvertFrom-Json
    foreach ($x in @($ev)) { $k = "$($s.id)/$($x.rg)".ToLower(); if (-not $rgWrites.ContainsKey($k)) { $rgWrites[$k] = @() }; $rgWrites[$k] += $x }
    $lk = az lock list --subscription $s.id -o json 2>$null | ConvertFrom-Json
    foreach ($l in @($lk)) { if ($l.id -match '/resourceGroups/([^/]+)') { $locked["$($s.id)/$($Matches[1])".ToLower()] = $true } }
  }
  $stateOf = @{}; foreach ($s in $S.Subs) { $stateOf[$s.id] = $s.state }
  $subName = @{}; foreach ($s in $S.Subs) { $subName[$s.id] = $s.name }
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
  $S.Cand = @($cand)
  Write-Host "`nCANDIDATE attacker resource groups: $($S.Cand.Count)  (Disabled subscriptions are read-only and cannot be cleaned yet)" -ForegroundColor Yellow
  $S.Cand | Sort-Object Subscription, RG | Format-Table Subscription, State, RG, Location, Resources, Locked, Reason -AutoSize -Wrap
  Save-Csv 'candidate_resource_groups' $S.Cand
  $partRows = @($chg | Where-Object { (Test-Flagged $_.changedBy) -and ($partial -contains "$($_.subscriptionId)/$($_.rg)".ToLower()) })
  Write-Host "Individual resources created by suspects inside OTHER (legitimate) groups: $($partRows.Count)  - review, do not delete the group" -ForegroundColor Yellow
  $partRows | Format-Table CreatedLocal, rg, rtype, Creator -AutoSize -Wrap
  Save-Csv 'resources_to_review_in_other_groups' ($partRows | Select-Object CreatedLocal, subscriptionId, rg, rtype, id, Creator)
  foreach ($p in $partRows) { $S.Sug.Add("# az resource delete --ids `"$($p.id)`"   # created by suspect $($p.Creator) at $($p.CreatedLocal)") }

  $cog = @(Invoke-ArgQuery "resources | where type =~ 'microsoft.cognitiveservices/accounts' | project name, resourceGroup, subscriptionId, kind, location, sku=tostring(sku.name)")
  Save-Csv 'cognitive_foundry_accounts' $cog
  Write-Host "`nFoundry / Cognitive Services accounts in tenant: $($cog.Count)  (new ones the owner does not recognise indicate model-abuse sprawl)" -ForegroundColor Yellow
  $cog | Group-Object subscriptionId, kind | Sort-Object Count -Descending | Select-Object -First 15 | Format-Table Count, Name -AutoSize
  $softRows = @()
  foreach ($s in @($S.Subs | Where-Object { $_.state -eq 'Enabled' })) {
    $d = az cognitiveservices account list-deleted --subscription $s.id -o json 2>$null | ConvertFrom-Json
    foreach ($a in @($d)) { $softRows += [pscustomobject]@{ Subscription = $s.name; SubId = $s.id; Name = $a.name; Location = $a.location; Id = $a.id } }
  }
  Save-Csv 'cognitive_soft_deleted' $softRows
  Write-Host "Soft-deleted Cognitive Services accounts (still reserve names until purged): $($softRows.Count)"
  $S.SoftDeleted = $softRows
  $S.Find['Resources created in window']          = $chg.Count
  $S.Find['Creators flagged SUSPECT/UNRESOLVED/NEW'] = @($creators | Where-Object { $_.Flag }).Count
  $S.Find['Candidate resource groups']            = $S.Cand.Count
  $S.Find['  of which in non-Enabled subscriptions'] = @($S.Cand | Where-Object { $_.State -ne 'Enabled' }).Count
  $S.Find['Suspect resources in legitimate groups'] = $partRows.Count
  $S.Find['Foundry/Cognitive accounts (total)']   = $cog.Count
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
      if ($flag) { $S.Sug.Add("# az keyvault delete-policy --name $($v.name) --object-id $($p.objectId)   # $flag access policy ($label); then restore the legitimate app's policy") }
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
  $S.Find['Key Vault policies flagged'] = @($rows | Where-Object { $_.Flag }).Count
}

# =====================================================================
Invoke-Section '7. Automation accounts and runbooks' {
  $accts = @()
  foreach ($s in @($S.Subs | Where-Object { $_.state -eq 'Enabled' })) {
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
      $S.Sug.Add("# az rest --method delete --url `"${Arm}$($rb.Id)?api-version=2023-11-01`"   # runbook '$($rb.Name)' created/modified in window; saved code first")
    }
    $jobs = az rest --method get --url "${Arm}$($a.Id)/jobs" --url-parameters "api-version=2023-11-01" "`$filter=properties/startTime ge $SinceIso" -o json 2>$null | ConvertFrom-Json
    $jobRows = foreach ($j in @($jobs.value)) { [pscustomobject]@{ Runbook = $j.properties.runbook.name; Status = $j.properties.status; StartLocal = (ConvertTo-Local $j.properties.startTime); RunOn = $j.properties.runOn; JobId = $j.name } }
    Write-Host "Jobs in window: $(@($jobRows).Count)"; $jobRows | Sort-Object StartLocal | Format-Table -AutoSize
    Save-Csv "automation_$($a.Name)_jobs" $jobRows
    foreach ($kind in 'credentials', 'certificates', 'connections', 'variables', 'schedules', 'webhooks', 'hybridRunbookWorkerGroups') {
      $res = Get-ArmJson "$($a.Id)/$kind"
      $nm = @($res.value | ForEach-Object { $_.name })
      Write-Host ("  {0}: {1} {2}" -f $kind, $nm.Count, ($nm -join ', '))
      if ($kind -eq 'webhooks' -and $nm.Count -gt 0) { $S.Sug.Add("# Webhooks on automation account $($a.Name) ($($nm -join ', ')): a webhook URL lets anyone start a runbook without signing in. Delete any you do not recognise.") }
    }
    $act = az monitor activity-log list --subscription $a.SubId --resource-group $a.RG --start-time $SinceIso --max-events 2000 --query "[].{t:eventTimestamp,op:operationName.localizedValue,status:status.value,caller:caller,ip:httpRequest.clientIpAddress,res:resourceId}" -o json 2>$null | ConvertFrom-Json
    $actRows = @($act | Where-Object { $_.op -match 'Automation|runbook|job|webhook|credential|certificate|variable' } | ForEach-Object { [pscustomobject]@{ TimeLocal = (ConvertTo-Local $_.t); Operation = $_.op; Status = $_.status; Caller = (Resolve-Label $_.caller); IP = $_.ip; Resource = ($_.res -split '/')[-1] } })
    Write-Host "Automation operations in the activity log (window): $($actRows.Count)"
    $actRows | Sort-Object TimeLocal | Format-Table -AutoSize -Wrap
    Save-Csv "automation_$($a.Name)_activitylog" $actRows
  }
  $S.Find['Runbooks created/modified in window'] = $flaggedRb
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
    $S.Find['App management policy weak/unrestricted'] = $weak
  } catch { Write-Host "App management policy: $($_.Exception.Message)" -ForegroundColor DarkYellow }
  $ca = @(Get-GraphPaged -Url "$Graph/identity/conditionalAccess/policies" -MaxPages 5)
  $caRows = foreach ($p in $ca) { [pscustomobject]@{ Flag = $(if (Test-Since $p.modifiedDateTime) { 'MODIFIED IN WINDOW' } elseif ($p.state -ne 'enabled') { 'NOT ENABLED' } else { '' }); Name = $p.displayName; State = $p.state; ModifiedLocal = (ConvertTo-Local $p.modifiedDateTime); CreatedLocal = (ConvertTo-Local $p.createdDateTime); Id = $p.id } }
  $ca | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $Out 'conditional_access_policies.json')
  Save-Csv 'conditional_access_policies' $caRows
  Write-Host "Conditional Access policies: $($ca.Count). Flagged:" -ForegroundColor Yellow
  @($caRows | Where-Object { $_.Flag }) | Sort-Object ModifiedLocal | Format-Table Flag, Name, State, ModifiedLocal -AutoSize -Wrap
  Write-Host "Compare every MODIFIED row with entra_audit.csv (who changed it) and conditional_access_policies.json (current settings)."
  $S.Find['Conditional Access policies modified in window'] = @($caRows | Where-Object { $_.Flag -eq 'MODIFIED IN WINDOW' }).Count
  $S.Find['Conditional Access policies not enabled']        = @($caRows | Where-Object { $_.State -ne 'enabled' }).Count
}

# =====================================================================
Invoke-Section '9. Remediation (only with switches)' {
  if (-not ($RemoveRootAssignments -or $DeleteResourceGroups -or $RemoveElevationWhenDone)) {
    Write-Host "No remediation switches passed. Nothing was changed."
    return
  }
  if ($RemoveRootAssignments) {
    $rm = @($S.Root | Where-Object { $_.Flag -eq 'REMOVE' })
    Write-Host "`nRoot-scope assignments flagged REMOVE: $($rm.Count)" -ForegroundColor Yellow
    $rm | Format-Table Principal, Type, Role -AutoSize -Wrap
    if ($rm.Count -gt 0) {
      $c = Read-Host "Type REMOVE to delete these $($rm.Count) root-scope role assignments"
      if ($c -ceq 'REMOVE') { foreach ($r in $rm) { az role assignment delete --ids $r.AssignmentId; Write-Host "Removed: $($r.Role) for $($r.Principal)" } } else { Write-Host "Cancelled." }
    }
    $rv = @($S.Root | Where-Object { $_.Flag -like 'REVIEW*' })
    if ($rv.Count -gt 0) { Write-Host "Root-scope assignments left for MANUAL review (elevated users):"; $rv | Format-Table Principal, Role -AutoSize }
  }
  if ($DeleteResourceGroups) {
    $del = @($S.Cand | Where-Object { $_.State -eq 'Enabled' -and -not $_.Locked })
    $skip = @($S.Cand | Where-Object { $_.State -ne 'Enabled' -or $_.Locked })
    Write-Host "`nResource groups to DELETE (with everything inside): $($del.Count)   Skipped (disabled subscription or locked): $($skip.Count)" -ForegroundColor Yellow
    $del | Sort-Object Subscription, RG | Format-Table Subscription, RG, Resources, Reason -AutoSize -Wrap
    $inv = Join-Path $Out 'deleted_groups_inventory.csv'
    if ($del.Count -gt 0) {
      $c = Read-Host "Type DELETE to permanently delete these $($del.Count) resource groups"
      if ($c -ceq 'DELETE') {
        $names = ($del.RG | ForEach-Object { "'$_'" }) -join ','
        Invoke-ArgQuery "resources | where resourceGroup in~ ($names) | project subscriptionId, resourceGroup, name, type, location, id" | Export-Csv $inv -NoTypeInformation
        foreach ($t in $del) { az group delete --subscription $t.SubId --name $t.RG --yes --no-wait; Write-Host "Queued: $($t.Subscription) / $($t.RG)" }
        for ($i = 1; $i -le 20; $i++) {
          Start-Sleep -Seconds 30
          $left = @(Invoke-ArgQuery "resourcecontainers | where type =~ 'microsoft.resources/subscriptions/resourcegroups' | where name in~ ($names) | project name")
          Write-Host "Check ${i}: $($left.Count) group(s) remaining"
          if ($left.Count -eq 0) { break }
        }
        foreach ($s in @($S.Subs | Where-Object { $_.state -eq 'Enabled' })) {
          $d = az cognitiveservices account list-deleted --subscription $s.id -o json 2>$null | ConvertFrom-Json
          foreach ($a in @($d)) {
            $rgName = ($a.id -split '/resourceGroups/')[1].Split('/')[0]
            if ($del.RG -contains $rgName) { az cognitiveservices account purge --subscription $s.id --name $a.name --resource-group $rgName --location $a.location; Write-Host "Purged: $($a.name)" }
          }
        }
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
$sum = $S.Find.GetEnumerator() | ForEach-Object { [pscustomobject]@{ Finding = $_.Key; Value = $_.Value } }
$sum | Format-Table -AutoSize
$sum | Out-String | Set-Content (Join-Path $Out 'SUMMARY.txt')
if ($S.Errors.Count -gt 0) {
  Write-Host "Sections with errors (permissions are the usual cause):" -ForegroundColor Yellow
  $S.Errors | ForEach-Object { Write-Host "  $_" }
  $S.Errors | Set-Content (Join-Path $Out 'errors.txt')
}
$hdr = @('# SUGGESTED REMEDIATION - generated by TenantIR_Script_v1.ps1', '# REVIEW EVERY LINE. NOTHING HERE HAS BEEN RUN. Every command is commented out on purpose.', '# Save evidence first (the CSV and JSON files in this folder). Confirm each item with the customer before deleting.', '')
($hdr + $S.Sug) | Set-Content (Join-Path $Out 'suggested_remediation.ps1')
Write-Host "`nSuggested (commented) remediation commands: $($S.Sug.Count) lines in suggested_remediation.ps1"
Write-Host @"

Next steps to consider manually (not automated):
  - Reset passwords, revoke sessions and re-register MFA for every account that appears with a suspect IP.
  - Delete attacker apps in the recycle bin permanently once evidence is saved; rotate secrets of any app whose credentials were exposed.
  - Review app management policy and Conditional Access against the audit log before trusting them again.
  - Treat the evidence folder as sensitive: it can contain runbook code and identifiers. Download it, then delete it from Cloud Shell.
"@
Stop-Transcript | Out-Null
Compress-Archive -Path $Out -DestinationPath "$Out.zip" -Force
Write-Host "`nEvidence: $Out.zip  (Cloud Shell > Manage files > Download, then delete it from Cloud Shell)" -ForegroundColor Green
