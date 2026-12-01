# Tenant-IR: Azure and Entra tenant compromise sweep

`TenantIR_Script.ps1` is a PowerShell script for Azure Cloud Shell. It sweeps one tenant for the footprints left behind when an attacker takes over an admin account and abuses Azure: rogue apps and service principals, credentials added to existing apps, consent grants, root-scope role assignments, attacker-created resources and resource groups, tampered Key Vault policies, malicious Automation runbooks, and weakened tenant policies.

Run it once per tenant. It collects evidence into a zip and prints what looks wrong.

**Status: version 1. It passes a syntax check but has not yet been validated against a live tenant.** Treat the first run as a test and send back any errors.

## Safety model

- **Read-only by default.** With no switches it changes nothing.
- **Cleanup is opt-in.** Four switches (below) make changes, and each asks you to type a confirmation word first. Deleting resources works only from principals you named in `-SuspectIds`.
- **Judgment calls are never automated.** Deleting apps, revoking consent, deleting runbooks and removing Key Vault policies are written to `suggested_remediation.ps1` as commented-out commands. Nothing in that file has been run. Resource deletions are written there too unless you pass `-DeleteMaliciousResources`.
- **Runbook code is saved as text and never executed.**
- **Disabled subscriptions are reported only.** They are read-only, so nothing can be deleted there until they are reactivated.

## Prerequisites

| Need | Why |
|---|---|
| Azure Cloud Shell, PowerShell mode | The script is written for it (Linux PowerShell, Azure CLI signed in) |
| A Global Administrator you trust | Do **not** use a suspected or compromised account |
| Global Reader, or Security Reader plus Reports Reader | Entra audit log, sign-ins, policies |
| Global Reader (or `RoleManagement.Read.Directory`) | PIM-eligible and active directory role assignments. Eligibility needs Entra ID P2 or Governance; if the query fails the script records it in `errors.txt` |
| Reader on every subscription | Inventory, change history, role assignments |
| Owner or User Access Administrator | Only for `-RemoveRootAssignments` |
| Contributor or Owner | Only for `-DeleteMaliciousResources` (deleting resources and groups, writing the review tag) |
| Global Administrator | Only for `-ElevateAccess` (root-scope visibility) |

If a section lacks permission, it prints the error and the script continues with the next section.

## Quick start

You run the script inside Azure Cloud Shell (PowerShell mode). There is nothing to install. You can open Cloud Shell from a browser or from a terminal on your own computer. Once it is open, the steps are the same.

### 1. Open Cloud Shell

**From the web**

1. Go to <https://shell.azure.com>, or sign in to the [Azure portal](https://portal.azure.com) and select the Cloud Shell icon in the top bar.
2. Sign in with the **Global Administrator you trust**, in the **tenant you are investigating**. If you have access to several tenants, switch directory first.
3. When asked, choose **PowerShell**. If it opens in Bash, select **Switch to PowerShell** in the toolbar.
4. If prompted for storage, **No storage account required** (an ephemeral session) is fine. Files are removed shortly after the session closes, so download the zip before you close it.

**From your own computer**

- **Windows Terminal:** open the dropdown next to the new-tab button and choose **Azure Cloud Shell**, then sign in and choose PowerShell.
- **Visual Studio Code or the Azure mobile app:** Microsoft lists both as Cloud Shell entry points, but a terminal or browser is easier for reading the output.

These all connect to the same hosted Cloud Shell, so the script still runs in Microsoft's Linux PowerShell and not on your machine. Running it in a plain local PowerShell is not supported.

Before you continue, confirm the tenant:

```powershell
az account show --query "{tenant:tenantId, user:user.name}" -o table
```

### 2. Download the script

Paste this into Cloud Shell. It saves the script to your home directory:

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/NickT45/Tenant-IR/main/TenantIR_Script.ps1 -OutFile TenantIR_Script.ps1
```

Optional but recommended: read what you are about to run. The script can delete resources when you pass the remediation switches, so inspect it before the first run.

```powershell
Get-Content ./TenantIR_Script.ps1 -TotalCount 60
```

Running the same command later overwrites your copy with the latest version.

If your network blocks `raw.githubusercontent.com`, download `TenantIR_Script.ps1` on your own computer and upload it with **Manage files > Upload**, or drag it into the Cloud Shell window.

### 3. Run an assessment

`-Since` is the start of the incident window, read as UTC. For midnight Eastern on 2026-11-27, use `2026-11-27T05:00:00Z`.

```powershell
./TenantIR_Script.ps1 -Since 2026-11-26
```

### 4. Download the results

Select **Manage files > Download**, enter the path of the zip printed at the end of the run (under `/home/<you>/`), and review the findings. Then follow "Recommended workflow" below.

## Parameters

| Parameter | Purpose |
|---|---|
| `-Since` | Start of the incident window (UTC). Default: 14 days ago |
| `-SuspectIps` | Known attacker IPs. Enables sign-in lookups and audit matching |
| `-SuspectIds` | Object IDs, app IDs or UPNs you confirmed as attacker-controlled. Anything they created is treated as attacker-created |
| `-GroupPatterns` | Resource group name patterns to report as candidates, for example `'rg-k*','rg-claude*'`. Reporting only: a group is deleted only if it is empty and held suspect-created resources |
| `-ProtectedGroups` | Group names the script must never delete. Nothing inside them is deleted either. If one holds suspect-created resources it is only tagged for review |
| `-TreatNewPrincipalsAsSuspect` | Treats every app and service principal created in the window as a suspect creator. Off by default, because legitimate onboarding creates new principals too |
| `-TimeZoneId` | Display time zone. Default `America/New_York` |
| `-IocFile` | Text file of indicators, one per line (`#` starts a comment). IP addresses are also added to `-SuspectIps`. Everything else (object IDs, UPNs, domains, URLs, hashes, app names) is searched for and reported, but never drives remediation. See `iocs.example.txt` |
| `-MaxAuditPages` | Audit log page cap (500 events per page). Default 40 |
| `-ElevateAccess` | Gives your account User Access Administrator at `/` so root-scope assignments can be read. Asks you to type `ELEVATE` |
| `-RemoveRootAssignments` | Removes root-scope assignments flagged REMOVE. Asks you to type `REMOVE` |
| `-DeleteMaliciousResources` | Deletes resources created by principals in `-SuspectIds`, then deletes each affected resource group only if it is now empty, and tags every group that still holds other resources `TenantIR-Review`. Also purges the soft-deleted Foundry accounts it deleted. Asks you to type `DELETE`. Old name `-DeleteResourceGroups` still works as an alias, but it no longer deletes groups that still contain resources |
| `-RemoveElevationWhenDone` | Removes your own elevation at the end |

## What it checks

| # | Area | Looks for |
|---|---|---|
| 1 | Context | Tenant, signed-in user, subscriptions and states, Graph and Resource Graph reachability |
| 2 | Entra apps and consent | Apps and service principals created in the window, third-party apps, credentials added in the window, OAuth consent grants, application permissions, recycle bin, privileged directory role members |
| 3 | Audit log | Add or update apps, credentials, consent, role changes, policy changes, MFA and password events, deletes, activity from suspect IPs, successful sign-ins from suspect IPs |
| 4 | Azure RBAC | Assignments at the tenant root `/`, new assignments in the window, orphaned principals, service principals holding Owner, Contributor or User Access Administrator |
| 5 | Resources | Resources created in the window and who created them, candidate attacker resource groups, resources created by `-SuspectIds` principals and the planned outcome for each group, Foundry and Cognitive Services accounts, soft-deleted accounts |
| 6 | Key Vaults | Access policies naming suspect or unresolvable principals, recent management operations |
| 7 | Automation | Runbooks created or modified in the window (code saved), jobs, webhooks, schedules, shared resources, identity roles, activity log |
| 8 | Tenant policies | Default app management policy (are password restrictions weakened), Conditional Access policies modified in the window or not enabled |
| 9 | Indicators of compromise | Read-only detections, each with a severity and a MITRE ATT&CK technique (see "Indicator of compromise detection") |
| 10 | Remediation | Only if you passed a switch |

## Indicator of compromise detection

Section 9 runs after the data-collection sections and only reads. It writes `ioc_findings.csv` (sorted High, Medium, Low) and prints a count per category. A finding is a lead to verify, not a verdict.

| Detection | Severity logic | ATT&CK |
|---|---|---|
| Domain federation or trust changed in the audit log; federated domains that exist now | High for changes, Medium for existing federated domains | T1484.002 |
| Federated identity credentials on new, suspect or highly privileged apps, and in the audit log | High on new or suspect apps, otherwise Medium | T1098.001 |
| Admin registered, updated or deleted a user's MFA method | High | T1556.006 |
| Credential added to an app or service principal | Medium; High if from a suspect IP or touching a suspect | T1098.001 |
| Directory role membership change | Medium; High when the role is privileged (Global Administrator and similar) | T1098.003 |
| Consent or application permission granted | Medium; High if suspect | T1528 |
| Conditional Access, authorization or named-location change | Medium; High for deletes, disables and trusted locations | T1556.009 |
| Admin password reset, new user or guest, owner added to an app | Medium | T1098, T1136.003 |
| Successful sign-in from a suspect IP | High | T1078.004 |
| Identity Protection risk detections and risky users | By Microsoft's risk level; confirmed compromised is High | T1078.004 |
| Successful legacy-protocol sign-ins (IMAP, POP, SMTP, EWS, ActiveSync) | Medium | T1078.004 |
| High-impact Graph or Exchange application permissions (for example `Mail.ReadWrite`, `Directory.ReadWrite.All`, `full_access_as_app`) | High when granted in the window or to a new or suspect principal, otherwise Low (inventory) | T1098.003 |
| App secrets or certificates valid for more than two years | High if added in the window, otherwise Low | T1098.001 |
| Users allowed to consent to any app | Medium | T1528 |
| Azure activity log: diagnostic settings or alerts deleted, Defender settings changed, locks or policy assignments removed, VM run command or extensions, storage key requests, Key Vault policy writes, NSG rule writes | High for logging removal, Medium for most, Low for NSG writes; High if the caller or IP is suspect | T1562.008, T1651, T1552 |
| GPU or very large VMs created in the window | Medium | T1496 |
| Saved runbook code: miner strings, exfiltration or C2 services, identity or role creation, secret reads, downloads, obfuscation, raw-IP URLs | High or Medium by pattern | T1496, T1567, T1098, T1552, T1105, T1027 |
| Anything in `-IocFile` found in audit events, apps, service principals or runbook code | High | n/a |

Notes on how to read it:

- Only successful audit events are scored. Failed attempts stay in `entra_audit.csv`.
- Severity rises to High whenever an event comes from a `-SuspectIps` address or touches a `-SuspectIds` principal, so a second pass with those values gives a sharper list.
- Risk detections and risky users need Entra ID P2 and a Graph token that can read them. If the call is refused, the section says so and carries on.
- The runbook scan is a text search over code the script already saved. A hit means "read this runbook", and a clean result does not prove a runbook is safe.
- Audit activity names are matched by pattern. Microsoft renames them occasionally, so a rule that never fires on a tenant where you expect it to should be compared against the names in `entra_audit.csv`.

## Recommended workflow

**Pass 1: assess.** Run with `-Since` only. Read the summary and the creators table. Note which apps, service principals and IPs are attacker-controlled. Compare unknown IPs in "who changed applications and roles" against the customer's known office and VPN addresses.

**Pass 2: scope.** Re-run with `-SuspectIps` and `-SuspectIds` (and `-GroupPatterns` if the attacker used a naming pattern). Check `malicious_resources.csv` (everything a suspect created, and whether it is eligible for deletion) and `malicious_resource_group_plan.csv` (what will happen to each group). Add anything legitimate to `-ProtectedGroups`.

**Pass 3: cut the root access.** A Global Admin runs this. If root scope still cannot be read afterward, restart Cloud Shell and run it again without `-ElevateAccess`:

```powershell
./TenantIR_Script.ps1 -Since 2026-11-26 -SuspectIds <ids> -ElevateAccess -RemoveRootAssignments -RemoveElevationWhenDone
```

**Pass 4: delete malicious resources, then clean up the groups.**

```powershell
./TenantIR_Script.ps1 -Since 2026-11-26 -SuspectIds <ids> -DeleteMaliciousResources
```

What this pass does, in order:

1. Shows every resource it will delete, every resource it will skip (and why), and the predicted outcome for each group. You type `DELETE` to continue.
2. Saves `deleted_resources_inventory.csv` and `deleted_resources_snapshot.json` (full properties) before anything is removed.
3. Deletes the resources in up to four passes, so a dependency (a network interface in use by a VM) is retried once the resource using it is gone. Results go to `resource_deletion_results.csv`.
4. Re-counts each affected group live. If it is empty, the group is deleted. If anything remains, the group is left in place and tagged `TenantIR-Review` with the date and counts, and listed in `groups_flagged_for_review.csv`.

A resource counts as malicious only if Resource Graph change history shows a principal named in `-SuspectIds` created it. `-TreatNewPrincipalsAsSuspect`, IOC findings and `-GroupPatterns` never make something eligible. Give both the object ID and the UPN or app ID of each suspect, because change history records the creator in different forms.

**Then handle the manual items** from `suggested_remediation.ps1` and the checklist below, one at a time.

## Output

Everything lands in `$HOME/TenantIR_<tenantId>_<timestamp>/` and is zipped next to it.

| File | Contents |
|---|---|
| `SUMMARY.txt` | Finding counts |
| `suggested_remediation.ps1` | Commented-out commands for review. Nothing has been run |
| `transcript.txt` | Everything printed to the console |
| `entra_audit.csv`, `entra_audit_raw.json` | Audit events (raw JSON includes old and new values for each change) |
| `apps_created_in_window.csv`, `serviceprincipals_created_in_window.csv`, `app_credentials_added_in_window.csv` | New apps, new service principals, new credentials |
| `oauth_consent_grants_all.csv`, `app_role_assignments_new_or_suspect.csv` | Delegated consent and application permissions |
| `recycle_bin_deleted_in_window.csv`, `directory_role_members.csv` | Deleted objects and privileged role members |
| `directory_role_assignments_pim.csv` | Entra role assignments from the role management API: active and PIM-eligible, with start/end times and flags (`NON-USER`, `SUSPECT`, `NEW-IN-WINDOW`, `ELIGIBLE-ONLY`) |
| `privileged_accounts.csv` | One row per principal holding a privileged Entra role, with active and eligible roles side by side |
| `signins_from_suspect_ips.csv` | Sign-ins from `-SuspectIps` (ErrorCode 0 is success) |
| `rbac_root_scope.csv`, `rbac_all_subscriptions.csv` | Role assignments with flags |
| `resources_created_in_window.csv`, `resource_creators.csv` | Creates and who made them |
| `candidate_resource_groups.csv`, `resources_to_review_in_other_groups.csv` | Groups matching `-GroupPatterns` or created by suspects (report only), and suspect resources inside other groups |
| `malicious_resources.csv`, `malicious_resource_group_plan.csv` | Every resource created by a `-SuspectIds` principal with its eligibility, and the predicted outcome per group |
| `cognitive_foundry_accounts.csv`, `cognitive_soft_deleted.csv` | Foundry and Cognitive Services accounts |
| `keyvault_access_policies.csv`, `keyvault_activity_in_window.csv` | Key Vault findings |
| `automation_<account>_*.csv`, `runbook_<account>_<name>.txt` | Runbooks, jobs, activity log, saved code |
| `default_app_management_policy.json`, `conditional_access_policies.csv/json` | Tenant policy snapshots |
| `ioc_findings.csv` | Every indicator finding with severity, MITRE technique, time, actor and detail |
| `risk_detections.csv`, `app_high_risk_permissions.csv` | Identity Protection detections, and apps holding high-impact application permissions |
| `deleted_resources_inventory.csv`, `deleted_resources_snapshot.json`, `resource_deletion_results.csv` | Created only with `-DeleteMaliciousResources`: what was deleted, its full properties, and the result for each resource |
| `resource_group_outcomes.csv`, `groups_flagged_for_review.csv` | Created only with `-DeleteMaliciousResources`: deleted, tagged, skipped or failed for each affected group, and the ones needing a person |
| `errors.txt` | Sections that failed |

**Handle the zip as sensitive.** It can contain runbook code and identifiers. Download it, then delete it from Cloud Shell:

```powershell
Remove-Item -Recurse -Force $HOME/TenantIR_*
```

Cloud Shell storage can be reached by anyone with access to that storage account.

## Reading the flags

- **SUSPECT:** matches a value you gave in `-SuspectIds`.
- **UNRESOLVED / ORPHAN:** a principal ID that no longer exists. This is the usual footprint of an attacker app that was deleted. An orphaned role assignment grants nothing today, but a soft-deleted principal can be restored from the recycle bin for about 30 days.
- **NEW / CREATED IN WINDOW:** created since `-Since`. Not proof of compromise on its own.
- **SP-PRIVILEGED:** a service principal holding Owner, Contributor or User Access Administrator.
- **REMOVE (root scope):** suspect, orphaned, or a service principal with a privileged role at `/`.
- **REVIEW (root scope):** an elevated user at `/`. Often a Global Admin who elevated. Verify before removing.

## Manual checklist after the sweep

1. Reset passwords, revoke sessions and re-register MFA for every account that signed in from a suspect IP. Check for MFA methods the user did not register.
2. Delete attacker apps in the recycle bin permanently once evidence is saved. Rotate secrets on any legitimate app whose credentials may have been exposed.
3. Do **not** restore a compromised legitimate app from the recycle bin without rotating its secrets first.
4. Restore the default app management policy if the script reports it as weak, and compare each flagged Conditional Access policy with the audit log and the saved JSON.
5. Review every Automation webhook, and restore any legitimate Key Vault policy the attacker replaced.
6. Check which other tenants any compromised multi-tenant app can reach, and notify those customers or vendors.
7. Reactivate or cancel any Disabled subscription that holds attacker resources, with Microsoft support if needed.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Script seems to hang at the first Resource Graph call | Azure CLI is waiting on an extension install prompt. The script sets the install to non-interactive, but if it still hangs, press `y` and Enter, or run `az config set extension.use_dynamic_install=yes_without_prompt extension.dynamic_install_allow_preview=true` first |
| "Graph call failed" or 403 | The signed-in account lacks an Entra reader role. Use the Entra admin center under Monitoring > Audit logs for the same information |
| "Cannot read assignments at '/'" | Root scope needs elevation. Run with `-ElevateAccess` as a Global Admin, then restart Cloud Shell and re-run without it |
| Subscription list shows fewer subscriptions than expected | Cloud Shell only sees subscriptions in the tenant you are signed in to. Check with `az account list --all -o table` |
| Resource creates are missing | Resource Graph change history covers about 14 days. Older activity needs the activity log |
| Creation dates blank on groups | The activity log only keeps 90 days, and some groups predate it |
| Many "UNRESOLVED" creators | Deleted principals or principals in another tenant. Check the recycle bin file and the audit log for who deleted them |
| Cloud Shell timed out mid-run | Re-run. Each run writes to its own folder. A timeout during deletion is safe to repeat: already-deleted resources and groups are reported as gone |

## Known limitations

- Version 1 has not been validated against a live tenant.
- Change history is limited to about 14 days, and the activity log to 90.
- **Resource deletion is permanent and has not been tested against a live tenant.** Run it first on a test tenant, and read `malicious_resources.csv` before you type `DELETE`.
- Only resources created within about 14 days (the change-history limit) can be identified as suspect-created. Older attacker resources are not detected and their groups are not touched.
- Child resources that Resource Graph does not list (for example a subnet or an extension on a legitimate parent) are skipped and reported, not deleted. Deleting a parent removes its children.
- Group emptiness is checked live with `az resource list` after the deletes. Resource Graph can lag by minutes, so the plan shown before deletion is a prediction only.
- It does not read per-user MFA state, mailbox rules or Exchange audit data, so check those separately for compromised users. Inbox-rule forwarding, a common post-compromise indicator, is therefore not detected.
- IOC rules are heuristics over data the script can reach. They find known techniques and your supplied indicators, and do not cover techniques with no audit trail.
- A Conditional Access policy flagged as modified needs a manual diff. The script exports current settings, and the audit-log JSON holds the before and after.
- Identity and API names reflect current Microsoft Graph and Azure CLI behavior and may need adjusting if those change.

## Reference

Elevating access follows Microsoft Learn: "Elevate access to manage all Azure subscriptions and management groups".
