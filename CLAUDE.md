# Tenant-IR

PowerShell script for Azure Cloud Shell that sweeps one Entra and Azure tenant after a compromise. The script is `TenantIR_Script.ps1`; `README.md` documents it.

## Branch workflow

- Do all work on a `develop` branch. If it does not exist, create it from the latest `main`; if it exists, update it from `main` first.
- Never commit or push directly to `main`.
- Merge into `main` only through a pull request, and only when the owner asks for the PR and for the merge.
- Do not open a pull request unless asked.
- Do not delete branches unless asked, and only the branch named.

## Conventions

- Read-only by default. Do not add remediation switches or new destructive behaviour without asking the owner. Existing removals keep their typed confirmations.
- Leads and suspicions are never applied automatically: nothing is written into `-SuspectIds`, `-SuspectIps` or `$State.Flagged` by detection code. The pivot report only produces commented commands.
- Keep existing rule severities unless the owner asks to change them.
- Update `README.md` in the same change as any script change (sections, parameters, outputs, limitations).

## PowerShell notes

- Variable names are case-insensitive. The state table is `$State`; never create a variable named `$state`, `$out`, `$me`, `$graph` or `$arm` in a section or loop.
- Each `Invoke-Section` body runs in a child scope: share data between sections through `$State`, not plain variables.
- Sections that call `Add-Ioc` must run before `ioc_findings.csv` is saved in section 9.

## Verification

- `pwsh` is often not available in the cloud session. If it is not, say so: report that the script was only checked for balance and by review, and do not claim it was parsed or run.
- When `pwsh` is available, parse the script with `[System.Management.Automation.Language.Parser]::ParseFile` before committing.
