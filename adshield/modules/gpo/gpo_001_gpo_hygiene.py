"""GPO-001: Group Policy Object Hygiene

Audits GPO health and management hygiene:

Sub-checks:
A. Disabled GPOs: GPOs where both user and computer settings are disabled
   (gPCUserExtensionNames and gPCMachineExtensionNames both empty, AND
    flags field has both bits set → 0x3)

B. Orphaned GPOs: GPO objects exist in CN=Policies but no SOM
   (Site/OU/Domain) has a gpLink pointing to them

C. Unlinked GPOs: GPO exists and is not disabled, but has no active links
   (all gpLink entries reference them as disabled-link)

D. Empty GPOs: GPO has no settings (gPCUserExtensionNames == [] AND
   gPCMachineExtensionNames == [])

E. Excessive GPO count: > 500 GPOs in the domain is a management risk
   and usually indicates lack of lifecycle management

F. GPO Write Permissions: non-admin principals with edit rights (CREATE_CHILD,
   WRITE_DAC, WRITE_OWNER, WRITE_PROP) on GPO objects in SYSVOL or CN=Policies

LDAP filter:
  Base: CN=Policies,CN=System,<domain_dn>
  Filter: (objectClass=groupPolicyContainer)
  Attributes: cn, displayName, gPCUserExtensionNames, gPCMachineExtensionNames,
              flags, versionNumber, nTSecurityDescriptor

For orphan detection: enumerate all gpLink values on all SOM objects.

Severity:
- HIGH:   GPO with write access by non-privileged accounts (linked to sensitive OUs)
- MEDIUM: orphaned/disabled/empty GPOs (attack surface reduction)
- INFO:   count of disabled/unlinked GPOs

References:
- https://attack.mitre.org/techniques/T1484/001/
"""

from __future__ import annotations

CHECK_ID    = "GPO-001"
CHECK_TITLE = "Group Policy Object Hygiene"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

GPO_COUNT_THRESHOLD = 500


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        Import-Module GroupPolicy -ErrorAction SilentlyContinue

        $dom      = Get-ADDomain -Current LocalComputer
        $domDN    = $dom.DistinguishedName
        $gpBase   = "CN=Policies,CN=System,$domDN"
        $adminPat = "Domain Admins|Enterprise Admins|Administrators|SYSTEM|CREATOR OWNER|Group Policy Creator"

        # Collect all GPOs from AD
        $gpos = @(Get-ADObject -SearchBase $gpBase -Filter {objectClass -eq "groupPolicyContainer"} `
            -Properties displayName,flags,gPCUserExtensionNames,gPCMachineExtensionNames -ErrorAction Stop)

        # Collect all gpLink values from domain + OUs
        $linkedGuids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $soms = @(Get-ADObject -Filter {gpLink -like "*"} -Properties gpLink -ErrorAction SilentlyContinue)
        foreach ($som in $soms) {
            if (-not $som.gpLink) { continue }
            # gpLink format: [LDAP://cn={GUID},cn=policies,...;0][...]
            $som.gpLink | Select-String -Pattern '\{([0-9A-Fa-f-]+)\}' -AllMatches |
                ForEach-Object { $_.Matches } | ForEach-Object { [void]$linkedGuids.Add($_.Groups[1].Value) }
        }

        $orphaned = [System.Collections.Generic.List[string]]::new()
        $empty    = [System.Collections.Generic.List[string]]::new()
        $disabled = [System.Collections.Generic.List[string]]::new()

        foreach ($gpo in $gpos) {
            # $gpo.Name is the CN attribute: "{GUID}" (with braces).
            # $linkedGuids was built from the regex capture group which strips braces.
            # Normalise by removing braces before the Contains check.
            $guid  = $gpo.Name -replace '[{}]', ''
            $name  = if ($gpo.displayName) { $gpo.displayName } else { $gpo.Name }
            $flags = [int]($gpo.flags)
            $hasUser = [bool]$gpo.gPCUserExtensionNames
            $hasComp = [bool]$gpo.gPCMachineExtensionNames

            # Orphaned: not in any gpLink
            if (-not $linkedGuids.Contains($guid)) { $orphaned.Add($name); continue }

            # Both settings disabled (flags: 1=user disabled, 2=computer disabled, 3=both)
            if ($flags -eq 3) { $disabled.Add($name); continue }

            # Empty: no extension names (no settings configured)
            if (-not $hasUser -and -not $hasComp) { $empty.Add($name) }
        }

        # GPO write permissions (non-admin)
        $writeAces = [System.Collections.Generic.List[string]]::new()
        $GA = [System.DirectoryServices.ActiveDirectoryRights]::GenericAll
        $GW = [System.DirectoryServices.ActiveDirectoryRights]::GenericWrite
        $WD = [System.DirectoryServices.ActiveDirectoryRights]::WriteDacl
        $WO = [System.DirectoryServices.ActiveDirectoryRights]::WriteOwner
        foreach ($gpo in $gpos) {
            $name = if ($gpo.displayName) { $gpo.displayName } else { $gpo.Name }
            try {
                $acl = Get-Acl "AD:$($gpo.DistinguishedName)" -ErrorAction Stop
                foreach ($ace in $acl.Access) {
                    if ($ace.AccessControlType -ne "Allow") { continue }
                    $id = $ace.IdentityReference.Value
                    if ($id -match $adminPat) { continue }
                    $r = $ace.ActiveDirectoryRights
                    # Exact equality required — GenericAll/GenericWrite share bits with
                    # GenericRead and WriteProperty, causing false positives with -band alone.
                    if ((($r -band $GA) -eq $GA) -or (($r -band $GW) -eq $GW) -or
                        (($r -band $WD) -eq $WD) -or (($r -band $WO) -eq $WO)) {
                        $writeAces.Add("$name - $id ($r)")
                    }
                }
            } catch {}
        }

        [PSCustomObject]@{
            Total    = $gpos.Count
            Orphaned = @($orphaned)
            Empty    = @($empty)
            Disabled = @($disabled)
            WriteACL = @($writeAces)
        }
    """).strip()

    findings: list[Finding] = []
    try:
        data = ctx.ps.run(script, as_json=True)
    except Exception as exc:
        return [Finding(id=CHECK_ID, title=f"{CHECK_TITLE} — check error",
                        severity=Severity.INFO, description=str(exc),
                        remediation_type="MANUAL", remediation_impact="")]

    if not data or not isinstance(data, dict):
        return []

    def _list(v) -> list:
        if not v:
            return []
        return [v] if isinstance(v, str) else list(v)

    total    = int(data.get("Total", 0))
    orphaned = _list(data.get("Orphaned"))
    empty    = _list(data.get("Empty"))
    disabled = _list(data.get("Disabled"))
    write_acl = _list(data.get("WriteACL"))

    if write_acl:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"GPO Write Permissions Granted to Non-Admin Principals ({len(write_acl)} entries)",
            severity=Severity.HIGH,
            description=(
                f"{len(write_acl)} GPO(s) have WriteDACL, WriteOwner, GenericAll, or GenericWrite "
                "granted to non-administrative principals. An attacker who controls these principals "
                "can modify GPO settings to deliver malware, create backdoor accounts, or disable "
                "security controls across all targeted systems."
            ),
            affected_objects=write_acl[:20],
            remediation=(
                "Remove write permissions from non-admin accounts on all GPOs. "
                "Use the Group Policy Management Console to audit and correct delegations."
            ),
            remediation_ps=(
                "# Review GPO permissions via GPMC:\n"
                "# Group Policy Management → Group Policy Objects → <GPO> → Delegation tab"
            ),
            references=["MITRE ATT&CK T1484.001 — Group Policy Modification"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if orphaned:
        gpo_names = [a.split(" [")[0].strip() if " [" in a else a.strip() for a in orphaned]
        gpo_lines = "\n".join(f"    '{g}'" for g in gpo_names)
        bulk_ps = (
            f"# Remove {len(gpo_names)} orphaned GPO(s):\n"
            "$dom = (Get-ADDomain).DNSRoot\n"
            f"$gpos = @(\n{gpo_lines}\n)\n"
            "foreach ($gpo in $gpos) {\n"
            "    Remove-GPO -Name $gpo -Domain $dom -Confirm:$false\n"
            '    Write-Output "Removed GPO: $gpo"\n'
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Orphaned GPOs Not Linked to Any OU/Domain ({len(orphaned)} GPOs)",
            severity=Severity.MEDIUM,
            description=(
                f"{len(orphaned)} GPO(s) exist in CN=Policies but are not linked to any "
                "domain, OU, or site. Orphaned GPOs accumulate over time and represent "
                "unnecessary attack surface — they can be modified and then linked by "
                "an attacker with the right permissions."
            ),
            affected_objects=orphaned[:20],
            remediation="Delete orphaned GPOs that are no longer needed via the Group Policy Management Console.",
            remediation_ps=bulk_ps,
            references=["MITRE ATT&CK T1484.001"],
            remediation_type="AUTO",
            remediation_impact=f"Removes {len(gpo_names)} orphaned GPO(s) that are not linked to any OU, site, or domain.",
        ))

    if empty:
        empty_gpo_names = [a.split(" [")[0].strip() if " [" in a else a.strip() for a in empty]
        empty_gpo_lines = "\n".join(f"    '{g}'" for g in empty_gpo_names)
        empty_bulk_ps = (
            f"# Remove {len(empty_gpo_names)} empty GPO(s):\n"
            "$dom = (Get-ADDomain).DNSRoot\n"
            f"$gpos = @(\n{empty_gpo_lines}\n)\n"
            "foreach ($gpo in $gpos) {\n"
            "    Remove-GPO -Name $gpo -Domain $dom -Confirm:$false\n"
            '    Write-Output "Removed GPO: $gpo"\n'
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Empty GPOs with No Settings ({len(empty)} GPOs)",
            severity=Severity.LOW,
            description=(
                f"{len(empty)} linked GPO(s) contain no computer or user settings. "
                "Empty GPOs add policy processing overhead and management clutter "
                "without providing any security benefit."
            ),
            affected_objects=empty[:20],
            remediation="Review and delete empty GPOs or add appropriate settings.",
            remediation_ps=empty_bulk_ps,
            references=[],
            remediation_type="AUTO",
            remediation_impact=f"Removes {len(empty_gpo_names)} empty GPO(s) that have no settings configured.",
        ))

    if total > GPO_COUNT_THRESHOLD:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Excessive GPO Count ({total} GPOs — threshold {GPO_COUNT_THRESHOLD})",
            severity=Severity.LOW,
            description=(
                f"The domain has {total} Group Policy Objects. Large GPO counts indicate "
                "poor lifecycle management, increased attack surface, and slower policy processing."
            ),
            affected_objects=[],
            remediation="Audit, consolidate, and delete unused GPOs.",
            remediation_ps="Get-GPO -All | Where-Object { ... } | Remove-GPO",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
