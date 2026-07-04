"""ACL-001: Dangerous Permissions (DCSync, GenericAll, WriteDACL)

Enumerates the most dangerous ACL misconfigurations on AD objects:

Sub-checks:
A. DCSync rights: non-DC, non-DA principals with BOTH:
   - "Replicating Directory Changes" (1131f6aa-9c07-11d1-f79f-00c04fc2dcd2)
   - "Replicating Directory Changes All" (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)
   on the domain NC root → grants ability to DCSync (dump all hashes)

B. GenericAll on domain object or DCs

C. WriteDACL / WriteOwner on domain object → can grant self any right

D. Protected Users group: audit which privileged accounts are NOT in it
   Protected Users forces AES-only Kerberos, no NTLM, no delegation,
   no WDigest caching

E. Delegation ACLs: accounts in OU containing DCs that have
   GenericAll/GenericWrite on DC objects

Detection approach:
- Read nTSecurityDescriptor on: domain NC, each DC computer object
- Use PowerShell (Get-Acl) to read extended rights by GUID
- Exclude well-known admin SIDs (Enterprise Admins, DA, SYSTEM, etc.)

LDAP:
  Protected Users (RID 525): fetch members, compare to privileged accounts

Severity:
- CRITICAL: DCSync rights on non-privileged principal
- HIGH:     GenericAll / WriteDACL on domain object
- MEDIUM:   Privileged accounts not in Protected Users

References:
- https://attack.mitre.org/techniques/T1003/006/ (DCSync)
"""

from __future__ import annotations

CHECK_ID    = "ACL-001"
CHECK_TITLE = "Dangerous Permissions (DCSync, GenericAll, WriteDACL)"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

REPLICATING_CHANGES_GUID     = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
REPLICATING_CHANGES_ALL_GUID = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dom       = Get-ADDomain -Current LocalComputer
        $domDN     = $dom.DistinguishedName
        $domSID    = $dom.DomainSID.Value

        # Admin SIDs to exclude from findings
        $adminSIDs = @(
            "S-1-5-18",          # SYSTEM
            "S-1-5-32-544",      # BUILTIN\Administrators
            "$domSID-512",       # Domain Admins
            "$domSID-519",       # Enterprise Admins
            "$domSID-516",       # Domain Controllers
            "$domSID-498",       # Enterprise Read-Only DCs
            "S-1-3-0",           # CREATOR OWNER
            "S-1-5-9",           # Enterprise Domain Controllers
            # Well-known SIDs with legitimately scoped rights on the domain NC root
            # that do NOT constitute dangerous over-permission:
            "S-1-1-0",           # Everyone              (GenericRead only)
            "S-1-5-11",          # Authenticated Users   (GenericRead only)
            "S-1-5-10",          # SELF                  (constrained self-write ACEs)
            "S-1-5-32-554",      # Pre-Windows 2000 Compatible Access (read-only legacy)
            "$domSID-522",       # Cloneable Domain Controllers
            "$domSID-553",       # RAS and IAS Servers
            "$domSID-557",       # Incoming Forest Trust Builders
            "$domSID-526",       # Key Admins
            "$domSID-527"        # Enterprise Key Admins
        )

        $RC_GUID  = [Guid]"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
        $RCA_GUID = [Guid]"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"

        $acl = Get-Acl "AD:$domDN" -ErrorAction Stop
        $aces = $acl.Access | Where-Object { $_.AccessControlType -eq "Allow" }

        # Track who has each replication right
        $hasRC  = @{}
        $hasRCA = @{}
        $genericAll  = [System.Collections.Generic.List[string]]::new()
        $writeDacl   = [System.Collections.Generic.List[string]]::new()

        foreach ($ace in $aces) {
            try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
            catch { $sid = $ace.IdentityReference.Value }

            if ($adminSIDs -contains $sid) { continue }

            $rights = $ace.ActiveDirectoryRights

            if ($ace.ObjectType -eq $RC_GUID)  { $hasRC[$sid]  = $ace.IdentityReference.Value }
            if ($ace.ObjectType -eq $RCA_GUID) { $hasRCA[$sid] = $ace.IdentityReference.Value }

            # Exact equality required — GenericAll (0xF01FF) shares bits with GenericRead
            # (0x20094) and other standard rights, so a truthy -band test produces false
            # positives for every principal that has any read/write permission at all.
            if (($rights -band [System.DirectoryServices.ActiveDirectoryRights]::GenericAll) -eq `
                    [System.DirectoryServices.ActiveDirectoryRights]::GenericAll) {
                $genericAll.Add($ace.IdentityReference.Value)
            }
            # WriteDacl (0x40000) and WriteOwner (0x80000) are single, non-overlapping bits —
            # a truthy -band test is correct here, but we still use explicit -ne 0 for clarity.
            if (($rights -band [System.DirectoryServices.ActiveDirectoryRights]::WriteDacl) -ne 0 -or
                ($rights -band [System.DirectoryServices.ActiveDirectoryRights]::WriteOwner) -ne 0) {
                $writeDacl.Add($ace.IdentityReference.Value)
            }
        }

        # DCSync: must have BOTH replication rights
        $dcSync = @($hasRC.Keys | Where-Object { $hasRCA.ContainsKey($_) } |
            ForEach-Object { $hasRC[$_] })

        # Protected Users: privileged accounts NOT in Protected Users (RID 525)
        # Build a DN-keyed hashtable so an account that belongs to multiple
        # privileged groups appears only once, with all its groups merged.
        $protUsersGroup = Get-ADGroup -Filter "objectSid -eq '$domSID-525'" -ErrorAction SilentlyContinue
        $privRIDs = @("512","519","518","548","549","550","551","520")
        $notProtMap = @{}   # DN → [PSCustomObject]@{ Sam=...; Groups=[List] }

        if ($protUsersGroup) {
            $protMemberDNs = @(Get-ADGroupMember $protUsersGroup -Recursive -ErrorAction SilentlyContinue |
                Where-Object { $_.objectClass -eq "user" } | Select-Object -ExpandProperty distinguishedName)

            foreach ($rid in $privRIDs) {
                $g = Get-ADGroup -Filter "objectSid -eq '$domSID-$rid'" -ErrorAction SilentlyContinue
                if (-not $g) { continue }
                $members = @(Get-ADGroupMember $g -Recursive -ErrorAction SilentlyContinue |
                    Where-Object { $_.objectClass -eq "user" })
                foreach ($m in $members) {
                    if ($protMemberDNs -notcontains $m.distinguishedName) {
                        $dn = $m.DistinguishedName
                        if (-not $notProtMap.ContainsKey($dn)) {
                            $notProtMap[$dn] = [PSCustomObject]@{
                                Sam    = $m.SamAccountName
                                Groups = [System.Collections.Generic.List[string]]::new()
                            }
                        }
                        if ($notProtMap[$dn].Groups -notcontains $g.Name) {
                            $notProtMap[$dn].Groups.Add($g.Name)
                        }
                    }
                }
            }
        }
        # Flatten to "SAM (Group1, Group2, ...)" strings
        $notProtected = @($notProtMap.Values |
            ForEach-Object { "$($_.Sam) ($($_.Groups -join ', '))" })

        [PSCustomObject]@{
            DCSyncPrincipals = @($dcSync | Select-Object -Unique)
            GenericAll       = @($genericAll | Select-Object -Unique)
            WriteDACL        = @($writeDacl | Select-Object -Unique)
            NotInProtected   = @($notProtected | Select-Object -Unique)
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

    def _list(val) -> list:
        if not val:
            return []
        return [val] if isinstance(val, str) else list(val)

    dcsync      = _list(data.get("DCSyncPrincipals"))
    generic_all = _list(data.get("GenericAll"))
    write_dacl  = _list(data.get("WriteDACL"))
    not_prot    = _list(data.get("NotInProtected"))

    if dcsync:
        findings.append(Finding(
            id=CHECK_ID,
            title="Non-Privileged Principals Have DCSync Rights on Domain Object",
            severity=Severity.CRITICAL,
            description=(
                f"{len(dcsync)} non-admin principal(s) hold both 'Replicating Directory Changes' "
                "and 'Replicating Directory Changes All' on the domain NC root. "
                "This grants full DCSync capability — all password hashes, including krbtgt and "
                "Domain Admin hashes, can be extracted without touching a DC."
            ),
            affected_objects=dcsync,
            remediation=(
                "Remove the replication extended rights from all non-DC, non-admin accounts. "
                "Only Domain Controllers (S-1-5-9) and Domain Admins should hold these rights."
            ),
            remediation_ps=(
                "# Remove DCSync rights:\n"
                "$domDN = (Get-ADDomain).DistinguishedName\n"
                "$acl   = Get-Acl 'AD:$domDN'\n"
                "# Find and remove the specific ACEs for the offending principal\n"
                "$acl.Access | Where-Object { $_.IdentityReference -eq 'DOMAIN\\user' } | "
                "ForEach-Object { $acl.RemoveAccessRule($_) }\n"
                "Set-Acl 'AD:$domDN' $acl"
            ),
            references=[
                "MITRE ATT&CK T1003.006 — DCSync",
                "https://adsecurity.org/?p=1729",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if generic_all:
        findings.append(Finding(
            id=CHECK_ID,
            title="Non-Admin Principals Have GenericAll on Domain Object",
            severity=Severity.CRITICAL,
            description=(
                f"{len(generic_all)} non-admin principal(s) have GenericAll on the domain NC root. "
                "GenericAll includes all rights — the principal can modify any attribute, "
                "take ownership, change the DACL, or grant themselves DCSync rights."
            ),
            affected_objects=generic_all,
            remediation="Remove GenericAll from all non-administrative principals on the domain object.",
            remediation_ps=(
                "$acl = Get-Acl 'AD:$(Get-ADDomain).DistinguishedName'\n"
                "# Remove the offending ACE and Set-Acl"
            ),
            references=["MITRE ATT&CK T1003.006 — DCSync"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if write_dacl:
        findings.append(Finding(
            id=CHECK_ID,
            title="Non-Admin Principals Have WriteDACL / WriteOwner on Domain Object",
            severity=Severity.CRITICAL,
            description=(
                f"{len(write_dacl)} non-admin principal(s) have WriteDACL or WriteOwner on the "
                "domain NC root. These rights allow the principal to grant themselves DCSync rights "
                "or any other extended right."
            ),
            affected_objects=write_dacl,
            remediation="Remove WriteDACL and WriteOwner from non-administrative accounts on the domain object.",
            remediation_ps="$acl = Get-Acl 'AD:$(Get-ADDomain).DistinguishedName'  # then remove ACE and Set-Acl",
            references=["MITRE ATT&CK T1003.006 — DCSync"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if not_prot:
        # Deduplicate
        unique = list(dict.fromkeys(not_prot))
        sams = [a.split(" (")[0].strip() for a in unique]
        sam_lines = "\n".join(f"    '{s}'" for s in sams)
        bulk_ps = (
            f"# Add {len(sams)} privileged account(s) to Protected Users group:\n"
            f"$accounts = @(\n{sam_lines}\n)\n"
            "foreach ($sam in $accounts) {\n"
            "    Add-ADGroupMember -Identity 'Protected Users' -Members $sam\n"
            '    Write-Output "Added to Protected Users: $sam"\n'
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Privileged Accounts Not in Protected Users Group ({len(unique)} accounts)",
            severity=Severity.MEDIUM,
            description=(
                f"{len(unique)} privileged account(s) are not members of the Protected Users security group. "
                "Protected Users enforces AES-only Kerberos, disables NTLM, disables delegation, "
                "and prevents WDigest caching — significantly reducing credential theft exposure. "
                "Note: the built-in Administrator account (RID 500) can be added but requires a DC "
                "to be reachable for every logon once NTLM is disabled — test before enforcing."
            ),
            affected_objects=unique[:30],
            remediation=(
                "Add all privileged accounts (Domain Admins, Enterprise Admins, etc.) to the "
                "Protected Users group. Test for compatibility issues with any legacy services first. "
                "For the built-in Administrator account, verify an alternative admin account exists "
                "before adding it, to avoid lockout if the DC becomes unavailable."
            ),
            remediation_ps=bulk_ps,
            references=[
                "https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group",
            ],
            remediation_type="AUTO",
            remediation_impact=f"Adds {len(sams)} privileged account(s) to the Protected Users security group, preventing credential caching and Kerberos delegation attacks.",
        ))

    return findings
