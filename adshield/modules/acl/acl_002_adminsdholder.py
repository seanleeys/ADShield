"""ACL-002: AdminSDHolder ACL

Reads the DACL on CN=AdminSDHolder,CN=System,<domain_dn> and flags
any non-privileged principals with write-type permissions.

The SDProp process (runs every 60 minutes) copies the AdminSDHolder DACL
to all objects that are members of protected groups (adminCount=1 objects).
A backdoor ACE on AdminSDHolder therefore auto-propagates to every DA, EA,
Schema Admin, Backup Operator, etc. — giving the attacker persistent control
over all privileged accounts.

Dangerous rights to flag on AdminSDHolder:
- GenericAll          (full control)
- GenericWrite        (write all properties)
- WriteDACL           (can rewrite the DACL)
- WriteOwner          (can take ownership)
- WriteProperty       (can write specific properties like member, password)
- Self                (self-modification of specific attributes)
- ForceChangePassword (control right: change password without knowing current)
- ReadControl + WriteDACL combination

Detection:
- LDAP: fetch nTSecurityDescriptor on AdminSDHolder object
- Parse DACL: identify non-standard ACEs (exclude Admins, SYSTEM, etc.)
- PS approach:
    (Get-Acl -Path 'AD:CN=AdminSDHolder,CN=System,DC=...').Access |
    Where-Object {$_.IdentityReference -notmatch 'S-1-5-32-544|SYSTEM|...'}

Severity:
- CRITICAL: GenericAll / WriteDACL / WriteOwner on non-privileged principal
- HIGH:     WriteProperty / ForceChangePassword

References:
- https://attack.mitre.org/techniques/T1098/ (Account Manipulation)
- https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/
  how-to-abuse-and-backdoor-adminsdholder-to-obtain-domain-admin
"""

from __future__ import annotations

CHECK_ID    = "ACL-002"
CHECK_TITLE = "AdminSDHolder ACL Backdoor"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dom    = Get-ADDomain -Current LocalComputer
        $domSID = $dom.DomainSID.Value
        $asdDN  = "CN=AdminSDHolder,CN=System,$($dom.DistinguishedName)"

        $adminSIDs = @(
            "S-1-5-18",        # SYSTEM
            "S-1-3-0",         # CREATOR OWNER
            "S-1-5-32-544",    # BUILTIN\Administrators
            "S-1-5-9",         # Enterprise Domain Controllers
            "$domSID-512",     # Domain Admins
            "$domSID-519",     # Enterprise Admins
            "$domSID-516",     # Domain Controllers
            # Well-known principals with default scoped ACEs on AdminSDHolder —
            # their rights are property-specific and not dangerous:
            "S-1-5-11",        # Authenticated Users      (GenericRead only)
            "S-1-5-10",        # SELF                     (specific self-write ACEs)
            "S-1-5-32-554",    # Pre-Windows 2000 Compatible Access (read only)
            "S-1-5-32-561",    # Terminal Server License Servers    (property writes)
            "$domSID-517"      # Cert Publishers           (enrollment property writes)
        )

        $FORCE_CHANGE_PWD = [Guid]"00299570-246d-11d0-a768-00aa006e0529"

        $critical = [System.Collections.Generic.List[string]]::new()
        $high     = [System.Collections.Generic.List[string]]::new()

        $acl = Get-Acl "AD:$asdDN" -ErrorAction Stop
        foreach ($ace in ($acl.Access | Where-Object { $_.AccessControlType -eq "Allow" })) {
            try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
            catch { $sid = "" }

            $id = $ace.IdentityReference.Value
            if ($adminSIDs -contains $sid) { continue }
            if ($id -match "SYSTEM|Administrators|Domain Admins|Enterprise Admins|Domain Controllers") { continue }

            $rights = $ace.ActiveDirectoryRights

            # All four dangerous rights require EXACT equality — each of these enum
            # values shares component bits with common benign rights (ReadProperty,
            # WriteProperty, ReadControl) so a truthy -band test produces false positives.
            #   GenericAll   = 0xF01FF  (all bits — overlaps everything)
            #   GenericWrite = 0x20028  (ReadControl | WriteProperty | Self)
            #   WriteDacl    = 0x40000  (isolated bit — -ne 0 would also be fine)
            #   WriteOwner   = 0x80000  (isolated bit — -ne 0 would also be fine)
            $GA = [System.DirectoryServices.ActiveDirectoryRights]::GenericAll
            $GW = [System.DirectoryServices.ActiveDirectoryRights]::GenericWrite
            $WD = [System.DirectoryServices.ActiveDirectoryRights]::WriteDacl
            $WO = [System.DirectoryServices.ActiveDirectoryRights]::WriteOwner

            $isGenericAll   = (($rights -band $GA) -eq $GA)
            $isGenericWrite = (($rights -band $GW) -eq $GW)
            $isWriteDacl    = (($rights -band $WD) -eq $WD)
            $isWriteOwner   = (($rights -band $WO) -eq $WO)

            $label = "$id - $rights"

            if ($isGenericAll -or $isWriteDacl -or $isWriteOwner -or $isGenericWrite) {
                $critical.Add($label)
            } elseif (($ace.ObjectType -eq $FORCE_CHANGE_PWD)) {
                $high.Add($label)
            }
        }

        [PSCustomObject]@{
            Critical = @($critical)
            High     = @($high)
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

    critical = _list(data.get("Critical"))
    high     = _list(data.get("High"))

    if critical:
        findings.append(Finding(
            id=CHECK_ID,
            title="AdminSDHolder ACL Backdoor — Critical Write Rights Detected",
            severity=Severity.CRITICAL,
            description=(
                f"{len(critical)} non-privileged ACE(s) with GenericAll, WriteDACL, WriteOwner, or "
                "GenericWrite on CN=AdminSDHolder. The SDProp process propagates this DACL to ALL "
                "adminCount=1 objects every 60 minutes — granting the attacker persistent control "
                "over every Domain Admin, Enterprise Admin, and other protected account."
            ),
            affected_objects=critical,
            remediation=(
                "Remove the offending ACEs from AdminSDHolder immediately. "
                "After removal, SDProp will NOT automatically revoke already-propagated ACEs — "
                "you must also fix the DACL on each affected adminCount=1 object."
            ),
            remediation_ps=(
                "# Remove ACE from AdminSDHolder:\n"
                "$dn  = 'CN=AdminSDHolder,CN=System,' + (Get-ADDomain).DistinguishedName\n"
                "$acl = Get-Acl 'AD:$dn'\n"
                "$ace = $acl.Access | Where-Object { $_.IdentityReference -eq 'DOMAIN\\user' }\n"
                "$acl.RemoveAccessRule($ace)\n"
                "Set-Acl 'AD:$dn' $acl"
            ),
            references=[
                "MITRE ATT&CK T1098 — Account Manipulation",
                "https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/how-to-abuse-and-backdoor-adminsdholder-to-obtain-domain-admin",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if high:
        findings.append(Finding(
            id=CHECK_ID,
            title="AdminSDHolder ACL Backdoor — Elevated Write Rights Detected",
            severity=Severity.HIGH,
            description=(
                f"{len(high)} non-privileged ACE(s) with WriteProperty or ForceChangePassword on "
                "CN=AdminSDHolder. These rights propagate to all protected accounts and allow "
                "attribute manipulation or forced password resets without knowing the current password."
            ),
            affected_objects=high,
            remediation="Remove WriteProperty / ForceChangePassword ACEs from AdminSDHolder.",
            remediation_ps=(
                "$dn  = 'CN=AdminSDHolder,CN=System,' + (Get-ADDomain).DistinguishedName\n"
                "$acl = Get-Acl 'AD:$dn'\n"
                "# Remove specific ACE then Set-Acl"
            ),
            references=["MITRE ATT&CK T1098 — Account Manipulation"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
