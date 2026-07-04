r"""ACL-005: Foreign Security Principals in Privileged Groups

Enumerates CN=ForeignSecurityPrincipals,<domain_dn> and identifies any FSP
that is a member of a local sensitive group.

Foreign Security Principals are AD objects that represent security
principals from trusted domains. When a user from TrustedDomain\UserA
is added to Domain Admins in the local domain, an FSP object is created.

Security risk:
- If the trust relationship is compromised or overly permissive, attackers
  from the trusted domain can abuse these memberships
- FSPs from external (non-forest) trusts are particularly risky
- Forgotten FSPs from decommissioned domains remain as persistent backdoors

Sensitive groups to check:
  Domain Admins (512), Enterprise Admins (519), Schema Admins (518),
  Backup Operators (551), Account Operators (548), Server Operators (550),
  Print Operators (549), Group Policy Creator Owners (520),
  Remote Desktop Users (555), Administrators (544)

LDAP filter:
  (&(objectClass=foreignSecurityPrincipal)(memberOf=*))
  Base: CN=ForeignSecurityPrincipals,<domain_dn>

For each FSP: resolve its SID to determine source domain, check memberOf
for sensitive group DNs.

Severity:
- CRITICAL: FSP from external/forest trust in DA/EA/Schema Admins
- HIGH:     FSP from external trust in any sensitive group
- MEDIUM:   FSP from same-forest domain in sensitive group

References:
- https://attack.mitre.org/techniques/T1098/
"""

from __future__ import annotations

CHECK_ID    = "ACL-005"
CHECK_TITLE = "Foreign Security Principals in Privileged Groups"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

SENSITIVE_RIDS = {"512", "519", "518", "544", "548", "549", "550", "551", "520", "555"}


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dom      = Get-ADDomain -Current LocalComputer
        $domSID   = $dom.DomainSID.Value
        $fspBase  = "CN=ForeignSecurityPrincipals,$($dom.DistinguishedName)"

        # Collect forest domain SID prefixes for classification
        $forestSIDs = @($domSID)
        try {
            $forest = Get-ADForest -ErrorAction SilentlyContinue
            if ($forest) {
                foreach ($d in $forest.Domains) {
                    try {
                        $fdom = Get-ADDomain $d -ErrorAction SilentlyContinue
                        if ($fdom) { $forestSIDs += $fdom.DomainSID.Value }
                    } catch {}
                }
            }
        } catch {}

        # Resolve sensitive groups by RID
        $sensitiveRIDs = @("512","519","518","544","548","549","550","551","520","555")
        $sensitiveGroupDNs = @{}
        foreach ($rid in $sensitiveRIDs) {
            $g = Get-ADGroup -Filter "objectSid -eq '$domSID-$rid'" -ErrorAction SilentlyContinue
            if ($g) { $sensitiveGroupDNs[$g.DistinguishedName] = $g.Name }
        }

        $critical = [System.Collections.Generic.List[string]]::new()
        $high     = [System.Collections.Generic.List[string]]::new()
        $medium   = [System.Collections.Generic.List[string]]::new()

        # Top-tier group RIDs for extra severity
        $topRIDs = @("512","519","518","544")

        $fsps = Get-ADObject -SearchBase $fspBase `
            -Filter {objectClass -eq "foreignSecurityPrincipal"} `
            -Properties memberOf,objectSid -ErrorAction Stop

        foreach ($fsp in $fsps) {
            $memberOf = @($fsp.memberOf)
            if ($memberOf.Count -eq 0) { continue }

            $sidStr   = $fsp.objectSid.ToString()
            $parts    = $sidStr.Split("-")
            $rid      = $parts[-1]
            $sidDomain = ($parts[0..($parts.Length-2)] -join "-")

            $isForest  = ($forestSIDs -contains $sidDomain)
            $isSameDom = ($sidDomain -eq $domSID)
            $isTopRID  = ($topRIDs -contains $rid)

            foreach ($groupDN in $memberOf) {
                if (-not $sensitiveGroupDNs.ContainsKey($groupDN)) { continue }
                $groupName = $sensitiveGroupDNs[$groupDN]

                # Resolve FSP to name if possible
                try {
                    $ntAcct = ([Security.Principal.SecurityIdentifier]$sidStr).Translate([Security.Principal.NTAccount]).Value
                } catch {
                    $ntAcct = $sidStr
                }

                $label = "$ntAcct → $groupName"

                if (-not $isForest) {
                    # External trust — always high or critical
                    if ($isTopRID) { $critical.Add($label) }
                    else           { $high.Add($label) }
                } elseif (-not $isSameDom) {
                    # Same forest, different domain
                    if ($isTopRID) { $high.Add($label) }
                    else           { $medium.Add($label) }
                } else {
                    # Same domain FSP (unusual)
                    $medium.Add($label)
                }
            }
        }

        [PSCustomObject]@{
            Critical = @($critical | Select-Object -Unique)
            High     = @($high     | Select-Object -Unique)
            Medium   = @($medium   | Select-Object -Unique)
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
    medium   = _list(data.get("Medium"))

    if critical:
        findings.append(Finding(
            id=CHECK_ID,
            title="Foreign Security Principals from External Trusts in Privileged Groups",
            severity=Severity.CRITICAL,
            description=(
                f"{len(critical)} FSP(s) from external (non-forest) trusted domains are members of "
                "Domain Admins, Enterprise Admins, Schema Admins, or Administrators. "
                "If the external domain is compromised, those accounts gain full privilege in this domain. "
                "Decommissioned domains may leave orphaned FSPs as permanent backdoors."
            ),
            affected_objects=critical,
            remediation=(
                "Remove all listed FSPs from sensitive groups. "
                "If the source domain is decommissioned, delete the FSP object entirely. "
                "Audit all trust relationships and enforce SID filtering."
            ),
            remediation_ps=(
                "# Remove FSP from group:\n"
                "Remove-ADGroupMember -Identity 'Domain Admins' -Members 'FSP_SID' -Confirm:$false\n\n"
                "# Enable SID filtering on trust:\n"
                "netdom trust TrustedDomain /Domain:ThisDomain /EnableSIDHistory:no"
            ),
            references=["MITRE ATT&CK T1098", "https://attack.mitre.org/techniques/T1134/005/"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if high:
        findings.append(Finding(
            id=CHECK_ID,
            title="Foreign Security Principals from External Trusts in Sensitive Groups",
            severity=Severity.HIGH,
            description=(
                f"{len(high)} FSP(s) from external trusts or cross-forest domains are members of "
                "sensitive groups (Backup Operators, Account Operators, etc.). "
                "These memberships survive domain decommission and represent persistent risk."
            ),
            affected_objects=high,
            remediation="Remove FSPs from sensitive groups and audit trust relationships.",
            remediation_ps="Remove-ADGroupMember -Identity 'GroupName' -Members 'FSP_SID' -Confirm:$false",
            references=["MITRE ATT&CK T1098"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if medium:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Foreign Security Principals from Same-Forest Domains in Sensitive Groups ({len(medium)})",
            severity=Severity.MEDIUM,
            description=(
                f"{len(medium)} FSP(s) from same-forest domains are members of sensitive local groups. "
                "Review whether these memberships are still required or are leftover from migrations."
            ),
            affected_objects=medium[:20],
            remediation="Audit and remove unnecessary cross-domain FSP group memberships.",
            remediation_ps="Remove-ADGroupMember -Identity 'GroupName' -Members 'FSP_SID' -Confirm:$false",
            references=["MITRE ATT&CK T1098"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
