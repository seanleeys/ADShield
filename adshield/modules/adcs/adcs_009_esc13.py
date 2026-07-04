"""ADCS-009: ESC13 — OID Group Link Abuse

Templates with an msPKI-Certificate-Policy pointing to a Certificate
Issuance Policy OID that has an msDS-OIDToGroupLink attribute can cause
the KDC to add the linked group's SID to the Kerberos PAC when a
certificate is used for PKINIT.

If the linked group is a privileged group (Domain Admins, etc.), any
user who can enroll in the template gains those group memberships
transiently during the Kerberos session — effectively privilege escalation.

Detection:
1. Enumerate all certificate templates: fetch msPKI-Certificate-Policy (OID list)
2. For each policy OID, find the OID object in:
   CN=OID,CN=Public Key Services,CN=Services,<configNC>
3. Check msDS-OIDToGroupLink on the OID object → if set, resolve the linked group
4. If linked group is sensitive (DA, EA, BA, etc.) → CRITICAL
5. If linked group is any group → HIGH (requires manual review)

Severity: CRITICAL (linked to privileged group) / HIGH (any group link)

References:
- https://posts.specterops.io/adcs-esc13-3b89a72b3b94
"""

from __future__ import annotations

CHECK_ID    = "ADCS-009"
CHECK_TITLE = "ADCS ESC13 — OID Group Link"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

SENSITIVE_RIDS = {"512", "519", "518", "544", "548", "549", "550", "551"}


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        $configNC      = (Get-ADRootDSE).configurationNamingContext
        $templatesBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
        $oidBase       = "CN=OID,CN=Public Key Services,CN=Services,$configNC"
        $sensitiveRIDs = @("512","519","518","544","548","549","550","551")

        $templates = Get-ADObject -SearchBase $templatesBase `
            -Filter {objectClass -eq "pKICertificateTemplate"} `
            -Properties displayName,"msPKI-Certificate-Policy" -ErrorAction Stop

        $critical = [System.Collections.Generic.List[string]]::new()
        $high     = [System.Collections.Generic.List[string]]::new()

        foreach ($t in $templates) {
            $policies = @($t."msPKI-Certificate-Policy")
            if (-not $policies) { continue }

            foreach ($oid in $policies) {
                $oidObj = Get-ADObject -SearchBase $oidBase `
                    -Filter "msPKI-Cert-Template-OID -eq '$oid'" `
                    -Properties msDS-OIDToGroupLink -ErrorAction SilentlyContinue
                if (-not $oidObj -or -not $oidObj."msDS-OIDToGroupLink") { continue }

                $groupDN = $oidObj."msDS-OIDToGroupLink"
                $group   = Get-ADGroup $groupDN -Properties objectSid -ErrorAction SilentlyContinue
                $tName   = $t.displayName -or $t.Name

                if ($group) {
                    $sid = $group.objectSid.ToString()
                    $rid = $sid.Split("-")[-1]
                    $label = "$tName → OID $oid → $($group.Name) (SID: $sid)"
                    if ($sensitiveRIDs -contains $rid) { $critical.Add($label) }
                    else { $high.Add($label) }
                } else {
                    $high.Add("$tName → OID $oid → (group DN: $groupDN, unresolvable)")
                }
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

    critical_items = data.get("Critical", [])
    high_items     = data.get("High", [])
    if isinstance(critical_items, str):
        critical_items = [critical_items]
    if isinstance(high_items, str):
        high_items = [high_items]

    if critical_items:
        findings.append(Finding(
            id=CHECK_ID,
            title="ESC13 — Certificate Template OID Links to Privileged Group",
            severity=Severity.CRITICAL,
            description=(
                f"{len(critical_items)} template/OID combination(s) link to highly privileged groups "
                "(Domain Admins, Enterprise Admins, Administrators, etc.). "
                "When a certificate from this template is used for PKINIT, the KDC adds the linked "
                "group's SID to the Kerberos PAC — granting those group memberships for the session. "
                "Any user who can enroll in the template instantly gains Domain Admin rights."
            ),
            affected_objects=list(str(x) for x in critical_items),
            remediation=(
                "Remove the msDS-OIDToGroupLink attribute from these OID objects, or restrict "
                "enrollment to only the specific accounts that legitimately require this privilege."
            ),
            remediation_ps=(
                "# Remove OID-to-group link:\n"
                "Set-ADObject -Identity '<OID_DN>' -Clear msDS-OIDToGroupLink"
            ),
            references=["https://posts.specterops.io/adcs-esc13-3b89a72b3b94"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if high_items:
        findings.append(Finding(
            id=CHECK_ID,
            title="ESC13 — Certificate Template OID Links to Group (Review Required)",
            severity=Severity.HIGH,
            description=(
                f"{len(high_items)} template/OID combination(s) have msDS-OIDToGroupLink set to "
                "non-privileged groups. These grant transient group membership via PKINIT PAC injection. "
                "Review whether the group membership escalation is intentional."
            ),
            affected_objects=list(str(x) for x in high_items),
            remediation="Audit each OID-to-group link and remove any that are not explicitly intended.",
            remediation_ps="Set-ADObject -Identity '<OID_DN>' -Clear msDS-OIDToGroupLink",
            references=["https://posts.specterops.io/adcs-esc13-3b89a72b3b94"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
