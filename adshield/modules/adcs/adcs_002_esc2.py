"""ADCS-002: ESC2 — Any Purpose EKU or No EKU

Certificate templates with the "Any Purpose" EKU (2.5.29.37.0) or
no EKU at all (SubCA template behaviour) can be used to authenticate
as any user, sign code, encrypt email, etc.

Conditions:
- pKIExtendedKeyUsage == [] (empty / no EKU) OR
- pKIExtendedKeyUsage contains 2.5.29.37.0 (Any Purpose)
- Enrollment rights are broad (Authenticated Users etc.)

These templates allow an enrolling user to build a cert that is trusted
for any purpose, including Kerberos PKINIT as a domain admin.

LDAP filter:
  Base: CN=Certificate Templates,...
  Check python-side after fetching all templates:
    t['pKIExtendedKeyUsage'] == [] or '2.5.29.37.0' in t['pKIExtendedKeyUsage']
  Combined with enrollment ACL check (same as ESC1).

Severity: CRITICAL (broad enrollment) / HIGH (restricted)

References:
- https://posts.specterops.io/certified-pre-owned-d95910965cd2 (ESC2)
"""

from __future__ import annotations

CHECK_ID    = "ADCS-002"
CHECK_TITLE = "ADCS ESC2 — Any Purpose EKU"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

EKU_ANY_PURPOSE = "2.5.29.37.0"


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        $configNC      = (Get-ADRootDSE).configurationNamingContext
        $templatesBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
        $enrollRight   = [Guid]"0e10c968-78fb-11d2-90d4-00c04f79dc55"
        $ANY_PURPOSE   = "2.5.29.37.0"

        function Test-BroadEnroll($dn) {
            try {
                foreach ($ace in (Get-Acl "AD:$dn" -ErrorAction Stop).Access) {
                    if ($ace.ActiveDirectoryRights -notmatch "ExtendedRight") { continue }
                    if ($ace.ObjectType -ne $enrollRight -and $ace.ObjectType -ne [Guid]::Empty) { continue }
                    if ($ace.IdentityReference.Value -match "Authenticated Users|Domain Users|Domain Computers|Everyone") { return $true }
                }
            } catch {}
            return $false
        }

        $templates = Get-ADObject -SearchBase $templatesBase `
            -Filter {objectClass -eq "pKICertificateTemplate"} `
            -Properties displayName,pKIExtendedKeyUsage -ErrorAction Stop

        @(foreach ($t in $templates) {
            $ekus = @($t.pKIExtendedKeyUsage)
            $isEsc2 = ($ekus.Count -eq 0) -or ($ANY_PURPOSE -in $ekus)
            if (-not $isEsc2) { continue }
            [PSCustomObject]@{
                Name        = $t.Name
                DisplayName = $t.displayName
                NoEku       = ($ekus.Count -eq 0)
                BroadEnroll = (Test-BroadEnroll $t.DistinguishedName)
            }
        })
    """).strip()

    findings: list[Finding] = []
    try:
        data = ctx.ps.run(script, as_json=True)
    except Exception as exc:
        return [Finding(id=CHECK_ID, title=f"{CHECK_TITLE} — check error",
                        severity=Severity.INFO, description=str(exc),
                        remediation_type="MANUAL", remediation_impact="")]

    if not data:
        return []
    if isinstance(data, dict):
        data = [data]

    critical = [t.get("DisplayName") or t.get("Name", "?") for t in data if t.get("BroadEnroll")]
    high     = [t.get("DisplayName") or t.get("Name", "?") for t in data if not t.get("BroadEnroll")]

    if critical:
        findings.append(Finding(
            id=CHECK_ID,
            title="ESC2 — Any Purpose / No EKU Template with Broad Enrollment Rights",
            severity=Severity.CRITICAL,
            description=(
                f"{len(critical)} certificate template(s) have the Any Purpose EKU (2.5.29.37.0) "
                "or no EKU, AND grant enrollment rights to broad groups. "
                "These certs are trusted for every purpose including PKINIT authentication, "
                "code signing, and email encryption — any enrolling user gains an unconstrained cert."
            ),
            affected_objects=critical,
            remediation=(
                "Remove the Any Purpose EKU and replace with specific EKUs required for the use case. "
                "Restrict enrollment ACL to the minimum necessary principals."
            ),
            remediation_ps=(
                "# Review EKUs in Certificate Templates MMC:\n"
                "# Template Properties → Extensions → Application Policies\n"
                "# Remove 'Any Purpose' and add only specific required EKUs"
            ),
            references=[
                "https://posts.specterops.io/certified-pre-owned-d95910965cd2",
                "MITRE ATT&CK T1649",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if high:
        findings.append(Finding(
            id=CHECK_ID,
            title="ESC2 — Any Purpose / No EKU Template with Restricted Enrollment",
            severity=Severity.HIGH,
            description=(
                f"{len(high)} template(s) have Any Purpose EKU or no EKU with restricted enrollment. "
                "Compromise of permitted principals grants an unconstrained certificate."
            ),
            affected_objects=high,
            remediation="Replace Any Purpose EKU with specific required EKUs.",
            remediation_ps="# Template Properties → Extensions → Application Policies → specify EKUs",
            references=["https://posts.specterops.io/certified-pre-owned-d95910965cd2"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
