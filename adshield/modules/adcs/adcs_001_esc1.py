r"""ADCS-001: ESC1 — Enrollee-Supplied Subject (SAN)

A certificate template allows the enrollee to specify an arbitrary
Subject Alternative Name (SAN). Combined with:
- Client Authentication or Smart Card Logon EKU, AND
- CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT in msPKI-Certificate-Name-Flag

This lets any enrolling user request a certificate for domain\Administrator,
then use it for PKINIT authentication to obtain a TGT.

LDAP filter (template objects):
  Base: CN=Certificate Templates,CN=Public Key Services,
        CN=Services,<configurationNamingContext>
  Filter: (&(objectClass=pKICertificateTemplate)
             (msPKI-Certificate-Name-Flag:1.2.840.113556.1.4.803:=1))
  Note: 1 = CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT

Additional conditions to confirm ESC1:
- pKIExtendedKeyUsage contains Client Auth (1.3.6.1.5.5.7.3.2) or
  Smart Card Logon (1.3.6.1.4.1.311.20.2.2) or Any Purpose (2.5.29.37.0)
- Enrollment rights (DACL on template): Authenticated Users or Domain Computers
  or a broad group has Certificate-Enrollment or AutoEnroll right

Key attributes: cn, displayName, msPKI-Certificate-Name-Flag,
pKIExtendedKeyUsage, nTSecurityDescriptor

Severity: CRITICAL (if broad enrollment rights), HIGH (restricted enrollment)

References:
- https://posts.specterops.io/certified-pre-owned-d95910965cd2 (ESC1)
"""

from __future__ import annotations

CHECK_ID    = "ADCS-001"
CHECK_TITLE = "ADCS ESC1 — Enrollee-Supplied SAN"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x00000001
EKU_CLIENT_AUTH    = "1.3.6.1.5.5.7.3.2"
EKU_SMART_CARD     = "1.3.6.1.4.1.311.20.2.2"
EKU_ANY_PURPOSE    = "2.5.29.37.0"


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        $configNC      = (Get-ADRootDSE).configurationNamingContext
        $templatesBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
        $enrollRight   = [Guid]"0e10c968-78fb-11d2-90d4-00c04f79dc55"
        $authEkus      = @("1.3.6.1.5.5.7.3.2","1.3.6.1.4.1.311.20.2.2","2.5.29.37.0")
        $CT_ENROLLEE_SAN = 0x1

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
            -Properties displayName,"msPKI-Certificate-Name-Flag",pKIExtendedKeyUsage -ErrorAction Stop

        @(foreach ($t in $templates) {
            $nameFlag = [int]($t."msPKI-Certificate-Name-Flag")
            if (-not ($nameFlag -band $CT_ENROLLEE_SAN)) { continue }
            $ekus = @($t.pKIExtendedKeyUsage)
            $hasAuthEku = ($ekus.Count -eq 0) -or ($ekus | Where-Object { $authEkus -contains $_ })
            if (-not $hasAuthEku) { continue }
            [PSCustomObject]@{
                Name        = $t.Name
                DisplayName = $t.displayName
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
            title="ESC1 — Enrollee-Supplied SAN with Broad Enrollment Rights",
            severity=Severity.CRITICAL,
            description=(
                f"{len(critical)} certificate template(s) allow enrollee-supplied Subject Alternative Names "
                "AND grant enrollment rights to Authenticated Users / Domain Users / similar broad groups. "
                "Any domain user can enroll with an arbitrary SAN (e.g., Administrator@domain) and use "
                "PKINIT to obtain a TGT as that account — full domain compromise."
            ),
            affected_objects=critical,
            remediation=(
                "Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT on these templates. "
                "If required, restrict enrollment to specific service accounts and require CA Manager Approval."
            ),
            remediation_ps=(
                "# Disable enrollee-supplied SAN via Certificate Templates MMC:\n"
                "# Template Properties → Subject Name tab → uncheck 'Supply in the request'"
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
            title="ESC1 — Enrollee-Supplied SAN with Restricted Enrollment",
            severity=Severity.HIGH,
            description=(
                f"{len(high)} template(s) allow enrollee-supplied SANs with restricted enrollment rights. "
                "Compromising the permitted principals still enables authentication as any user."
            ),
            affected_objects=high,
            remediation="Verify enrollment restrictions are minimal and enable CA Manager Approval.",
            remediation_ps="# Enable Issuance Requirements → CA certificate manager approval on the template.",
            references=["https://posts.specterops.io/certified-pre-owned-d95910965cd2"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
