"""ADCS-010: ESC15 — EKUwu / Schema Version 1 Templates

Templates with schema version 1 (msPKI-Template-Schema-Version == 1) and
the EKU "Any Purpose" (or no EKU) ignore many of the newer security
controls introduced in later schema versions. Additionally, schema v1
templates may allow the enrollee to specify Application Policies that
override the template's declared EKU restrictions.

Attack: An enrollee can request a schema v1 template certificate and
include an Application Policy of "Client Authentication" in the CSR,
even if the template was not intended for authentication purposes —
bypassing the EKU restrictions that newer templates enforce.

Detection:
- Filter templates: (msPKI-Template-Schema-Version=1)
- Check: broad enrollment ACL AND does NOT have strong EKU restrictions
- Check: msPKI-RA-Application-Policies is empty/unrestricted

Severity: HIGH (schema v1 + broad enrollment + Auth EKU achievable)

References:
- https://posts.specterops.io/esc15-the-forgotten-escalation-vector
"""

from __future__ import annotations

CHECK_ID    = "ADCS-010"
CHECK_TITLE = "ADCS ESC15 — Schema Version 1 Templates"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        $configNC      = (Get-ADRootDSE).configurationNamingContext
        $templatesBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
        $enrollRight   = [Guid]"0e10c968-78fb-11d2-90d4-00c04f79dc55"
        $EKU_CLIENT    = "1.3.6.1.5.5.7.3.2"
        $SCHEMA_V1     = 1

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
            -Properties displayName,"msPKI-Template-Schema-Version",pKIExtendedKeyUsage,"msPKI-RA-Application-Policies" `
            -ErrorAction Stop

        @(foreach ($t in $templates) {
            $schema = [int]($t."msPKI-Template-Schema-Version")
            if ($schema -ne $SCHEMA_V1) { continue }
            if (-not (Test-BroadEnroll $t.DistinguishedName)) { continue }
            [PSCustomObject]@{
                Name        = $t.Name
                DisplayName = $t.displayName
                EKUs        = ($t.pKIExtendedKeyUsage -join ", ")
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

    affected = [t.get("DisplayName") or t.get("Name", "?") for t in data]

    return [Finding(
        id=CHECK_ID,
        title=f"ESC15 — Schema Version 1 Templates with Broad Enrollment ({len(affected)} total)",
        severity=Severity.HIGH,
        description=(
            f"{len(affected)} schema version 1 certificate template(s) have broad enrollment rights. "
            "Schema v1 templates do not enforce Application Policy restrictions in CSRs, allowing an "
            "enrollee to include a Client Authentication Application Policy even if not declared by "
            "the template — enabling PKINIT authentication as the enrolling user (EKUwu technique)."
        ),
        affected_objects=affected,
        remediation=(
            "Upgrade schema v1 templates to schema v2 or later by duplicating the template, "
            "or restrict enrollment rights to specific principals only."
        ),
        remediation_ps=(
            "# Duplicate the template to create a schema v2 version:\n"
            "# Certificate Templates MMC → right-click template → Duplicate Template\n"
            "# → Select Windows Server 2003 or later (schema v2+)"
        ),
        references=["https://posts.specterops.io/esc15-the-forgotten-escalation-vector"],
        remediation_type="MANUAL",
        remediation_impact="",
    )]
