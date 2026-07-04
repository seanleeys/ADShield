"""ADCS-003: ESC3 — Certificate Request Agent

Two-stage attack via the Certificate Request Agent EKU:
  Stage 1: Template A has EKU "Certificate Request Agent" (1.3.6.1.4.1.311.20.2.1)
           and broad enrollment rights → attacker obtains an enrollment agent cert.
  Stage 2: Template B allows enrollment agents to enroll on behalf of other users,
           has a Client Authentication EKU, and does NOT restrict the enrollment
           agent principal → attacker uses agent cert to request a client-auth cert
           on behalf of a domain admin.

Detection:
- Find all templates with EKU 1.3.6.1.4.1.311.20.2.1 (Enrollment Agent) AND broad ACL
- Find all templates with msPKI-RA-Application-Policies or msPKI-RA-Policies allowing
  unrestricted enrollment agent use

Key LDAP attributes:
  pKIExtendedKeyUsage, msPKI-RA-Application-Policies, msPKI-RA-Policies,
  nTSecurityDescriptor

Severity: CRITICAL

References:
- https://posts.specterops.io/certified-pre-owned-d95910965cd2 (ESC3)
"""

from __future__ import annotations

CHECK_ID    = "ADCS-003"
CHECK_TITLE = "ADCS ESC3 — Certificate Request Agent"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

EKU_ENROLLMENT_AGENT = "1.3.6.1.4.1.311.20.2.1"


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        $configNC      = (Get-ADRootDSE).configurationNamingContext
        $templatesBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
        $enrollRight   = [Guid]"0e10c968-78fb-11d2-90d4-00c04f79dc55"
        $EKU_AGENT     = "1.3.6.1.4.1.311.20.2.1"
        $EKU_CLIENT    = "1.3.6.1.5.5.7.3.2"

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
            -Properties displayName,pKIExtendedKeyUsage,"msPKI-RA-Application-Policies","msPKI-RA-Policies" -ErrorAction Stop

        $stage1 = [System.Collections.Generic.List[string]]::new()
        $stage2 = [System.Collections.Generic.List[string]]::new()

        foreach ($t in $templates) {
            $ekus = @($t.pKIExtendedKeyUsage)
            $name = $t.displayName -or $t.Name

            # Stage 1: Enrollment Agent EKU + broad enrollment
            if ($EKU_AGENT -in $ekus) {
                if (Test-BroadEnroll $t.DistinguishedName) { $stage1.Add($name) }
            }

            # Stage 2: Client Auth EKU + no enrollment agent restriction
            if ($EKU_CLIENT -in $ekus -or $ekus.Count -eq 0) {
                $raPolicy = @($t."msPKI-RA-Application-Policies") + @($t."msPKI-RA-Policies")
                $restricted = $raPolicy | Where-Object { $_ -and $_ -ne "" }
                if (-not $restricted) { $stage2.Add($name) }
            }
        }

        [PSCustomObject]@{
            Stage1 = @($stage1)
            Stage2 = @($stage2)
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

    stage1 = data.get("Stage1", [])
    stage2 = data.get("Stage2", [])
    if isinstance(stage1, str):
        stage1 = [stage1]
    if isinstance(stage2, str):
        stage2 = [stage2]

    if stage1 and stage2:
        findings.append(Finding(
            id=CHECK_ID,
            title="ESC3 — Certificate Request Agent Attack Path Exists",
            severity=Severity.CRITICAL,
            description=(
                "Both stages of the ESC3 attack are available: "
                f"{len(stage1)} stage-1 template(s) with the Enrollment Agent EKU "
                f"({', '.join(stage1[:3])}) allow broad enrollment, AND "
                f"{len(stage2)} stage-2 template(s) ({', '.join(stage2[:3])}) allow "
                "enrollment agents to enroll on behalf of any user without restriction. "
                "An attacker obtains an Enrollment Agent cert from stage-1, then uses it "
                "to request a Client Authentication cert as Domain Admin from stage-2."
            ),
            affected_objects=[f"Stage-1: {', '.join(stage1)}", f"Stage-2: {', '.join(stage2)}"],
            remediation=(
                "For stage-1 templates: restrict enrollment to specific principals or remove the Enrollment Agent EKU. "
                "For stage-2 templates: set msPKI-RA-Application-Policies to restrict which enrollment agents can enroll."
            ),
            remediation_ps=(
                "# Restrict enrollment agent on stage-2 template via MMC:\n"
                "# Template Properties → Issuance Requirements\n"
                "# → This number of authorized signatures: 1\n"
                "# → Application policy: Certificate Request Agent\n"
                "# → Restrict to specific enrollment agents"
            ),
            references=[
                "https://posts.specterops.io/certified-pre-owned-d95910965cd2",
                "MITRE ATT&CK T1649",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))
    elif stage1:
        findings.append(Finding(
            id=CHECK_ID,
            title="ESC3 Stage-1 — Enrollment Agent Templates with Broad Enrollment",
            severity=Severity.HIGH,
            description=(
                f"{len(stage1)} template(s) have the Enrollment Agent EKU with broad enrollment rights. "
                "Stage-2 templates with unrestricted agent enrollment were not found, but stage-1 "
                "alone represents significant risk if stage-2 conditions arise."
            ),
            affected_objects=stage1,
            remediation="Restrict enrollment on Enrollment Agent templates to specific accounts.",
            remediation_ps="# Restrict enrollment rights on the template DACL",
            references=["https://posts.specterops.io/certified-pre-owned-d95910965cd2"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
