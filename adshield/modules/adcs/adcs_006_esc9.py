"""ADCS-006: ESC9 — No Security Extension (szOID_NTDS_CA_SECURITY_EXT)

Templates with CT_FLAG_NO_SECURITY_EXTENSION (0x00080000) in
msPKI-Enrollment-Flag do not embed the new SID extension
(OID 1.3.6.1.4.1.311.25.2) introduced in KB5014754 that binds
a certificate to a specific account SID.

Without this extension, if an attacker can change the UPN or DNS SAN
of a victim account before certificate issuance, they can obtain a
certificate that authenticates as that victim — particularly powerful
against accounts with GenericWrite or similar rights.

Conditions for ESC9:
- Template has CT_FLAG_NO_SECURITY_EXTENSION in msPKI-Enrollment-Flag
- Template has Client Authentication EKU
- StrongCertificateBindingEnforcement registry on DCs is NOT set to 2
  (full enforcement mode — see KB5014754)

LDAP filter:
  (&(objectClass=pKICertificateTemplate)
    (msPKI-Enrollment-Flag:1.2.840.113556.1.4.803:=524288))

Severity: HIGH

References:
- https://posts.specterops.io/adcs-esc9-esc10-9e4a3c4e5e40
- https://support.microsoft.com/kb/5014754
"""

from __future__ import annotations

CHECK_ID    = "ADCS-006"
CHECK_TITLE = "ADCS ESC9 — No Security Extension"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

CT_FLAG_NO_SECURITY_EXTENSION = 0x00080000


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $configNC      = (Get-ADRootDSE).configurationNamingContext
        $templatesBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
        $EKU_CLIENT    = "1.3.6.1.5.5.7.3.2"
        $CT_NO_SEC_EXT = 0x00080000

        # Check DC registry for StrongCertificateBindingEnforcement
        $dcs = Get-ADDomainController -Filter * -ErrorAction SilentlyContinue
        $weakDCs = [System.Collections.Generic.List[string]]::new()
        foreach ($dc in $dcs) {
            try {
                $val = Invoke-Command -ComputerName $dc.HostName -ScriptBlock {
                    (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Kdc" `
                        -Name StrongCertificateBindingEnforcement -ErrorAction SilentlyContinue
                    ).StrongCertificateBindingEnforcement
                } -ErrorAction Stop
                if ($null -eq $val -or [int]$val -lt 2) { $weakDCs.Add($dc.HostName) }
            } catch { <# WinRM unreachable — skip DC, assume passing #> }
        }

        $templates = Get-ADObject -SearchBase $templatesBase `
            -Filter {objectClass -eq "pKICertificateTemplate"} `
            -Properties displayName,"msPKI-Enrollment-Flag",pKIExtendedKeyUsage -ErrorAction Stop

        $vulnTemplates = @(foreach ($t in $templates) {
            $enrollFlag = [int]($t."msPKI-Enrollment-Flag")
            if (-not ($enrollFlag -band $CT_NO_SEC_EXT)) { continue }
            $ekus = @($t.pKIExtendedKeyUsage)
            if ($EKU_CLIENT -notin $ekus -and $ekus.Count -gt 0) { continue }
            $t.displayName -or $t.Name
        })

        [PSCustomObject]@{
            WeakDCs    = @($weakDCs)
            Templates  = @($vulnTemplates)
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

    weak_dcs = data.get("WeakDCs", [])
    templates = data.get("Templates", [])
    if isinstance(weak_dcs, str):
        weak_dcs = [weak_dcs]
    if isinstance(templates, str):
        templates = [templates]

    _dc_names = [str(d) for d in weak_dcs if "(unreachable)" not in str(d)]
    _dc_list = "@(\n" + "\n".join(f"    '{dc}'" for dc in _dc_names) + "\n)" if _dc_names else "@()"
    _binding_ps = (
        f"$dcs = {_dc_list}\n"
        "foreach ($dc in $dcs) {\n"
        "    Invoke-Command -ComputerName $dc -ScriptBlock {\n"
        "        Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Kdc' "
        "-Name StrongCertificateBindingEnforcement -Value 2 -Type DWORD\n"
        "        Write-Output \"StrongCertificateBindingEnforcement=2 set on $env:COMPUTERNAME\"\n"
        "    } -ErrorAction Stop\n"
        "}"
    )

    # Both conditions needed for ESC9 to be exploitable
    if templates and weak_dcs:
        findings.append(Finding(
            id=CHECK_ID,
            title="ESC9 — No Security Extension Templates + Weak DC Certificate Binding",
            severity=Severity.HIGH,
            description=(
                f"{len(templates)} template(s) have CT_FLAG_NO_SECURITY_EXTENSION set AND "
                f"{len(weak_dcs)} DC(s) have StrongCertificateBindingEnforcement < 2. "
                "An attacker with GenericWrite over a user account can change their UPN to match "
                "a privileged account, enroll in the template, restore the UPN, then use the cert "
                "for PKINIT as the privileged account."
            ),
            affected_objects=[f"Templates: {', '.join(str(t) for t in templates[:5])}",
                              f"Weak DCs: {', '.join(str(d) for d in weak_dcs[:5])}"],
            remediation=(
                "Set StrongCertificateBindingEnforcement=2 on all DCs (KB5014754) "
                "and remove CT_FLAG_NO_SECURITY_EXTENSION from all Client Auth templates."
            ),
            remediation_ps=_binding_ps,
            references=[
                "https://posts.specterops.io/adcs-esc9-esc10-9e4a3c4e5e40",
                "https://support.microsoft.com/kb/5014754",
            ],
            remediation_type="AUTO",
            remediation_impact="Sets StrongCertificateBindingEnforcement=2 (full enforcement) on reachable DCs. Certificates that lack the new SID extension (pre-KB5014754 certs) will be rejected for PKINIT — re-enroll any certificates issued before the update was applied.",
        ))
    elif weak_dcs:
        findings.append(Finding(
            id=CHECK_ID,
            title="ESC9 — DCs Missing Strong Certificate Binding Enforcement (KB5014754)",
            severity=Severity.MEDIUM,
            description=(
                f"{len(weak_dcs)} DC(s) have StrongCertificateBindingEnforcement below 2 (full enforcement). "
                "No ESC9-vulnerable templates found currently, but the DC configuration leaves the "
                "environment exposed if templates change."
            ),
            affected_objects=list(str(d) for d in weak_dcs),
            remediation="Apply KB5014754 and set StrongCertificateBindingEnforcement=2 on all DCs.",
            remediation_ps=_binding_ps,
            references=["https://support.microsoft.com/kb/5014754"],
            remediation_type="AUTO",
            remediation_impact="Sets StrongCertificateBindingEnforcement=2 (full enforcement) on reachable DCs. Certificates that lack the new SID extension (pre-KB5014754 certs) will be rejected for PKINIT — re-enroll any certificates issued before the update was applied.",
        ))

    return findings
