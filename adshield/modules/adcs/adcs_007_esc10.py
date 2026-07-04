r"""ADCS-007: ESC10 — Weak Certificate Mapping (Registry)

When the DCs have StrongCertificateBindingEnforcement = 0 (disabled) or
the CA has the CertificateMappingMethods registry value set to allow
weak UPN mapping, attackers who control a user's UPN or email attribute
can modify it to match a privileged account and obtain a cert that
authenticates as that account.

Registry keys to check on DCs:
  HKLM\SYSTEM\CurrentControlSet\Services\Kdc\
    StrongCertificateBindingEnforcement (DWORD)
    0 = disabled (vulnerable to ESC10a)
    1 = compatibility mode (vulnerable to ESC10b in some configurations)
    2 = full enforcement (safe)

  HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA>\
    CertificateMappingMethods (DWORD)
    bit 0x4 = UPN mapping (vulnerable when combined with weak binding)

PS approach:
  Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' `
    -Name StrongCertificateBindingEnforcement -ErrorAction SilentlyContinue

Severity: HIGH (registry not in enforcement mode)

References:
- https://posts.specterops.io/adcs-esc9-esc10-9e4a3c4e5e40
"""

from __future__ import annotations

CHECK_ID    = "ADCS-007"
CHECK_TITLE = "ADCS ESC10 — Weak Certificate Mapping"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop

        # Check DC registry: StrongCertificateBindingEnforcement
        $dcs = Get-ADDomainController -Filter * -ErrorAction SilentlyContinue
        $dcResults = @(foreach ($dc in $dcs) {
            try {
                $val = Invoke-Command -ComputerName $dc.HostName -ScriptBlock {
                    $v = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Kdc" `
                        -Name StrongCertificateBindingEnforcement -ErrorAction SilentlyContinue
                    ).StrongCertificateBindingEnforcement
                    if ($null -eq $v) { -1 } else { [int]$v }
                } -ErrorAction Stop
                [PSCustomObject]@{ Host = $dc.HostName; Value = [int]$val; Reachable = $true }
            } catch {
                [PSCustomObject]@{ Host = $dc.HostName; Value = -1; Reachable = $false }
            }
        })

        # Check CA registry: CertificateMappingMethods
        $configNC = (Get-ADRootDSE).configurationNamingContext
        $esBase   = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNC"
        $cas = @(Get-ADObject -SearchBase $esBase -Filter {objectClass -eq "pKIEnrollmentService"} `
            -Properties dNSHostName,name -ErrorAction SilentlyContinue)

        $caResults = @(foreach ($ca in $cas) {
            try {
                $val = Invoke-Command -ComputerName $ca.dNSHostName -ScriptBlock {
                    param($n)
                    $path = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$n"
                    $v = (Get-ItemProperty $path -Name CertificateMappingMethods -ErrorAction SilentlyContinue).CertificateMappingMethods
                    if ($null -eq $v) { -1 } else { [int]$v }
                } -ArgumentList $ca.name -ErrorAction Stop
                [PSCustomObject]@{ CA = $ca.name; Host = $ca.dNSHostName; MappingMethods = [int]$val; Reachable = $true }
            } catch {
                [PSCustomObject]@{ CA = $ca.name; Host = $ca.dNSHostName; MappingMethods = -1; Reachable = $false }
            }
        })

        [PSCustomObject]@{
            DCs = @($dcResults)
            CAs = @($caResults)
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

    dcs = data.get("DCs", [])
    cas = data.get("CAs", [])
    if isinstance(dcs, dict):
        dcs = [dcs]
    if isinstance(cas, dict):
        cas = [cas]

    # ESC10a: StrongCertificateBindingEnforcement == 0 (completely disabled)
    esc10a_dcs = [
        f"{d.get('Host', '?')} (value={d.get('Value', '?')})"
        for d in dcs if isinstance(d, dict) and d.get("Reachable") and int(d.get("Value", -1)) == 0
    ]

    # ESC10b: value == 1 (compatibility mode — still vulnerable in certain scenarios)
    esc10b_dcs = [
        f"{d.get('Host', '?')} (compatibility mode)"
        for d in dcs if isinstance(d, dict) and d.get("Reachable") and int(d.get("Value", -1)) == 1
    ]

    # CA UPN mapping (bit 0x4): ESC10b enabler
    upn_mapping_cas = [
        f"{c.get('CA', '?')} on {c.get('Host', '?')} (mappingMethods={hex(c.get('MappingMethods',0))})"
        for c in cas if isinstance(c, dict) and c.get("Reachable") and bool(int(c.get("MappingMethods", 0)) & 0x4)
    ]

    if esc10a_dcs:
        findings.append(Finding(
            id=CHECK_ID,
            title="ESC10a — Certificate Binding Enforcement Disabled on DCs",
            severity=Severity.HIGH,
            description=(
                f"{len(esc10a_dcs)} DC(s) have StrongCertificateBindingEnforcement=0. "
                "When combined with write access to a user's UPN attribute, an attacker can "
                "change the UPN to match a privileged account, obtain a cert, restore the UPN, "
                "and authenticate as the privileged account."
            ),
            affected_objects=esc10a_dcs,
            remediation="Set StrongCertificateBindingEnforcement=2 on all DCs (KB5014754).",
            remediation_ps=(
                "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Kdc' "
                "-Name StrongCertificateBindingEnforcement -Value 2 -Type DWORD"
            ),
            references=["https://posts.specterops.io/adcs-esc9-esc10-9e4a3c4e5e40"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if esc10b_dcs and upn_mapping_cas:
        findings.append(Finding(
            id=CHECK_ID,
            title="ESC10b — Compatibility Mode Binding + UPN Mapping on CA",
            severity=Severity.HIGH,
            description=(
                f"{len(esc10b_dcs)} DC(s) are in certificate binding compatibility mode "
                f"AND {len(upn_mapping_cas)} CA(s) have UPN certificate mapping (bit 0x4) enabled. "
                "This combination allows certificate-to-account mapping via UPN without SID binding, "
                "enabling the same attack as ESC10a."
            ),
            affected_objects=esc10b_dcs + upn_mapping_cas,
            remediation=(
                "Set StrongCertificateBindingEnforcement=2 on DCs and disable UPN mapping on CAs."
            ),
            remediation_ps=(
                "# Disable UPN mapping on CA:\n"
                "$path = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\CertSvc\\Configuration\\CA_NAME'\n"
                "$current = (Get-ItemProperty $path -Name CertificateMappingMethods).CertificateMappingMethods\n"
                "Set-ItemProperty $path -Name CertificateMappingMethods -Value ($current -band -bnot 0x4)"
            ),
            references=["https://posts.specterops.io/adcs-esc9-esc10-9e4a3c4e5e40"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
