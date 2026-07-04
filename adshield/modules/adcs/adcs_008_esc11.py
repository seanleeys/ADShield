r"""ADCS-008: ESC11 — IF_ENFORCEENCRYPTICERTREQUEST Not Set

When the CA does not require encryption on RPC/DCOM certificate requests
(the IF_ENFORCEENCRYPTICERTREQUEST flag is absent from the CA's InterfaceFlags),
an attacker can perform NTLM relay attacks against the RPC endpoint of the CA,
even if the HTTP endpoint (ESC8) is protected.

Detection:
- Read the InterfaceFlags value from the CA configuration in LDAP or registry:
  LDAP: pKIEnrollmentService objects have flags attributes
  Registry (on CA host):
    HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA>\
      InterfaceFlags

  IF_ENFORCEENCRYPTICERTREQUEST = 0x00000200
  Flag ABSENT = vulnerable

PS approach:
  certutil -config "<CA_HOST>\<CA_NAME>" -getreg CA\InterfaceFlags

Severity: HIGH

References:
- https://posts.specterops.io/certifried-active-directory-domain-privilege-escalation-cve-2022-26923
"""

from __future__ import annotations

CHECK_ID    = "ADCS-008"
CHECK_TITLE = "ADCS ESC11 — RPC Relay to CA"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

IF_ENFORCEENCRYPTICERTREQUEST = 0x00000200


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $configNC = (Get-ADRootDSE).configurationNamingContext
        $esBase   = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNC"

        $cas = @(Get-ADObject -SearchBase $esBase `
            -Filter {objectClass -eq "pKIEnrollmentService"} `
            -Properties dNSHostName,name -ErrorAction SilentlyContinue)

        if ($cas.Count -eq 0) { @(); return }

        $IF_ENFORCE = 0x00000200

        @(foreach ($ca in $cas) {
            $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$($ca.name)"
            try {
                $flags = Invoke-Command -ComputerName $ca.dNSHostName -ScriptBlock {
                    param($p)
                    (Get-ItemProperty $p -Name InterfaceFlags -ErrorAction Stop).InterfaceFlags
                } -ArgumentList $regPath -ErrorAction Stop
                [PSCustomObject]@{
                    CAName     = $ca.name
                    CAHost     = $ca.dNSHostName
                    Flags      = [int]$flags
                    Vulnerable = -not ([bool]([int]$flags -band $IF_ENFORCE))
                }
            } catch {
                [PSCustomObject]@{
                    CAName     = $ca.name
                    CAHost     = $ca.dNSHostName
                    Flags      = -1
                    Vulnerable = $false
                    Error      = $_.Exception.Message
                }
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

    vulnerable = [
        f"{d.get('CAName', '?')} on {d.get('CAHost', '?')}"
        for d in data if d.get("Vulnerable")
    ]

    if not vulnerable:
        return []

    return [Finding(
        id=CHECK_ID,
        title="ESC11 — CA RPC Endpoint Does Not Enforce Encryption",
        severity=Severity.HIGH,
        description=(
            f"{len(vulnerable)} CA(s) do not have IF_ENFORCEENCRYPTICERTREQUEST set in InterfaceFlags. "
            "The RPC/DCOM enrollment interface accepts unencrypted requests, allowing NTLM relay attacks "
            "against the CA's RPC endpoint — even if the HTTP /certsrv/ endpoint (ESC8) is protected. "
            "An attacker can relay DC authentication to enroll as the DC."
        ),
        affected_objects=vulnerable,
        remediation=(
            "Enable IF_ENFORCEENCRYPTICERTREQUEST on each CA:\n"
            "certutil -config '<CA_HOST>\\<CA_NAME>' -setreg CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST\n"
            "Then restart CertSvc."
        ),
        remediation_ps=(
            "# On each CA host:\n"
            "certutil -config 'CA_HOST\\CA_NAME' -setreg CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST\n"
            "Restart-Service CertSvc"
        ),
        references=[
            "https://posts.specterops.io/certifried-active-directory-domain-privilege-escalation-cve-2022-26923",
        ],
        remediation_type="MANUAL",
        remediation_impact="",
    )]
