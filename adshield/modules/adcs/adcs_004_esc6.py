r"""ADCS-004: ESC6 — EDITF_ATTRIBUTESUBJECTALTNAME2 CA Flag

The Certificate Authority has the EDITF_ATTRIBUTESUBJECTALTNAME2 flag
set in its editFlags registry value. This flag makes the CA accept
user-supplied SANs in ALL certificate requests, even for templates
that have CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT unset.

Combined with ANY template that has a Client Authentication EKU and
broad enrollment rights, this grants the same escalation path as ESC1
across the entire CA.

Detection (PS approach — registry on CA host):
  Invoke-Command -ComputerName <CA_HOST> -ScriptBlock {
    $val = Get-ItemProperty -Path
      'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>'
      -Name EditFlags
    $val.EditFlags -band 0x00040000   # EDITF_ATTRIBUTESUBJECTALTNAME2 = 0x40000
  }

Alternative LDAP check:
  Enumerate CN=Enrollment Services in config NC:
  (objectClass=pKIEnrollmentService)
  Note: the flag is not stored in LDAP — PS/remote registry required.

Severity: CRITICAL

References:
- https://posts.specterops.io/certified-pre-owned-d95910965cd2 (ESC6)
"""

from __future__ import annotations

CHECK_ID    = "ADCS-004"
CHECK_TITLE = "ADCS ESC6 — EDITF_ATTRIBUTESUBJECTALTNAME2"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

EDITF_ATTRIBUTESUBJECTALTNAME2 = 0x00040000


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    """Enumerate CA hosts via LDAP, then check EDITF_ATTRIBUTESUBJECTALTNAME2 via PS registry."""
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $configNC = (Get-ADRootDSE).configurationNamingContext
        $esBase   = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNC"

        $cas = @(Get-ADObject -SearchBase $esBase `
            -Filter {objectClass -eq "pKIEnrollmentService"} `
            -Properties dNSHostName,name -ErrorAction SilentlyContinue)

        if ($cas.Count -eq 0) { @(); return }

        $EDITF_SAN = 0x00040000

        @(foreach ($ca in $cas) {
            $host = $ca.dNSHostName
            $name = $ca.name
            $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$name"
            try {
                $flags = Invoke-Command -ComputerName $host -ScriptBlock {
                    param($p)
                    (Get-ItemProperty -Path $p -Name EditFlags -ErrorAction Stop).EditFlags
                } -ArgumentList $regPath -ErrorAction Stop
                [PSCustomObject]@{
                    CAName    = $name
                    CAHost    = $host
                    EditFlags = [int]$flags
                    Vulnerable = [bool]($flags -band $EDITF_SAN)
                }
            } catch {
                [PSCustomObject]@{
                    CAName    = $name
                    CAHost    = $host
                    EditFlags = -1
                    Vulnerable = $false
                    Error     = $_.Exception.Message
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
        title="ESC6 — EDITF_ATTRIBUTESUBJECTALTNAME2 Enabled on CA",
        severity=Severity.CRITICAL,
        description=(
            f"{len(vulnerable)} Certificate Authority/ies have EDITF_ATTRIBUTESUBJECTALTNAME2 set. "
            "This flag causes the CA to accept enrollee-supplied SANs in ALL requests, regardless of "
            "template settings — equivalent to making every Client Auth template an ESC1 vulnerability. "
            "Any domain user can request a certificate for any identity including Domain Admin."
        ),
        affected_objects=vulnerable,
        remediation=(
            "Remove the EDITF_ATTRIBUTESUBJECTALTNAME2 flag from each CA's EditFlags registry value. "
            "Run: certutil -config '<CA_HOST>\\<CA_NAME>' -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2 "
            "then restart the CertSvc service."
        ),
        remediation_ps=(
            "# On each CA host (run as admin):\n"
            "certutil -config 'CA_HOST\\CA_NAME' -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2\n"
            "Restart-Service -Name CertSvc"
        ),
        references=[
            "https://posts.specterops.io/certified-pre-owned-d95910965cd2",
            "MITRE ATT&CK T1649",
        ],
        remediation_type="MANUAL",
        remediation_impact="",
    )]
