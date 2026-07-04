"""ADCS-005: ESC8 — NTLM Relay to AD CS HTTP Enrollment Endpoint

The CA web enrollment interface (CES/CES/CERTSRV) exposes HTTP
(not HTTPS or without HTTPS Require) endpoints that accept NTLM
authentication. This allows an attacker who can coerce DC NTLM
authentication (via PetitPotam, SpoolSample, etc.) to relay it to
the web enrollment endpoint and request a certificate as the DC.

With the DC's certificate, the attacker can then use PKINIT to obtain
the DC's TGT and perform a DCSync → full domain compromise.

Detection:
1. LDAP: enumerate pKIEnrollmentService objects to find CA hostnames
2. HTTP probe: GET http://<CA_HOST>/certsrv/ — if 401 with WWW-Authenticate: NTLM
   (and NOT Negotiate/Kerberos-only), it's vulnerable
3. Check for CA host running IIS with HTTP binding (port 80, not 443 only)

PS alternative:
  Invoke-WebRequest -Uri http://<CA_HOST>/certsrv/ -UseDefaultCredentials
  Check response headers for NTLM

Severity: CRITICAL

References:
- https://posts.specterops.io/certified-pre-owned-d95910965cd2 (ESC8)
- https://dirkjanm.io/ntlm-relaying-to-ad-certificate-services/
"""

from __future__ import annotations

CHECK_ID    = "ADCS-005"
CHECK_TITLE = "ADCS ESC8 — NTLM Relay to HTTP Enrollment"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    """Enumerate CA hosts, probe /certsrv/ for NTLM auth header via PowerShell."""
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        $configNC = (Get-ADRootDSE).configurationNamingContext
        $esBase   = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNC"

        $cas = @(Get-ADObject -SearchBase $esBase `
            -Filter {objectClass -eq "pKIEnrollmentService"} `
            -Properties dNSHostName,name -ErrorAction SilentlyContinue)

        if ($cas.Count -eq 0) { @(); return }

        @(foreach ($ca in $cas) {
            $host = $ca.dNSHostName
            $url  = "http://$host/certsrv/"
            try {
                $resp = Invoke-WebRequest -Uri $url -UseBasicParsing `
                    -Method GET -ErrorAction Stop -TimeoutSec 10 `
                    -SkipHttpErrorCheck 2>$null
                $wwwAuth = $resp.Headers["WWW-Authenticate"]
            } catch {
                # 401 raises exception in older PS; capture headers from exception
                $wwwAuth = ""
                try {
                    $webEx = $_.Exception.InnerException -as [System.Net.WebException]
                    if ($webEx -and $webEx.Response) {
                        $wwwAuth = $webEx.Response.Headers["WWW-Authenticate"]
                    }
                } catch {}
            }
            $hasNtlm     = ($wwwAuth -match "NTLM")
            $hasKerbOnly  = ($wwwAuth -match "Negotiate") -and (-not ($wwwAuth -match "NTLM"))
            [PSCustomObject]@{
                CAName       = $ca.name
                CAHost       = $host
                URL          = $url
                WWWAuth      = "$wwwAuth"
                HasNTLM      = $hasNtlm
                KerberosOnly = $hasKerbOnly
                Vulnerable   = $hasNtlm -and (-not $hasKerbOnly)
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
        f"{d.get('CAName', '?')} ({d.get('URL', '?')}) — WWW-Authenticate: {d.get('WWWAuth', '')}"
        for d in data if d.get("Vulnerable")
    ]

    if not vulnerable:
        return []

    return [Finding(
        id=CHECK_ID,
        title="ESC8 — CA Web Enrollment Accepts NTLM Authentication",
        severity=Severity.CRITICAL,
        description=(
            f"{len(vulnerable)} CA web enrollment endpoint(s) at /certsrv/ accept NTLM authentication "
            "over HTTP. An attacker can coerce DC authentication (PetitPotam, SpoolSample, DFSCoerce) "
            "and relay it here to request a DC certificate, then use PKINIT + DCSync "
            "for full domain compromise."
        ),
        affected_objects=vulnerable,
        remediation=(
            "Require HTTPS on the certsrv endpoint and disable NTLM. "
            "Enable Extended Protection for Authentication (EPA) on the IIS binding. "
            "Alternatively, migrate to CES/CEP endpoints which support Kerberos-only."
        ),
        remediation_ps=(
            "# On the CA host, configure IIS to require SSL:\n"
            "# IIS Manager → certsrv site → SSL Settings → Require SSL\n\n"
            "# Enable EPA:\n"
            "# IIS Manager → certsrv → Authentication → Windows Authentication\n"
            "# → Advanced Settings → Extended Protection: Required"
        ),
        references=[
            "https://posts.specterops.io/certified-pre-owned-d95910965cd2",
            "https://dirkjanm.io/ntlm-relaying-to-ad-certificate-services/",
            "MITRE ATT&CK T1649",
        ],
        remediation_type="MANUAL",
        remediation_impact="",
    )]
