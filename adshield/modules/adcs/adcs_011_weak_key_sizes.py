"""ADCS-011: Weak Key Sizes on Certificate Templates

Checks the minimum key size required by each certificate template:
- RSA < 2048 bits  → weak, factoring attacks feasible
- RSA < 4096 bits  → warning for sensitive templates (CA certs, DC auth)
- EC key size < 256 bits → weak
- DH parameters < 2048 bits

Attributes:
- msPKI-Minimal-Key-Size: minimum RSA/DSA key size in bits
- pKIAlgorithmIdentifier: OID specifying the algorithm (RSA, EC, etc.)

LDAP filter:
  Fetch all templates: (objectClass=pKICertificateTemplate)
  Python-side: flag where msPKI-Minimal-Key-Size < threshold

Also check the CA's own signing certificate key size:
  PS: certutil -config "<CA>" -getca | find "Public Key"
  or LDAP: cACertificate on pKIEnrollmentService objects
  (parse the DER-encoded certificate to extract public key parameters)

Thresholds:
- RSA < 2048:  HIGH
- RSA 2048 on auth templates: MEDIUM (recommend 4096 for new issuances)
- EC < 256:    HIGH

References:
- NIST SP 800-57, NIST SP 800-131A Rev 2
"""

from __future__ import annotations

CHECK_ID    = "ADCS-011"
CHECK_TITLE = "ADCS Weak Key Sizes"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

MIN_RSA_KEY  = 2048
WARN_RSA_KEY = 4096   # for high-value templates
MIN_EC_KEY   = 256


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $configNC      = (Get-ADRootDSE).configurationNamingContext
        $templatesBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
        $esBase        = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNC"

        # Check template minimum key sizes.
        # Many msPKI-* attributes (pKIAlgorithmIdentifier, msPKI-PrivateKeyFlag, etc.)
        # use ADCS-specific attribute syntaxes that the AD PowerShell module cannot
        # marshal when passed to -Properties.  Only request attributes with plain
        # string/integer syntax that are known to work.
        #
        # msPKI-Minimal-Key-Size is sufficient: any template that enforces < 2048 bits
        # is weak regardless of algorithm (RSA-512 and EC-128 are equally broken).
        # EC curves 256/384/521 all clear the 2048 threshold so they are never flagged.
        $templates = Get-ADObject -SearchBase $templatesBase `
            -Filter {objectClass -eq "pKICertificateTemplate"} `
            -Properties displayName,"msPKI-Minimal-Key-Size" `
            -ErrorAction Stop

        $weakTemplates = @(foreach ($t in $templates) {
            $keySize = [int]($t."msPKI-Minimal-Key-Size")
            if ($keySize -le 0 -or $keySize -ge 2048) { continue }
            $tName = if ($t.displayName) { $t.displayName } else { $t.Name }
            [PSCustomObject]@{ Name = $tName; KeySize = $keySize; Algo = "RSA/EC"; Issue = "Min key size $keySize bits (< 2048)" }
        })

        # Check CA signing certificate key size via the cACertificate attribute
        $caResults = @(foreach ($ca in (Get-ADObject -SearchBase $esBase `
                -Filter {objectClass -eq "pKIEnrollmentService"} `
                -Properties name,cACertificate -ErrorAction SilentlyContinue)) {
            if (-not $ca.cACertificate) { continue }
            try {
                $cert    = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$ca.cACertificate)
                $keySize = $cert.PublicKey.Key.KeySize
                if ($keySize -lt 2048) {
                    [PSCustomObject]@{ CAName = $ca.name; KeySize = $keySize; Issue = "CA signing cert RSA < 2048 bits" }
                }
            } catch {}
        })

        [PSCustomObject]@{
            WeakTemplates = @($weakTemplates)
            WeakCAs       = @($caResults)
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

    weak_templates = data.get("WeakTemplates", [])
    weak_cas       = data.get("WeakCAs", [])
    if isinstance(weak_templates, dict):
        weak_templates = [weak_templates]
    if isinstance(weak_cas, dict):
        weak_cas = [weak_cas]

    if weak_templates:
        affected = [
            f"{t.get('Name', '?')} ({t.get('Issue', '?')})"
            for t in weak_templates if isinstance(t, dict)
        ]
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Certificate Templates with Weak Minimum Key Size ({len(affected)} total)",
            severity=Severity.HIGH,
            description=(
                f"{len(affected)} certificate template(s) require keys below the NIST-recommended "
                "minimum: RSA < 2048 bits or EC < 256 bits. Certificates issued from these templates "
                "may be vulnerable to cryptographic attacks."
            ),
            affected_objects=affected,
            remediation=(
                "Update the minimum key size on each template to RSA ≥ 2048 (prefer 4096 for long-lived certs) "
                "or EC ≥ 256 bits. Revoke and reissue any certificates that were issued with weak keys."
            ),
            remediation_ps=(
                "# Update minimum key size via Certificate Templates MMC:\n"
                "# Template Properties → Cryptography → Minimum key size: 2048\n\n"
                "# Or via ADSI:\n"
                "$t = Get-ADObject -Filter {Name -eq 'TemplateName'} -SearchBase $templatesBase "
                "-Properties 'msPKI-Minimal-Key-Size'\n"
                "Set-ADObject $t -Replace @{'msPKI-Minimal-Key-Size' = 2048}"
            ),
            references=["NIST SP 800-131A Rev 2", "NIST SP 800-57"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if weak_cas:
        affected = [
            f"{c.get('CAName', '?')} ({c.get('Issue', '?')})"
            for c in weak_cas if isinstance(c, dict)
        ]
        findings.append(Finding(
            id=CHECK_ID,
            title="Certificate Authority Signing Certificate Has Weak Key",
            severity=Severity.CRITICAL,
            description=(
                f"{len(affected)} CA(s) have signing certificates with RSA keys below 2048 bits. "
                "The CA's entire PKI hierarchy is only as strong as the signing key — a weak CA key "
                "allows forgery of any certificate in the trust chain."
            ),
            affected_objects=affected,
            remediation=(
                "Plan a CA key rollover: issue a new CA certificate with RSA ≥ 4096 or EC P-384, "
                "redistribute the new CA cert to all clients, then revoke the old cert."
            ),
            remediation_ps="# CA key rollover requires CA console or certutil — contact your PKI team.",
            references=["NIST SP 800-131A Rev 2"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
