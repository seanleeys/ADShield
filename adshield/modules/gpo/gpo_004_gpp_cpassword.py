r"""GPO-004: GPP cpassword (MS14-025)

Walks SYSVOL for Group Policy Preferences XML files that contain
cpassword attributes and decrypts them using Microsoft's publicly-known
AES-256 key (published in MSDN documentation).

Vulnerable file types (contain credentials in GPP XML):
- Groups.xml       (local group membership)
- Services.xml     (service account credentials)
- Scheduledtasks.xml (scheduled task run-as credentials)
- DataSources.xml  (database connection strings)
- Drives.xml       (mapped drive credentials)

Microsoft's AES key (known/published):
  Key: 4e 99 06 e8 fc b6 6c c9 fa f4 93 10 62 0f fe e8 f4 96 e8 06 cc 05 79
       90 20 9b 09 a4 33 b6 6c 1b (32 bytes)
  IV:  all zeros (16 bytes)

PS detection:
  Get-ChildItem -Path \\<domain>\SYSVOL -Recurse -Include *.xml -ErrorAction SilentlyContinue |
  Select-String -Pattern 'cpassword' | Select-Object Path, LineNumber

Decryption:
  Use Python cryptography library (AES-CBC) to decrypt the base64-encoded
  cpassword value.

Severity: CRITICAL (any discovered credential)

Remediation:
  KB2962486 (patched May 2014) — remove cpassword entries from SYSVOL,
  rotate any passwords discovered.

References:
- https://learn.microsoft.com/en-us/security-updates/securitybulletins/2014/ms14-025
- https://adsecurity.org/?p=2288
"""

from __future__ import annotations
import base64

CHECK_ID    = "GPO-004"
CHECK_TITLE = "GPP cpassword in SYSVOL (MS14-025)"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

# Microsoft's published AES key for GPP encryption
GPP_AES_KEY = bytes.fromhex(
    "4e9906e8fcb66cc9faf49310620ffee8"
    "f496e806cc05799020 9b09a433b66c1b".replace(" ", "")
)

GPP_XML_PATTERNS = [
    "Groups.xml", "Services.xml", "ScheduledTasks.xml",
    "DataSources.xml", "Drives.xml", "Printers.xml",
]


def decrypt_cpassword(cpassword: str) -> str:
    """Decrypt a GPP cpassword using the known AES key."""
    # Pad to multiple of 16 bytes (base64 padding)
    padding  = 4 - len(cpassword) % 4
    if padding != 4:
        cpassword += "=" * padding
    enc_bytes = base64.b64decode(cpassword)

    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.backends import default_backend
        cipher  = Cipher(
            algorithms.AES(GPP_AES_KEY),
            modes.CBC(b"\x00" * 16),
            backend=default_backend(),
        )
        decryptor = cipher.decryptor()
        decrypted = decryptor.update(enc_bytes) + decryptor.finalize()
        # Strip PKCS7 padding and decode UTF-16-LE
        return decrypted.decode("utf-16-le").rstrip("\x00")
    except Exception:
        return "<decryption failed>"


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    # Walk SYSVOL for GPP XML files containing cpassword via PowerShell
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dom     = Get-ADDomain -Current LocalComputer
        $sysvol  = "\\$($dom.DNSRoot)\SYSVOL"
        $include = @("Groups.xml","Services.xml","ScheduledTasks.xml",
                     "DataSources.xml","Drives.xml","Printers.xml")

        $results = [System.Collections.Generic.List[object]]::new()

        $files = Get-ChildItem -Path $sysvol -Recurse -Include $include `
                     -File -ErrorAction SilentlyContinue

        foreach ($f in $files) {
            try {
                [xml]$xml = Get-Content $f.FullName -ErrorAction Stop
            } catch { continue }

            # Gather all nodes that have a cpassword attribute
            $nodes = $xml.SelectNodes("//*[@cpassword and string-length(@cpassword)>0]")
            foreach ($node in $nodes) {
                $cp   = $node.GetAttribute("cpassword")
                $user = $node.GetAttribute("userName")
                if (-not $user) { $user = $node.GetAttribute("name") }
                if (-not $user) { $user = "(unknown)" }
                $results.Add([PSCustomObject]@{
                    File      = $f.FullName
                    Element   = $node.LocalName
                    UserName  = $user
                    CPassword = $cp
                })
            }
        }
        $results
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

    credentials: list[str] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        cp       = entry.get("CPassword", "")
        username = entry.get("UserName", "(unknown)")
        filepath = entry.get("File", "")
        element  = entry.get("Element", "")

        plaintext = decrypt_cpassword(cp) if cp else "<empty>"
        # Mask the plaintext: show first 2 chars then stars
        masked = plaintext[:2] + "*" * max(4, len(plaintext) - 2) if len(plaintext) > 2 else "****"
        credentials.append(
            f"{username} ({element}) — {filepath} — decrypted: {masked}"
        )

    if credentials:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"GPP Plaintext Credentials (cpassword) Found in SYSVOL ({len(credentials)} credential(s))",
            severity=Severity.CRITICAL,
            description=(
                f"{len(credentials)} Group Policy Preferences XML file(s) in SYSVOL contain "
                "the 'cpassword' attribute, which is encrypted with Microsoft's publicly-known "
                "AES-256 key (MS14-025 / KB2962486). Any domain user can read SYSVOL and decrypt "
                "these credentials. This vulnerability has been known since 2014."
            ),
            affected_objects=credentials[:20],
            remediation=(
                "Remove all cpassword entries from SYSVOL immediately and rotate the exposed passwords. "
                "Use 'Find-GPOInefficientSetting' or simply search SYSVOL for cpassword strings. "
                "Ensure KB2962486 is applied so the GPMC no longer allows saving passwords via GPP."
            ),
            remediation_ps=(
                "# Find all GPP files with cpassword in SYSVOL:\n"
                r"Get-ChildItem '\\domain\SYSVOL' -Recurse -Include *.xml | "
                "Select-String 'cpassword'\n\n"
                "# After removal, force GPO refresh:\n"
                "Invoke-GPUpdate -Force"
            ),
            references=[
                "https://learn.microsoft.com/en-us/security-updates/securitybulletins/2014/ms14-025",
                "https://adsecurity.org/?p=2288",
                "MITRE ATT&CK T1552.006",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
