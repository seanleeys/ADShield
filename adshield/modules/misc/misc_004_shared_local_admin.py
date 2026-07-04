"""MISC-004: Shared Local Admin Passwords

Flags the risk of identical local Administrator passwords across machines
when LAPS is not fully deployed. Without unique per-machine passwords,
compromising one machine's local Administrator gives an attacker the same
credentials on every other machine with the same password — enabling
rapid lateral movement via pass-the-hash or pass-the-password.

This is a derived/guidance check: it does not read actual password hashes
(which would require local SAM access on each machine). Instead it:

1. Identifies machines NOT managed by LAPS (cross-reference GPO-003 data)
2. Checks if the built-in Administrator (RID 500) account is enabled on them
   LDAP: (&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))
   Note: UAC of the LOCAL admin account is not stored in AD — this check
   is heuristic: if LAPS is absent AND the computer is domain-joined,
   the local admin password is likely shared or default.

3. Severity escalation if the environment has known password reuse patterns:
   - No LAPS AND > X computers in scope → HIGH
   - No LAPS AND domain has historically had shared passwords (check GPO history)

Output: List of computers without LAPS coverage, framed as "shared local
admin password risk" rather than a confirmed finding.

Emitted only if:
  - GPO-002 detects no LAPS schema, OR
  - GPO-003 coverage < 100%

Severity: HIGH (no LAPS, many affected machines)

References:
- https://adsecurity.org/?p=1790
- https://attack.mitre.org/techniques/T1550/002/ (Pass the Hash)
"""

from __future__ import annotations

CHECK_ID    = "MISC-004"
CHECK_TITLE = "Shared Local Admin Password Risk (No LAPS)"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity


_UAC_DC       = 8192
_UAC_DISABLED = 2

_LAPS_ATTRS = [
    "sAMAccountName", "userAccountControl",
    "ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime",
    "ms-Mcs-AdmPwd", "msLAPS-EncryptedPassword",
]


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        computers = ctx.ldap.search(
            "(&(objectClass=computer)"
            f"(!(userAccountControl:1.2.840.113556.1.4.803:={_UAC_DC}))"
            f"(!(userAccountControl:1.2.840.113556.1.4.803:={_UAC_DISABLED})))",
            attributes=_LAPS_ATTRS,
        )
    except Exception as exc:
        return [Finding(id=CHECK_ID, title=f"{CHECK_TITLE} — check error",
                        severity=Severity.INFO, description=str(exc),
                        remediation_type="MANUAL", remediation_impact="")]

    if not computers:
        return []

    unmanaged: list[str] = []
    for c in computers:
        has_laps = any([
            c.get("ms-Mcs-AdmPwdExpirationTime"),
            c.get("msLAPS-PasswordExpirationTime"),
            c.get("ms-Mcs-AdmPwd"),
            c.get("msLAPS-EncryptedPassword"),
        ])
        if not has_laps:
            unmanaged.append(c.get("sAMAccountName", "?"))

    if not unmanaged:
        return []  # All covered — GPO-003 already handles this INFO case

    total = len(computers)
    n_unmanaged = len(unmanaged)
    sev = Severity.HIGH if n_unmanaged == total else Severity.MEDIUM

    findings.append(Finding(
        id=CHECK_ID,
        title=f"Shared Local Admin Password Risk — {n_unmanaged}/{total} Computers Without LAPS",
        severity=sev,
        description=(
            f"{n_unmanaged} of {total} enabled non-DC domain computers have no LAPS attributes, "
            "indicating their local Administrator passwords are not being centrally managed or rotated. "
            "Without unique per-machine passwords, compromising a single local Administrator account "
            "(via pass-the-hash, credential dumps, or default/weak passwords) gives an attacker "
            "lateral movement to all other machines sharing the same password. "
            "This is one of the most common and effective lateral movement paths in AD environments."
        ),
        affected_objects=unmanaged[:30],
        remediation=(
            "Deploy Windows LAPS (preferred) or Legacy LAPS to all computers without LAPS coverage. "
            "In the interim, ensure local Administrator accounts have unique passwords and are rotated. "
            "See GPO-002 and GPO-003 for LAPS deployment guidance."
        ),
        remediation_ps=(
            "# Check LAPS deployment status:\n"
            "Get-ADComputer -Filter * -Properties ms-Mcs-AdmPwdExpirationTime | "
            "Where-Object { -not $_.'ms-Mcs-AdmPwdExpirationTime' }\n\n"
            "# Deploy Windows LAPS via GPO:\n"
            "Update-LapsADSchema\n"
            "Set-LapsADComputerSelfPermission -Identity 'OU=Computers,DC=corp,DC=local'"
        ),
        references=[
            "https://adsecurity.org/?p=1790",
            "MITRE ATT&CK T1550.002 — Pass the Hash",
        ],
        remediation_type="MANUAL",
        remediation_impact="",
    ))

    return findings
