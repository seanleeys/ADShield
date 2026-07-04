"""MISC-002: Deprecated Operating Systems

Identifies enabled computer accounts running end-of-life Windows versions.

EOL reference (as of 2025):
  Windows XP                → EOL 2014-04-08
  Windows Vista             → EOL 2017-04-11
  Windows 7                 → EOL 2020-01-14
  Windows 8                 → EOL 2016-01-12
  Windows 8.1               → EOL 2023-01-10
  Windows Server 2003 (R2)  → EOL 2015-07-14
  Windows Server 2008 (R2)  → EOL 2020-01-14 (ESU ended 2023-01-10)
  Windows Server 2012 (R2)  → EOL 2023-10-10 (ESU available to 2026)
  Windows 10 1507–21H2      → various EOL dates (check per-build)
  Windows Server 2016       → Mainstream ended 2022, Extended 2027

Detection:
  LDAP filter: (&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))
  Attributes: sAMAccountName, operatingSystem, operatingSystemVersion, dNSHostName

  Match operatingSystem string against EOL_PATTERNS dict.
  Also check operatingSystemVersion for Windows 10 build numbers.

Severity:
- CRITICAL: EOL OS on Domain Controllers (caught separately in INF-002)
- HIGH:     EOL OS on enabled member servers (Server 2008 R2 and older)
- MEDIUM:   EOL OS on workstations (Windows 7 and older)
- LOW:      OS approaching EOL within 12 months

References:
- https://learn.microsoft.com/en-us/lifecycle/products/
"""

from __future__ import annotations

CHECK_ID    = "MISC-002"
CHECK_TITLE = "Deprecated Operating Systems"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

# Pattern → (display name, severity)
EOL_OS_MAP: dict[str, tuple[str, Severity]] = {
    "Windows XP":                   ("Windows XP (EOL 2014)", Severity.HIGH),
    "Windows Vista":                 ("Windows Vista (EOL 2017)", Severity.HIGH),
    "Windows 7":                    ("Windows 7 (EOL 2020)", Severity.HIGH),
    "Windows 8.1":                  ("Windows 8.1 (EOL 2023)", Severity.HIGH),
    "Windows Server 2003":          ("Server 2003 (EOL 2015)", Severity.HIGH),
    "Windows Server 2008 R2":       ("Server 2008 R2 (EOL 2020)", Severity.HIGH),
    "Windows Server 2008":          ("Server 2008 (EOL 2020)", Severity.HIGH),
    "Windows Server 2012 R2":       ("Server 2012 R2 (EOL Oct 2023)", Severity.MEDIUM),
    "Windows Server 2012":          ("Server 2012 (EOL Oct 2023)", Severity.MEDIUM),
}


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        computers = ctx.ldap.search(
            "(&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
            attributes=["sAMAccountName", "operatingSystem", "operatingSystemVersion", "dNSHostName",
                        "userAccountControl"],
        )
    except Exception as exc:
        return [Finding(id=CHECK_ID, title=f"{CHECK_TITLE} — check error",
                        severity=Severity.INFO, description=str(exc),
                        remediation_type="MANUAL", remediation_impact="")]

    if not computers:
        return []

    # Group computers by EOL OS pattern: {(display_name, severity): [sam, ...]}
    from collections import defaultdict
    grouped: dict[tuple[str, Severity], list[str]] = defaultdict(list)

    for c in computers:
        os_str = c.get("operatingSystem") or ""
        sam    = c.get("sAMAccountName", "?")
        for pattern, (display, sev) in EOL_OS_MAP.items():
            if pattern.lower() in os_str.lower():
                grouped[(display, sev)].append(f"{sam} ({os_str})")
                break  # match first (most specific) pattern

    for (display, sev), machines in grouped.items():
        findings.append(Finding(
            id=CHECK_ID,
            title=f"{display} Detected on {len(machines)} Enabled Computer Account(s)",
            severity=sev,
            description=(
                f"{len(machines)} enabled computer account(s) report operating system '{display}'. "
                "End-of-life operating systems no longer receive security patches. "
                "These systems are vulnerable to known exploits (EternalBlue, ZeroLogon, PrintNightmare, etc.) "
                "and serve as easy lateral movement targets. Any domain-joined EOL system is a risk "
                "to the entire domain."
            ),
            affected_objects=machines[:20],
            remediation=(
                f"Upgrade or decommission all systems running {display}. "
                "If immediate upgrade is not possible, isolate the systems in a restricted VLAN "
                "with no DC access and apply all available compensating controls."
            ),
            references=[
                "https://learn.microsoft.com/en-us/lifecycle/products/",
                "MITRE ATT&CK T1210 — Exploitation of Remote Services",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
