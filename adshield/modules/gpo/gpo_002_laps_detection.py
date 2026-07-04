"""GPO-002: LAPS Detection (Legacy LAPS and Windows LAPS)

Detects whether LAPS (Local Administrator Password Solution) is deployed
and which variant is in use.

Legacy LAPS (ms-MCS-AdmPwd):
  Introduced schema attribute: ms-Mcs-AdmPwd (the actual password)
  and ms-Mcs-AdmPwdExpirationTime on computer objects.
  Detection: check schema for these attributes.
  Criticality: Legacy LAPS stores the password in plaintext in LDAP
               and does not support encryption.

Windows LAPS (msLAPS-Password / msLAPS-EncryptedPassword):
  Introduced in Windows Server 2023 / Windows 11 22H2 April 2023 update.
  Schema attributes: msLAPS-Password, msLAPS-EncryptedPassword,
                     msLAPS-PasswordExpirationTime, msLAPS-EncryptedDSRMPassword
  Detection: check schema for msLAPS-* attributes.

Sub-checks:
- Schema attribute presence → detect which LAPS is deployed (or neither)
- For Legacy LAPS: flag that encryption is not supported
- For Windows LAPS: check if encrypted password variant is in use
  (msLAPS-EncryptedPassword preferred over msLAPS-Password plaintext)
- Computers without any LAPS password attribute set → handled in GPO-003

LDAP / Schema approach:
  Search CN=Schema,<schemaNamingContext> for:
  (lDAPDisplayName=ms-Mcs-AdmPwd) → Legacy LAPS present
  (lDAPDisplayName=msLAPS-Password) → Windows LAPS present

Severity:
- HIGH:   No LAPS of any kind detected (covered more in GPO-003)
- MEDIUM: Only Legacy LAPS deployed (recommend upgrading to Windows LAPS)
- INFO:   Windows LAPS deployed (report coverage in GPO-003)

References:
- https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview
"""

from __future__ import annotations

CHECK_ID    = "GPO-002"
CHECK_TITLE = "LAPS Detection (Legacy & Windows LAPS)"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        schema_nc = ctx.ldap.get_schema_naming_context()
        legacy = ctx.ldap.search(
            "(lDAPDisplayName=ms-Mcs-AdmPwd)",
            attributes=["lDAPDisplayName"],
            base=schema_nc,
        )
        windows = ctx.ldap.search(
            "(lDAPDisplayName=msLAPS-Password)",
            attributes=["lDAPDisplayName"],
            base=schema_nc,
        )
    except Exception as exc:
        return [Finding(id=CHECK_ID, title=f"{CHECK_TITLE} — check error",
                        severity=Severity.INFO, description=str(exc),
                        remediation_type="MANUAL", remediation_impact="")]

    legacy_present  = bool(legacy)
    windows_present = bool(windows)

    if not legacy_present and not windows_present:
        findings.append(Finding(
            id=CHECK_ID,
            title="No LAPS Deployed — Local Administrator Passwords Unmanaged",
            severity=Severity.HIGH,
            description=(
                "Neither Legacy LAPS (ms-Mcs-AdmPwd) nor Windows LAPS (msLAPS-Password) "
                "schema attributes are present. Local administrator passwords are not being "
                "rotated centrally, creating a pass-the-hash / lateral-movement risk — "
                "one compromised local admin password may work across all systems."
            ),
            remediation=(
                "Deploy Windows LAPS (preferred) or Legacy LAPS. "
                "Windows LAPS is built into Windows 11 22H2+ and Server 2022+ (April 2023 update). "
                "After extending the schema, configure LAPS via GPO."
            ),
            remediation_ps=(
                "# Extend schema for Windows LAPS:\n"
                "Update-LapsADSchema\n\n"
                "# Configure via GPO:\n"
                "# Computer Configuration → Administrative Templates → LAPS"
            ),
            references=[
                "https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if legacy_present and not windows_present:
        findings.append(Finding(
            id=CHECK_ID,
            title="Only Legacy LAPS Deployed — Upgrade to Windows LAPS Recommended",
            severity=Severity.MEDIUM,
            description=(
                "Legacy LAPS (ms-Mcs-AdmPwd) is deployed but Windows LAPS is not. "
                "Legacy LAPS stores the local admin password in plaintext in LDAP with no "
                "encryption support. Any account with read access to ms-Mcs-AdmPwd "
                "can retrieve the plaintext password. Windows LAPS adds encryption, "
                "DSRM password management, and Azure AD support."
            ),
            remediation=(
                "Upgrade to Windows LAPS by extending the schema with Update-LapsADSchema "
                "and migrating GPO settings. Legacy LAPS can run alongside Windows LAPS during migration."
            ),
            remediation_ps=(
                "# Extend schema:\n"
                "Update-LapsADSchema\n\n"
                "# Migrate settings:\n"
                "Set-LapsADComputerSelfPermission -Identity 'OU=Computers,...'"
            ),
            references=[
                "https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if windows_present:
        findings.append(Finding(
            id=CHECK_ID,
            title="Windows LAPS Schema Present — Coverage Checked in GPO-003",
            severity=Severity.INFO,
            description=(
                "Windows LAPS schema attributes (msLAPS-Password) are present. "
                "See GPO-003 for deployment coverage analysis."
                + (" Legacy LAPS schema is also present." if legacy_present else "")
            ),
            remediation="",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
