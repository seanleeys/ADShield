"""GPO-003: LAPS Coverage

Measures LAPS deployment coverage across all non-DC workstations and servers.

A computer is considered "LAPS-managed" if it has a non-empty value in:
- ms-Mcs-AdmPwdExpirationTime  (Legacy LAPS: password is set)
- msLAPS-PasswordExpirationTime (Windows LAPS: password is set)
- OR: ms-Mcs-AdmPwd is non-null
- OR: msLAPS-EncryptedPassword is non-null

DCs are excluded (they use DSRM password for local admin, not LAPS).

Coverage metric:
  laps_managed   = count of non-DC computers with LAPS attributes set
  total_non_dc   = count of all enabled non-DC computer accounts
  coverage_pct   = laps_managed / total_non_dc * 100

Findings:
- CRITICAL: 0% coverage (no computers managed by LAPS)
- HIGH:     < 50% coverage
- MEDIUM:   50–90% coverage
- LOW:      90–99% coverage
- INFO:     100% coverage (attach list of LAPS-managed computers)

Also report:
- List of computers without LAPS (non-DC, enabled, no LAPS attribute)
- Computers with LAPS password expired (ExpirationTime in the past)

LDAP filter for managed computers:
  (&(objectClass=computer)
    (!(userAccountControl:1.2.840.113556.1.4.803:=8192))
    (!(userAccountControl:1.2.840.113556.1.4.803:=2))
    (|(ms-Mcs-AdmPwdExpirationTime=*)(msLAPS-PasswordExpirationTime=*)))

LDAP filter for ALL non-DC enabled computers:
  (&(objectClass=computer)
    (!(userAccountControl:1.2.840.113556.1.4.803:=8192))
    (!(userAccountControl:1.2.840.113556.1.4.803:=2)))
"""

from __future__ import annotations

CHECK_ID    = "GPO-003"
CHECK_TITLE = "LAPS Coverage"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity


from datetime import datetime, timezone, timedelta

_UAC_DC       = 8192   # SERVER_TRUST_ACCOUNT
_UAC_DISABLED = 2
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

_LAPS_ATTRS = [
    "sAMAccountName", "userAccountControl",
    "ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime",
    "ms-Mcs-AdmPwd", "msLAPS-EncryptedPassword",
]


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        # All enabled non-DC computers
        all_computers = ctx.ldap.search(
            "(&(objectClass=computer)"
            f"(!(userAccountControl:1.2.840.113556.1.4.803:={_UAC_DC}))"
            f"(!(userAccountControl:1.2.840.113556.1.4.803:={_UAC_DISABLED})))",
            attributes=_LAPS_ATTRS,
        )
    except Exception as exc:
        return [Finding(id=CHECK_ID, title=f"{CHECK_TITLE} — check error",
                        severity=Severity.INFO, description=str(exc),
                        remediation_type="MANUAL", remediation_impact="")]

    if not all_computers:
        return []

    now = datetime.now(tz=timezone.utc)
    managed: list[str] = []
    unmanaged: list[str] = []
    expired: list[str] = []

    for c in all_computers:
        sam = c.get("sAMAccountName", "?")

        # Check for any LAPS password attribute
        legacy_exp  = c.get("ms-Mcs-AdmPwdExpirationTime")
        windows_exp = c.get("msLAPS-PasswordExpirationTime")
        legacy_pwd  = c.get("ms-Mcs-AdmPwd")
        win_enc_pwd = c.get("msLAPS-EncryptedPassword")

        has_laps = any([legacy_exp, windows_exp, legacy_pwd, win_enc_pwd])

        if has_laps:
            managed.append(sam)
            # Check expiration
            exp_raw = windows_exp or legacy_exp
            if exp_raw and isinstance(exp_raw, (int, float)) and int(exp_raw) > 0:
                exp_dt = _FILETIME_EPOCH + timedelta(microseconds=int(exp_raw) / 10)
                if exp_dt < now:
                    expired.append(f"{sam} (expired {(now - exp_dt).days} days ago)")
        else:
            unmanaged.append(sam)

    total   = len(all_computers)
    n_mgd   = len(managed)
    cov_pct = (n_mgd / total * 100) if total else 0

    if cov_pct == 0:
        sev = Severity.HIGH
    elif cov_pct < 50:
        sev = Severity.MEDIUM
    elif cov_pct < 90:
        sev = Severity.MEDIUM
    elif cov_pct < 100:
        sev = Severity.LOW
    else:
        sev = Severity.INFO

    if sev != Severity.INFO:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"LAPS Coverage: {cov_pct:.0f}% ({n_mgd}/{total} computers managed)",
            severity=sev,
            description=(
                f"{len(unmanaged)} of {total} enabled non-DC computers have no LAPS password attributes set. "
                f"Coverage: {cov_pct:.1f}%. Systems without LAPS have unmanaged local Administrator passwords — "
                "a single credential compromise enables lateral movement across all unmanaged systems."
            ),
            affected_objects=unmanaged[:30],
            remediation=(
                "Deploy Windows LAPS via GPO to all unmanaged computers. "
                "Ensure the LAPS GPO is linked to all computer OUs."
            ),
            remediation_ps=(
                "# Grant computers self-write permission on LAPS attribute:\n"
                "Set-LapsADComputerSelfPermission -Identity 'OU=Computers,DC=corp,DC=local'\n\n"
                "# Deploy via GPO:\n"
                "# Computer Configuration → Administrative Templates → System → LAPS"
            ),
            references=["https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))
    else:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"LAPS Coverage: 100% ({total} computers managed)",
            severity=Severity.INFO,
            description=f"All {total} enabled non-DC computers have LAPS passwords managed.",
            remediation="",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if expired:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"LAPS Passwords Expired on {len(expired)} Computer(s)",
            severity=Severity.MEDIUM,
            description=(
                f"{len(expired)} computer(s) have LAPS passwords past their expiration date. "
                "Expired passwords have not been rotated, reducing the protection LAPS provides."
            ),
            affected_objects=expired[:20],
            remediation=(
                "Force LAPS password rotation by resetting the expiration time to a past date "
                "or by running Reset-LapsPassword."
            ),
            remediation_ps=(
                "# Force immediate password reset:\n"
                "Reset-LapsPassword -Identity 'COMPUTER_NAME'"
            ),
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
