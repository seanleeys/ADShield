"""ACC-003: Account Hygiene

Broad hygiene checks across all user and computer accounts in the domain.

Sub-checks:
  1. Stale user accounts      — enabled, lastLogonTimestamp > 90 days ago
  2. Stale computer accounts  — enabled, lastLogonTimestamp > 90 days ago
  3. Never-logged-in accounts — enabled, lastLogonTimestamp never set (0 / null)
  4. PASSWD_NOTREQD (UAC 0x20) — password not required for authentication
  5. Reversible encryption per-account (UAC 0x80)
  6. Old passwords (> 365 days) across non-privileged, non-service accounts
  7. Duplicate SPNs — same SPN registered on multiple AD objects

Notes:
  lastLogonTimestamp replicates with up to 14-day lag; cutoff is 90+14 = 104 days.
  Windows FILETIME = 100-ns intervals since 1601-01-01.
"""

from __future__ import annotations
import textwrap
from datetime import datetime, timedelta, timezone

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity
from adshield.core.ldap_client import (
    UAC_ACCOUNTDISABLE,
    UAC_PASSWD_NOTREQD,
    UAC_REVERSIBLE_ENCRYPTION,
)

CHECK_ID    = "ACC-003"
CHECK_TITLE = "Account Hygiene"

_STALE_DAYS   = 90
_REPLAG_DAYS  = 14       # lastLogonTimestamp replication lag buffer
_OLD_PWD_DAYS = 365
_EPOCH        = datetime(1601, 1, 1, tzinfo=timezone.utc)
_FILETIME_ZERO = 0


def _now_filetime() -> int:
    now = datetime.now(tz=timezone.utc)
    return int((now - _EPOCH).total_seconds() * 10_000_000)


def _days_ago_filetime(days: int) -> int:
    dt = datetime.now(tz=timezone.utc) - timedelta(days=days)
    return int((dt - _EPOCH).total_seconds() * 10_000_000)


def _ft_to_dt(ft: int | None) -> datetime | None:
    if not ft or ft <= 0:
        return None
    return _EPOCH + timedelta(microseconds=ft / 10)


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        findings.extend(_stale_users(ctx))
        findings.extend(_stale_computers(ctx))
        findings.extend(_never_logged_in(ctx))
        findings.extend(_passwd_notreqd(ctx))
        findings.extend(_reversible_per_account(ctx))
        findings.extend(_old_passwords(ctx))
        findings.extend(_duplicate_spns(ctx))
    except Exception as exc:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — check error",
            severity=Severity.INFO,
            description=f"Account hygiene check partially failed: {exc}",
            remediation_type="MANUAL",
            remediation_impact="",
        ))
    return findings


# ------------------------------------------------------------------ #
# 1. Stale user accounts
# ------------------------------------------------------------------ #

def _stale_users(ctx: CheckContext) -> list[Finding]:
    cutoff_ft = _days_ago_filetime(_STALE_DAYS + _REPLAG_DAYS)
    ldap_filter = (
        f"(&(objectCategory=person)(objectClass=user)"
        f"(!(userAccountControl:1.2.840.113556.1.4.803:={UAC_ACCOUNTDISABLE}))"
        f"(lastLogonTimestamp<={cutoff_ft})"
        f"(lastLogonTimestamp>=1))"
    )
    try:
        results = ctx.ldap.search(
            ldap_filter,
            attributes=["sAMAccountName", "lastLogonTimestamp"],
        )
    except Exception:
        return []

    if not results:
        return []

    now = datetime.now(tz=timezone.utc)
    affected: list[str] = []
    for obj in results:
        sam = obj.get("sAMAccountName", obj.get("dn", "?"))
        ft  = obj.get("lastLogonTimestamp")
        if ft:
            dt  = _ft_to_dt(int(ft))
            days = (now - dt).days if dt else "?"
            affected.append(f"{sam} (last logon: {days} days ago)")
        else:
            affected.append(str(sam))

    return [Finding(
        id=CHECK_ID,
        title=f"Stale User Accounts (> {_STALE_DAYS} Days Inactive)",
        severity=Severity.MEDIUM,
        description=(
            f"{len(affected)} enabled user account(s) have not authenticated "
            f"for more than {_STALE_DAYS} days. Stale accounts expand the attack "
            "surface and may have unchanged credentials."
        ),
        affected_objects=affected,
        remediation=(
            "Disable or delete accounts that are no longer in use. "
            "Implement an automated off-boarding process to disable accounts "
            "within 24 hours of employee departure."
        ),
        remediation_ps=(
            "# Disable a stale account:\n"
            "Disable-ADAccount -Identity 'samAccountName'\n\n"
            "# Bulk disable accounts inactive for 90 days:\n"
            "$cutoff = (Get-Date).AddDays(-90)\n"
            "Get-ADUser -Filter {Enabled -eq $true -and LastLogonDate -lt $cutoff} | "
            "Disable-ADAccount"
        ),
        references=["CIS Windows Server 2025 Benchmark v1.0.0 — Section 2"],
        remediation_type="MANUAL",
        remediation_impact="Disabling accounts removes domain access. Verify each account is genuinely unused before disabling to avoid service disruption.",
    )]


# ------------------------------------------------------------------ #
# 2. Stale computer accounts
# ------------------------------------------------------------------ #

def _stale_computers(ctx: CheckContext) -> list[Finding]:
    cutoff_ft = _days_ago_filetime(_STALE_DAYS + _REPLAG_DAYS)
    ldap_filter = (
        f"(&(objectClass=computer)"
        f"(!(userAccountControl:1.2.840.113556.1.4.803:={UAC_ACCOUNTDISABLE}))"
        f"(lastLogonTimestamp<={cutoff_ft})"
        f"(lastLogonTimestamp>=1))"
    )
    try:
        results = ctx.ldap.search(
            ldap_filter,
            attributes=["sAMAccountName", "lastLogonTimestamp", "operatingSystem"],
        )
    except Exception:
        return []

    if not results:
        return []

    now = datetime.now(tz=timezone.utc)
    affected: list[str] = []
    for obj in results:
        sam  = str(obj.get("sAMAccountName", "?")).rstrip("$")
        os_  = obj.get("operatingSystem", "")
        ft   = obj.get("lastLogonTimestamp")
        days = "?"
        if ft:
            dt   = _ft_to_dt(int(ft))
            days = (now - dt).days if dt else "?"
        affected.append(f"{sam} [{os_}] (last logon: {days} days ago)")

    return [Finding(
        id=CHECK_ID,
        title=f"Stale Computer Accounts (> {_STALE_DAYS} Days Inactive)",
        severity=Severity.LOW,
        description=(
            f"{len(affected)} enabled computer account(s) have not authenticated "
            f"for more than {_STALE_DAYS} days. These likely represent decommissioned "
            "hosts whose accounts were never cleaned up."
        ),
        affected_objects=affected,
        remediation=(
            "Disable or remove computer accounts for decommissioned hosts. "
            "Implement an asset management process that triggers AD cleanup on decommission."
        ),
        remediation_ps=(
            "# Disable stale computer accounts:\n"
            "$cutoff = (Get-Date).AddDays(-90)\n"
            "Get-ADComputer -Filter {Enabled -eq $true -and LastLogonDate -lt $cutoff} | "
            "Disable-ADAccount"
        ),
        references=["CIS Windows Server 2025 Benchmark v1.0.0 — Section 2"],
        remediation_type="MANUAL",
        remediation_impact="Disabling stale computer accounts removes them from the domain. Verify hosts are genuinely decommissioned before acting.",
    )]


# ------------------------------------------------------------------ #
# 3. Never-logged-in accounts
# ------------------------------------------------------------------ #

def _never_logged_in(ctx: CheckContext) -> list[Finding]:
    ldap_filter = (
        f"(&(objectCategory=person)(objectClass=user)"
        f"(!(userAccountControl:1.2.840.113556.1.4.803:={UAC_ACCOUNTDISABLE}))"
        f"(!(lastLogonTimestamp=*)))"
    )
    try:
        results = ctx.ldap.search(
            ldap_filter,
            attributes=["sAMAccountName", "whenCreated"],
        )
    except Exception:
        return []

    if not results:
        return []

    affected = [str(obj.get("sAMAccountName", obj.get("dn", "?"))) for obj in results]

    return [Finding(
        id=CHECK_ID,
        title="Enabled Accounts That Have Never Logged In",
        severity=Severity.LOW,
        description=(
            f"{len(affected)} enabled user account(s) have never authenticated to the domain. "
            "These may be provisioned accounts for users who never onboarded, or "
            "test accounts that were never cleaned up."
        ),
        affected_objects=affected,
        remediation=(
            "Review each account with the account owner. Disable or delete accounts "
            "for users who are no longer expected to log in."
        ),
        remediation_ps=(
            "# Find and list never-logged-in accounts:\n"
            "Get-ADUser -Filter {Enabled -eq $true -and LastLogonDate -notlike '*'} "
            "-Properties LastLogonDate | Select SamAccountName, WhenCreated"
        ),
        references=["CIS Windows Server 2025 Benchmark v1.0.0 — Section 2"],
        remediation_type="MANUAL",
        remediation_impact="Disabling accounts removes domain access. Confirm with account owners before acting.",
    )]


# ------------------------------------------------------------------ #
# 4. PASSWD_NOTREQD flag (UAC 0x20)
# ------------------------------------------------------------------ #

def _passwd_notreqd(ctx: CheckContext) -> list[Finding]:
    ldap_filter = (
        f"(&(objectCategory=person)(objectClass=user)"
        f"(!(userAccountControl:1.2.840.113556.1.4.803:={UAC_ACCOUNTDISABLE}))"
        f"(userAccountControl:1.2.840.113556.1.4.803:={UAC_PASSWD_NOTREQD}))"
    )
    try:
        results = ctx.ldap.search(
            ldap_filter,
            attributes=["sAMAccountName", "adminCount"],
        )
    except Exception:
        return []

    if not results:
        return []

    affected: list[str] = []
    for obj in results:
        sam   = str(obj.get("sAMAccountName", "?"))
        admin = obj.get("adminCount", 0)
        label = f"{sam} [PRIVILEGED]" if admin == 1 else sam
        affected.append(label)

    # Elevate severity if any affected account is privileged
    sev = Severity.HIGH if any("PRIVILEGED" in a for a in affected) else Severity.MEDIUM

    # Build executable bulk script using actual affected SAM names
    sams = [a.split(" [")[0].strip() for a in affected]
    sam_lines = "\n".join(f"    '{s}'" for s in sams)
    bulk_ps = (
        f"# Clear PASSWD_NOTREQD (UAC bit 0x20) from {len(sams)} account(s):\n"
        f"$accounts = @(\n{sam_lines}\n)\n"
        "foreach ($sam in $accounts) {\n"
        "    $u = Get-ADUser $sam -Properties userAccountControl\n"
        "    # Always set a compliant temp password — clearing PASSWD_NOTREQD causes AD\n"
        "    # to validate the existing password against the current domain policy, which\n"
        "    # fails if the account had a short/blank password under a weaker prior policy.\n"
        "    $tempPwd = ConvertTo-SecureString -AsPlainText ([guid]::NewGuid().ToString() + 'Aa1!') -Force\n"
        "    Set-ADAccountPassword -Identity $u -Reset -NewPassword $tempPwd\n"
        "    Set-ADUser -Identity $u -ChangePasswordAtLogon $true\n"
        "    $newUac = $u.userAccountControl -band -bnot 0x20\n"
        "    Set-ADObject -Identity $u -Replace @{userAccountControl=$newUac}\n"
        '    Write-Output "Cleared PASSWD_NOTREQD: $sam (must change password at next logon)"\n'
        "}"
    )

    return [Finding(
        id=CHECK_ID,
        title="Accounts with PASSWD_NOTREQD Flag (Password Not Required)",
        severity=sev,
        description=(
            f"{len(affected)} enabled account(s) have the PASSWD_NOTREQD UAC flag set. "
            "These accounts can authenticate with an empty password if their current "
            "password is blank, bypassing the domain password policy."
        ),
        affected_objects=affected,
        remediation=(
            "Clear the PASSWD_NOTREQD flag on all listed accounts. "
            "If any account has a blank password, set a strong password first."
        ),
        remediation_ps=bulk_ps,
        references=[
            "CIS Windows Server 2025 Benchmark v1.0.0 — Section 2",
            "https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol",
        ],
        remediation_type="AUTO",
        remediation_impact=f"Clears PASSWD_NOTREQD UAC flag from {len(sams)} account(s). Accounts with blank passwords will be required to set one.",
    )]


# ------------------------------------------------------------------ #
# 5. Reversible encryption per-account (UAC 0x80)
# ------------------------------------------------------------------ #

def _reversible_per_account(ctx: CheckContext) -> list[Finding]:
    ldap_filter = (
        f"(&(objectCategory=person)(objectClass=user)"
        f"(userAccountControl:1.2.840.113556.1.4.803:={UAC_REVERSIBLE_ENCRYPTION}))"
    )
    try:
        results = ctx.ldap.search(
            ldap_filter,
            attributes=["sAMAccountName", "adminCount"],
        )
    except Exception:
        return []

    if not results:
        return []

    affected = [str(obj.get("sAMAccountName", "?")) for obj in results]

    # Build executable bulk script
    sam_lines = "\n".join(f"    '{s}'" for s in affected)
    bulk_ps = (
        f"# Clear reversible encryption UAC flag (0x80) from {len(affected)} account(s):\n"
        f"$accounts = @(\n{sam_lines}\n)\n"
        "foreach ($sam in $accounts) {\n"
        "    $u = Get-ADUser $sam -Properties userAccountControl\n"
        "    $newUac = $u.userAccountControl -band -bnot 0x80\n"
        "    Set-ADObject -Identity $u -Replace @{userAccountControl=$newUac}\n"
        '    Write-Output "Cleared reversible encryption: $sam (password reset required)"\n'
        "}"
    )

    return [Finding(
        id=CHECK_ID,
        title="Accounts with Reversible Encryption (Per-Account Override)",
        severity=Severity.CRITICAL,
        description=(
            f"{len(affected)} account(s) have the ENCRYPTED_TEXT_PWD_ALLOWED UAC flag set, "
            "overriding the domain policy to store their password in reversible (recoverable) "
            "form — effectively plaintext. An attacker with access to the AD database "
            "can retrieve these passwords directly."
        ),
        affected_objects=affected,
        remediation=(
            "Clear the reversible encryption flag on all listed accounts, then force a "
            "password reset so the new hash is stored without reversible encryption."
        ),
        remediation_ps=bulk_ps,
        references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 1.1.6"],
        remediation_type="AUTO",
        remediation_impact=f"Clears reversible encryption UAC flag from {len(affected)} account(s). Each account must then reset their password to remove the stored reversible hash.",
    )]


# ------------------------------------------------------------------ #
# 6. Old passwords across standard user accounts
# ------------------------------------------------------------------ #

def _old_passwords(ctx: CheckContext) -> list[Finding]:
    cutoff_ft = _days_ago_filetime(_OLD_PWD_DAYS)
    ldap_filter = (
        f"(&(objectCategory=person)(objectClass=user)"
        f"(!(userAccountControl:1.2.840.113556.1.4.803:={UAC_ACCOUNTDISABLE}))"
        f"(pwdLastSet<={cutoff_ft})"
        f"(pwdLastSet>=1)"
        f"(!(userAccountControl:1.2.840.113556.1.4.803:=65536)))"   # exclude PasswordNeverExpires
    )
    try:
        results = ctx.ldap.search(
            ldap_filter,
            attributes=["sAMAccountName", "pwdLastSet", "adminCount"],
        )
    except Exception:
        return []

    if not results:
        return []

    now = datetime.now(tz=timezone.utc)
    affected: list[str] = []
    for obj in results:
        sam   = str(obj.get("sAMAccountName", "?"))
        ft    = obj.get("pwdLastSet")
        admin = obj.get("adminCount", 0)
        days  = "?"
        if ft:
            dt   = _ft_to_dt(int(ft))
            days = (now - dt).days if dt else "?"
        label = f"{sam} ({days}d) [PRIVILEGED]" if admin == 1 else f"{sam} ({days}d)"
        affected.append(label)

    return [Finding(
        id=CHECK_ID,
        title=f"Accounts with Passwords Unchanged > {_OLD_PWD_DAYS} Days",
        severity=Severity.LOW,
        description=(
            f"{len(affected)} enabled account(s) have passwords unchanged for more than "
            f"{_OLD_PWD_DAYS} days (excluding PasswordNeverExpires accounts). "
            "Stale passwords increase the risk window if credentials were previously exposed."
        ),
        affected_objects=affected,
        remediation=(
            "Enforce password expiry via the Default Domain Policy. "
            "Consider using Microsoft Entra Password Protection to block weak passwords."
        ),
        remediation_ps=(
            "# Force password change at next logon:\n"
            "Set-ADUser -Identity 'samAccountName' -ChangePasswordAtLogon $true"
        ),
        references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 1.1.2"],
        remediation_type="MANUAL",
        remediation_impact="Forcing password changes may disrupt users mid-session. Coordinate with end users and help desk before bulk-resetting.",
    )]


# ------------------------------------------------------------------ #
# 7. Duplicate SPNs
# ------------------------------------------------------------------ #

def _duplicate_spns(ctx: CheckContext) -> list[Finding]:
    ldap_filter = (
        "(&(servicePrincipalName=*)"
        "(|(objectClass=user)(objectClass=computer)))"
    )
    try:
        results = ctx.ldap.search(
            ldap_filter,
            attributes=["sAMAccountName", "servicePrincipalName"],
        )
    except Exception:
        return []

    spn_map: dict[str, list[str]] = {}
    for obj in results:
        sam  = str(obj.get("sAMAccountName", "?"))
        spns = obj.get("servicePrincipalName", [])
        if isinstance(spns, str):
            spns = [spns]
        for spn in (spns or []):
            spn_map.setdefault(spn.lower(), []).append(sam)

    duplicates = {spn: accs for spn, accs in spn_map.items() if len(accs) > 1}
    if not duplicates:
        return []

    affected: list[str] = []
    for spn, accs in sorted(duplicates.items()):
        affected.append(f"{spn}  →  [{', '.join(accs)}]")

    return [Finding(
        id=CHECK_ID,
        title="Duplicate SPNs Registered on Multiple Objects",
        severity=Severity.MEDIUM,
        description=(
            f"{len(duplicates)} Service Principal Name(s) are registered on multiple AD objects. "
            "Duplicate SPNs cause KRB_AP_ERR_MODIFIED errors for Kerberos clients and indicate "
            "misconfiguration — typically from server renames or cloning without SPN cleanup."
        ),
        affected_objects=affected,
        remediation=(
            "Run 'setspn -X' to find duplicates and 'setspn -D <SPN> <account>' to remove "
            "the stale entry. Investigate the source of duplication."
        ),
        remediation_ps=(
            "# Audit:\n"
            "setspn -X -P -F\n\n"
            "# Remove a duplicate SPN from a specific account:\n"
            "setspn -D 'http/oldserver.domain.com' 'OldAccountName'"
        ),
        references=[
            "https://adsecurity.org/?p=1558",
            "https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/setspn",
        ],
        remediation_type="MANUAL",
        remediation_impact="Removing SPNs will break Kerberos for any service still using them. Confirm the duplicate entry is the stale one before removal.",
    )]
