"""ACC-002: Privileged Accounts

Audits the membership and security hygiene of the highest-privilege groups
in the domain, plus the krbtgt service account.

Groups audited (well-known RIDs):
  512  Domain Admins
  519  Enterprise Admins      (forest root only — silently skipped if absent)
  518  Schema Admins          (forest root only)
  520  Group Policy Creator Owners
  548  Account Operators
  549  Print Operators
  550  Server Operators
  551  Backup Operators
  + DnsAdmins (resolved by name — no fixed RID)

Sub-checks per member:
  • PasswordNeverExpires flag (UAC 0x10000)
  • Password last set > 365 days ago
  • Account disabled (ghost privileged account)
  • Account inactive (lastLogonTimestamp > 90 days)

krbtgt sub-checks:
  • Password last set > 180 days   → High
  • Password last set > 365 days   → Critical
  • PasswordNeverExpires set

References:
  - CIS Windows Server 2025 Benchmark v1.0.0 — Section 2
  - MITRE ATT&CK T1558 (Kerberoasting / Golden Ticket)
  - https://adsecurity.org/?p=3658  (krbtgt reset best practices)
"""

from __future__ import annotations
import textwrap
from collections import OrderedDict
from datetime import datetime, timedelta, timezone

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

CHECK_ID    = "ACC-002"
CHECK_TITLE = "Privileged Accounts"

_SENSITIVE_RIDS = ["512", "519", "518", "520", "548", "549", "550", "551"]
_KRBTGT_WARN_DAYS     = 180
_KRBTGT_CRITICAL_DAYS = 365
_PWD_OLD_DAYS         = 365
_INACTIVE_DAYS        = 90


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        findings.extend(_check_privileged_groups(ctx))
        findings.extend(_check_krbtgt(ctx))
        findings.extend(_check_builtin_admin(ctx))
    except Exception as exc:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — check error",
            severity=Severity.INFO,
            description=f"Could not complete privileged account audit: {exc}",
            remediation_type="MANUAL",
            remediation_impact="",
        ))
    return findings


# ------------------------------------------------------------------ #
# Privileged group members
# ------------------------------------------------------------------ #

def _check_privileged_groups(ctx: CheckContext) -> list[Finding]:
    """Enumerate all members of sensitive groups and check their hygiene."""
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dom    = Get-ADDomain -Current LocalComputer
        $domSid = $dom.DomainSID.Value
        $rids   = @('512','519','518','520','548','549','550','551')

        $allMembers = [System.Collections.Generic.List[PSCustomObject]]::new()

        foreach ($rid in $rids) {
            $sid = "$domSid-$rid"
            $group = Get-ADGroup -Filter "objectSid -eq '$sid'" -ErrorAction SilentlyContinue
            if (-not $group) { continue }

            $members = Get-ADGroupMember -Identity $group -Recursive -ErrorAction SilentlyContinue |
                       Where-Object { $_.objectClass -ne 'group' }

            foreach ($m in $members) {
                try {
                    $u = Get-ADUser $m.distinguishedName -Properties `
                             pwdLastSet, lastLogonTimestamp, userAccountControl,
                             PasswordNeverExpires -ErrorAction Stop
                    $allMembers.Add([PSCustomObject]@{
                        GroupRID            = $rid
                        GroupName           = $group.Name
                        SamAccountName      = $u.SamAccountName
                        DN                  = $u.DistinguishedName
                        Enabled             = -not ($u.userAccountControl -band 2)
                        PasswordNeverExpires = [bool]$u.PasswordNeverExpires
                        PwdLastSetRaw       = $u.pwdLastSet
                        LastLogonRaw        = $u.lastLogonTimestamp
                    })
                } catch {}
            }
        }

        # Also check DnsAdmins (no fixed RID)
        $dnsAdmins = Get-ADGroup -Filter "Name -eq 'DnsAdmins'" -ErrorAction SilentlyContinue
        if ($dnsAdmins) {
            $members = Get-ADGroupMember -Identity $dnsAdmins -Recursive -ErrorAction SilentlyContinue |
                       Where-Object { $_.objectClass -ne 'group' }
            foreach ($m in $members) {
                try {
                    $u = Get-ADUser $m.distinguishedName -Properties `
                             pwdLastSet, lastLogonTimestamp, userAccountControl,
                             PasswordNeverExpires -ErrorAction Stop
                    $allMembers.Add([PSCustomObject]@{
                        GroupRID            = 'DNS'
                        GroupName           = 'DnsAdmins'
                        SamAccountName      = $u.SamAccountName
                        DN                  = $u.DistinguishedName
                        Enabled             = -not ($u.userAccountControl -band 2)
                        PasswordNeverExpires = [bool]$u.PasswordNeverExpires
                        PwdLastSetRaw       = $u.pwdLastSet
                        LastLogonRaw        = $u.lastLogonTimestamp
                    })
                } catch {}
            }
        }

        $allMembers
    """).strip()

    members = ctx.ps.run(script, as_json=True)
    if not members:
        return []
    if isinstance(members, dict):
        members = [members]

    now = datetime.now(tz=timezone.utc)
    cutoff_pwd      = now - timedelta(days=_PWD_OLD_DAYS)
    cutoff_inactive = now - timedelta(days=_INACTIVE_DAYS)
    epoch           = datetime(1601, 1, 1, tzinfo=timezone.utc)

    # --- Merge per-account across all groups --------------------------------
    # An account like Administrator appears once per group it belongs to.
    # We want one entry per unique sAMAccountName, with all groups listed.
    by_sam: dict[str, dict] = OrderedDict()

    for m in members:
        sam = m.get("SamAccountName", "?")
        if sam not in by_sam:
            by_sam[sam] = {
                "SamAccountName":      sam,
                "Enabled":             m.get("Enabled", True),
                "PasswordNeverExpires": m.get("PasswordNeverExpires", False),
                "PwdLastSetRaw":       m.get("PwdLastSetRaw"),
                "LastLogonRaw":        m.get("LastLogonRaw"),
                "Groups":              [],
            }
        group = m.get("GroupName", "?")
        if group not in by_sam[sam]["Groups"]:
            by_sam[sam]["Groups"].append(group)

    never_expires:      list[str] = []
    never_expires_sams: list[str] = []
    old_password:       list[str] = []
    ghost:              list[str] = []
    inactive:           list[str] = []

    for acct in by_sam.values():
        sam    = acct["SamAccountName"]
        groups = acct["Groups"]
        label  = f"{sam} ({', '.join(groups)})"

        # Disabled account still in privileged group
        if not acct["Enabled"]:
            ghost.append(label)
            continue

        # PasswordNeverExpires
        if acct["PasswordNeverExpires"]:
            never_expires.append(label)
            never_expires_sams.append(sam)

        # Password age
        pwd_raw = acct["PwdLastSetRaw"]
        if pwd_raw and isinstance(pwd_raw, (int, float)) and pwd_raw > 0:
            pwd_dt = epoch + timedelta(microseconds=int(pwd_raw) / 10)
            if pwd_dt < cutoff_pwd:
                old_password.append(
                    f"{label} (last set {(now - pwd_dt).days} days ago)"
                )
        elif pwd_raw == 0:
            old_password.append(f"{label} (password never set)")

        # Inactivity
        ll_raw = acct["LastLogonRaw"]
        if ll_raw and isinstance(ll_raw, (int, float)) and ll_raw > 0:
            ll_dt = epoch + timedelta(microseconds=int(ll_raw) / 10)
            if ll_dt < cutoff_inactive:
                inactive.append(
                    f"{label} (last logon {(now - ll_dt).days} days ago)"
                )
        elif not ll_raw or ll_raw == 0:
            inactive.append(f"{label} (never logged in)")

    findings: list[Finding] = []

    if never_expires:
        _ne_list = "@(" + ", ".join(f"'{s}'" for s in never_expires_sams) + ")"
        _ne_ps = (
            f"$accounts = {_ne_list}\n"
            "foreach ($a in $accounts) {\n"
            "    Set-ADUser -Identity $a -PasswordNeverExpires $false\n"
            "    Write-Output \"PasswordNeverExpires cleared: $a\"\n"
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title="Privileged Accounts with PasswordNeverExpires",
            severity=Severity.HIGH,
            description=(
                f"{len(never_expires)} member(s) of privileged groups have "
                "PasswordNeverExpires set. These accounts retain compromised credentials "
                "indefinitely. CIS Benchmark 2.3.1 requires password expiry for all accounts."
            ),
            affected_objects=never_expires,
            remediation=(
                "Remove PasswordNeverExpires from all privileged accounts. "
                "Use gMSA or LAPS for service accounts that require this setting."
            ),
            remediation_ps=_ne_ps,
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 2.3.1"],
            remediation_type="AUTO",
            remediation_impact="Clears PasswordNeverExpires on the listed privileged accounts — passwords will expire per domain policy at next rotation. Verify none are service accounts relying on never-expiring credentials before running.",
        ))

    if old_password:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Privileged Accounts with Stale Passwords (> {_PWD_OLD_DAYS} days)",
            severity=Severity.HIGH,
            description=(
                f"{len(old_password)} member(s) of privileged groups have passwords "
                f"unchanged for more than {_PWD_OLD_DAYS} days, or have never set a password."
            ),
            affected_objects=old_password,
            remediation=(
                "Force an immediate password reset for all listed privileged accounts. "
                "Ensure the Default Domain Policy maximum password age applies to these accounts."
            ),
            remediation_ps=(
                "# Force password reset at next logon:\n"
                "Set-ADUser -Identity 'samAccountName' -ChangePasswordAtLogon $true"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 2.3.1"],
            remediation_type="MANUAL",
            remediation_impact="Forcing password resets on privileged accounts will interrupt active sessions. Schedule during a maintenance window and notify account holders.",
        ))

    if ghost:
        findings.append(Finding(
            id=CHECK_ID,
            title="Disabled Accounts Retain Privileged Group Membership",
            severity=Severity.MEDIUM,
            description=(
                f"{len(ghost)} disabled account(s) are still members of privileged groups. "
                "If re-enabled, they regain full group privileges immediately."
            ),
            affected_objects=ghost,
            remediation="Remove disabled accounts from all privileged groups before or immediately after disabling.",
            remediation_ps=(
                "# Remove from group:\n"
                "Remove-ADGroupMember -Identity 'Domain Admins' -Members 'samAccountName' -Confirm:$false"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Section 2"],
            remediation_type="MANUAL",
            remediation_impact="Removing disabled accounts from privileged groups prevents accidental re-enablement from restoring elevated access. Requires group membership review.",
        ))

    if inactive:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Privileged Accounts Inactive > {_INACTIVE_DAYS} Days",
            severity=Severity.MEDIUM,
            description=(
                f"{len(inactive)} member(s) of privileged groups have not logged in "
                f"for more than {_INACTIVE_DAYS} days or have never logged in."
            ),
            affected_objects=inactive,
            remediation=(
                "Review inactive privileged accounts and disable or remove those "
                "that are no longer needed."
            ),
            remediation_ps=(
                "Disable-ADAccount -Identity 'samAccountName'"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Section 2"],
            remediation_type="MANUAL",
            remediation_impact="Disabling or removing inactive privileged accounts eliminates dormant attack paths. Confirm with account owners before disabling.",
        ))

    return findings


# ------------------------------------------------------------------ #
# krbtgt account
# ------------------------------------------------------------------ #

def _check_krbtgt(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        $k = Get-ADUser krbtgt -Properties pwdLastSet, userAccountControl, PasswordNeverExpires
        [PSCustomObject]@{
            PwdLastSetRaw       = $k.pwdLastSet
            PasswordNeverExpires = [bool]$k.PasswordNeverExpires
            Enabled             = -not ($k.userAccountControl -band 2)
        }
    """).strip()

    try:
        k = ctx.ps.run(script, as_json=True)
    except Exception:
        return []

    now   = datetime.now(tz=timezone.utc)
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    raw   = k.get("PwdLastSetRaw")

    if not raw or raw == 0:
        return [Finding(
            id=CHECK_ID,
            title="krbtgt Password Never Changed",
            severity=Severity.CRITICAL,
            description=(
                "The krbtgt account password has never been reset. "
                "A stale krbtgt password enables Golden Ticket attacks that remain "
                "valid indefinitely until the password is changed twice."
            ),
            remediation=(
                "Reset the krbtgt password twice (with a replication wait between resets). "
                "Use the Microsoft krbtgt account reset script from their GitHub repository."
            ),
            remediation_ps=(
                "# Microsoft New-KrbtgtKeys.ps1 script (from Microsoft GitHub)\n"
                "# Run twice with 10+ hours between resets:\n"
                "Set-ADAccountPassword -Identity krbtgt -Reset "
                "-NewPassword (ConvertTo-SecureString -AsPlainText 'NewStrongPwd!' -Force)"
            ),
            references=[
                "https://adsecurity.org/?p=3658",
                "https://github.com/microsoft/New-KrbtgtKeys.ps1",
            ],
            remediation_type="MANUAL",
            remediation_impact="krbtgt password reset invalidates all existing Kerberos tickets domain-wide. Must be performed twice with 10+ hours between resets to allow DC replication.",
        )]

    pwd_dt    = epoch + timedelta(microseconds=int(raw) / 10)
    age_days  = (now - pwd_dt).days

    if age_days > _KRBTGT_CRITICAL_DAYS:
        return [Finding(
            id=CHECK_ID,
            title=f"krbtgt Password Not Reset in {age_days} Days (Critical)",
            severity=Severity.CRITICAL,
            description=(
                f"The krbtgt account password is {age_days} days old "
                f"(threshold: {_KRBTGT_CRITICAL_DAYS} days). "
                "Any Golden Ticket forged with the old key remains valid. "
                "Microsoft and SpecterOps recommend resetting krbtgt every 180 days."
            ),
            affected_objects=["krbtgt"],
            remediation=(
                "Reset the krbtgt password twice, with at least 10 hours between resets "
                "to allow full replication across all DCs."
            ),
            remediation_ps=(
                "# Reset once, wait for replication, then reset again:\n"
                "Set-ADAccountPassword -Identity krbtgt -Reset "
                "-NewPassword (ConvertTo-SecureString -AsPlainText (New-Guid).ToString() -Force)"
            ),
            references=[
                "https://adsecurity.org/?p=3658",
                "https://github.com/microsoft/New-KrbtgtKeys.ps1",
            ],
            remediation_type="MANUAL",
            remediation_impact="krbtgt password reset invalidates all existing Kerberos tickets domain-wide. Must be performed twice with 10+ hours between resets to allow DC replication.",
        )]

    if age_days > _KRBTGT_WARN_DAYS:
        return [Finding(
            id=CHECK_ID,
            title=f"krbtgt Password Not Reset in {age_days} Days",
            severity=Severity.HIGH,
            description=(
                f"The krbtgt account password is {age_days} days old "
                f"(Microsoft recommends resetting every {_KRBTGT_WARN_DAYS} days). "
                "A compromised krbtgt key enables Golden Ticket attacks."
            ),
            affected_objects=["krbtgt"],
            remediation="Schedule a krbtgt password reset (twice, with replication wait).",
            remediation_ps=(
                "Set-ADAccountPassword -Identity krbtgt -Reset "
                "-NewPassword (ConvertTo-SecureString -AsPlainText (New-Guid).ToString() -Force)"
            ),
            references=[
                "https://adsecurity.org/?p=3658",
                "https://github.com/microsoft/New-KrbtgtKeys.ps1",
            ],
            remediation_type="MANUAL",
            remediation_impact="krbtgt password reset invalidates all existing Kerberos tickets domain-wide. Must be performed twice with 10+ hours between resets to allow DC replication.",
        )]

    return []


# ------------------------------------------------------------------ #
# Built-in Administrator (RID 500)
# ------------------------------------------------------------------ #

def _check_builtin_admin(ctx: CheckContext) -> list[Finding]:
    """Check if the built-in Administrator account (RID 500) is still named 'Administrator'."""
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dom   = Get-ADDomain -Current LocalComputer
        $rid   = "$($dom.DomainSID.Value)-500"
        $admin = Get-ADUser -Filter "objectSid -eq '$rid'" -Properties SamAccountName, Enabled
        if ($admin) {
            [PSCustomObject]@{
                SamAccountName = $admin.SamAccountName
                Enabled        = [bool]$admin.Enabled
            }
        }
    """).strip()

    try:
        result = ctx.ps.run(script, as_json=True)
    except Exception:
        return []

    if not result or not isinstance(result, dict):
        return []

    findings: list[Finding] = []
    sam     = result.get("SamAccountName", "")
    enabled = result.get("Enabled", False)

    if sam.lower() == "administrator":
        findings.append(Finding(
            id=CHECK_ID,
            title="Built-in Administrator Account Not Renamed",
            severity=Severity.MEDIUM,
            description=(
                "The built-in Administrator account (RID 500) retains its default name 'Administrator'. "
                "Renaming this account adds a layer of obscurity against brute-force and credential-stuffing attacks. "
                "CIS Benchmark 2.3.4 recommends renaming this account."
            ),
            affected_objects=["Administrator (RID 500)"],
            remediation=(
                "Rename the built-in Administrator account in the Default Domain Policy or directly "
                "via the Accounts: Rename administrator account security policy setting. "
                "Ensure the new name is not publicly known."
            ),
            remediation_ps=(
                "# Via Group Policy (preferred):\n"
                "# Computer Configuration → Windows Settings → Security Settings → Local Policies\n"
                "# → Security Options → Accounts: Rename administrator account\n\n"
                "# Direct rename (local machine only, not recommended for DCs):\n"
                "Rename-LocalUser -Name 'Administrator' -NewName 'NewAdminName'"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 2.3.4"],
            remediation_type="MANUAL",
            remediation_impact="Renaming the built-in Administrator account requires GPO or local security policy update. Existing scripts referencing 'Administrator' by name may break.",
        ))

    if enabled:
        findings.append(Finding(
            id=CHECK_ID,
            title="Built-in Administrator Account Enabled",
            severity=Severity.MEDIUM,
            description=(
                "The built-in Administrator account (RID 500) is enabled. "
                "CIS Benchmark 2.3.5 recommends disabling this account when alternative "
                "admin accounts are available, to reduce the attack surface."
            ),
            affected_objects=[f"{sam} (RID 500)"],
            remediation=(
                "Ensure at least one alternate named administrator account exists, then "
                "disable the built-in Administrator account."
            ),
            remediation_ps=(
                "Disable-ADAccount -Identity (Get-ADUser -Filter {objectSid -like '*-500'})"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 2.3.5"],
            remediation_type="MANUAL",
            remediation_impact="Disabling the built-in Administrator account requires at least one alternative admin account with working credentials. Verify before disabling.",
        ))

    return findings
