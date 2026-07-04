"""KRB-007: AS-REP Roastable Accounts

Identifies accounts with "Do not require Kerberos preauthentication" set
(UAC flag DONT_REQ_PREAUTH = 0x400000). Any unauthenticated user can send
an AS-REQ for these accounts and receive an AS-REP encrypted with the
account's password hash — crackable offline (Hashcat mode 18200).

Unlike Kerberoasting (which requires authentication), AS-REP roasting
works from an unauthenticated network position.

Sub-checks:
A. All accounts with DONT_REQ_PREAUTH
B. High-value targets: DONT_REQ_PREAUTH + adminCount=1
C. DONT_REQ_PREAUTH + PasswordNeverExpires (hash never changes)

LDAP filter:
  (&(objectCategory=person)(objectClass=user)
    (userAccountControl:1.2.840.113556.1.4.803:=4194304))

Key attributes: sAMAccountName, userAccountControl, adminCount,
pwdLastSet, memberOf

Severity:
- CRITICAL: DONT_REQ_PREAUTH + (adminCount=1 OR member of DA/EA)
- HIGH:     DONT_REQ_PREAUTH + PasswordNeverExpires
- MEDIUM:   plain DONT_REQ_PREAUTH on regular user

Remediation PS:
  Set-ADUser -Identity <user> -KerberosEncryptionType AES256
  # Then: Properties → Account → "Do not require Kerberos preauthentication" → uncheck

References:
- https://attack.mitre.org/techniques/T1558/004/
"""

from __future__ import annotations

CHECK_ID    = "KRB-007"
CHECK_TITLE = "AS-REP Roastable Accounts"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

UAC_DONT_REQ_PREAUTH   = 0x400000   # 4194304
UAC_DONT_EXPIRE_PASSWD = 0x10000


_HIGH_VALUE_GROUP_KEYWORDS = ("domain admins", "enterprise admins", "schema admins")


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        users = ctx.ldap.get_asreproastable_users()
    except Exception as exc:
        return [Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — check error",
            severity=Severity.INFO,
            description=f"Could not query AS-REP roastable accounts: {exc}",
            remediation_type="MANUAL",
            remediation_impact="",
        )]

    critical_targets: list[str] = []
    high_targets:     list[str] = []
    medium_targets:   list[str] = []

    for u in users:
        sam       = u.get("sAMAccountName", "?")
        uac       = int(u.get("userAccountControl", 0) or 0)
        admin_cnt = int(u.get("adminCount", 0) or 0)
        pne       = bool(uac & UAC_DONT_EXPIRE_PASSWD)

        member_of = u.get("memberOf", [])
        if isinstance(member_of, str):
            member_of = [member_of]

        is_high_value_group = any(
            any(kw in dn.lower() for kw in _HIGH_VALUE_GROUP_KEYWORDS)
            for dn in member_of
        )

        if is_high_value_group or admin_cnt == 1:
            critical_targets.append(sam)
        elif pne:
            high_targets.append(sam)
        else:
            medium_targets.append(sam)

    if critical_targets:
        _crit_sam_lines = "\n".join(f"    '{s}'" for s in critical_targets)
        _crit_bulk_ps = (
            f"# Re-enable Kerberos preauthentication on {len(critical_targets)} privileged account(s):\n"
            f"$accounts = @(\n{_crit_sam_lines}\n)\n"
            "foreach ($sam in $accounts) {\n"
            "    Set-ADUser -Identity $sam -DoesNotRequirePreAuth $false\n"
            '    Write-Output "Fixed: $sam"\n'
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title="AS-REP Roastable Privileged Accounts (Critical)",
            severity=Severity.CRITICAL,
            description=(
                f"{len(critical_targets)} account(s) with 'Do not require Kerberos preauthentication' "
                "are members of Domain/Enterprise/Schema Admins or have adminCount=1. "
                "Any unauthenticated attacker can request their AS-REP hash and crack it offline "
                "(Hashcat mode 18200) to obtain Domain Admin credentials."
            ),
            affected_objects=critical_targets,
            remediation=(
                "Immediately enable Kerberos preauthentication on all listed accounts. "
                "This is almost never a legitimate requirement for privileged accounts."
            ),
            remediation_ps=_crit_bulk_ps,
            references=["MITRE ATT&CK T1558.004 — AS-REP Roasting"],
            remediation_type="AUTO",
            remediation_impact=f"Re-enables Kerberos preauthentication on {len(critical_targets)} privileged account(s) — safe and reversible; no service restarts required.",
        ))

    if high_targets:
        _high_sam_lines = "\n".join(f"    '{s}'" for s in high_targets)
        _high_bulk_ps = (
            f"# Fix {len(high_targets)} AS-REP roastable account(s) with PasswordNeverExpires:\n"
            f"$accounts = @(\n{_high_sam_lines}\n)\n"
            "foreach ($sam in $accounts) {\n"
            "    Set-ADUser -Identity $sam -DoesNotRequirePreAuth $false -PasswordNeverExpires $false\n"
            '    Write-Output "Fixed: $sam"\n'
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title="AS-REP Roastable Accounts with PasswordNeverExpires",
            severity=Severity.HIGH,
            description=(
                f"{len(high_targets)} AS-REP roastable account(s) also have PasswordNeverExpires set. "
                "The hash never rotates, so a cracked password remains valid indefinitely."
            ),
            affected_objects=high_targets,
            remediation=(
                "Enable Kerberos preauthentication and remove PasswordNeverExpires "
                "on all listed accounts."
            ),
            remediation_ps=_high_bulk_ps,
            references=["MITRE ATT&CK T1558.004 — AS-REP Roasting"],
            remediation_type="AUTO",
            remediation_impact=f"Re-enables preauthentication and enables password expiry on {len(high_targets)} account(s) — PasswordNeverExpires change will force a password reset at next expiry cycle.",
        ))

    if medium_targets:
        _med_sam_lines = "\n".join(f"    '{s}'" for s in medium_targets)
        _med_bulk_ps = (
            f"# Re-enable Kerberos preauthentication on {len(medium_targets)} account(s):\n"
            f"$accounts = @(\n{_med_sam_lines}\n)\n"
            "foreach ($sam in $accounts) {\n"
            "    Set-ADUser -Identity $sam -DoesNotRequirePreAuth $false\n"
            '    Write-Output "Fixed: $sam"\n'
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title=f"AS-REP Roastable User Accounts ({len(medium_targets)} total)",
            severity=Severity.MEDIUM,
            description=(
                f"{len(medium_targets)} standard user account(s) have 'Do not require Kerberos "
                "preauthentication' set. Their password hashes can be obtained without authentication "
                "and cracked offline."
            ),
            affected_objects=medium_targets,
            remediation=(
                "Enable Kerberos preauthentication unless there is a specific, documented technical "
                "requirement (e.g., legacy NFS Kerberos). This setting is almost never needed."
            ),
            remediation_ps=_med_bulk_ps,
            references=["MITRE ATT&CK T1558.004 — AS-REP Roasting"],
            remediation_type="AUTO",
            remediation_impact=f"Re-enables Kerberos preauthentication on {len(medium_targets)} account(s) — safe and reversible; breaks legacy NFS Kerberos only if explicitly required.",
        ))

    return findings
