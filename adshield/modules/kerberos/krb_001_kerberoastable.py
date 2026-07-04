"""KRB-001: Kerberoastable Accounts

Identifies user accounts (not computer accounts) with at least one Service
Principal Name (SPN) — these can be Kerberoasted: any authenticated user
can request a TGS ticket encrypted with the account's password hash, then
crack it offline.

Sub-checks:
A. All kerberoastable user accounts (SPN on objectClass=user)
B. High-value targets: kerberoastable AND any of:
   - adminCount=1
   - PasswordNeverExpires (UAC 0x10000)
   - member of Domain Admins / Enterprise Admins
C. DES-only accounts: msDS-SupportedEncryptionTypes == 2 (only DES)
   → TGS tickets will be encrypted with DES regardless of policy,
     trivially crackable offline

LDAP filter:
  (&(objectCategory=person)(objectClass=user)(servicePrincipalName=*))

Key attributes: sAMAccountName, servicePrincipalName, adminCount,
userAccountControl, pwdLastSet, msDS-SupportedEncryptionTypes, memberOf

Severity:
- CRITICAL: kerberoastable + (DA/EA member OR adminCount=1 + PNE)
- HIGH:     kerberoastable + adminCount=1 or PNE
- MEDIUM:   plain kerberoastable user accounts
- HIGH:     any account with DES-only encryption

References:
- https://attack.mitre.org/techniques/T1558/003/
"""

from __future__ import annotations

CHECK_ID    = "KRB-001"
CHECK_TITLE = "Kerberoastable Accounts"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

UAC_DONT_EXPIRE_PASSWD = 0x10000
UAC_USE_DES_KEY_ONLY   = 0x200000
ENCTYPE_DES            = 2

_HIGH_VALUE_GROUP_KEYWORDS = ("domain admins", "enterprise admins", "schema admins")

# System accounts that always carry SPNs, PasswordNeverExpires, and adminCount=1
# by AD design — they are not Kerberoastable in any operational sense and are
# audited separately (ACC-002 checks krbtgt password age).
#   krbtgt       — the KDC service account; password is random and AD-managed
#   krbtgt_NNNNN — per-RODC krbtgt clones (numeric suffix, also AD-managed)
_SYSTEM_ACCOUNT_PREFIXES = ("krbtgt",)


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        users = ctx.ldap.get_kerberoastable_users()
    except Exception as exc:
        return [Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — check error",
            severity=Severity.INFO,
            description=f"Could not query kerberoastable accounts: {exc}",
            remediation_type="MANUAL",
            remediation_impact="",
        )]

    critical_targets: list[str] = []
    high_targets:     list[str] = []
    medium_targets:   list[str] = []
    des_only:         list[str] = []

    for u in users:
        sam       = u.get("sAMAccountName", "?")

        # Skip AD-managed system accounts — not user-crackable service tickets.
        # krbtgt_NNNNN are the per-RODC krbtgt clones; same exclusion applies.
        sam_lower = sam.lower()
        if any(sam_lower == p or sam_lower.startswith(p + "_")
               for p in _SYSTEM_ACCOUNT_PREFIXES):
            continue

        uac       = int(u.get("userAccountControl", 0) or 0)
        admin_cnt = int(u.get("adminCount", 0) or 0)
        pne       = bool(uac & UAC_DONT_EXPIRE_PASSWD)
        des_flag  = bool(uac & UAC_USE_DES_KEY_ONLY)
        enc_type  = int(u.get("msDS-SupportedEncryptionTypes", 0) or 0)

        member_of = u.get("memberOf", [])
        if isinstance(member_of, str):
            member_of = [member_of]

        if des_flag or enc_type == ENCTYPE_DES:
            des_only.append(sam)

        is_high_value_group = any(
            any(kw in dn.lower() for kw in _HIGH_VALUE_GROUP_KEYWORDS)
            for dn in member_of
        )

        if is_high_value_group or (admin_cnt == 1 and pne):
            critical_targets.append(sam)
        elif admin_cnt == 1 or pne:
            high_targets.append(sam)
        else:
            medium_targets.append(sam)

    if critical_targets:
        findings.append(Finding(
            id=CHECK_ID,
            title="Kerberoastable High-Privilege Accounts (Critical)",
            severity=Severity.CRITICAL,
            description=(
                f"{len(critical_targets)} kerberoastable account(s) are members of "
                "Domain/Enterprise/Schema Admins or have adminCount=1 with PasswordNeverExpires. "
                "Cracking the service ticket hash yields Domain Admin credentials — "
                "this is a Tier-0 attack path."
            ),
            affected_objects=critical_targets,
            remediation=(
                "Remove SPNs from privileged accounts or migrate to a Group Managed Service "
                "Account (gMSA). gMSAs use 120-character random passwords rotated automatically."
            ),
            remediation_ps=(
                "# View SPNs:\n"
                "Get-ADUser -Identity samName -Properties servicePrincipalName\n\n"
                "# Remove an SPN:\n"
                "Set-ADUser -Identity samName -ServicePrincipalNames @{Remove='SPN/host'}"
            ),
            references=[
                "MITRE ATT&CK T1558.003 — Kerberoasting",
                "https://adsecurity.org/?p=2293",
            ],
            remediation_type="MANUAL",
            remediation_impact="Requires SPN removal or gMSA migration — service downtime and re-configuration per application.",
        ))

    if high_targets:
        findings.append(Finding(
            id=CHECK_ID,
            title="Kerberoastable Elevated Accounts (PasswordNeverExpires or adminCount=1)",
            severity=Severity.HIGH,
            description=(
                f"{len(high_targets)} kerberoastable account(s) have adminCount=1 or "
                "PasswordNeverExpires — their hash never rotates, extending the crack window indefinitely."
            ),
            affected_objects=high_targets,
            remediation=(
                "Migrate services to gMSAs. If SPNs cannot be removed, enforce long (25+) "
                "randomly-generated passwords and enable password expiry."
            ),
            remediation_ps=(
                "# Enable password expiry:\n"
                "Set-ADUser -Identity samName -PasswordNeverExpires $false\n\n"
                "# Migrate to gMSA (preferred):\n"
                "New-ADServiceAccount -Name 'svc-app' -DNSHostName app.corp.local "
                "-PrincipalsAllowedToRetrieveManagedPassword 'AppServers'"
            ),
            references=["MITRE ATT&CK T1558.003 — Kerberoasting"],
            remediation_type="MANUAL",
            remediation_impact="gMSA migration requires service reconfiguration; enabling password expiry requires immediate password reset for service accounts.",
        ))

    if medium_targets:
        _med_sam_lines = "\n".join(f"    '{s}'" for s in medium_targets)
        _med_bulk_ps = (
            f"# Force AES-256 on {len(medium_targets)} kerberoastable account(s):\n"
            f"$accounts = @(\n{_med_sam_lines}\n)\n"
            "foreach ($sam in $accounts) {\n"
            "    Set-ADUser -Identity $sam -KerberosEncryptionType AES256\n"
            '    Write-Output "Fixed: $sam"\n'
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Kerberoastable User Accounts ({len(medium_targets)} total)",
            severity=Severity.MEDIUM,
            description=(
                f"{len(medium_targets)} user account(s) have Service Principal Names registered. "
                "Any authenticated domain user can request their TGS ticket and attempt offline cracking."
            ),
            affected_objects=medium_targets,
            remediation=(
                "Audit SPNs, remove unnecessary ones, and migrate services to gMSAs. "
                "For accounts that must keep SPNs, force AES-256 and use long random passwords."
            ),
            remediation_ps=_med_bulk_ps,
            references=["MITRE ATT&CK T1558.003 — Kerberoasting"],
            remediation_type="AUTO",
            remediation_impact=f"Sets KerberosEncryptionType=AES256 on {len(medium_targets)} account(s) — forces AES tickets, rejecting RC4. Confirm no legacy clients depend on RC4 for these SPNs.",
        ))

    if des_only:
        _des_sam_lines = "\n".join(f"    '{s}'" for s in des_only)
        _des_bulk_ps = (
            f"# Clear DES and enforce AES on {len(des_only)} account(s):\n"
            f"$accounts = @(\n{_des_sam_lines}\n)\n"
            "foreach ($sam in $accounts) {\n"
            "    Set-ADUser -Identity $sam -KerberosEncryptionType AES128,AES256\n"
            '    Write-Output "Fixed: $sam"\n'
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title="Accounts Using DES-Only Kerberos Encryption",
            severity=Severity.HIGH,
            description=(
                f"{len(des_only)} account(s) are restricted to DES Kerberos encryption. "
                "DES tickets are trivially crackable offline. This also indicates severely outdated configuration."
            ),
            affected_objects=des_only,
            remediation=(
                "Clear 'Use DES encryption types for this account' and set msDS-SupportedEncryptionTypes "
                "to AES-128 + AES-256 (0x18)."
            ),
            remediation_ps=_des_bulk_ps,
            references=["MITRE ATT&CK T1558.003 — Kerberoasting"],
            remediation_type="AUTO",
            remediation_impact=f"Sets KerberosEncryptionType=AES128,AES256 on {len(des_only)} account(s) — removes DES. Verify no systems still require DES (Windows XP / Server 2003 era) before running.",
        ))

    return findings
