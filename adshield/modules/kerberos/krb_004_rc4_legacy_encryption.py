"""KRB-004: RC4 / Legacy Kerberos Encryption

Identifies accounts that still permit RC4-HMAC (enctype 23) in
msDS-SupportedEncryptionTypes. Attackers specifically request RC4
tickets because they are crackable offline (same hash format as NTLM).

msDS-SupportedEncryptionTypes bit flags:
  0x0001 = DES-CBC-CRC
  0x0002 = DES-CBC-MD5
  0x0004 = RC4-HMAC (ARCFOUR-HMAC-MD5) ← the weak one
  0x0008 = AES-128-CTS-HMAC-SHA1-96
  0x0010 = AES-256-CTS-HMAC-SHA1-96
  0x0018 = AES-128 + AES-256 (ideal)

When msDS-SupportedEncryptionTypes is 0 or not set, the system default
applies — which often includes RC4 for backwards compatibility.

Scope:
- Service accounts (have SPNs) — Kerberoast target with weak hash
- Domain Controllers — RC4 on DCs means all TGTs can use RC4
- Accounts with adminCount=1 — highest-value targets

LDAP filter:
  For "RC4 permitted" (bit 0x4 set or value is 0):
  (&(servicePrincipalName=*)(objectCategory=person)(objectClass=user))
  Then Python-side: enctype & 0x4 != 0 OR enctype == 0

Severity:
- CRITICAL: DC computer accounts or DA-level accounts permitting RC4
- HIGH:     service accounts with SPNs permitting RC4
- MEDIUM:   any other accounts explicitly allowing RC4

References:
- https://techcommunity.microsoft.com/t5/core-infrastructure-and-security/
  goodbye-rc4-hmac-windows-is-enforcing-aes-encryption-for-kerberos/ba-p/3474362
"""

from __future__ import annotations

CHECK_ID    = "KRB-004"
CHECK_TITLE = "RC4 / Legacy Kerberos Encryption"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

ENCTYPE_RC4    = 0x0004
ENCTYPE_DES_1  = 0x0001
ENCTYPE_DES_2  = 0x0002
ENCTYPE_AES128 = 0x0008
ENCTYPE_AES256 = 0x0010


_ATTRS = ["sAMAccountName", "msDS-SupportedEncryptionTypes", "userAccountControl",
          "adminCount", "servicePrincipalName"]

# RC4 is permitted when the bit is explicitly set OR when the value is 0/unset
# (domain default, which includes RC4 for backward compat)
def _rc4_permitted(enc_type: int) -> bool:
    return enc_type == 0 or bool(enc_type & ENCTYPE_RC4)


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        findings.extend(_check_dcs(ctx))
        findings.extend(_check_service_accounts(ctx))
        findings.extend(_check_privileged_users(ctx))
    except Exception as exc:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — check error",
            severity=Severity.INFO,
            description=f"Could not query encryption types: {exc}",
            remediation_type="MANUAL",
            remediation_impact="",
        ))
    return findings


def _check_dcs(ctx: CheckContext) -> list[Finding]:
    """Domain Controllers permitting RC4 — all TGTs issued by DC can use RC4."""
    dc_filter = (
        "(&(objectClass=computer)"
        "(userAccountControl:1.2.840.113556.1.4.803:=8192))"  # SERVER_TRUST_ACCOUNT
    )
    dcs = ctx.ldap.search(dc_filter, attributes=_ATTRS)
    rc4_dcs = [
        d.get("sAMAccountName", "?")
        for d in dcs
        if _rc4_permitted(int(d.get("msDS-SupportedEncryptionTypes", 0) or 0))
    ]
    if not rc4_dcs:
        return []
    _dc_list = "@(" + ", ".join(f"'{dc}'" for dc in rc4_dcs) + ")"
    _rc4_ps = (
        f"$dcs = {_dc_list}\n"
        "foreach ($dc in $dcs) {\n"
        "    Set-ADComputer -Identity $dc -KerberosEncryptionType AES128,AES256\n"
        "    Write-Output \"AES-only enforced on $dc\"\n"
        "}"
    )
    return [Finding(
        id=CHECK_ID,
        title="Domain Controllers Permit RC4 Kerberos Encryption",
        severity=Severity.MEDIUM,
        description=(
            f"{len(rc4_dcs)} Domain Controller(s) allow RC4-HMAC (enctype 23) Kerberos tickets. "
            "Attackers can specifically request RC4 TGTs and TGSes for offline cracking. "
            "All tickets issued by these DCs are vulnerable. RC4 hashes crack at the same "
            "speed as NTLM hashes."
        ),
        affected_objects=rc4_dcs,
        remediation=(
            "Set msDS-SupportedEncryptionTypes to AES-128 + AES-256 (0x18) on all DCs. "
            "Ensure no legacy systems require RC4 before enforcing AES-only."
        ),
        remediation_ps=_rc4_ps,
        references=[
            "https://techcommunity.microsoft.com/t5/core-infrastructure-and-security/"
            "goodbye-rc4-hmac-windows-is-enforcing-aes-encryption-for-kerberos/ba-p/3474362",
        ],
        remediation_type="AUTO",
        remediation_impact="Enforces AES-128/AES-256 on the listed DCs, disabling RC4 Kerberos. Clients or services that only support RC4 (Windows XP, Server 2003, some printers/NAS) will lose Kerberos authentication — verify no legacy devices exist before applying.",
    )]


def _check_service_accounts(ctx: CheckContext) -> list[Finding]:
    """User accounts with SPNs (kerberoastable) that permit RC4."""
    spn_users = ctx.ldap.get_kerberoastable_users()
    rc4_svc = [
        u.get("sAMAccountName", "?")
        for u in spn_users
        if _rc4_permitted(int(u.get("msDS-SupportedEncryptionTypes", 0) or 0))
    ]
    if not rc4_svc:
        return []
    return [Finding(
        id=CHECK_ID,
        title="Kerberoastable Service Accounts Permit RC4 Encryption",
        severity=Severity.MEDIUM,
        description=(
            f"{len(rc4_svc)} service account(s) with SPNs permit RC4-HMAC ticket encryption. "
            "When RC4 is permitted, Kerberoast attacks request RC4 tickets which crack orders of "
            "magnitude faster than AES tickets. Enforcing AES-256 forces cracking the harder hash."
        ),
        affected_objects=rc4_svc,
        remediation=(
            "Set KerberosEncryptionType to AES256 on all service accounts. "
            "This forces the KDC to issue AES tickets, making offline cracking significantly harder."
        ),
        remediation_ps=(
            "# Force AES-only for service account:\n"
            "Set-ADUser -Identity samName -KerberosEncryptionType AES256"
        ),
        references=[
            "MITRE ATT&CK T1558.003 — Kerberoasting",
        ],
        remediation_type="MANUAL",
        remediation_impact="Enforcing AES-256 on service accounts may break services whose clients only support RC4 — test each application before changing encryption type.",
    )]


def _check_privileged_users(ctx: CheckContext) -> list[Finding]:
    """adminCount=1 users (non-DC, no SPN) that explicitly permit RC4."""
    priv_filter = (
        "(&(objectCategory=person)(objectClass=user)(adminCount=1)"
        "(!(servicePrincipalName=*)))"
    )
    users = ctx.ldap.search(priv_filter, attributes=_ATTRS)
    # Only flag accounts that EXPLICITLY have RC4 bit set (not just default=0),
    # since these are non-service accounts and the default is less actionable.
    rc4_priv = [
        u.get("sAMAccountName", "?")
        for u in users
        if bool(int(u.get("msDS-SupportedEncryptionTypes", 0) or 0) & ENCTYPE_RC4)
    ]
    if not rc4_priv:
        return []
    return [Finding(
        id=CHECK_ID,
        title="Privileged Accounts (adminCount=1) with Explicit RC4 Encryption",
        severity=Severity.MEDIUM,
        description=(
            f"{len(rc4_priv)} privileged account(s) (adminCount=1) explicitly permit RC4 "
            "Kerberos encryption. If these accounts are Kerberoasted or their tickets are captured, "
            "RC4 cracks significantly faster than AES."
        ),
        affected_objects=rc4_priv,
        remediation="Remove explicit RC4 permission and enforce AES-256 on privileged accounts.",
        remediation_ps=(
            "Set-ADUser -Identity samName -KerberosEncryptionType AES256"
        ),
        references=[
            "https://techcommunity.microsoft.com/t5/core-infrastructure-and-security/"
            "goodbye-rc4-hmac-windows-is-enforcing-aes-encryption-for-kerberos/ba-p/3474362",
        ],
        remediation_type="MANUAL",
        remediation_impact="Changing encryption types on privileged accounts may break legacy tooling or scheduled tasks that authenticate via Kerberos — verify compatibility before applying.",
    )]
