"""ACC-006: Passwords in Descriptions

Scans the Description and Info attributes of user and computer objects for
keywords that suggest stored credentials or other sensitive information.

Keyword list (case-insensitive):
  password, passwd, pwd, pass, secret, cred, credential,
  temp, tmp, login, logon, welcome, changeme, initial, p@ss

Objects scanned:
  - All enabled user accounts with non-empty Description
  - All computer accounts with non-empty Description

Severity classification:
  CRITICAL  — keyword matched on a privileged account (adminCount=1 or in DA/EA)
  HIGH      — keyword matched on any enabled user account
  MEDIUM    — keyword matched on a computer account

The Description attribute in AD is readable by all authenticated users by default,
making any stored credential immediately available to any user in the domain.

References:
  - MITRE ATT&CK T1589.002 (Gather Victim Identity Information: Email Addresses)
  - https://attack.mitre.org/techniques/T1589/002/
"""

from __future__ import annotations

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity
from adshield.core.ldap_client import UAC_ACCOUNTDISABLE

CHECK_ID    = "ACC-006"
CHECK_TITLE = "Passwords in Descriptions"

_KEYWORDS = [
    "password", "passwd", "pwd", "pass",
    "secret", "cred", "credential",
    "temp", "tmp", "login", "logon",
    "welcome", "changeme", "initial",
    "p@ss", "p@ssw",
]


def _matches_keyword(text: str) -> bool:
    low = text.lower()
    return any(kw in low for kw in _KEYWORDS)


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        findings.extend(_scan_users(ctx))
        findings.extend(_scan_computers(ctx))
    except Exception as exc:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — check error",
            severity=Severity.INFO,
            description=f"Description scan failed: {exc}",
            remediation_type="MANUAL",
            remediation_impact="",
        ))
    return findings


# ------------------------------------------------------------------ #
# User accounts
# ------------------------------------------------------------------ #

def _scan_users(ctx: CheckContext) -> list[Finding]:
    # Fetch all enabled users with a description field set
    ldap_filter = (
        f"(&(objectCategory=person)(objectClass=user)"
        f"(!(userAccountControl:1.2.840.113556.1.4.803:={UAC_ACCOUNTDISABLE}))"
        f"(description=*))"
    )
    try:
        results = ctx.ldap.search(
            ldap_filter,
            attributes=["sAMAccountName", "description", "info", "adminCount"],
        )
    except Exception:
        return []

    privileged_hits:  list[str] = []
    regular_hits:     list[str] = []

    for obj in results:
        sam   = str(obj.get("sAMAccountName", "?"))
        admin = int(obj.get("adminCount", 0) or 0)

        desc = _field_to_str(obj.get("description"))
        info = _field_to_str(obj.get("info"))
        text = f"{desc} {info}".strip()

        if not text:
            continue

        if _matches_keyword(text):
            snippet = text[:80] + ("…" if len(text) > 80 else "")
            entry   = f'{sam}: "{snippet}"'
            if admin == 1:
                privileged_hits.append(entry)
            else:
                regular_hits.append(entry)

    findings: list[Finding] = []

    def _build_clear_desc_ps(entries: list[str], count: int, obj_type: str = "user") -> str:
        sams = [e.split(': "')[0].strip() if ': "' in e else e.split(": ")[0].strip() for e in entries]
        sam_lines = "\n".join(f"    '{s}'" for s in sams)
        set_cmd = "Set-ADUser" if obj_type == "user" else "Set-ADComputer"
        return (
            f"# Clear Description/Info from {count} {obj_type} account(s):\n"
            f"$accounts = @(\n{sam_lines}\n)\n"
            f"foreach ($sam in $accounts) {{\n"
            f"    {set_cmd} -Identity $sam -Description '' -Clear info -ErrorAction SilentlyContinue\n"
            '    Write-Output "Cleared description: $sam"\n'
            "}"
        )

    if privileged_hits:
        findings.append(Finding(
            id=CHECK_ID,
            title="Credential Keywords in Description of PRIVILEGED Accounts",
            severity=Severity.CRITICAL,
            description=(
                f"{len(privileged_hits)} privileged account(s) (adminCount=1) have "
                "credential-related keywords in their Description or Info attribute. "
                "Any authenticated domain user can read these attributes — this is "
                "an immediate credential exposure for your highest-privilege accounts."
            ),
            affected_objects=privileged_hits,
            remediation=(
                "Immediately clear the Description and Info fields of all listed accounts. "
                "If actual credentials were stored, rotate the password for that account "
                "and investigate how the credential ended up in the description."
            ),
            remediation_ps=_build_clear_desc_ps(privileged_hits, len(privileged_hits)),
            references=["MITRE ATT&CK T1589.002"],
            remediation_type="AUTO",
            remediation_impact=f"Clears Description and Info fields from {len(privileged_hits)} privileged account(s). Rotate passwords separately for any that had real credentials stored.",
        ))

    if regular_hits:
        findings.append(Finding(
            id=CHECK_ID,
            title="Credential Keywords in Description of User Accounts",
            severity=Severity.HIGH,
            description=(
                f"{len(regular_hits)} user account(s) have credential-related keywords "
                "in their Description or Info attribute. "
                "The Description field is readable by all authenticated domain users."
            ),
            affected_objects=regular_hits,
            remediation=(
                "Clear the Description and Info fields of all listed accounts. "
                "If actual credentials were stored, rotate the associated password. "
                "Implement a policy against storing credentials in AD object attributes."
            ),
            remediation_ps=_build_clear_desc_ps(regular_hits, len(regular_hits)),
            references=["MITRE ATT&CK T1589.002"],
            remediation_type="AUTO",
            remediation_impact=f"Clears Description and Info fields from {len(regular_hits)} user account(s).",
        ))

    return findings


# ------------------------------------------------------------------ #
# Computer accounts
# ------------------------------------------------------------------ #

def _scan_computers(ctx: CheckContext) -> list[Finding]:
    ldap_filter = "(&(objectClass=computer)(description=*))"
    try:
        results = ctx.ldap.search(
            ldap_filter,
            attributes=["sAMAccountName", "description", "info"],
        )
    except Exception:
        return []

    hits: list[str] = []
    for obj in results:
        sam  = str(obj.get("sAMAccountName", "?")).rstrip("$")
        desc = _field_to_str(obj.get("description"))
        info = _field_to_str(obj.get("info"))
        text = f"{desc} {info}".strip()

        if text and _matches_keyword(text):
            snippet = text[:80] + ("…" if len(text) > 80 else "")
            hits.append(f'{sam}: "{snippet}"')

    if not hits:
        return []

    sams_comp = [h.split(': "')[0].strip() if ': "' in h else h.split(": ")[0].strip() for h in hits]
    sam_lines_comp = "\n".join(f"    '{s}'" for s in sams_comp)
    bulk_ps_comp = (
        f"# Clear Description/Info from {len(hits)} computer account(s):\n"
        f"$accounts = @(\n{sam_lines_comp}\n)\n"
        "foreach ($sam in $accounts) {\n"
        "    Set-ADComputer -Identity $sam -Description '' -Clear info -ErrorAction SilentlyContinue\n"
        '    Write-Output "Cleared description: $sam"\n'
        "}"
    )
    return [Finding(
        id=CHECK_ID,
        title="Credential Keywords in Description of Computer Accounts",
        severity=Severity.MEDIUM,
        description=(
            f"{len(hits)} computer account(s) have credential-related keywords "
            "in their Description or Info attribute. "
            "Computer descriptions are readable by all authenticated domain users."
        ),
        affected_objects=hits,
        remediation=(
            "Clear the Description and Info fields of the listed computer accounts."
        ),
        remediation_ps=bulk_ps_comp,
        references=["MITRE ATT&CK T1589.002"],
        remediation_type="AUTO",
        remediation_impact=f"Clears Description and Info fields from {len(hits)} computer account(s).",
    )]


# ------------------------------------------------------------------ #
# Helpers
# ------------------------------------------------------------------ #

def _field_to_str(value) -> str:
    """Convert an LDAP attribute value (str, list, or None) to a plain string."""
    if value is None:
        return ""
    if isinstance(value, list):
        return " ".join(str(v) for v in value)
    return str(value)
