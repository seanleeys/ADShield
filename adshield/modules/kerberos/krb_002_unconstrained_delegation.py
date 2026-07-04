"""KRB-002: Unconstrained Delegation

Finds non-DC computer accounts and user accounts trusted for unconstrained
Kerberos delegation (UAC TrustedForDelegation = 0x80000).

When a service runs on a machine with unconstrained delegation and a
privileged user authenticates to any service on that host, the full TGT
is deposited in LSASS. An attacker with local admin can extract it with
tools like Mimikatz / Rubeus and impersonate the victim to any service.

Filters:
- Non-DC computers with unconstrained delegation:
  (&(objectClass=computer)
    (userAccountControl:1.2.840.113556.1.4.803:=524288)
    (!(userAccountControl:1.2.840.113556.1.4.803:=8192)))
    Note: 8192 = SERVER_TRUST_ACCOUNT (Domain Controller bit)

- User accounts with unconstrained delegation:
  (&(objectCategory=person)(objectClass=user)
    (userAccountControl:1.2.840.113556.1.4.803:=524288))

Severity:
- CRITICAL: user accounts with unconstrained delegation (very unusual)
- HIGH:     non-DC computers with unconstrained delegation

References:
- https://attack.mitre.org/techniques/T1558/
- https://dirkjanm.io/krbrelayx-unconstrained-delegation-abuse-toolkit/
"""

from __future__ import annotations

CHECK_ID    = "KRB-002"
CHECK_TITLE = "Unconstrained Delegation"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

UAC_TRUSTED_FOR_DELEGATION = 0x80000   # 524288
UAC_SERVER_TRUST_ACCOUNT   = 0x2000    # 8192  (DC flag)


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        findings.extend(_check_unconstrained_computers(ctx))
        findings.extend(_check_unconstrained_users(ctx))
    except Exception as exc:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — check error",
            severity=Severity.INFO,
            description=f"Could not query delegation settings: {exc}",
            remediation_type="MANUAL",
            remediation_impact="",
        ))
    return findings


def _check_unconstrained_computers(ctx: CheckContext) -> list[Finding]:
    computers = ctx.ldap.get_unconstrained_delegation_accounts()
    if not computers:
        return []
    names = [c.get("sAMAccountName", c.get("dn", "?")) for c in computers]
    return [Finding(
        id=CHECK_ID,
        title=f"Non-DC Computers with Unconstrained Delegation ({len(names)})",
        severity=Severity.HIGH,
        description=(
            f"{len(names)} non-DC computer account(s) are trusted for unconstrained Kerberos "
            "delegation (TrustedForDelegation). When a privileged user authenticates to any "
            "service on these hosts, their full TGT is cached in LSASS and can be extracted "
            "by an attacker with local admin access (Mimikatz / Rubeus)."
        ),
        affected_objects=names,
        remediation=(
            "Remove unconstrained delegation. Migrate to constrained delegation (with specific "
            "target SPNs) or Resource-Based Constrained Delegation (RBCD). "
            "If the service requires delegation, scope it to the minimum required SPNs."
        ),
        remediation_ps=(
            "# Remove unconstrained delegation from a computer:\n"
            "Set-ADComputer -Identity 'HOSTNAME' -TrustedForDelegation $false\n\n"
            "# Verify:\n"
            "Get-ADComputer -Identity 'HOSTNAME' -Properties TrustedForDelegation"
        ),
        references=[
            "MITRE ATT&CK T1558",
            "https://dirkjanm.io/krbrelayx-unconstrained-delegation-abuse-toolkit/",
        ],
        remediation_type="MANUAL",
        remediation_impact="Removing unconstrained delegation from a server may break services that rely on it — validate all hosted services support constrained or RBCD delegation first.",
    )]


def _check_unconstrained_users(ctx: CheckContext) -> list[Finding]:
    ldap_filter = (
        f"(&(objectCategory=person)(objectClass=user)"
        f"(userAccountControl:1.2.840.113556.1.4.803:={UAC_TRUSTED_FOR_DELEGATION}))"
    )
    try:
        users = ctx.ldap.search(ldap_filter, attributes=["sAMAccountName", "userAccountControl"])
    except Exception:
        return []

    if not users:
        return []

    names = [u.get("sAMAccountName", u.get("dn", "?")) for u in users]
    _sam_lines = "\n".join(f"    '{s}'" for s in names)
    _bulk_ps = (
        f"# Remove unconstrained delegation from {len(names)} user account(s):\n"
        f"$accounts = @(\n{_sam_lines}\n)\n"
        "foreach ($sam in $accounts) {\n"
        "    Set-ADUser -Identity $sam -TrustedForDelegation $false\n"
        '    Write-Output "Fixed: $sam"\n'
        "}"
    )
    return [Finding(
        id=CHECK_ID,
        title=f"User Accounts with Unconstrained Delegation ({len(names)})",
        severity=Severity.CRITICAL,
        description=(
            f"{len(names)} user account(s) have unconstrained delegation enabled. "
            "This is extremely unusual — user accounts almost never legitimately require "
            "TrustedForDelegation. Any TGT deposited by an authenticating user can be "
            "extracted from the host running under this account's context."
        ),
        affected_objects=names,
        remediation=(
            "Immediately remove unconstrained delegation from all user accounts. "
            "Investigate how this flag was set — it may indicate a backdoor or misconfiguration."
        ),
        remediation_ps=_bulk_ps,
        references=[
            "MITRE ATT&CK T1558",
            "https://dirkjanm.io/krbrelayx-unconstrained-delegation-abuse-toolkit/",
        ],
        remediation_type="AUTO",
        remediation_impact=f"Clears TrustedForDelegation on {len(names)} user account(s) — safe and reversible; user accounts should never have this flag set.",
    )]
