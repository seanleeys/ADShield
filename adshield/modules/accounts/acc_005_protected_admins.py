"""ACC-005: Protected Admin Users (adminCount Inventory)

Enumerates all objects with adminCount=1 and classifies them.

SDProp (Security Descriptor Propagator) runs every 60 minutes and copies the
AdminSDHolder object's DACL to all accounts in protected groups.  This DACL
disables ACL inheritance, which persists even after the account is removed from
the protected group.

Categories found:
  Active    — adminCount=1, currently in a protected group → expected
  Orphaned  — adminCount=1, NOT in any protected group → SDProp never cleaned
               these up; they have broken ACL inheritance and may retain
               write permissions granted when they were protected
  Disabled  — adminCount=1, userAccountControl ACCOUNTDISABLE set → lower risk
               but indicates poor housekeeping
  Stale     — adminCount=1, enabled, not logged in > 90 days

Protected group RIDs (well-known):
  512, 519, 518, 520, 548, 549, 550, 551

References:
  - https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/
    security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory
  - https://adsecurity.org/?p=1906
"""

from __future__ import annotations
import textwrap
from datetime import datetime, timedelta, timezone

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity
from adshield.core.ldap_client import UAC_ACCOUNTDISABLE

CHECK_ID    = "ACC-005"
CHECK_TITLE = "Protected Admin Users (adminCount)"

_SENSITIVE_RIDS = ["512", "519", "518", "520", "548", "549", "550", "551"]
_STALE_DAYS     = 90


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        findings.extend(_check_admin_count(ctx))
    except Exception as exc:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — check error",
            severity=Severity.INFO,
            description=f"adminCount audit failed: {exc}",
            remediation_type="MANUAL",
            remediation_impact="",
        ))
    return findings


def _check_admin_count(ctx: CheckContext) -> list[Finding]:
    # Step 1: get all current protected-group members via PS
    members_script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dom    = Get-ADDomain -Current LocalComputer
        $domSid = $dom.DomainSID.Value
        $rids   = @('512','519','518','520','548','549','550','551')
        $protected = [System.Collections.Generic.HashSet[string]]::new(
            [System.StringComparer]::OrdinalIgnoreCase
        )
        foreach ($rid in $rids) {
            $g = Get-ADGroup -Filter "objectSid -eq '$domSid-$rid'" -ErrorAction SilentlyContinue
            if (-not $g) { continue }
            Get-ADGroupMember -Identity $g -Recursive -ErrorAction SilentlyContinue |
                Where-Object { $_.objectClass -ne 'group' } |
                ForEach-Object { [void]$protected.Add($_.distinguishedName) }
        }
        # Return as array of strings
        @($protected)
    """).strip()

    try:
        protected_dns = ctx.ps.run(members_script, as_json=True)
    except Exception:
        protected_dns = []

    if isinstance(protected_dns, str):
        protected_dns = [protected_dns]
    protected_set = set((protected_dns or []))

    # Step 2: LDAP — all adminCount=1 user objects
    ldap_filter = "(&(adminCount=1)(objectCategory=person)(objectClass=user))"
    try:
        results = ctx.ldap.search(
            ldap_filter,
            attributes=["sAMAccountName", "userAccountControl", "lastLogonTimestamp", "dn"],
        )
    except Exception:
        return []

    if not results:
        return []

    now   = datetime.now(tz=timezone.utc)
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    cutoff_inactive = now - timedelta(days=_STALE_DAYS)

    orphaned: list[str] = []
    disabled: list[str] = []
    stale:    list[str] = []
    active:   int       = 0

    for obj in results:
        sam  = str(obj.get("sAMAccountName", "?"))
        dn   = obj.get("dn", "")
        uac  = obj.get("userAccountControl", 0)
        is_disabled = bool(int(uac or 0) & UAC_ACCOUNTDISABLE)

        if is_disabled:
            disabled.append(sam)
            continue

        if dn not in protected_set:
            orphaned.append(sam)
        else:
            active += 1

        # Stale check (for all enabled adminCount=1 accounts)
        ll_raw = obj.get("lastLogonTimestamp")
        if ll_raw and int(ll_raw) > 0:
            ll_dt = epoch + timedelta(microseconds=int(ll_raw) / 10)
            if ll_dt < cutoff_inactive:
                stale.append(f"{sam} (last logon: {(now - ll_dt).days}d ago)")
        else:
            stale.append(f"{sam} (never logged in)")

    findings: list[Finding] = []

    if orphaned:
        sam_lines_orp = "\n".join(f"    '{s}'" for s in orphaned)
        bulk_ps_orp = (
            f"# Clear orphaned adminCount=1 from {len(orphaned)} account(s):\n"
            f"$accounts = @(\n{sam_lines_orp}\n)\n"
            "foreach ($sam in $accounts) {\n"
            "    $u = Get-ADUser $sam\n"
            "    Set-ADObject -Identity $u -Clear adminCount\n"
            '    Write-Output "Cleared adminCount: $sam"\n'
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title="Orphaned adminCount=1 Accounts (Not in Any Protected Group)",
            severity=Severity.HIGH,
            description=(
                f"{len(orphaned)} account(s) have adminCount=1 but are no longer members "
                "of any protected group. SDProp has not cleared their adminCount flag, leaving "
                "them with broken ACL inheritance — their permissions cannot be delegated away "
                "normally and they may retain write access to critical AD objects. "
                "An attacker who controls these accounts gains a stealthy privilege escalation path."
            ),
            affected_objects=orphaned,
            remediation=(
                "For each orphaned account: either add them back to the appropriate protected "
                "group (if they should be privileged), or clear their adminCount flag and "
                "restore normal ACL inheritance."
            ),
            remediation_ps=bulk_ps_orp,
            references=[
                "https://adsecurity.org/?p=1906",
                "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/"
                "security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory",
            ],
            remediation_type="AUTO",
            remediation_impact=f"Clears orphaned adminCount=1 from {len(orphaned)} non-privileged account(s). Re-enable ACL inheritance manually in ADUC for each account.",
        ))

    if disabled:
        sam_lines_dis = "\n".join(f"    '{s}'" for s in disabled)
        bulk_ps_dis = (
            f"# Clear adminCount=1 from {len(disabled)} disabled account(s):\n"
            f"$accounts = @(\n{sam_lines_dis}\n)\n"
            "foreach ($sam in $accounts) {\n"
            "    $u = Get-ADUser $sam\n"
            "    Set-ADObject -Identity $u -Clear adminCount\n"
            '    Write-Output "Cleared adminCount (disabled): $sam"\n'
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title="Disabled Accounts Retain adminCount=1 Flag",
            severity=Severity.LOW,
            description=(
                f"{len(disabled)} disabled account(s) still have adminCount=1 set. "
                "While the risk is lower than enabled accounts, these accounts have broken ACL "
                "inheritance and will regain full SDProp-applied permissions if re-enabled."
            ),
            affected_objects=disabled,
            remediation=(
                "Clear the adminCount flag on disabled accounts and restore ACL inheritance, "
                "or permanently delete the accounts if they are no longer needed."
            ),
            remediation_ps=bulk_ps_dis,
            references=["https://adsecurity.org/?p=1906"],
            remediation_type="AUTO",
            remediation_impact=f"Clears adminCount=1 from {len(disabled)} disabled account(s). No service impact as accounts are already disabled.",
        ))

    if stale:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Privileged Accounts (adminCount=1) Inactive > {_STALE_DAYS} Days",
            severity=Severity.MEDIUM,
            description=(
                f"{len(stale)} enabled account(s) with adminCount=1 (protected group members) "
                f"have not logged in for more than {_STALE_DAYS} days or have never logged in. "
                "Inactive privileged accounts represent dormant but valid attack paths."
            ),
            affected_objects=stale,
            remediation=(
                "Review each stale privileged account with the account owner. "
                "Disable accounts that are no longer actively used for privileged operations."
            ),
            remediation_ps=(
                "Disable-ADAccount -Identity 'samAccountName'"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Section 2"],
            remediation_type="MANUAL",
            remediation_impact="Disabling privileged accounts requires confirmation the account is no longer needed for privileged operations. Consult the account owner.",
        ))

    if active > 0 and not orphaned and not disabled and not stale:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"adminCount Inventory: {active} Active Protected Account(s)",
            severity=Severity.INFO,
            description=(
                f"Found {active} account(s) with adminCount=1, all currently members of "
                "protected groups with no orphaned, disabled, or stale entries detected. "
                "Review this count periodically to ensure privileged account sprawl is controlled."
            ),
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
