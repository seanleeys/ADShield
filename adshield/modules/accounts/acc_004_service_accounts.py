"""ACC-004: Service Accounts

Audits service account security posture and Group Managed Service Account (gMSA)
adoption across the domain.

Sub-checks:
  1. Regular user accounts used as service accounts (SPN set, not gMSA/sMSA)
     → these carry static passwords, often never rotated
  2. Service accounts with adminCount=1 (protected by SDProp, likely over-privileged)
  3. Service accounts with password unchanged > 365 days
  4. Service accounts that are members of Domain Admins or other privileged groups
  5. gMSA adoption metric — ratio of gMSA to total service accounts (Info finding)
  6. sMSA inventory — older per-host managed accounts still present

Severity rationale:
  Service account compromise is a primary ransomware escalation path.
  High severity for static-password service accounts in privileged groups;
  Medium for general stale password; Low for gMSA coverage gaps.

References:
  - CIS Windows Server 2025 Benchmark v1.0.0 — Section 2
  - MITRE ATT&CK T1558.003 (Kerberoasting)
  - https://learn.microsoft.com/en-us/windows-server/security/group-managed-service-accounts/
"""

from __future__ import annotations
import textwrap
from datetime import datetime, timedelta, timezone

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

CHECK_ID    = "ACC-004"
CHECK_TITLE = "Service Accounts"

_PWD_OLD_DAYS = 365
_EPOCH        = datetime(1601, 1, 1, tzinfo=timezone.utc)
_PRIVILEGED_RIDS = {"512", "519", "518"}   # DA, EA, Schema Admins


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        findings.extend(_check_service_accounts(ctx))
        findings.extend(_gmsa_adoption(ctx))
    except Exception as exc:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — check error",
            severity=Severity.INFO,
            description=f"Service account audit partially failed: {exc}",
            remediation_type="MANUAL",
            remediation_impact="",
        ))
    return findings


def _ft_to_dt(ft: int | None) -> datetime | None:
    if not ft or ft <= 0:
        return None
    return _EPOCH + timedelta(microseconds=ft / 10)


def _check_service_accounts(ctx: CheckContext) -> list[Finding]:
    """Enumerate regular-user service accounts and check hygiene."""
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dom    = Get-ADDomain -Current LocalComputer
        $domSid = $dom.DomainSID.Value
        $privRids = @('512','519','518','548','549','550','551')

        # Build set of privileged group DNs (for membership check)
        $privDNs = [System.Collections.Generic.HashSet[string]]::new(
            [System.StringComparer]::OrdinalIgnoreCase
        )
        foreach ($rid in $privRids) {
            $g = Get-ADGroup -Filter "objectSid -eq '$domSid-$rid'" -ErrorAction SilentlyContinue
            if ($g) { [void]$privDNs.Add($g.DistinguishedName) }
        }

        # Regular user accounts with SPNs (not gMSA / sMSA)
        $svcAccounts = Get-ADUser -Filter {servicePrincipalName -like '*'} `
            -Properties servicePrincipalName, pwdLastSet, adminCount,
                        userAccountControl, memberOf, PasswordNeverExpires `
            -ErrorAction SilentlyContinue

        $results = [System.Collections.Generic.List[PSCustomObject]]::new()
        foreach ($u in $svcAccounts) {
            # Check if member of any privileged group
            $inPrivGroup = $false
            foreach ($dn in @($u.memberOf)) {
                if ($privDNs.Contains($dn)) { $inPrivGroup = $true; break }
            }

            $results.Add([PSCustomObject]@{
                SamAccountName       = $u.SamAccountName
                DN                   = $u.DistinguishedName
                Enabled              = -not ($u.userAccountControl -band 2)
                AdminCount           = [int]($u.adminCount -as [int])
                PwdLastSetRaw        = $u.pwdLastSet
                PasswordNeverExpires = [bool]$u.PasswordNeverExpires
                InPrivilegedGroup    = $inPrivGroup
                SPNCount             = @($u.servicePrincipalName).Count
            })
        }
        $results
    """).strip()

    try:
        accounts = ctx.ps.run(script, as_json=True)
    except Exception as exc:
        return [Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — PS query failed",
            severity=Severity.INFO,
            description=str(exc),
            remediation_type="MANUAL",
            remediation_impact="",
        )]

    if not accounts:
        return []
    if isinstance(accounts, dict):
        accounts = [accounts]

    now          = datetime.now(tz=timezone.utc)
    cutoff_pwd   = now - timedelta(days=_PWD_OLD_DAYS)

    priv_in_da:    list[str] = []
    admin_count:   list[str] = []
    old_pwd:       list[str] = []
    never_expires: list[str] = []

    for acct in accounts:
        if not acct.get("Enabled", True):
            continue  # skip disabled accounts

        sam = acct.get("SamAccountName", "?")

        if acct.get("InPrivilegedGroup", False):
            priv_in_da.append(f"{sam} (in privileged group)")

        if acct.get("AdminCount", 0) == 1 and not acct.get("InPrivilegedGroup", False):
            admin_count.append(f"{sam} (adminCount=1, orphaned)")

        if acct.get("PasswordNeverExpires", False):
            never_expires.append(sam)

        raw = acct.get("PwdLastSetRaw")
        if raw and raw > 0:
            dt = _ft_to_dt(int(raw))
            if dt and dt < cutoff_pwd:
                days = (now - dt).days
                old_pwd.append(f"{sam} ({days}d since last change)")
        elif raw == 0:
            old_pwd.append(f"{sam} (password never set)")

    findings: list[Finding] = []

    if priv_in_da:
        findings.append(Finding(
            id=CHECK_ID,
            title="Service Accounts in Privileged Groups",
            severity=Severity.CRITICAL,
            description=(
                f"{len(priv_in_da)} service account(s) with SPNs are members of "
                "Domain Admins, Enterprise Admins, Schema Admins, or operator groups. "
                "Kerberoasting these accounts yields Domain Admin credentials."
            ),
            affected_objects=priv_in_da,
            remediation=(
                "Immediately remove service accounts from all privileged groups. "
                "Apply the principle of least privilege — grant only the minimum permissions "
                "required by the service. Migrate to gMSA where possible."
            ),
            remediation_ps=(
                "Remove-ADGroupMember -Identity 'Domain Admins' "
                "-Members 'svcAccountName' -Confirm:$false"
            ),
            references=[
                "CIS Windows Server 2025 Benchmark v1.0.0 — Section 2",
                "MITRE ATT&CK T1558.003",
            ],
            remediation_type="MANUAL",
            remediation_impact="Removing service accounts from privileged groups may break dependent services. Coordinate with service owners and apply least-privilege permissions before removing.",
        ))

    if admin_count:
        sams_admin = [a.split(" (")[0].strip() for a in admin_count]
        sam_lines_admin = "\n".join(f"    '{s}'" for s in sams_admin)
        bulk_ps_admin = (
            f"# Clear orphaned adminCount from {len(sams_admin)} service account(s):\n"
            f"$accounts = @(\n{sam_lines_admin}\n)\n"
            "foreach ($sam in $accounts) {\n"
            "    $u = Get-ADUser $sam\n"
            "    Set-ADObject -Identity $u -Clear adminCount\n"
            '    Write-Output "Cleared adminCount: $sam"\n'
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title="Service Accounts with Orphaned adminCount=1",
            severity=Severity.HIGH,
            description=(
                f"{len(admin_count)} service account(s) have adminCount=1 but are no longer "
                "members of any protected group. SDProp has locked down their ACL inheritance, "
                "leaving them with elevated ACL privileges silently persisted from past membership."
            ),
            affected_objects=admin_count,
            remediation=(
                "Clear adminCount and restore ACL inheritance for these accounts, "
                "or investigate whether they should be in a protected group."
            ),
            remediation_ps=bulk_ps_admin,
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Section 2"],
            remediation_type="AUTO",
            remediation_impact=f"Clears orphaned adminCount=1 from {len(sams_admin)} service account(s). ACL inheritance must still be re-enabled manually via ADUC.",
        ))

    if old_pwd:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Service Account Passwords Unchanged > {_PWD_OLD_DAYS} Days",
            severity=Severity.HIGH,
            description=(
                f"{len(old_pwd)} regular-user service account(s) have not had "
                f"their passwords changed in over {_PWD_OLD_DAYS} days. "
                "Static service account passwords are a primary Kerberoasting target. "
                "Migrate to gMSA where possible; otherwise enforce regular rotation."
            ),
            affected_objects=old_pwd,
            remediation=(
                "Rotate passwords immediately for all listed service accounts. "
                "Prefer migrating to Group Managed Service Accounts (gMSA) which "
                "rotate passwords automatically every 30 days."
            ),
            remediation_ps=(
                "# Rotate a service account password:\n"
                "Set-ADAccountPassword -Identity 'svcAccountName' -Reset "
                "-NewPassword (ConvertTo-SecureString 'NewStrongP@ss!' -AsPlainText -Force)\n\n"
                "# Create a gMSA as replacement:\n"
                "New-ADServiceAccount -Name 'gMSA_Service' "
                "-DNSHostName 'service.domain.com' "
                "-PrincipalsAllowedToRetrieveManagedPassword 'server$'"
            ),
            references=[
                "CIS Windows Server 2025 Benchmark v1.0.0 — Section 2",
                "https://learn.microsoft.com/en-us/windows-server/security/group-managed-service-accounts/",
            ],
            remediation_type="MANUAL",
            remediation_impact="Rotating service account passwords may break running services. Test in non-production first and coordinate with application owners.",
        ))

    if never_expires:
        sam_lines_ne = "\n".join(f"    '{s}'" for s in never_expires)
        bulk_ps_ne = (
            f"# Disable PasswordNeverExpires on {len(never_expires)} service account(s):\n"
            f"$accounts = @(\n{sam_lines_ne}\n)\n"
            "foreach ($sam in $accounts) {\n"
            "    Set-ADUser -Identity $sam -PasswordNeverExpires $false\n"
            '    Write-Output "Updated PasswordNeverExpires: $sam"\n'
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title="Service Accounts with PasswordNeverExpires",
            severity=Severity.MEDIUM,
            description=(
                f"{len(never_expires)} regular-user service account(s) have "
                "PasswordNeverExpires set. Combined with static passwords, these accounts "
                "permanently expose their credentials once compromised."
            ),
            affected_objects=never_expires,
            remediation=(
                "Remove PasswordNeverExpires and implement a documented password rotation schedule. "
                "Prefer migrating to gMSA which eliminates this requirement entirely."
            ),
            remediation_ps=bulk_ps_ne,
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Section 2"],
            remediation_type="AUTO",
            remediation_impact=f"Disables PasswordNeverExpires on {len(never_expires)} service account(s). Passwords will expire per domain policy — coordinate service restarts as needed.",
        ))

    return findings


def _gmsa_adoption(ctx: CheckContext) -> list[Finding]:
    """Report gMSA vs regular service account adoption ratio."""
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        $gmsaCount  = @(Get-ADServiceAccount -Filter {ObjectClass -eq 'msDS-GroupManagedServiceAccount'} `
                         -ErrorAction SilentlyContinue).Count
        $smsaCount  = @(Get-ADServiceAccount -Filter {ObjectClass -eq 'msDS-ManagedServiceAccount'} `
                         -ErrorAction SilentlyContinue).Count
        $regularSvc = @(Get-ADUser -Filter {servicePrincipalName -like '*'} `
                         -ErrorAction SilentlyContinue).Count
        [PSCustomObject]@{
            gMSACount   = $gmsaCount
            sMSACount   = $smsaCount
            RegularCount = $regularSvc
        }
    """).strip()

    try:
        data = ctx.ps.run(script, as_json=True)
    except Exception:
        return []

    if not data or not isinstance(data, dict):
        return []

    gmsa    = data.get("gMSACount", 0)
    smsa    = data.get("sMSACount", 0)
    regular = data.get("RegularCount", 0)
    total   = gmsa + smsa + regular

    if total == 0:
        return []

    managed_pct = int((gmsa + smsa) / total * 100)

    # Only flag if managed service accounts are not widely adopted
    if managed_pct >= 50:
        return [Finding(
            id=CHECK_ID,
            title=f"gMSA Adoption: {managed_pct}% of Service Accounts are Managed",
            severity=Severity.INFO,
            description=(
                f"Domain has {gmsa} gMSA(s), {smsa} sMSA(s), and {regular} regular user "
                f"service account(s) — {managed_pct}% managed. "
                "Managed accounts eliminate static passwords and reduce Kerberoasting risk."
            ),
            remediation_type="MANUAL",
            remediation_impact="",
        )]

    sev = Severity.MEDIUM if managed_pct < 25 else Severity.LOW
    return [Finding(
        id=CHECK_ID,
        title=f"Low gMSA Adoption — {managed_pct}% of Service Accounts are Managed",
        severity=sev,
        description=(
            f"Only {managed_pct}% of service accounts ({gmsa} gMSA + {smsa} sMSA of {total} total) "
            "use managed service account types with automatic password rotation. "
            f"The remaining {regular} regular user service accounts carry static, manually-managed passwords."
        ),
        remediation=(
            "Migrate regular user service accounts to Group Managed Service Accounts (gMSA) "
            "where the hosting application supports it. gMSA eliminates Kerberoast risk and "
            "removes the need for manual password rotation."
        ),
        remediation_ps=(
            "# Prerequisites — install KDS Root Key (once per forest):\n"
            "Add-KdsRootKey -EffectiveImmediately\n\n"
            "# Create a gMSA:\n"
            "New-ADServiceAccount -Name 'gMSA_MyService' "
            "-DNSHostName 'myservice.domain.com' "
            "-PrincipalsAllowedToRetrieveManagedPassword 'webserver01$'"
        ),
        references=[
            "https://learn.microsoft.com/en-us/windows-server/security/group-managed-service-accounts/",
            "CIS Windows Server 2025 Benchmark v1.0.0 — Section 2",
        ],
        remediation_type="MANUAL",
        remediation_impact="Migrating to gMSA requires application support and KDS root key deployment. Test each service individually before migration.",
    )]
