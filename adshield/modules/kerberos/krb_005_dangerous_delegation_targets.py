"""KRB-005: Dangerous Constrained Delegation Targets

Cross-references all constrained delegation entries (msDS-AllowedToDelegateTo)
against the list of Domain Controller hostnames and flags accounts that are
delegating to high-value service classes on DCs.

High-value service classes on DCs:
  ldap, cifs, host, gc, krbtgt, rpc, dns, drs

Attack path: An attacker who compromises the delegating account can use
S4U2Proxy to impersonate any user (including Domain Admins) when accessing
the target service — effectively gaining Domain Admin.

Detection approach:
1. Collect all DC hostnames (from LDAP or PS: Get-ADDomainController -Filter *)
2. Collect all accounts with msDS-AllowedToDelegateTo set
3. For each delegation entry (SPN format: service/hostname[:port]):
   - Parse the service class and target hostname
   - If target hostname resolves to a DC AND service class is in DANGEROUS_SERVICES
     → flag as CRITICAL
   - If target is a DC (any service class) → flag as HIGH
   - If service class is in DANGEROUS_SERVICES on any non-DC → flag as MEDIUM

LDAP filter:
  (msDS-AllowedToDelegateTo=*)
  + Get-ADDomainController -Filter * | Select HostName

References:
- https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained
"""

from __future__ import annotations
import textwrap

CHECK_ID    = "KRB-005"
CHECK_TITLE = "Dangerous Constrained Delegation Targets"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

DANGEROUS_SERVICES = {"ldap", "cifs", "host", "gc", "krbtgt", "rpc", "dns", "drs"}


def _get_dc_hostnames(ctx: CheckContext) -> set[str]:
    """Return a lowercase set of DC hostnames via PowerShell."""
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        Get-ADDomainController -Filter * |
            Select-Object -ExpandProperty HostName
    """).strip()
    try:
        result = ctx.ps.run(script, as_json=True)
    except Exception:
        return set()
    if isinstance(result, str):
        result = [result]
    if not isinstance(result, list):
        return set()
    # Normalize: strip trailing dot, lowercase, also add just the short name
    hostnames: set[str] = set()
    for h in result:
        if not h:
            continue
        fqdn = h.rstrip(".").lower()
        hostnames.add(fqdn)
        hostnames.add(fqdn.split(".")[0])  # short hostname
    return hostnames


def _parse_spn(spn: str) -> tuple[str, str]:
    """Parse 'service/host:port' → (service_class, hostname)."""
    svc_part = spn.split("/", 1)
    if len(svc_part) < 2:
        return spn.lower(), ""
    svc   = svc_part[0].lower()
    host  = svc_part[1].split(":")[0].split("/")[0].lower().rstrip(".")
    return svc, host


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        dc_hosts = _get_dc_hostnames(ctx)
    except Exception:
        dc_hosts = set()

    try:
        accounts = ctx.ldap.search(
            "(msDS-AllowedToDelegateTo=*)",
            attributes=["sAMAccountName", "msDS-AllowedToDelegateTo"],
        )
    except Exception as exc:
        return [Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — check error",
            severity=Severity.INFO,
            description=f"Could not query delegation targets: {exc}",
            remediation_type="MANUAL",
            remediation_impact="",
        )]

    critical_entries: list[str] = []
    high_entries:     list[str] = []
    medium_entries:   list[str] = []

    for acct in accounts:
        sam     = acct.get("sAMAccountName", acct.get("dn", "?"))
        targets = acct.get("msDS-AllowedToDelegateTo", [])
        if isinstance(targets, str):
            targets = [targets]

        for spn in targets:
            svc, host = _parse_spn(spn)
            is_dc     = host in dc_hosts
            is_danger = svc in DANGEROUS_SERVICES
            label     = f"{sam} → {spn}"

            if is_dc and is_danger:
                critical_entries.append(label)
            elif is_dc:
                high_entries.append(label)
            elif is_danger:
                medium_entries.append(label)

    if critical_entries:
        findings.append(Finding(
            id=CHECK_ID,
            title="Constrained Delegation to Dangerous Services on Domain Controllers",
            severity=Severity.CRITICAL,
            description=(
                f"{len(critical_entries)} delegation entry/entries target high-value service classes "
                "(ldap, cifs, host, gc, krbtgt, rpc, dns, drs) on Domain Controllers. "
                "An attacker who compromises the delegating account can use S4U2Proxy to impersonate "
                "any domain user — including Domain Admins — against the DC service, "
                "achieving effective Domain Admin access."
            ),
            affected_objects=critical_entries,
            remediation=(
                "Remove delegation targets pointing to DC services. Use RBCD scoped to "
                "only the specific non-DC service the account legitimately needs to delegate to."
            ),
            remediation_ps=(
                "# Remove a delegation target:\n"
                "Set-ADUser -Identity samName "
                "-ServicePrincipalNames @{Remove='ldap/DC01.corp.local'}"
            ),
            references=[
                "MITRE ATT&CK T1134.001",
                "https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained",
            ],
            remediation_type="MANUAL",
            remediation_impact="Removing delegation targets to DCs may break application authentication — each entry must be reviewed with the application owner before removal.",
        ))

    if high_entries:
        findings.append(Finding(
            id=CHECK_ID,
            title="Constrained Delegation Targeting Domain Controllers",
            severity=Severity.HIGH,
            description=(
                f"{len(high_entries)} delegation entry/entries target Domain Controller hostnames "
                "(non-dangerous service classes). Any delegation to a DC should be treated with "
                "high scrutiny — legitimate use cases are rare."
            ),
            affected_objects=high_entries,
            remediation=(
                "Verify each delegation target. Remove any DC targets that are not strictly necessary. "
                "Consider migrating to RBCD with explicit service scoping."
            ),
            remediation_ps=(
                "# View and audit delegation targets:\n"
                "Get-ADUser -Identity samName -Properties msDS-AllowedToDelegateTo"
            ),
            references=[
                "https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained",
            ],
            remediation_type="MANUAL",
            remediation_impact="Removing DC delegation targets requires validation that no legitimate service depends on delegating to the DC — manual review per entry required.",
        ))

    if medium_entries:
        findings.append(Finding(
            id=CHECK_ID,
            title="Constrained Delegation to Dangerous Service Classes (Non-DC)",
            severity=Severity.MEDIUM,
            description=(
                f"{len(medium_entries)} delegation entry/entries target dangerous service classes "
                "(ldap, cifs, host, etc.) on non-DC hosts. Compromising the delegating account "
                "allows impersonating any user against those services."
            ),
            affected_objects=medium_entries,
            remediation=(
                "Audit whether these delegation targets are required. Scope delegation to the "
                "minimum necessary services and consider RBCD instead."
            ),
            remediation_ps=(
                "Get-ADUser -Filter {msDS-AllowedToDelegateTo -like '*'} "
                "-Properties msDS-AllowedToDelegateTo"
            ),
            references=[
                "https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained",
            ],
            remediation_type="MANUAL",
            remediation_impact="Removing or restricting delegation targets on non-DC hosts requires confirming service dependencies — each SPN entry needs individual review.",
        ))

    return findings
