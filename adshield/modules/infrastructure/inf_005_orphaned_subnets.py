"""INF-005: Orphaned AD Subnets

Finds subnets in AD Sites and Services that have no siteObject assignment.

When a client's IP address matches an unassigned subnet, the DC locator
assigns the client to a random site, potentially routing Kerberos and LDAP
traffic across WAN links to a distant DC. This:
- Increases authentication latency (potentially hours for branch offices)
- May route credentials across unencrypted WAN segments
- Causes DCLocator to log "A DC in the closest site could not be found"

LDAP approach:
  Base: CN=Subnets,CN=Sites,<configNC>
  Filter: (objectClass=subnet)
  Attributes: cn (the subnet CIDR), siteObject (linked site DN)

Flag any subnet object where siteObject is null/empty.

Additional info: fetch the linked site name from siteObject DN for context.

Severity:
- MEDIUM: orphaned subnets present (operational + security hygiene)
- LOW:    single orphaned subnet in a small environment

Also report total subnet count and coverage percentage as an Info finding.

References:
- https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/
  understanding-active-directory-site-topology
"""

from __future__ import annotations

CHECK_ID    = "INF-005"
CHECK_TITLE = "Orphaned AD Subnets"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $configNC    = (Get-ADRootDSE).configurationNamingContext
        $subnetBase  = "CN=Subnets,CN=Sites,$configNC"

        $subnets = @(Get-ADObject -SearchBase $subnetBase `
            -Filter {objectClass -eq "subnet"} `
            -Properties cn,siteObject -ErrorAction SilentlyContinue)

        $orphaned = @($subnets | Where-Object { -not $_.siteObject } |
            ForEach-Object { $_.cn })

        [PSCustomObject]@{
            Total    = $subnets.Count
            Orphaned = @($orphaned)
        }
    """).strip()

    findings: list[Finding] = []
    try:
        data = ctx.ps.run(script, as_json=True)
    except Exception as exc:
        return [Finding(id=CHECK_ID, title=f"{CHECK_TITLE} — check error",
                        severity=Severity.INFO, description=str(exc),
                        remediation_type="MANUAL", remediation_impact="")]

    if not data or not isinstance(data, dict):
        return []

    def _list(v) -> list:
        if not v:
            return []
        return [v] if isinstance(v, str) else list(v)

    total    = int(data.get("Total", 0))
    orphaned = _list(data.get("Orphaned"))

    if orphaned:
        sev = Severity.MEDIUM if len(orphaned) > 1 else Severity.LOW
        subnets = [a.split(" (")[0].strip() if " (" in a else a.strip() for a in orphaned]
        subnet_lines = "\n".join(f"    '{s}'" for s in subnets)
        bulk_ps = (
            f"# Remove {len(subnets)} orphaned AD subnet(s) with no site assignment:\n"
            f"$subnets = @(\n{subnet_lines}\n)\n"
            "foreach ($sub in $subnets) {\n"
            "    Remove-ADReplicationSubnet -Identity $sub -Confirm:$false\n"
            '    Write-Output "Removed subnet: $sub"\n'
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Orphaned AD Subnets with No Site Assignment ({len(orphaned)} subnet(s))",
            severity=sev,
            description=(
                f"{len(orphaned)} of {total} subnet object(s) in AD Sites and Services have no "
                "siteObject assignment. Clients matching these subnets will be placed in a random AD site "
                "by DC Locator, potentially routing Kerberos and LDAP authentication across WAN links "
                "to geographically distant DCs. This increases authentication latency and may expose "
                "credentials on untrusted network segments."
            ),
            affected_objects=orphaned[:30],
            remediation=(
                "Assign each subnet to the appropriate AD site via Active Directory Sites and Services: "
                "Sites and Services → Sites → Subnets → right-click subnet → Properties → Site."
            ),
            remediation_ps=bulk_ps,
            references=[
                "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/understanding-active-directory-site-topology",
            ],
            remediation_type="AUTO",
            remediation_impact=f"Removes {len(subnets)} AD subnet(s) that have no site assignment and are causing routing/replication confusion.",
        ))

    if total > 0:
        pct = (total - len(orphaned)) / total * 100
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Subnet Coverage: {pct:.0f}% ({total - len(orphaned)}/{total} subnets assigned to sites)",
            severity=Severity.INFO,
            description=f"{total} total subnet objects; {len(orphaned)} unassigned.",
            remediation="",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
