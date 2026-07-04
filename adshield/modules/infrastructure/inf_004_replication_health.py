"""INF-004: Replication Health

Audits AD replication topology for security and availability issues.

Sub-checks:
A. Site count: single AD site means all DCs are treated as equidistant
   → authentication traffic may cross WAN links; also a sign of poor planning

B. Site link replication intervals: links with interval > 180 minutes
   (3 hours) cause excessive replication lag — security changes (password
   resets, account disables) take hours to propagate, increasing exposure window

C. nTDSDSA objects: count of DC replication objects vs actual DC computer
   accounts; orphaned nTDSDSA objects indicate decommissioned DCs that
   were not properly cleaned up (dcpromo /forceremoval aftermath)

D. Replication failures: PS repadmin /showrepl or Get-ADReplicationFailure
   → persistent failures indicate partitioned DCs

LDAP approach:
  Sites: CN=Sites,<configNC> → count direct children with objectClass=site
  Site links: CN=IP,CN=Inter-Site Transports,CN=Sites,<configNC>
             filter (objectClass=siteLink), attr: replInterval
  nTDSDSA: filter (&(objectClass=nTDSDSA)) in config NC
  DC computer accounts: filter in domain NC

PS for replication failures:
  Get-ADReplicationFailure -Target <domain> -Scope Domain

Severity:
- HIGH:   Replication failures detected (persistent)
- MEDIUM: Site link interval > 180 minutes
- MEDIUM: Orphaned nTDSDSA objects detected
- LOW:    Single site (if environment is multi-location)
"""

from __future__ import annotations

CHECK_ID    = "INF-004"
CHECK_TITLE = "Replication Health"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

MAX_REPL_INTERVAL_MINUTES = 180


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop

        $dom      = Get-ADDomain -Current LocalComputer
        $configNC = (Get-ADRootDSE).configurationNamingContext
        $sitesBase = "CN=Sites,$configNC"

        # Site count
        $sites = @(Get-ADObject -SearchBase $sitesBase -Filter {objectClass -eq "site"} `
            -Properties name -ErrorAction SilentlyContinue)

        # Site links with high replication interval
        $linkBase = "CN=IP,CN=Inter-Site Transports,$sitesBase"
        $slowLinks = @(Get-ADObject -SearchBase $linkBase `
            -Filter {objectClass -eq "siteLink"} `
            -Properties name,replInterval -ErrorAction SilentlyContinue |
            Where-Object { [int]($_.replInterval) -gt 180 } |
            ForEach-Object { "$($_.Name) - interval: $($_.replInterval) min" })

        # nTDSDSA count vs DC computer accounts
        $ntdsCount = @(Get-ADObject -Filter {objectClass -eq "nTDSDSA"} `
            -SearchBase $configNC -ErrorAction SilentlyContinue).Count
        $dcCount   = @(Get-ADDomainController -Filter * -ErrorAction SilentlyContinue).Count
        $orphanNTDS = [Math]::Max(0, $ntdsCount - $dcCount)

        # Replication failures
        $replFailures = [System.Collections.Generic.List[string]]::new()
        try {
            $failures = @(Get-ADReplicationFailure -Target $dom.DNSRoot -Scope Domain `
                -ErrorAction Stop)
            foreach ($f in $failures) {
                $replFailures.Add("$($f.Server) → $($f.Partner): $($f.FailureCount) failure(s), last error: $($f.LastError)")
            }
        } catch {}

        [PSCustomObject]@{
            SiteCount     = $sites.Count
            SiteNames     = @($sites | ForEach-Object { $_.Name })
            SlowLinks     = @($slowLinks)
            OrphanedNTDS  = $orphanNTDS
            NTDSCount     = $ntdsCount
            DCCount       = $dcCount
            ReplFailures  = @($replFailures)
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

    site_count    = int(data.get("SiteCount", 0))
    slow_links    = _list(data.get("SlowLinks"))
    orphaned_ntds = int(data.get("OrphanedNTDS", 0))
    ntds_count    = int(data.get("NTDSCount", 0))
    dc_count      = int(data.get("DCCount", 0))
    repl_failures = _list(data.get("ReplFailures"))

    if repl_failures:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Active Directory Replication Failures Detected ({len(repl_failures)} partner(s))",
            severity=Severity.HIGH,
            description=(
                f"{len(repl_failures)} DC replication partner(s) are reporting failures. "
                "Replication failures mean security-critical changes (password resets, account disables, "
                "group policy updates) are not propagating to all DCs. An attacker can exploit this by "
                "targeting the stale DC for pass-the-hash or by forcing authentication to the out-of-sync DC."
            ),
            affected_objects=repl_failures[:20],
            remediation=(
                "Investigate and resolve replication failures using 'repadmin /showrepl' and 'repadmin /replsummary'. "
                "Common causes: network connectivity, DNS misconfiguration, USN rollback."
            ),
            remediation_ps=(
                "# Show replication summary:\n"
                "repadmin /replsummary\n\n"
                "# Force replication:\n"
                "repadmin /syncall /AdeP"
            ),
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if slow_links:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Site Links with Excessive Replication Interval ({len(slow_links)} link(s) > {MAX_REPL_INTERVAL_MINUTES}min)",
            severity=Severity.MEDIUM,
            description=(
                f"{len(slow_links)} inter-site replication link(s) have a replication interval exceeding "
                f"{MAX_REPL_INTERVAL_MINUTES} minutes. High replication intervals delay propagation of "
                "security-critical AD changes (account lockouts, password resets, group membership changes) "
                "across sites, increasing the window of exposure."
            ),
            affected_objects=slow_links[:20],
            remediation=(
                f"Reduce site link replication intervals to {MAX_REPL_INTERVAL_MINUTES} minutes or less. "
                "Configure via Active Directory Sites and Services → Inter-Site Transports → IP → <link> → Properties."
            ),
            remediation_ps=(
                "# Set site link interval:\n"
                "Set-ADReplicationSiteLink -Identity 'DefaultIPSiteLink' -ReplicationFrequencyInMinutes 60"
            ),
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if orphaned_ntds > 0:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Orphaned nTDSDSA Objects Detected ({orphaned_ntds} excess object(s))",
            severity=Severity.MEDIUM,
            description=(
                f"There are {ntds_count} nTDSDSA objects (replication metadata) but only {dc_count} "
                "active Domain Controllers. Orphaned nTDSDSA objects are typically left behind after "
                "forceful DC demotion (dcpromo /forceremoval). They cause replication warnings, "
                "mislead DC enumeration, and represent dirty metadata that should be cleaned."
            ),
            remediation=(
                "Use 'ntdsutil' metadata cleanup or 'repadmin /removelingeringobjects' to remove stale "
                "nTDSDSA entries. Run 'dcdiag /test:topology' to identify the orphaned objects."
            ),
            remediation_ps=(
                "# Identify orphaned DCs:\n"
                "repadmin /showrepl * /csv | ConvertFrom-Csv | Where-Object { $_.\"Number of Failures\" -gt 0 }"
            ),
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if site_count == 1:
        findings.append(Finding(
            id=CHECK_ID,
            title="Single AD Site Configured",
            severity=Severity.LOW,
            description=(
                "The domain has only one AD site. In a multi-location environment, a single site causes "
                "all DCs to be treated as equidistant, which can route Kerberos and LDAP authentication "
                "traffic across WAN links. This increases authentication latency and may expose "
                "credentials in transit."
            ),
            remediation=(
                "Create additional AD sites for each physical location and configure subnet objects to "
                "map IP ranges to the correct site. Configure site links with appropriate costs and intervals."
            ),
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
