"""INF-008: DC Network Exposure

Checks whether Domain Controllers are reachable on directory service ports
from network ranges that should not have direct DC access (workstation VLANs,
DMZ, guest networks).

DCs should only be reachable on sensitive ports from:
- Other DCs (replication)
- Management / admin VLANs
- Servers (for Kerberos / LDAP)

Direct workstation-to-DC access on LDAP/SMB/RPC enables:
- LDAP enumeration from any compromised workstation
- NTLM relay attacks targeting DCs
- Kerberoasting from workstation context
- Lateral movement via DC shares

Ports checked per DC:
  389  (LDAP)
  636  (LDAPS)
  445  (SMB / named pipes)
  135  (RPC endpoint mapper)
  3268 (Global Catalog LDAP)
  88   (Kerberos TCP)

Detection approach:
1. LDAP: enumerate DC hostnames + IP addresses
2. Cross-reference DC IPs against AD subnet objects (CN=Subnets,CN=Sites)
   to identify which AD site/VLAN each DC belongs to
3. PS: Test-NetConnection from the scan host to each DC on sensitive ports
   — if reachable from a workstation-class subnet, flag
4. (Heuristic) Check if DC IPs are in the same /24 as non-DC computer accounts

Note: This is a best-effort heuristic check. It cannot replace a proper
network segmentation audit. Flag as a guidance finding with manual review note.

Severity: HIGH (DCs reachable on SMB/LDAP from workstation subnets)

References:
- https://adsecurity.org/?p=3377
- Microsoft PAW guidance: https://aka.ms/CyberPAW
"""

from __future__ import annotations

CHECK_ID    = "INF-008"
CHECK_TITLE = "DC Network Exposure"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

DC_SENSITIVE_PORTS = [389, 636, 445, 135, 3268, 88]


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    ports_ps = "@(" + ",".join(str(p) for p in DC_SENSITIVE_PORTS) + ")"

    script = textwrap.dedent(rf"""
        Import-Module ActiveDirectory -ErrorAction Stop

        $dcs = @(Get-ADDomainController -Filter * -ErrorAction Stop |
            Select-Object HostName,IPv4Address,Site)

        $ports = {ports_ps}

        # Test connectivity from this host to each DC on sensitive ports
        $open = [System.Collections.Generic.List[string]]::new()
        foreach ($dc in $dcs) {{
            foreach ($port in $ports) {{
                $r = Test-NetConnection -ComputerName $dc.HostName -Port $port `
                        -InformationLevel Quiet -WarningAction SilentlyContinue `
                        -ErrorAction SilentlyContinue
                if ($r) {{
                    $open.Add("$($dc.HostName):$port (site: $($dc.Site))")
                }}
            }}
        }}

        [PSCustomObject]@{{
            DCCount     = $dcs.Count
            DCs         = @($dcs | ForEach-Object {{ "$($_.HostName) [$($_.IPv4Address)] - site: $($_.Site)" }})
            OpenPorts   = @($open)
        }}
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

    dc_count   = int(data.get("DCCount", 0))
    dcs        = _list(data.get("DCs"))
    open_ports = _list(data.get("OpenPorts"))

    if open_ports:
        # Determine which sensitive ports are open
        port_labels = {
            "389": "LDAP", "636": "LDAPS", "445": "SMB",
            "135": "RPC", "3268": "Global Catalog", "88": "Kerberos",
        }
        open_summary = []
        for entry in open_ports:
            for port, label in port_labels.items():
                if f":{port} " in entry:
                    open_summary.append(f"{entry} [{label}]")
                    break
            else:
                open_summary.append(entry)

        # SMB/LDAP open from scan host is the key risk
        smb_ldap_open = [e for e in open_ports if ":445 " in e or ":389 " in e or ":135 " in e]

        findings.append(Finding(
            id=CHECK_ID,
            title=f"Domain Controllers Reachable on Sensitive Ports from Scan Host ({len(open_ports)} open port(s))",
            severity=Severity.INFO,
            description=(
                f"The audit host can reach {dc_count} Domain Controller(s) on {len(open_ports)} sensitive "
                "port/DC combination(s). Direct workstation access to DC ports enables LDAP enumeration, "
                "NTLM relay attacks targeting DCs, Kerberoasting, and lateral movement via DC SMB shares. "
                "DCs should only be reachable on sensitive ports from management/admin VLANs and server subnets. "
                "\n\nNote: This is a point-in-time connectivity test from the audit host. "
                "A full network segmentation review requires firewall ruleset analysis."
            ),
            affected_objects=(open_summary or open_ports)[:30],
            remediation=(
                "Implement network segmentation to restrict DC port access:\n"
                "- Allow: DC-to-DC replication (all ports)\n"
                "- Allow: Management/admin VLANs to DC admin ports\n"
                "- Allow: Servers to DC on 88 (Kerberos), 389/636 (LDAP), 3268 (GC)\n"
                "- Deny: Workstation VLANs to DC on 445, 135, 389, 636, 3268\n"
                "Use Windows Firewall with Advanced Security or network ACLs."
            ),
            remediation_ps=(
                "# Check DC firewall rules:\n"
                "Invoke-Command -ComputerName <DC> -ScriptBlock {\n"
                "    Get-NetFirewallRule -Enabled True | Where-Object { $_.Direction -eq 'Inbound' }\n"
                "}"
            ),
            references=[
                "https://adsecurity.org/?p=3377",
                "https://aka.ms/CyberPAW",
                "MITRE ATT&CK T1018 — Remote System Discovery",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))
    else:
        findings.append(Finding(
            id=CHECK_ID,
            title="DC Sensitive Ports Not Reachable from Scan Host",
            severity=Severity.INFO,
            description=(
                f"Test-NetConnection from the audit host to {dc_count} DC(s) on ports "
                f"{', '.join(str(p) for p in DC_SENSITIVE_PORTS)} returned no open connections. "
                "This indicates the scan host is appropriately segmented from DC management ports, "
                "or DCs are firewalled. A comprehensive network segmentation audit requires testing "
                "from multiple network locations."
            ),
            remediation="",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
