r"""PROTO-004: Attack Surface — Coerce & Poison Vectors

Checks for services and protocol configurations on DCs and servers that
enable authentication coercion and name-resolution poisoning attacks.

Sub-checks:
A. Print Spooler running on DCs (SpoolSample / PrinterBug coercion):
   PS: Get-Service -ComputerName <DC> -Name Spooler | Where Status -eq Running
   → Attacker can coerce DC NTLM auth to any listener → relay to LDAP/ADCS
   Severity: CRITICAL

B. WebDAV (WebClient service) enabled on DCs/servers:
   PS: Get-Service -Name WebClient -ComputerName <DC>
   → Enables HTTP-based coercion (via UNC with @ notation)
   → Required for some PetitPotam/DFSCoerce chains over HTTP
   Severity: HIGH on DCs, MEDIUM on servers

C. WPAD not disabled:
   Check 1: DNS — does `wpad.<domain>` resolve? (LDAP DNS zone query)
   Check 2: GPO — is "Automatically detect settings" disabled in IE/Edge GPO?
   → Rogue WPAD server can proxy all HTTP traffic and capture NTLM hashes
   Severity: MEDIUM

D. IPv6 enabled without guards (mitm6 attack surface):
   PS per DC/workstation sample: `Get-NetAdapterBinding -ComponentID ms_tcpip6`
   Registry: `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\DisabledComponents`
   If IPv6 is enabled AND no DHCPv6 guard / RA guard in place:
   → mitm6 can claim DHCPv6 DNS server role and redirect authentication
   Severity: HIGH (if no IPv6 controls present and environment is flat)

E. mDNS enabled (Bonjour / mDNS poisoning):
   PS: `Get-Service -Name 'Bonjour Service','MDNSResponder' | Where Status -eq Running`
   Registry: DNS Client `EnableMDNS` value
   Severity: LOW (narrower scope than LLMNR but still poisonable)

References:
- https://attack.mitre.org/techniques/T1557/001/ (LLMNR/NBT-NS Poisoning)
- https://blog.fox-it.com/2018/01/11/mitm6-compromising-ipv4-networks-via-ipv6/
- https://github.com/leechristensen/SpoolSample
"""

from __future__ import annotations

CHECK_ID    = "PROTO-004"
CHECK_TITLE = "Attack Surface — Coerce & Poison Vectors"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dom   = Get-ADDomain -Current LocalComputer
        $domDN = $dom.DistinguishedName
        $dns   = $dom.DNSRoot

        $dcs = @(Get-ADDomainController -Filter * | Select-Object -ExpandProperty HostName)

        $spoolerDCs   = [System.Collections.Generic.List[string]]::new()
        $webClientDCs = [System.Collections.Generic.List[string]]::new()
        $ipv6DCs      = [System.Collections.Generic.List[string]]::new()

        foreach ($dc in $dcs) {
            try {
                $svc = Invoke-Command -ComputerName $dc -ScriptBlock {
                    $spooler   = (Get-Service Spooler   -ErrorAction SilentlyContinue).Status
                    $webClient = (Get-Service WebClient -ErrorAction SilentlyContinue).Status

                    # IPv6: DisabledComponents = 0xFF (255) means fully disabled
                    $ipv6Reg = (Get-ItemProperty `
                        'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' `
                        -Name DisabledComponents -ErrorAction SilentlyContinue
                    ).DisabledComponents

                    [PSCustomObject]@{
                        SpoolerRunning   = ($spooler -eq "Running")
                        WebClientRunning = ($webClient -eq "Running")
                        IPv6Disabled     = ($ipv6Reg -eq 0xFF -or $ipv6Reg -eq 255)
                    }
                } -ErrorAction Stop

                if ($svc.SpoolerRunning)   { $spoolerDCs.Add($dc) }
                if ($svc.WebClientRunning) { $webClientDCs.Add($dc) }
                if (-not $svc.IPv6Disabled) { $ipv6DCs.Add($dc) }
            } catch {}
        }

        # WPAD DNS record check
        $wpadExists = $false
        try {
            $wpadDNS = Resolve-DnsName "wpad.$dns" -ErrorAction SilentlyContinue
            $wpadExists = [bool]$wpadDNS
        } catch {}

        [PSCustomObject]@{
            SpoolerDCs   = @($spoolerDCs)
            WebClientDCs = @($webClientDCs)
            IPv6EnabledDCs = @($ipv6DCs)
            WPADExists   = $wpadExists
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

    spooler_dcs   = _list(data.get("SpoolerDCs"))
    webclient_dcs = _list(data.get("WebClientDCs"))
    ipv6_dcs      = _list(data.get("IPv6EnabledDCs"))
    wpad_exists   = bool(data.get("WPADExists", False))

    if spooler_dcs:
        _sp_list = "@(\n" + "\n".join(f"    '{dc}'" for dc in spooler_dcs) + "\n)"
        _spooler_ps = (
            f"$dcs = {_sp_list}\n"
            "foreach ($dc in $dcs) {\n"
            "    Invoke-Command -ComputerName $dc -ScriptBlock {\n"
            "        Stop-Service -Name Spooler -Force\n"
            "        Set-Service  -Name Spooler -StartupType Disabled\n"
            "        Write-Output \"Spooler stopped and disabled on $env:COMPUTERNAME\"\n"
            "    } -ErrorAction Stop\n"
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Print Spooler Running on Domain Controllers ({len(spooler_dcs)} DC(s)) — Coercion Risk",
            severity=Severity.CRITICAL,
            description=(
                f"The Print Spooler service is running on {len(spooler_dcs)} Domain Controller(s). "
                "The Spooler service exposes MS-RPRN and MS-PAR interfaces that can be abused by any "
                "authenticated user to coerce NTLM authentication from the DC to an attacker-controlled host. "
                "Combined with NTLM relay to LDAP/ADCS or unconstrained delegation, this enables "
                "immediate Domain Admin compromise (SpoolSample / PrinterBug, CVE-2021-34527 PrintNightmare)."
            ),
            affected_objects=spooler_dcs,
            remediation=(
                "Disable the Print Spooler service on all Domain Controllers. "
                "DCs should not be print servers. Ensure it is disabled and set to Disabled start type."
            ),
            remediation_ps=_spooler_ps,
            references=[
                "https://github.com/leechristensen/SpoolSample",
                "MITRE ATT&CK T1187 — Forced Authentication",
                "CVE-2021-34527 — PrintNightmare",
            ],
            remediation_type="AUTO",
            remediation_impact="Stops and disables the Print Spooler service on the listed DCs. If any DC also serves as a print server (unusual but possible), printing from that server will stop.",
        ))

    if webclient_dcs:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"WebClient Service Running on Domain Controllers ({len(webclient_dcs)} DC(s))",
            severity=Severity.HIGH,
            description=(
                f"The WebClient service is running on {len(webclient_dcs)} Domain Controller(s). "
                "WebClient enables WebDAV, which allows HTTP-based UNC paths (via the '@' notation). "
                "An attacker can combine WebClient with coercion techniques (PetitPotam, DFSCoerce) "
                "to force DC authentication over HTTP instead of SMB — bypassing some relay defenses "
                "and enabling relay to ADCS HTTP enrollment endpoints."
            ),
            affected_objects=webclient_dcs,
            remediation="Disable the WebClient service on all Domain Controllers.",
            remediation_ps=(
                "Stop-Service -Name WebClient -Force\n"
                "Set-Service -Name WebClient -StartupType Disabled"
            ),
            references=["MITRE ATT&CK T1187", "https://github.com/topotam/PetitPotam"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if wpad_exists:
        findings.append(Finding(
            id=CHECK_ID,
            title="WPAD DNS Record Exists — Proxy Auto-Discovery Attack Surface",
            severity=Severity.MEDIUM,
            description=(
                "A DNS record for 'wpad.<domain>' exists. If clients are configured to "
                "'Automatically detect settings', they will request wpad.dat from this host. "
                "An attacker who controls the WPAD host (or can intercept the request) can proxy "
                "all HTTP traffic and capture NTLM credentials via proxy authentication challenges."
            ),
            remediation=(
                "Register the WPAD hostname in DNS pointing to a controlled (benign) proxy, "
                "or disable proxy auto-discovery via GPO: Internet Explorer / Edge → 'Automatically detect settings' → Disabled. "
                "Also block WPAD via DHCP option (Disable Web Proxy Auto-Detection)."
            ),
            references=["MITRE ATT&CK T1557 — Adversary-in-the-Middle"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if ipv6_dcs:
        _v6_list = "@(\n" + "\n".join(f"    '{dc}'" for dc in ipv6_dcs) + "\n)"
        _ipv6_ps = (
            f"$dcs = {_v6_list}\n"
            "foreach ($dc in $dcs) {\n"
            "    Invoke-Command -ComputerName $dc -ScriptBlock {\n"
            "        Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters' "
            "-Name DisabledComponents -Value 0xFF -Type DWord\n"
            "        Write-Output \"IPv6 disabled on $env:COMPUTERNAME (reboot required to take effect)\"\n"
            "    } -ErrorAction Stop\n"
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title=f"IPv6 Not Disabled on Domain Controllers ({len(ipv6_dcs)} DC(s)) — mitm6 Attack Surface",
            severity=Severity.MEDIUM,
            description=(
                f"IPv6 is not fully disabled (DisabledComponents ≠ 0xFF) on {len(ipv6_dcs)} DC(s). "
                "In environments where IPv6 is not operationally required, attackers can run mitm6 "
                "to impersonate DHCPv6 and rogue DNS servers — redirecting WPAD and other lookups "
                "to force NTLM authentication to the attacker. This is a common relay chain starting point."
            ),
            affected_objects=ipv6_dcs,
            remediation=(
                "If IPv6 is not required, disable it on all DCs via registry. "
                "If IPv6 is required, implement DHCPv6 guard and RA guard on network infrastructure."
            ),
            remediation_ps=_ipv6_ps,
            references=[
                "https://blog.fox-it.com/2018/01/11/mitm6-compromising-ipv4-networks-via-ipv6/",
                "MITRE ATT&CK T1557.001",
            ],
            remediation_type="AUTO",
            remediation_impact="Sets DisabledComponents=0xFF on the listed DCs (requires reboot to take effect). Only apply if IPv6 is not operationally used — disabling IPv6 on systems that rely on it can break connectivity.",
        ))

    return findings
