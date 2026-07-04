r"""INF-001: DNS & Infrastructure

Checks DNS configuration for security risks and infrastructure misconfigurations.

Sub-checks:
A. Wildcard DNS records: *.domain.com A/CNAME records
   → Any hostname resolves to attacker-controlled IP if the real host doesn't exist
   → Enables phishing, MITM, NTLM relay targeting
   LDAP: query DNS zone partitions for records of type A with name='*'
   Zones stored in: DC=<zone>,CN=MicrosoftDNS,DC=DomainDnsZones,<domain_dn>
   Filter: (&(objectClass=dnsNode)(dc=*)(!(dc=@)))
   Attributes: dc, dnsRecord

B. LLMNR enabled (guidance):
   Link-Local Multicast Name Resolution — if enabled on workstations,
   Responder can poison queries and capture NTLM hashes.
   Controlled by GPO: Turn off multicast name resolution (LLMNR)
   Path: Computer\Admin Templates\Network\DNS Client
   Detection: check if GPO disabling LLMNR is linked to workstation OUs

C. NetBIOS-NS (NBT-NS) guidance:
   Legacy NetBIOS name resolution — poisonable via NBNSpoof/Responder.
   Disabled per-NIC (registry) or via DHCP option 001 scope option.
   GPO-based detection is complex; flag as guidance if no obvious mitigating GPO found.

LDAP DNS zone query:
  Base: DC=<fqdn>,CN=MicrosoftDNS,DC=DomainDnsZones,<domain_dn>
  Filter: (&(objectClass=dnsNode)(dc=\2a))  → dc='*' (wildcard)

Severity:
- HIGH:   Wildcard DNS records present
- MEDIUM: No GPO evidence of LLMNR/NBT-NS being disabled
"""

from __future__ import annotations

CHECK_ID    = "INF-001"
CHECK_TITLE = "DNS & Infrastructure"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dom   = Get-ADDomain -Current LocalComputer
        $domDN = $dom.DistinguishedName
        $dns   = $dom.DNSRoot

        # --- Wildcard DNS records ---
        # DNS zones are in: DC=<zone>,CN=MicrosoftDNS,DC=DomainDnsZones,<domainDN>
        $dnsBase = "DC=$dns,CN=MicrosoftDNS,DC=DomainDnsZones,$domDN"
        $wildcards = @()
        try {
            $wildcards = @(Get-ADObject -SearchBase $dnsBase `
                -Filter {(objectClass -eq "dnsNode") -and (dc -eq "*")} `
                -Properties dc,dnsRecord -ErrorAction SilentlyContinue |
                Select-Object -ExpandProperty DistinguishedName)
        } catch {}

        # --- LLMNR disabling GPO ---
        # LLMNR is disabled by registry value: HKLM\Software\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast = 0
        # GPO stores this as registry.pol — look for GPOs with this CSE or registry extension
        # Heuristic: check if any GPO displayName suggests LLMNR or "name resolution"
        $gpBase = "CN=Policies,CN=System,$domDN"
        $allGPOs = @(Get-ADObject -SearchBase $gpBase `
            -Filter {objectClass -eq "groupPolicyContainer"} `
            -Properties displayName,gPCMachineExtensionNames -ErrorAction SilentlyContinue)

        # Check GPO registry CSE GUID: {35378EAC-683F-11D2-A89A-00C04FBBCFA2}
        $REG_CSE = "{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"
        $hasLLMNRGPO = $false
        foreach ($gpo in $allGPOs) {
            $ext = $gpo.gPCMachineExtensionNames
            # Check for registry CSE AND name hint
            if ($ext -match [regex]::Escape($REG_CSE)) {
                $name = $gpo.displayName
                if ($name -match 'LLMNR|multicast|name.?resolut|network.?security|hardening|baseline') {
                    $hasLLMNRGPO = $true; break
                }
            }
        }

        [PSCustomObject]@{
            WildcardRecords = @($wildcards)
            HasLLMNRGPO     = $hasLLMNRGPO
            TotalGPOs       = $allGPOs.Count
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

    wildcards    = _list(data.get("WildcardRecords"))
    has_llmnr    = bool(data.get("HasLLMNRGPO", False))

    if wildcards:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Wildcard DNS Records Present ({len(wildcards)} zone(s))",
            severity=Severity.HIGH,
            description=(
                f"{len(wildcards)} DNS zone(s) contain wildcard ('*') A or CNAME records. "
                "Wildcard records cause any unresolvable hostname to resolve to the wildcard IP. "
                "An attacker can exploit this for NTLM relay by causing victims to authenticate "
                "to attacker-controlled hosts, or for phishing via rogue internal hostnames."
            ),
            affected_objects=wildcards[:20],
            remediation=(
                "Remove wildcard DNS records unless they serve a documented business purpose. "
                "If required, restrict them to specific zones and monitor for abuse."
            ),
            remediation_ps=(
                "# List wildcard records in DNS zone:\n"
                "Get-DnsServerResourceRecord -ZoneName corp.local -Name '*'\n\n"
                "# Remove wildcard A record:\n"
                "Remove-DnsServerResourceRecord -ZoneName corp.local -Name '*' -RRType A -RecordData <IP>"
            ),
            references=["MITRE ATT&CK T1557 — Adversary-in-the-Middle"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if not has_llmnr:
        _llmnr_ps = (
            "$gpoName = 'ADShield - Disable LLMNR'\n"
            "$existing = Get-GPO -Name $gpoName -ErrorAction SilentlyContinue\n"
            "if (-not $existing) { $null = New-GPO -Name $gpoName } else { Write-Output \"GPO already exists — updating\" }\n"
            "Set-GPRegistryValue -Name $gpoName `\n"
            "    -Key 'HKLM\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient' `\n"
            "    -ValueName EnableMulticast -Type DWord -Value 0\n"
            "$domDN = (Get-ADDomain).DistinguishedName\n"
            "try {\n"
            "    New-GPLink -Name $gpoName -Target $domDN -LinkEnabled Yes -ErrorAction Stop\n"
            "} catch {\n"
            "    Set-GPLink -Name $gpoName -Target $domDN -LinkEnabled Yes\n"
            "}\n"
            "Write-Output \"GPO '$gpoName' created and linked to domain root — LLMNR will be disabled after next Group Policy refresh\""
        )
        findings.append(Finding(
            id=CHECK_ID,
            title="No GPO Evidence of LLMNR Being Disabled",
            severity=Severity.MEDIUM,
            description=(
                "Link-Local Multicast Name Resolution (LLMNR) does not appear to be disabled via Group Policy. "
                "LLMNR allows attackers running Responder to intercept name resolution queries and capture "
                "NTLM hashes from any host on the same network segment. Combined with NBT-NS poisoning, "
                "this is one of the most common initial access and credential capture techniques in AD environments."
            ),
            remediation=(
                "Disable LLMNR via GPO: Computer Configuration → Administrative Templates → "
                "Network → DNS Client → 'Turn off multicast name resolution' → Enabled. "
                "Apply to all workstation and server OUs."
            ),
            remediation_ps=_llmnr_ps,
            references=["MITRE ATT&CK T1557.001 — LLMNR/NBT-NS Poisoning"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    findings.append(Finding(
        id=CHECK_ID,
        title="NetBIOS-NS (NBT-NS) — Manual Review Required",
        severity=Severity.INFO,
        description=(
            "NetBIOS Name Service (NBT-NS) poisoning cannot be reliably detected via LDAP or GPO enumeration. "
            "NBT-NS is disabled per network interface via DHCP option 001 or registry. "
            "If NBT-NS is not disabled, Responder can capture NTLM credentials from broadcast queries. "
            "Manual verification is required: check DHCP scope options and NIC settings on all hosts."
        ),
        remediation=(
            "Disable NBT-NS via DHCP scope option 001 = 0x2 on all DHCP scopes, "
            "or via registry: HKLM\\System\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces\\<NIC>\\NetbiosOptions = 2."
        ),
        references=["MITRE ATT&CK T1557.001"],
        remediation_type="MANUAL",
        remediation_impact="",
    ))

    return findings
