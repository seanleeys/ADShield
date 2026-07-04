"""INF-002: Domain Controllers

Audits Domain Controller configuration and security posture.

Sub-checks:
A. Single DC: only one DC in the domain → no redundancy, SPOF
   If that DC fails during an incident, domain recovery is extremely complex.

B. Legacy OS on DCs: DCs running Windows Server < 2016
   - 2008 / 2008 R2 / 2012 / 2012 R2 → end of life, missing security fixes
   Flag: objectClass=computer + userAccountControl SERVER_TRUST_ACCOUNT bit
   + operatingSystem attribute matching legacy patterns

C. Domain/Forest Functional Level:
   - Domain functional level < 2016: missing Protected Users, Kerberos
     armoring (FAST), KDC claims, and other security features
   - Forest functional level < 2016: missing privileged access management
   LDAP: domain object, attribute msDS-Behavior-Version
   Values: 0=2000, 1=2003,2=2003Interim,3=2008,4=2008R2,5=2012,6=2012R2,7=2016

D. FSMO roles: report which servers hold each FSMO role (Info)
   PS: Get-ADDomain + Get-ADForest → RIDMaster, PDCEmulator, InfrastructureMaster,
       SchemaMaster, DomainNamingMaster

E. RODC Password Replication Policy:
   Check msDS-RevealOnDemandGroup and msDS-NeverRevealGroup on RODC objects.
   Flag if msDS-RevealOnDemandGroup contains privileged groups.

LDAP filter for DCs:
  (&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))
  Attributes: sAMAccountName, operatingSystem, operatingSystemVersion,
              dNSHostName, msDS-IsGC, msDS-IsRODC

Severity:
- CRITICAL: single DC in domain
- HIGH:     DC running EOL OS
- MEDIUM:   functional level < 2016
"""

from __future__ import annotations

CHECK_ID    = "INF-002"
CHECK_TITLE = "Domain Controllers"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

LEGACY_OS_PATTERNS = [
    "2008", "2003", "2000", "Windows NT",
]

FL_2016 = 7   # msDS-Behavior-Version value for 2016


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop

        $dom   = Get-ADDomain -Current LocalComputer
        $domDN = $dom.DistinguishedName

        # All DCs
        $dcs = @(Get-ADDomainController -Filter * -ErrorAction Stop)
        $dcNames = $dcs | ForEach-Object { $_.HostName }

        # Legacy OS check
        $legacyPatterns = @("2008","2003","2000","Windows NT","2012")
        $legacyDCs = @($dcs | Where-Object {
            $os = $_.OperatingSystem
            $os -and ($legacyPatterns | Where-Object { $os -match $_ })
        } | ForEach-Object { "$($_.HostName) - $($_.OperatingSystem)" })

        # Functional levels
        $domFL    = [int]($dom.DomainMode -as [int])
        # Get numeric value from enum string
        $domFLNum = switch ($dom.DomainMode.ToString()) {
            "Windows2016Domain"    { 7 }
            "Windows2012R2Domain"  { 6 }
            "Windows2012Domain"    { 5 }
            "Windows2008R2Domain"  { 4 }
            "Windows2008Domain"    { 3 }
            "Windows2003Domain"    { 2 }
            default                { -1 }
        }
        $forest    = Get-ADForest -ErrorAction SilentlyContinue
        $forestFLNum = -1
        if ($forest) {
            $forestFLNum = switch ($forest.ForestMode.ToString()) {
                "Windows2016Forest"    { 7 }
                "Windows2012R2Forest"  { 6 }
                "Windows2012Forest"    { 5 }
                "Windows2008R2Forest"  { 4 }
                "Windows2008Forest"    { 3 }
                "Windows2003Forest"    { 2 }
                default                { -1 }
            }
        }

        # FSMO roles
        $fsmo = [PSCustomObject]@{
            PDCEmulator          = $dom.PDCEmulator
            RIDMaster            = $dom.RIDMaster
            InfrastructureMaster = $dom.InfrastructureMaster
            SchemaMaster         = if ($forest) { $forest.SchemaMaster } else { "N/A" }
            DomainNamingMaster   = if ($forest) { $forest.DomainNamingMaster } else { "N/A" }
        }

        # RODC with privileged groups in RevealOnDemandGroup
        $sensitiveRIDs = @("512","519","518","544","548","549","550","551")
        $domSID = $dom.DomainSID.Value
        $sensitiveGroupDNs = @{}
        foreach ($rid in $sensitiveRIDs) {
            $g = Get-ADGroup -Filter "objectSid -eq '$domSID-$rid'" -ErrorAction SilentlyContinue
            if ($g) { $sensitiveGroupDNs[$g.DistinguishedName] = $g.Name }
        }

        $rodcRisk = [System.Collections.Generic.List[string]]::new()
        $rodcs = @($dcs | Where-Object { $_.IsReadOnly })
        foreach ($rodc in $rodcs) {
            $obj = Get-ADObject $rodc.ComputerObjectDN `
                -Properties "msDS-RevealOnDemandGroup" -ErrorAction SilentlyContinue
            if (-not $obj) { continue }
            foreach ($dn in @($obj."msDS-RevealOnDemandGroup")) {
                if ($sensitiveGroupDNs.ContainsKey($dn)) {
                    $rodcRisk.Add("$($rodc.HostName) has $($sensitiveGroupDNs[$dn]) in RevealOnDemandGroup")
                }
            }
        }

        [PSCustomObject]@{
            TotalDCs      = $dcs.Count
            DCNames       = @($dcNames)
            LegacyDCs     = @($legacyDCs)
            DomainFLNum   = $domFLNum
            DomainFLName  = $dom.DomainMode.ToString()
            ForestFLNum   = $forestFLNum
            ForestFLName  = if ($forest) { $forest.ForestMode.ToString() } else { "Unknown" }
            FSMO          = $fsmo
            RODCRisk      = @($rodcRisk)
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

    total_dcs  = int(data.get("TotalDCs", 0))
    dc_names   = _list(data.get("DCNames"))
    legacy_dcs = _list(data.get("LegacyDCs"))
    dom_fl     = int(data.get("DomainFLNum", -1))
    dom_fl_str = data.get("DomainFLName", "Unknown")
    fst_fl     = int(data.get("ForestFLNum", -1))
    fst_fl_str = data.get("ForestFLName", "Unknown")
    fsmo       = data.get("FSMO") or {}
    rodc_risk  = _list(data.get("RODCRisk"))

    if total_dcs == 1:
        findings.append(Finding(
            id=CHECK_ID,
            title="Single Domain Controller — No Redundancy",
            severity=Severity.MEDIUM,
            description=(
                "The domain has only one Domain Controller. A single DC is a single point of failure: "
                "if it becomes unavailable during an incident (ransomware, hardware failure, or remediation), "
                "the entire domain becomes inaccessible. Recovery from a single-DC failure requires "
                "DSRM mode restoration, which is complex and time-consuming under incident conditions."
            ),
            affected_objects=dc_names,
            remediation=(
                "Promote at least one additional server as a Domain Controller. "
                "Ensure the second DC holds a copy of all FSMO roles or can seize them if needed."
            ),
            remediation_ps=(
                "# Promote additional DC:\n"
                "Install-WindowsFeature AD-Domain-Services -IncludeManagementTools\n"
                "Install-ADDSDomainController -DomainName corp.local -Credential (Get-Credential)"
            ),
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if legacy_dcs:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Domain Controllers Running End-of-Life Operating System ({len(legacy_dcs)} DC(s))",
            severity=Severity.HIGH,
            description=(
                f"{len(legacy_dcs)} Domain Controller(s) are running Windows Server 2012 R2 or older. "
                "End-of-life operating systems no longer receive security updates, leaving DCs exposed "
                "to unpatched vulnerabilities. Legacy DCs also limit domain functional level capabilities "
                "and may not support modern Kerberos armoring, Protected Users, or LAPS."
            ),
            affected_objects=legacy_dcs,
            remediation=(
                "Upgrade or replace legacy DCs with Windows Server 2019 or 2022. "
                "After upgrading, raise the domain and forest functional levels."
            ),
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if dom_fl < FL_2016 and dom_fl >= 0:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Domain Functional Level Below Windows Server 2016 (current: {dom_fl_str})",
            severity=Severity.MEDIUM,
            description=(
                f"The domain functional level is '{dom_fl_str}' (level {dom_fl}), below Windows Server 2016 (level 7). "
                "DFL 2016 enables: Protected Users group Kerberos protections, Kerberos FAST armoring, "
                "KDC claims and compound authentication, and Privileged Access Management (PAM) features. "
                "Lower DFLs are also required for the Recycle Bin and are incompatible with some LAPS features."
            ),
            remediation=(
                "After upgrading all DCs to Windows Server 2016+, raise the domain functional level: "
                "Set-ADDomainMode -Identity corp.local -DomainMode Windows2016Domain"
            ),
            remediation_ps="Set-ADDomainMode -Identity $env:USERDNSDOMAIN -DomainMode Windows2016Domain",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if fst_fl < FL_2016 and fst_fl >= 0:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Forest Functional Level Below Windows Server 2016 (current: {fst_fl_str})",
            severity=Severity.LOW,
            description=(
                f"The forest functional level is '{fst_fl_str}' (level {fst_fl}), below Windows Server 2016. "
                "Forest functional level 2016 enables the Privileged Access Management (PAM) feature "
                "for time-based shadow principals and is required for some modern security features."
            ),
            remediation="Set-ADForestMode -Identity corp.local -ForestMode Windows2016Forest",
            remediation_ps="Set-ADForestMode -Identity (Get-ADForest).Name -ForestMode Windows2016Forest",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if rodc_risk:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"RODC Password Replication Policy Includes Privileged Groups ({len(rodc_risk)} RODC(s))",
            severity=Severity.HIGH,
            description=(
                f"{len(rodc_risk)} Read-Only Domain Controller(s) have privileged group(s) in their "
                "Allowed Password Replication Policy (msDS-RevealOnDemandGroup). If an RODC is compromised, "
                "the attacker can extract cached credentials for privileged accounts including Domain Admins."
            ),
            affected_objects=rodc_risk,
            remediation=(
                "Remove privileged groups (Domain Admins, Enterprise Admins, etc.) from the RODC's "
                "Allowed Password Replication Policy. Only add specific service accounts needed at that site."
            ),
            remediation_ps=(
                "# Review RODC PRP:\n"
                "Get-ADDomainControllerPasswordReplicationPolicyUsage -Identity <RODC> -AuthenticatedAccounts"
            ),
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    # FSMO info finding
    if fsmo:
        fsmo_list = [
            f"PDC Emulator: {fsmo.get('PDCEmulator', 'N/A')}",
            f"RID Master: {fsmo.get('RIDMaster', 'N/A')}",
            f"Infrastructure Master: {fsmo.get('InfrastructureMaster', 'N/A')}",
            f"Schema Master: {fsmo.get('SchemaMaster', 'N/A')}",
            f"Domain Naming Master: {fsmo.get('DomainNamingMaster', 'N/A')}",
        ]
        findings.append(Finding(
            id=CHECK_ID,
            title=f"FSMO Role Holders — {total_dcs} Domain Controller(s)",
            severity=Severity.INFO,
            description=f"Domain has {total_dcs} Domain Controller(s). FSMO role assignments are listed below.",
            affected_objects=fsmo_list,
            remediation="",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
