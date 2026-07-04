"""GPO-005: AppLocker / WDAC Configuration

Checks whether application allowlisting is configured on high-value systems.
Without allowlisting, any executable or script can run under any user context,
making lateral movement and persistence trivial.

Detection approach:
A. LDAP GPO scan: search all GPO containers for:
   - AppLocker CSE GUIDs in `gPCMachineExtensionNames`:
     {D02B1F72-3407-48AE-BA88-E8213C6761F1} (AppLocker)
   - WDAC policies: look for GPOs delivering a CI policy binary
     (typically via registry or file path)
   Check which OUs these GPOs are linked to (especially DC OU, admin OUs)

B. PS: `Get-AppLockerPolicy -Effective -ErrorAction SilentlyContinue`
   on the PDC Emulator to check effective policy.
   An empty policy (no rule collections) = not configured.

C. LDAP: check if any GPO linked to `OU=Domain Controllers,<domain_dn>`
   contains AppLocker / WDAC settings.

Severity:
- HIGH:   No allowlisting on Domain Controllers
- HIGH:   No allowlisting on admin/PAW OUs
- MEDIUM: No allowlisting on any servers
- INFO:   AppLocker in audit mode only (not enforce mode)

Note: WDAC (Windows Defender Application Control) is the preferred modern
approach. AppLocker can be bypassed in many configurations.

References:
- https://learn.microsoft.com/en-us/windows/security/threat-protection/
  windows-defender-application-control/wdac-and-applocker-overview
"""

from __future__ import annotations

CHECK_ID    = "GPO-005"
CHECK_TITLE = "AppLocker / WDAC Configuration"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

APPLOCKER_CSE_GUID = "{D02B1F72-3407-48AE-BA88-E8213C6761F1}"


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop

        $dom   = Get-ADDomain -Current LocalComputer
        $domDN = $dom.DistinguishedName
        $dcOU  = "OU=Domain Controllers,$domDN"
        $gpBase = "CN=Policies,CN=System,$domDN"

        # Collect all GPOs with gPCMachineExtensionNames
        $gpos = @(Get-ADObject -SearchBase $gpBase `
            -Filter {objectClass -eq "groupPolicyContainer"} `
            -Properties displayName,gPCMachineExtensionNames -ErrorAction Stop)

        $APPLOCKER_GUID = "{D02B1F72-3407-48AE-BA88-E8213C6761F1}"
        # WDAC / CI policy extension GUID
        $WDAC_GUID      = "{4BCD6CDE-777B-48B6-9804-43568E23545D}"

        # Build set of AppLocker/WDAC-enabled GPO DNs
        $alGPODNs   = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $wdacGPODNs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($gpo in $gpos) {
            $ext = $gpo.gPCMachineExtensionNames
            if ($ext -match [regex]::Escape($APPLOCKER_GUID))  { [void]$alGPODNs.Add($gpo.DistinguishedName) }
            if ($ext -match [regex]::Escape($WDAC_GUID))       { [void]$wdacGPODNs.Add($gpo.DistinguishedName) }
        }

        # Map linked GPOs per OU
        $dcHasAL   = $false
        $dcHasWDAC = $false
        $anyAL     = $alGPODNs.Count -gt 0
        $anyWDAC   = $wdacGPODNs.Count -gt 0

        $soms = @(Get-ADObject -Filter {gpLink -like "*"} -Properties gpLink,distinguishedName -ErrorAction SilentlyContinue)
        foreach ($som in $soms) {
            if (-not $som.gpLink) { continue }
            # Extract GPO GUIDs from gpLink
            $guids = [regex]::Matches($som.gpLink, '\{([0-9A-Fa-f-]+)\}') | ForEach-Object { $_.Groups[1].Value }
            foreach ($guid in $guids) {
                $gpoDN = "CN=$guid,$gpBase"
                if ($som.DistinguishedName -eq $dcOU) {
                    if ($alGPODNs.Contains($gpoDN))   { $dcHasAL   = $true }
                    if ($wdacGPODNs.Contains($gpoDN)) { $dcHasWDAC = $true }
                }
            }
        }

        # Effective AppLocker policy on local system (PDC Emulator runs this check)
        $effectiveRules = 0
        $auditOnly      = $false
        try {
            $alp = Get-AppLockerPolicy -Effective -ErrorAction Stop
            foreach ($rc in $alp.RuleCollections) {
                $effectiveRules += $rc.Count
                if ($rc.EnforcementMode -eq "AuditOnly") { $auditOnly = $true }
            }
        } catch {}

        [PSCustomObject]@{
            AnyAppLocker   = $anyAL
            AnyWDAC        = $anyWDAC
            DCHasAppLocker = $dcHasAL
            DCHasWDAC      = $dcHasWDAC
            EffectiveRules = $effectiveRules
            AuditOnly      = $auditOnly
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

    any_al      = bool(data.get("AnyAppLocker", False))
    any_wdac    = bool(data.get("AnyWDAC", False))
    dc_has_al   = bool(data.get("DCHasAppLocker", False))
    dc_has_wdac = bool(data.get("DCHasWDAC", False))
    eff_rules   = int(data.get("EffectiveRules", 0))
    audit_only  = bool(data.get("AuditOnly", False))

    dc_protected = dc_has_al or dc_has_wdac
    any_protected = any_al or any_wdac

    if not any_protected:
        findings.append(Finding(
            id=CHECK_ID,
            title="No Application Allowlisting (AppLocker / WDAC) Detected",
            severity=Severity.MEDIUM,
            description=(
                "No Group Policy Objects contain AppLocker or WDAC (Windows Defender Application Control) "
                "settings. Without application allowlisting, any executable, script, or DLL can run under "
                "any user context — making lateral movement, persistence, and living-off-the-land attacks "
                "trivial. Domain Controllers are particularly exposed."
            ),
            remediation=(
                "Deploy WDAC policies (preferred over AppLocker) via GPO to all OUs, "
                "starting with Domain Controllers and privileged admin workstations. "
                "Begin in audit mode to baseline, then switch to enforce mode."
            ),
            remediation_ps=(
                "# Create a WDAC base policy:\n"
                "New-CIPolicy -Level Publisher -FilePath C:\\policy.xml -UserPEs\n"
                "ConvertFrom-CIPolicy -XmlFilePath C:\\policy.xml -BinaryFilePath C:\\policy.bin\n\n"
                "# Deploy via GPO:\n"
                "# Computer Config → Administrative Templates → System → Device Guard"
            ),
            references=[
                "https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-defender-application-control/wdac-and-applocker-overview",
                "MITRE ATT&CK T1218",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))
    elif not dc_protected:
        findings.append(Finding(
            id=CHECK_ID,
            title="Application Allowlisting Not Applied to Domain Controllers OU",
            severity=Severity.MEDIUM,
            description=(
                "AppLocker or WDAC is present in the domain but no policy is linked to the "
                "Domain Controllers OU. DCs are the highest-value targets and should have the "
                "strictest application control policies. An attacker who gains code execution "
                "on a DC without allowlisting can run arbitrary tools (mimikatz, DCSync utilities)."
            ),
            remediation=(
                "Link an AppLocker or WDAC GPO directly to the 'OU=Domain Controllers' container. "
                "Use a whitelist-only policy that permits only signed OS binaries and admin tools."
            ),
            remediation_ps=(
                "# Apply WDAC policy to DC OU via GPO:\n"
                "# Computer Config → Administrative Templates → System → Device Guard →\n"
                "# 'Deploy Windows Defender Application Control'"
            ),
            references=[
                "https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-defender-application-control/wdac-and-applocker-overview",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if any_al and not any_wdac and eff_rules > 0 and not audit_only:
        findings.append(Finding(
            id=CHECK_ID,
            title="Only AppLocker Deployed — WDAC Recommended",
            severity=Severity.LOW,
            description=(
                "AppLocker is deployed but WDAC is not. AppLocker can be bypassed via multiple "
                "well-known techniques (e.g., writable paths, DLL hijacking, COM bypass). "
                "WDAC provides kernel-enforced policy that is significantly harder to bypass."
            ),
            remediation="Migrate from AppLocker to WDAC for stronger enforcement guarantees.",
            references=[
                "https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-defender-application-control/wdac-and-applocker-overview",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if audit_only and eff_rules > 0:
        findings.append(Finding(
            id=CHECK_ID,
            title="AppLocker Policy in Audit Mode Only (Not Enforced)",
            severity=Severity.MEDIUM,
            description=(
                "The effective AppLocker policy is in audit mode, which logs policy violations "
                "but does not block execution. Audit mode provides no protection — attackers can "
                "run any application while generating event log entries that may go unnoticed."
            ),
            remediation=(
                "Review AppLocker audit logs to identify legitimate applications, update rules "
                "to allow them, then switch enforcement mode from 'Audit Only' to 'Enforce'."
            ),
            remediation_ps=(
                "# Switch AppLocker to enforce mode via GPO:\n"
                "# Computer Config → Windows Settings → Security Settings → Application Control Policies\n"
                "# → AppLocker → Right-click each rule collection → Properties → Enforcement: Configured → Enforce rules"
            ),
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
