r"""GPO-006: Audit Policy Gaps

Verifies that the domain has adequate security event logging configured
via Advanced Audit Policy. Missing audit categories mean attackers can
operate without generating detectable log entries.

Required audit categories (Success + Failure unless noted):
  Account Logon         → Kerberos AS/TGS requests, credential validation
  Account Management    → User/group creation, modification, deletion
  Directory Service     → AD object access, changes (requires SACL)
  Logon/Logoff          → Interactive/network logons
  Privilege Use         → Use of sensitive privileges (SeDebugPrivilege, etc.)
  Policy Change         → Audit policy changes, trust modifications
  Object Access         → File/registry access (requires SACL on objects)
  Process Creation      → Command line logging (detects living-off-the-land)

Detection:
  PS on PDC Emulator:
    auditpol /get /category:* /r   → CSV output
  Parse: SubCategory, InclusionSetting (Success, Failure, Success and Failure, No Auditing)

  Also check: Process Creation command line logging
    HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
    ProcessCreationIncludeCmdLine_Enabled = 1

Severity:
- HIGH:   Account Logon or Account Management not audited
- HIGH:   Directory Service not audited (blind to AD changes)
- MEDIUM: Privilege Use or Policy Change not audited
- LOW:    Object Access or Process Creation not audited

References:
- https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/
  security-best-practices/audit-policy-recommendations
"""

from __future__ import annotations

CHECK_ID    = "GPO-006"
CHECK_TITLE = "Audit Policy Gaps"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

REQUIRED_CATEGORIES = {
    "Account Logon":       (Severity.HIGH,   "Kerberos/NTLM authentication events"),
    "Account Management":  (Severity.HIGH,   "User/group creation and modification"),
    "DS Access":           (Severity.HIGH,   "Active Directory object access"),
    "Logon/Logoff":        (Severity.MEDIUM, "Interactive and network logon events"),
    "Privilege Use":       (Severity.MEDIUM, "Sensitive privilege usage"),
    "Policy Change":       (Severity.MEDIUM, "Audit and trust policy modifications"),
    "Object Access":       (Severity.LOW,    "File and registry object access"),
    "Detailed Tracking":   (Severity.LOW,    "Process creation with command line"),
}


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $pdc = (Get-ADDomain -Current LocalComputer).PDCEmulator

        # Run auditpol on PDC emulator, get CSV output
        $csv = Invoke-Command -ComputerName $pdc -ScriptBlock {
            auditpol /get /category:* /r
        } -ErrorAction Stop

        # Parse CSV: columns are Machine Name, Policy Target, Subcategory, Subcategory GUID,
        # Inclusion Setting, Exclusion Setting
        # Category rows have empty Subcategory
        $categories = @{}
        $lines = $csv | Where-Object { $_ -match ',' }
        foreach ($line in $lines | Select-Object -Skip 1) {
            $cols = $line -split ','
            if ($cols.Count -lt 5) { continue }
            $subcat  = $cols[2].Trim()
            $setting = $cols[4].Trim()
            if ($subcat -and $setting) {
                $categories[$subcat] = $setting
            }
        }

        # Category → representative subcategories (used for mapping)
        $catMap = @{
            "Account Logon"      = @("Kerberos Authentication Service","Kerberos Service Ticket Operations","Credential Validation")
            "Account Management" = @("User Account Management","Security Group Management","Computer Account Management")
            "DS Access"          = @("Directory Service Access","Directory Service Changes")
            "Logon/Logoff"       = @("Logon","Logoff","Account Lockout")
            "Privilege Use"      = @("Sensitive Privilege Use","Non Sensitive Privilege Use")
            "Policy Change"      = @("Audit Policy Change","Authentication Policy Change")
            "Object Access"      = @("File System","Registry","Handle Manipulation")
            "Detailed Tracking"  = @("Process Creation","Process Termination")
        }

        $results = @{}
        foreach ($cat in $catMap.Keys) {
            $best = "No Auditing"
            foreach ($sub in $catMap[$cat]) {
                if ($categories.ContainsKey($sub)) {
                    $s = $categories[$sub]
                    if ($s -eq "Success and Failure") { $best = $s; break }
                    elseif ($s -in @("Success","Failure") -and $best -eq "No Auditing") { $best = $s }
                }
            }
            $results[$cat] = $best
        }

        # Check command-line audit registry on PDC
        $cmdLine = Invoke-Command -ComputerName $pdc -ScriptBlock {
            (Get-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" `
                -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue
            ).ProcessCreationIncludeCmdLine_Enabled
        } -ErrorAction SilentlyContinue

        [PSCustomObject]@{
            Categories     = $results
            CmdLineEnabled = ($cmdLine -eq 1)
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

    categories     = data.get("Categories") or {}
    cmd_line_on    = bool(data.get("CmdLineEnabled", False))

    # Group gaps by severity
    high_gaps:   list[str] = []
    medium_gaps: list[str] = []
    low_gaps:    list[str] = []

    CATEGORY_SEVERITY = {
        "Account Logon":      Severity.HIGH,
        "Account Management": Severity.HIGH,
        "DS Access":          Severity.HIGH,
        "Logon/Logoff":       Severity.MEDIUM,
        "Privilege Use":      Severity.MEDIUM,
        "Policy Change":      Severity.MEDIUM,
        "Object Access":      Severity.LOW,
        "Detailed Tracking":  Severity.LOW,
    }

    for cat, sev in CATEGORY_SEVERITY.items():
        setting = categories.get(cat, "No Auditing")
        if setting != "Success and Failure":
            label = f"{cat}: {setting}"
            if sev == Severity.HIGH:
                high_gaps.append(label)
            elif sev == Severity.MEDIUM:
                medium_gaps.append(label)
            else:
                low_gaps.append(label)

    if high_gaps:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Critical Audit Categories Not Fully Configured ({len(high_gaps)} gaps)",
            severity=Severity.MEDIUM,
            description=(
                f"{len(high_gaps)} high-priority audit category/categories are not set to "
                "'Success and Failure' on the PDC Emulator. Missing Account Logon, Account Management, "
                "or Directory Service auditing creates blind spots that prevent detection of "
                "credential attacks, account manipulation, and AD object changes."
            ),
            affected_objects=high_gaps,
            remediation=(
                "Configure Advanced Audit Policy via GPO or auditpol.exe to enable "
                "'Success and Failure' for all listed categories."
            ),
            remediation_ps=(
                "# Set audit policy via auditpol (run on each DC):\n"
                "auditpol /set /category:\"Account Logon\" /success:enable /failure:enable\n"
                "auditpol /set /category:\"Account Management\" /success:enable /failure:enable\n"
                "auditpol /set /subcategory:\"Directory Service Changes\" /success:enable /failure:enable\n\n"
                "# Or configure via GPO:\n"
                "# Computer Config → Windows Settings → Security Settings → Advanced Audit Policy"
            ),
            references=[
                "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations",
                "MITRE ATT&CK T1562.002",
            ],
            remediation_type="AUTO",
            remediation_impact="Enables missing audit categories on the local DC. Run on all DCs or deploy via GPO for domain-wide coverage.",
        ))

    if medium_gaps:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Recommended Audit Categories Not Configured ({len(medium_gaps)} gaps)",
            severity=Severity.MEDIUM,
            description=(
                f"{len(medium_gaps)} recommended audit category/categories are not set to "
                "'Success and Failure'. Missing Logon/Logoff, Privilege Use, or Policy Change "
                "auditing reduces visibility into privilege escalation and lateral movement."
            ),
            affected_objects=medium_gaps,
            remediation=(
                "Enable 'Success and Failure' for all listed audit categories via GPO or auditpol."
            ),
            remediation_ps=(
                "auditpol /set /category:\"Logon/Logoff\" /success:enable /failure:enable\n"
                "auditpol /set /category:\"Privilege Use\" /success:enable /failure:enable\n"
                "auditpol /set /category:\"Policy Change\" /success:enable /failure:enable"
            ),
            references=[
                "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations",
            ],
            remediation_type="AUTO",
            remediation_impact="Enables missing audit categories on the local DC. Run on all DCs or deploy via GPO for domain-wide coverage.",
        ))

    if low_gaps:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Optional Audit Categories Not Configured ({len(low_gaps)} gaps)",
            severity=Severity.LOW,
            description=(
                f"{len(low_gaps)} recommended-but-optional audit category/categories are not fully configured. "
                "Object Access and Process Creation auditing improve detection of file/registry access "
                "and living-off-the-land techniques."
            ),
            affected_objects=low_gaps,
            remediation="Enable Object Access and Process Creation auditing where feasible.",
            remediation_ps=(
                "auditpol /set /category:\"Object Access\" /success:enable /failure:enable\n"
                "auditpol /set /category:\"Detailed Tracking\" /success:enable /failure:enable"
            ),
            references=[],
            remediation_type="AUTO",
            remediation_impact="Enables missing audit categories on the local DC. Run on all DCs or deploy via GPO for domain-wide coverage.",
        ))

    if not cmd_line_on:
        findings.append(Finding(
            id=CHECK_ID,
            title="Process Creation Command-Line Logging Not Enabled",
            severity=Severity.MEDIUM,
            description=(
                "The 'ProcessCreationIncludeCmdLine_Enabled' registry value is not set on the PDC Emulator. "
                "Without command-line logging, Event ID 4688 (Process Creation) records do not include "
                "the full command line — attackers running PowerShell, cmd.exe, or LOLBins cannot be "
                "reconstructed from logs alone."
            ),
            remediation=(
                "Enable command-line logging via GPO: Computer Configuration → Administrative Templates → "
                "System → Audit Process Creation → 'Include command line in process creation events' → Enabled."
            ),
            remediation_ps=(
                "# Enable via registry (apply to all DCs via GPO):\n"
                "Set-ItemProperty -Path 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit' "
                "-Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord"
            ),
            references=[
                "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing",
            ],
            remediation_type="AUTO",
            remediation_impact="Enables command-line argument logging in process creation events (Event ID 4688) via registry key.",
        ))

    return findings
