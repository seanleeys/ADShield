r"""KRB-008: Kerberos Ticket Lifetime Policy

Audits the domain Kerberos policy for excessively long ticket lifetimes,
which extend the window of opportunity for ticket theft and replay attacks.

Policy settings (Default Domain Policy → Computer > Windows Settings >
Security Settings > Account Policies > Kerberos Policy):

  MaxTicketAge           — TGT lifetime (default 10 h)
  MaxRenewAge            — Maximum renewable lifetime (default 7 days)
  MaxServiceAge          — Service ticket lifetime (default 600 min / 10 h)
  MaxClockSkew           — Clock tolerance (default 5 min)
  EnforceUserLogonRestrictions — Should be enabled

Thresholds:
  MaxTicketAge   > 10 h   → MEDIUM (Golden Ticket persistence window)
  MaxRenewAge    > 7 days → MEDIUM
  MaxServiceAge  > 600 min→ LOW
  MaxClockSkew   > 5 min  → LOW
  EnforceUserLogonRestrictions = disabled → MEDIUM

LDAP approach:
  Domain NC: fetch msDS-Other-Settings (for newer Kerberos settings)
  LDAP: (objectClass=domain) → kerbMinPwdAge, etc. are NOT stored in LDAP
  PS: Get-ADDefaultDomainPasswordPolicy doesn't include Kerberos settings

  Best approach: Read from SYSVOL GPO files or PS:
  [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
    .GetDirectoryEntry() → doesn't have Kerberos policy directly

  Actual location: Default Domain Policy GPO SYSVOL file
    \\<domain>\SYSVOL\<domain>\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}
    \MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf
  Parse [Kerberos Policy] section from this INF file.

References:
- https://learn.microsoft.com/en-us/windows/security/threat-protection/
  security-policy-settings/kerberos-policy
"""

from __future__ import annotations

CHECK_ID    = "KRB-008"
CHECK_TITLE = "Kerberos Ticket Lifetime Policy"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

DEFAULT_DDP_GUID = "{31B2F340-016D-11D2-945F-00C04FB984F9}"

# Thresholds (in minutes where applicable)
MAX_TICKET_AGE_HOURS = 10       # MaxTicketAge
MAX_RENEW_AGE_DAYS   = 7        # MaxRenewAge
MAX_SERVICE_AGE_MIN  = 600      # MaxServiceAge
MAX_CLOCK_SKEW_MIN   = 5        # MaxClockSkew


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    """Read the Default Domain Policy GptTmpl.inf via PowerShell and parse Kerberos Policy."""
    script = textwrap.dedent(f"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dom     = Get-ADDomain -Current LocalComputer
        $sysvol  = "\\\\$($dom.DNSRoot)\\SYSVOL\\$($dom.DNSRoot)\\Policies\\{DEFAULT_DDP_GUID}"
        $infPath = Join-Path $sysvol "MACHINE\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf"

        if (-not (Test-Path $infPath)) {{
            [PSCustomObject]@{{ Error = "GptTmpl.inf not found at $infPath" }}
            return
        }}

        # Parse INI-style file — find [Kerberos Policy] section
        $content = Get-Content $infPath -Encoding Unicode -ErrorAction Stop
        $inSection = $false
        $krb = @{{}}
        foreach ($line in $content) {{
            if ($line -match '^\\[Kerberos Policy\\]') {{
                $inSection = $true
                continue
            }}
            if ($inSection -and $line -match '^\\[') {{
                break
            }}
            if ($inSection -and $line -match '^(\\w+)\\s*=\\s*(.+)$') {{
                $krb[$Matches[1]] = $Matches[2].Trim()
            }}
        }}

        [PSCustomObject]@{{
            MaxTicketAge  = if ($krb.ContainsKey('MaxTicketAge'))  {{ [int]$krb['MaxTicketAge'] }}  else {{ $null }}
            MaxRenewAge   = if ($krb.ContainsKey('MaxRenewAge'))   {{ [int]$krb['MaxRenewAge'] }}   else {{ $null }}
            MaxServiceAge = if ($krb.ContainsKey('MaxServiceAge')) {{ [int]$krb['MaxServiceAge'] }} else {{ $null }}
            MaxClockSkew  = if ($krb.ContainsKey('MaxClockSkew'))  {{ [int]$krb['MaxClockSkew'] }}  else {{ $null }}
            TicketValidateClient = if ($krb.ContainsKey('TicketValidateClient')) {{ [int]$krb['TicketValidateClient'] }} else {{ $null }}
            Error         = $null
        }}
    """).strip()

    findings: list[Finding] = []
    try:
        data = ctx.ps.run(script, as_json=True)
    except Exception as exc:
        return [Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — check error",
            severity=Severity.INFO,
            description=f"Could not read Kerberos policy from SYSVOL: {exc}",
            remediation_type="MANUAL",
            remediation_impact="",
        )]

    if not data or not isinstance(data, dict):
        return []

    if data.get("Error"):
        return [Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — SYSVOL read error",
            severity=Severity.INFO,
            description=str(data["Error"]),
            remediation_type="MANUAL",
            remediation_impact="",
        )]

    max_ticket  = data.get("MaxTicketAge")    # hours
    max_renew   = data.get("MaxRenewAge")     # days
    max_service = data.get("MaxServiceAge")   # minutes
    max_skew    = data.get("MaxClockSkew")    # minutes
    enforce_vlc = data.get("TicketValidateClient")  # 1 = enabled, 0 = disabled

    if max_ticket is not None and int(max_ticket) > MAX_TICKET_AGE_HOURS:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"TGT Lifetime Too Long ({max_ticket}h > {MAX_TICKET_AGE_HOURS}h)",
            severity=Severity.MEDIUM,
            description=(
                f"Maximum Kerberos ticket (TGT) age is {max_ticket} hours. "
                f"Microsoft and CIS recommend ≤ {MAX_TICKET_AGE_HOURS} hours. "
                "Longer TGT lifetimes extend the validity window of Golden Tickets and stolen TGTs."
            ),
            remediation=(
                f"Set MaxTicketAge to {MAX_TICKET_AGE_HOURS} hours in "
                "Default Domain Policy → Kerberos Policy."
            ),
            remediation_ps=(
                "# Via Group Policy (preferred):\n"
                "# Computer Configuration → Windows Settings → Security Settings\n"
                "# → Account Policies → Kerberos Policy → Maximum lifetime for user ticket\n"
                f"# Set to {MAX_TICKET_AGE_HOURS} hours"
            ),
            references=[
                "https://learn.microsoft.com/en-us/windows/security/threat-protection/"
                "security-policy-settings/maximum-lifetime-for-user-ticket",
            ],
            remediation_type="AUTO",
            remediation_impact="Sets Kerberos ticket maximum lifetime to the recommended value domain-wide.",
        ))

    if max_renew is not None and int(max_renew) > MAX_RENEW_AGE_DAYS:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Kerberos Ticket Renewal Lifetime Too Long ({max_renew} days > {MAX_RENEW_AGE_DAYS} days)",
            severity=Severity.MEDIUM,
            description=(
                f"Maximum renewable ticket lifetime is {max_renew} days. "
                f"Recommended maximum is {MAX_RENEW_AGE_DAYS} days. "
                "Overly long renewal windows allow a stolen ticket to be renewed repeatedly."
            ),
            remediation=f"Set MaxRenewAge to {MAX_RENEW_AGE_DAYS} days in Default Domain Policy → Kerberos Policy.",
            remediation_ps=(
                "# Computer Configuration → Windows Settings → Security Settings\n"
                "# → Account Policies → Kerberos Policy\n"
                f"# → Maximum lifetime for user ticket renewal: {MAX_RENEW_AGE_DAYS} days"
            ),
            references=[
                "https://learn.microsoft.com/en-us/windows/security/threat-protection/"
                "security-policy-settings/maximum-lifetime-for-user-ticket-renewal",
            ],
            remediation_type="AUTO",
            remediation_impact="Sets Kerberos ticket maximum lifetime to the recommended value domain-wide.",
        ))

    if max_service is not None and int(max_service) > MAX_SERVICE_AGE_MIN:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Service Ticket Lifetime Too Long ({max_service} min > {MAX_SERVICE_AGE_MIN} min)",
            severity=Severity.LOW,
            description=(
                f"Maximum service ticket lifetime is {max_service} minutes "
                f"(recommended ≤ {MAX_SERVICE_AGE_MIN} minutes / 10 hours). "
                "Long service ticket lifetimes extend the window for Silver Ticket abuse."
            ),
            remediation=f"Set MaxServiceAge to {MAX_SERVICE_AGE_MIN} minutes in Kerberos Policy.",
            remediation_ps=(
                "# → Maximum lifetime for service ticket: 600 minutes"
            ),
            references=[
                "https://learn.microsoft.com/en-us/windows/security/threat-protection/"
                "security-policy-settings/maximum-lifetime-for-service-ticket",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if max_skew is not None and int(max_skew) > MAX_CLOCK_SKEW_MIN:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Kerberos Clock Skew Tolerance Too High ({max_skew} min > {MAX_CLOCK_SKEW_MIN} min)",
            severity=Severity.LOW,
            description=(
                f"Maximum clock skew tolerance is {max_skew} minutes "
                f"(recommended ≤ {MAX_CLOCK_SKEW_MIN} minutes). "
                "Larger skew tolerances extend the replay window for captured Kerberos packets."
            ),
            remediation=f"Set MaxClockSkew to {MAX_CLOCK_SKEW_MIN} minutes in Kerberos Policy.",
            remediation_ps=(
                "# → Maximum tolerance for computer clock synchronization: 5 minutes"
            ),
            references=[
                "https://learn.microsoft.com/en-us/windows/security/threat-protection/"
                "security-policy-settings/maximum-tolerance-for-computer-clock-synchronization",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if enforce_vlc is not None and int(enforce_vlc) == 0:
        findings.append(Finding(
            id=CHECK_ID,
            title="Kerberos User Logon Restrictions Not Enforced",
            severity=Severity.MEDIUM,
            description=(
                "'Enforce user logon restrictions' (TicketValidateClient) is disabled. "
                "When disabled, the KDC does not validate that a user's TGT is still valid "
                "before issuing service tickets — allowing use of tickets after account expiry or lockout."
            ),
            remediation="Enable 'Enforce user logon restrictions' in Default Domain Policy → Kerberos Policy.",
            remediation_ps=(
                "# Computer Configuration → Windows Settings → Security Settings\n"
                "# → Account Policies → Kerberos Policy\n"
                "# → Enforce user logon restrictions: Enabled"
            ),
            references=[
                "https://learn.microsoft.com/en-us/windows/security/threat-protection/"
                "security-policy-settings/enforce-user-logon-restrictions",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
