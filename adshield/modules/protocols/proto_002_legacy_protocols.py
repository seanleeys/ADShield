r"""PROTO-002: Legacy Protocols (SMBv1, SMB Signing, Null Sessions)

Live network probe checks against Domain Controllers.

Sub-checks:
A. SMBv1 enabled on DCs:
   - SMBv1 was exploited by EternalBlue (MS17-010) / WannaCry / NotPetya
   - Detection (PS): Get-SmbServerConfiguration | Select EnableSMB1Protocol
   - Also: test TCP negotiation (NEGOTIATE response dialect field)

B. SMB Signing not required:
   - Without SMB signing, relay attacks (Responder + ntlmrelayx) work
   - DCs must require SMB signing; workstations should too
   - PS: Get-SmbServerConfiguration | Select RequireSecuritySignature
   - Registry: HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters
     RequireSecuritySignature (DWORD): 0 = not required → CRITICAL on DCs

C. Null Session acceptance:
   - Anonymous SAMR/LSARPC enumeration (lists users, groups, shares without auth)
   - Registry: HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters
     RestrictNullSessAccess: 0 = null sessions allowed → HIGH
   - Also check: HKLM\SYSTEM\CurrentControlSet\Control\Lsa
     RestrictAnonymous: 0 = anonymous enumeration allowed

Detection: PS remote commands on each DC or registry reads.
PS: Invoke-Command -ComputerName <DC> -ScriptBlock { Get-SmbServerConfiguration }

Severity:
- CRITICAL: SMBv1 on DCs OR SMB signing not required on DCs
- HIGH:     Null session acceptance allowed
- MEDIUM:   SMB signing not required on non-DC servers

References:
- https://docs.microsoft.com/en-us/windows/security/threat-protection/
  security-policy-settings/microsoft-network-server-digitally-sign-communications-always
"""

from __future__ import annotations

CHECK_ID    = "PROTO-002"
CHECK_TITLE = "Legacy Protocols (SMBv1, SMB Signing, Null Sessions)"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dcs = @(Get-ADDomainController -Filter * | Select-Object -ExpandProperty HostName)

        $smb1DCs    = [System.Collections.Generic.List[string]]::new()
        $noSignDCs  = [System.Collections.Generic.List[string]]::new()
        $nullSessDCs = [System.Collections.Generic.List[string]]::new()

        foreach ($dc in $dcs) {
            try {
                $cfg = Invoke-Command -ComputerName $dc -ScriptBlock {
                    $smb = Get-SmbServerConfiguration -ErrorAction Stop
                    $nullAccess = (Get-ItemProperty `
                        'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' `
                        -Name RestrictNullSessAccess -ErrorAction SilentlyContinue
                    ).RestrictNullSessAccess
                    $restrictAnon = (Get-ItemProperty `
                        'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
                        -Name RestrictAnonymous -ErrorAction SilentlyContinue
                    ).RestrictAnonymous
                    [PSCustomObject]@{
                        SMB1Enabled   = [bool]$smb.EnableSMB1Protocol
                        SignRequired  = [bool]$smb.RequireSecuritySignature
                        # RestrictNullSessAccess=0 means null sessions allowed; default=1 (restricted)
                        NullSessOpen  = ($nullAccess -eq 0)
                        AnonEnum      = ($restrictAnon -eq 0 -or $null -eq $restrictAnon)
                    }
                } -ErrorAction Stop

                if ($cfg.SMB1Enabled)   { $smb1DCs.Add($dc) }
                if (-not $cfg.SignRequired) { $noSignDCs.Add($dc) }
                if ($cfg.NullSessOpen -or $cfg.AnonEnum) { $nullSessDCs.Add($dc) }
            } catch {}
        }

        [PSCustomObject]@{
            SMBv1DCs    = @($smb1DCs)
            NoSignDCs   = @($noSignDCs)
            NullSessDCs = @($nullSessDCs)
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

    smb1_dcs     = _list(data.get("SMBv1DCs"))
    no_sign_dcs  = _list(data.get("NoSignDCs"))
    null_sess_dcs = _list(data.get("NullSessDCs"))

    if smb1_dcs:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"SMBv1 Enabled on Domain Controllers ({len(smb1_dcs)} DC(s))",
            severity=Severity.HIGH,
            description=(
                f"SMBv1 is enabled on {len(smb1_dcs)} Domain Controller(s). "
                "SMBv1 was exploited by EternalBlue (MS17-010 / CVE-2017-0144), WannaCry, and NotPetya. "
                "DCs with SMBv1 can be compromised via unauthenticated RCE with no user interaction. "
                "SMBv1 also lacks support for integrity checking (SMB signing), authentication, "
                "and encryption features present in SMBv2/v3."
            ),
            affected_objects=smb1_dcs,
            remediation=(
                "Disable SMBv1 on all Domain Controllers and workstations immediately. "
                "Ensure all systems requiring SMB support SMBv2 or higher."
            ),
            remediation_ps=(
                "# Disable SMBv1 on server:\n"
                "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\n\n"
                "# Disable SMBv1 on client:\n"
                "Set-SmbClientConfiguration -EnableSMB1Protocol $false -Force\n\n"
                "# Remove SMBv1 Windows feature:\n"
                "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol"
            ),
            references=[
                "https://support.microsoft.com/en-us/topic/how-to-detect-status-enable-and-disable-smbv1-smbv2-and-smbv3-in-windows-abc80e69-e64d-2f4f-86de-3b7d0e6ff3ed",
                "MITRE ATT&CK T1210 — Exploitation of Remote Services",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if no_sign_dcs:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"SMB Signing Not Required on Domain Controllers ({len(no_sign_dcs)} DC(s))",
            severity=Severity.HIGH,
            description=(
                f"SMB signing is not required on {len(no_sign_dcs)} Domain Controller(s). "
                "Without mandatory SMB signing, NTLM relay attacks (Responder + ntlmrelayx) can "
                "relay SMB authentication to DCs and perform arbitrary SMB operations including "
                "DCSync, remote code execution, and file system access — all without knowing the password."
            ),
            affected_objects=no_sign_dcs,
            remediation=(
                "Enable 'Microsoft network server: Digitally sign communications (always)' via GPO "
                "on all DCs. Also enable for the client side to prevent relay between workstations."
            ),
            remediation_ps=(
                "# Require SMB signing on server side:\n"
                "Set-SmbServerConfiguration -RequireSecuritySignature $true -Force\n\n"
                "# Via GPO: Computer Config → Windows Settings → Security Settings → Local Policies\n"
                "# 'Microsoft network server: Digitally sign communications (always)' → Enabled"
            ),
            references=[
                "https://docs.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/microsoft-network-server-digitally-sign-communications-always",
                "MITRE ATT&CK T1557 — NTLM Relay",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if null_sess_dcs:
        _dc_list = "@(\n" + "\n".join(f"    '{dc}'" for dc in null_sess_dcs) + "\n)"
        _null_ps = (
            f"$dcs = {_dc_list}\n"
            "foreach ($dc in $dcs) {\n"
            "    Invoke-Command -ComputerName $dc -ScriptBlock {\n"
            "        Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' "
            "-Name RestrictNullSessAccess -Value 1\n"
            "        Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' "
            "-Name RestrictAnonymous -Value 2\n"
            "        Write-Output \"Null sessions restricted on $env:COMPUTERNAME\"\n"
            "    } -ErrorAction Stop\n"
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Null Sessions / Anonymous Enumeration Permitted on DCs ({len(null_sess_dcs)} DC(s))",
            severity=Severity.MEDIUM,
            description=(
                f"{len(null_sess_dcs)} Domain Controller(s) allow null sessions or anonymous enumeration. "
                "Null sessions enable unauthenticated SAMR/LSARPC access — tools like enum4linux, "
                "rpcclient, and BloodHound (anonymous) can enumerate all users, groups, and their "
                "memberships without any credentials. This effectively bypasses AD authentication."
            ),
            affected_objects=null_sess_dcs,
            remediation=(
                "Set RestrictNullSessAccess = 1 and RestrictAnonymous = 2 on all DCs."
            ),
            remediation_ps=_null_ps,
            references=["MITRE ATT&CK T1087 — Account Discovery"],
            remediation_type="AUTO",
            remediation_impact="Restricts null sessions and anonymous enumeration on the listed DCs. Some legacy applications that rely on unauthenticated SAMR/LSARPC access will break.",
        ))

    return findings
