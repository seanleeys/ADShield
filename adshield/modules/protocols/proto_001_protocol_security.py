r"""PROTO-001: Protocol Security

Audits security configuration of authentication and directory protocols
on Domain Controllers.

Sub-checks:
A. LDAP Signing (LDAPServerIntegrity):
   Registry: HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters
   LDAPServerIntegrity:
     0 = None (no signing required) → CRITICAL
     1 = Negotiate (allows unsigned if client doesn't request) → HIGH
     2 = Require (required) → OK

B. LDAP Channel Binding:
   Registry: HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters
   LdapEnforceChannelBinding:
     0 = Never (no channel binding) → HIGH
     1 = When supported → MEDIUM
     2 = Always (required) → OK

C. NTLMv1 / LM Authentication:
   Registry: HKLM\SYSTEM\CurrentControlSet\Control\Lsa
   LmCompatibilityLevel:
     0-2 = NTLMv1 accepted → CRITICAL
     3   = NTLMv2 only sent, NTLMv1 accepted → HIGH
     4   = NTLMv2 only, reject NTLMv1 → MEDIUM
     5   = NTLMv2 only, reject NTLMv1+LM → OK

D. WDigest (cleartext credential caching in LSASS):
   Registry: HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest
   UseLogonCredential:
     1 = WDigest enabled (cleartext in LSASS) → CRITICAL
     0 or absent = disabled → OK

E. Domain/Forest Functional Level (reported in INF-002, cross-referenced here)

Detection: PS remote registry reads on PDC Emulator / each DC
  Invoke-Command or Get-ItemProperty -ComputerName <DC>

Severity: as noted above per sub-check

References:
- https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/
  enable-ldap-signing-in-windows-server
"""

from __future__ import annotations

CHECK_ID    = "PROTO-001"
CHECK_TITLE = "Protocol Security (LDAP, NTLMv1, WDigest)"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $pdc = (Get-ADDomain -Current LocalComputer).PDCEmulator

        $result = Invoke-Command -ComputerName $pdc -ScriptBlock {
            # LDAP Signing
            $ldapSign = (Get-ItemProperty `
                'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' `
                -Name LDAPServerIntegrity -ErrorAction SilentlyContinue
            ).LDAPServerIntegrity

            # LDAP Channel Binding
            $chanBind = (Get-ItemProperty `
                'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' `
                -Name LdapEnforceChannelBinding -ErrorAction SilentlyContinue
            ).LdapEnforceChannelBinding

            # NTLMv1 / LM Compat Level
            $lmCompat = (Get-ItemProperty `
                'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
                -Name LmCompatibilityLevel -ErrorAction SilentlyContinue
            ).LmCompatibilityLevel

            # WDigest
            $wdigest = (Get-ItemProperty `
                'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' `
                -Name UseLogonCredential -ErrorAction SilentlyContinue
            ).UseLogonCredential

            [PSCustomObject]@{
                LDAPSigning         = if ($null -eq $ldapSign)   { 1 } else { [int]$ldapSign }
                ChannelBinding      = if ($null -eq $chanBind)   { 0 } else { [int]$chanBind }
                LmCompatibility     = if ($null -eq $lmCompat)   { 3 } else { [int]$lmCompat }
                WDigestEnabled      = ($wdigest -eq 1)
                PDC                 = $env:COMPUTERNAME
            }
        } -ErrorAction Stop

        $result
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

    ldap_sign    = int(data.get("LDAPSigning", 1))
    chan_bind    = int(data.get("ChannelBinding", 0))
    lm_compat    = int(data.get("LmCompatibility", 3))
    wdigest_on   = bool(data.get("WDigestEnabled", False))
    pdc          = data.get("PDC", "PDC Emulator")

    # LDAP Signing
    _ldap_sign_ps = (
        "$dcs = (Get-ADDomainController -Filter *).HostName\n"
        "foreach ($dc in $dcs) {\n"
        "    Invoke-Command -ComputerName $dc -ScriptBlock {\n"
        "        Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters' "
        "-Name LDAPServerIntegrity -Value 2\n"
        "        Write-Output \"LDAP signing = Required on $env:COMPUTERNAME\"\n"
        "    } -ErrorAction Stop\n"
        "}"
    )
    if ldap_sign == 0:
        findings.append(Finding(
            id=CHECK_ID,
            title="LDAP Signing Not Required on DC — LDAP Relay Enabled",
            severity=Severity.MEDIUM,
            description=(
                f"LDAPServerIntegrity = 0 on {pdc}: LDAP signing is not required or negotiated. "
                "Unsigned LDAP connections allow NTLM relay attacks — an attacker can intercept "
                "LDAP traffic and relay it to perform directory modifications without knowing credentials. "
                "This directly enables pass-the-hash to LDAP and AD enumeration relay chains."
            ),
            remediation="Set LDAPServerIntegrity = 2 (Require) on all DCs.",
            remediation_ps=_ldap_sign_ps,
            references=[
                "https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server",
                "MITRE ATT&CK T1557",
            ],
            remediation_type="AUTO",
            remediation_impact="Sets LDAP signing to Required on all DCs. LDAP clients that do not support signing will fail to connect — verify no legacy LDAP clients exist before applying.",
        ))
    elif ldap_sign == 1:
        findings.append(Finding(
            id=CHECK_ID,
            title="LDAP Signing Only Negotiated (Not Required)",
            severity=Severity.MEDIUM,
            description=(
                f"LDAPServerIntegrity = 1 on {pdc}: LDAP signing is negotiated but not required. "
                "Clients that do not request signing can connect without it, leaving them vulnerable "
                "to relay attacks. Require signing to close this gap."
            ),
            remediation="Set LDAPServerIntegrity = 2 (Require) on all DCs.",
            remediation_ps=_ldap_sign_ps,
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    _chan_bind_ps = (
        "$dcs = (Get-ADDomainController -Filter *).HostName\n"
        "foreach ($dc in $dcs) {\n"
        "    Invoke-Command -ComputerName $dc -ScriptBlock {\n"
        "        Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters' "
        "-Name LdapEnforceChannelBinding -Value 2\n"
        "        Write-Output \"LDAP channel binding = Always on $env:COMPUTERNAME\"\n"
        "    } -ErrorAction Stop\n"
        "}"
    )
    # LDAP Channel Binding
    if chan_bind == 0:
        findings.append(Finding(
            id=CHECK_ID,
            title="LDAP Channel Binding Not Enforced",
            severity=Severity.MEDIUM,
            description=(
                f"LdapEnforceChannelBinding = 0 on {pdc}: LDAPS channel binding tokens are not checked. "
                "Without channel binding, NTLM relay to LDAPS is possible even over TLS — an attacker "
                "can relay LDAPS connections and perform AD modifications. CVE-2017-8563."
            ),
            remediation="Set LdapEnforceChannelBinding = 2 (Always) on all DCs.",
            remediation_ps=_chan_bind_ps,
            references=[
                "https://support.microsoft.com/en-us/topic/2020-ldap-channel-binding-and-ldap-signing-requirements-for-windows-ef185fb8-00f7-167d-744c-f299a66fc00a",
            ],
            remediation_type="AUTO",
            remediation_impact="Enables LDAP channel binding enforcement on all DCs. Clients connecting over LDAPS without channel binding token support will be rejected.",
        ))
    elif chan_bind == 1:
        findings.append(Finding(
            id=CHECK_ID,
            title="LDAP Channel Binding Only When Supported (Not Always Required)",
            severity=Severity.MEDIUM,
            description=(
                f"LdapEnforceChannelBinding = 1 on {pdc}: channel binding is enforced only when "
                "the client supports it. Downgrade attacks can bypass this setting. Set to 2 (Always)."
            ),
            remediation="Set LdapEnforceChannelBinding = 2 on all DCs.",
            remediation_ps=_chan_bind_ps,
            references=[],
            remediation_type="AUTO",
            remediation_impact="Enables LDAP channel binding enforcement on all DCs. Clients connecting over LDAPS without channel binding token support will be rejected.",
        ))

    _ntlm_ps = (
        "$dcs = (Get-ADDomainController -Filter *).HostName\n"
        "foreach ($dc in $dcs) {\n"
        "    Invoke-Command -ComputerName $dc -ScriptBlock {\n"
        "        Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' "
        "-Name LmCompatibilityLevel -Value 5\n"
        "        Write-Output \"LmCompatibilityLevel = 5 (NTLMv2 only) on $env:COMPUTERNAME\"\n"
        "    } -ErrorAction Stop\n"
        "}"
    )
    # NTLMv1
    if lm_compat <= 2:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"NTLMv1 / LM Authentication Accepted (LmCompatibilityLevel = {lm_compat})",
            severity=Severity.HIGH,
            description=(
                f"LmCompatibilityLevel = {lm_compat} on {pdc}: the DC accepts LM and NTLMv1 responses. "
                "NTLMv1 challenge responses can be cracked offline in seconds using rainbow tables "
                "or GPU-based tools. Captured NTLMv1 hashes (via Responder) expose account passwords directly."
            ),
            remediation="Set LmCompatibilityLevel = 5 (NTLMv2 only, reject LM and NTLMv1) on all DCs.",
            remediation_ps=_ntlm_ps,
            references=["MITRE ATT&CK T1557.001", "MITRE ATT&CK T1110.003"],
            remediation_type="AUTO",
            remediation_impact="Sets NTLMv2-only mode on all DCs. Legacy Windows XP / Server 2003 clients and some printers/NAS devices that only support NTLMv1 will lose domain authentication.",
        ))
    elif lm_compat <= 4:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"NTLMv1 Partially Restricted (LmCompatibilityLevel = {lm_compat})",
            severity=Severity.HIGH,
            description=(
                f"LmCompatibilityLevel = {lm_compat}: NTLMv2 is sent but NTLMv1 is still accepted. "
                "Raise to level 5 to reject all NTLMv1 responses."
            ),
            remediation="Set LmCompatibilityLevel = 5 on all DCs.",
            remediation_ps=_ntlm_ps,
            references=[],
            remediation_type="AUTO",
            remediation_impact="Sets NTLMv2-only mode on all DCs. Legacy Windows XP / Server 2003 clients and some printers/NAS devices that only support NTLMv1 will lose domain authentication.",
        ))

    # WDigest
    if wdigest_on:
        wdigest_ps = (
            "# Disable WDigest authentication on all DCs (prevents credential caching):\n"
            "$dcs = (Get-ADDomainController -Filter *).HostName\n"
            "foreach ($dc in $dcs) {\n"
            "    Invoke-Command -ComputerName $dc -ScriptBlock {\n"
            "        $path = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest'\n"
            "        Set-ItemProperty -Path $path -Name UseLogonCredential -Value 0 -Type DWORD\n"
            '        Write-Output "WDigest disabled on $env:COMPUTERNAME"\n'
            "    }\n"
            "}"
        )
        findings.append(Finding(
            id=CHECK_ID,
            title="WDigest Authentication Enabled — Cleartext Credentials in LSASS",
            severity=Severity.HIGH,
            description=(
                f"UseLogonCredential = 1 on {pdc}: WDigest is enabled, causing Windows to cache "
                "cleartext credentials in LSASS memory. Tools like Mimikatz can extract these "
                "plaintext passwords from LSASS without requiring DCSync or hash cracking. "
                "This is the primary enabler of credential theft post-exploitation."
            ),
            remediation=(
                "Set UseLogonCredential = 0 on all systems. "
                "Also enable Credential Guard to further protect LSASS."
            ),
            remediation_ps=wdigest_ps,
            references=["MITRE ATT&CK T1003.001 — LSASS Memory", "https://blog.gentilkiwi.com/mimikatz"],
            remediation_type="AUTO",
            remediation_impact="Disables WDigest authentication on all DCs, preventing plaintext credential caching in LSASS.",
        ))

    return findings
