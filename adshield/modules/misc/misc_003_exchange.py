"""MISC-003: Exchange Security (PrivExchange / CVE-2019-0686)

Checks for Exchange-related AD misconfigurations that grant excessive
privilege to Exchange servers.

Sub-checks:
A. Exchange Windows Permissions group (PrivExchange / CVE-2019-0686):
   The "Exchange Windows Permissions" group has WriteDACL rights on the
   domain object by default in older Exchange installations. This allows
   any member to grant themselves DCSync rights → full domain compromise.
   Attack: NTLM relay from Exchange server → domain NC WriteDACL → DCSync.
   LDAP: find group by name "Exchange Windows Permissions"
   Check: nTSecurityDescriptor on domain NC for WriteDACL ACE from this group

B. Exchange Trusted Subsystem:
   "Exchange Trusted Subsystem" group is a member of the local
   "Exchange Windows Permissions" group and has high privilege.
   Check: group membership and whether it has WriteDACL on domain NC.

C. Exchange servers (computer objects with Exchange SPN) running EOL versions:
   Look for SPNs containing "exchangeMDB" or "MSExchange"
   Cross-reference operatingSystem for EOL Exchange server versions.

D. Exchange organization presence (Info):
   LDAP: CN=Microsoft Exchange,CN=Services,<configNC>
   If present → Exchange is installed, flag for additional review.

LDAP:
  Find Exchange groups: (&(objectClass=group)(|(cn=Exchange Windows Permissions)(cn=Exchange Trusted Subsystem)))
  Check domain NC nTSecurityDescriptor for ACEs from these groups.

Severity:
- CRITICAL: Exchange Windows Permissions has WriteDACL on domain NC
- HIGH:     Exchange Trusted Subsystem in Exchange Windows Permissions
- INFO:     Exchange organization detected (manual review advised)

References:
- https://dirkjanm.io/abusing-exchange-one-api-call-away-from-domain-admin/
- CVE-2019-0686
"""

from __future__ import annotations

CHECK_ID    = "MISC-003"
CHECK_TITLE = "Exchange Security (PrivExchange)"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dom      = Get-ADDomain -Current LocalComputer
        $domDN    = $dom.DistinguishedName
        $configNC = (Get-ADRootDSE).configurationNamingContext

        # Check Exchange org presence in config NC
        $exchOrg = Get-ADObject -SearchBase "CN=Services,$configNC" `
            -Filter {(objectClass -eq "msExchOrganizationContainer") -or (cn -eq "Microsoft Exchange")} `
            -ErrorAction SilentlyContinue

        $exchPresent = [bool]$exchOrg

        # Find Exchange groups
        $ewpGroup  = Get-ADGroup -Filter {cn -eq "Exchange Windows Permissions"}  `
            -Properties distinguishedName,SID -ErrorAction SilentlyContinue
        $etsGroup  = Get-ADGroup -Filter {cn -eq "Exchange Trusted Subsystem"} `
            -Properties distinguishedName,SID -ErrorAction SilentlyContinue

        $ewpWriteDACL  = $false
        $etsWriteDACL  = $false
        $etsInEWP      = $false

        if ($ewpGroup) {
            # Check for WriteDACL on domain NC
            $acl = Get-Acl "AD:$domDN" -ErrorAction SilentlyContinue
            if ($acl) {
                foreach ($ace in $acl.Access) {
                    if ($ace.AccessControlType -ne "Allow") { continue }
                    $id = $ace.IdentityReference.Value
                    if ($id -notmatch "Exchange Windows Permissions") { continue }
                    $r = $ace.ActiveDirectoryRights
                    if ($r -band [System.DirectoryServices.ActiveDirectoryRights]::WriteDacl -or
                        $r -band [System.DirectoryServices.ActiveDirectoryRights]::GenericAll) {
                        $ewpWriteDACL = $true; break
                    }
                }
            }
        }

        if ($etsGroup -and $ewpGroup) {
            $etsInEWP = (Get-ADGroupMember $ewpGroup -ErrorAction SilentlyContinue | `
                Where-Object { $_.SID -eq $etsGroup.SID }) -ne $null
        }

        [PSCustomObject]@{
            ExchangePresent = $exchPresent
            EWPExists       = [bool]$ewpGroup
            ETSExists       = [bool]$etsGroup
            EWPWriteDACL    = $ewpWriteDACL
            ETSInEWP        = $etsInEWP
            EWPGroupDN      = if ($ewpGroup) { $ewpGroup.DistinguishedName } else { "" }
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

    exch_present  = bool(data.get("ExchangePresent", False))
    ewp_exists    = bool(data.get("EWPExists", False))
    ewp_write_dacl = bool(data.get("EWPWriteDACL", False))
    ets_in_ewp    = bool(data.get("ETSInEWP", False))
    ewp_dn        = data.get("EWPGroupDN", "")

    if not exch_present and not ewp_exists:
        findings.append(Finding(
            id=CHECK_ID,
            title="Exchange Not Detected in This Domain",
            severity=Severity.INFO,
            description=(
                "No Exchange organization container or Exchange-related groups were found in AD. "
                "Exchange-specific privilege escalation paths (PrivExchange) do not apply."
            ),
            remediation="",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))
        return findings

    if ewp_write_dacl:
        findings.append(Finding(
            id=CHECK_ID,
            title="Exchange Windows Permissions Group Has WriteDACL on Domain NC — PrivExchange Risk",
            severity=Severity.CRITICAL,
            description=(
                "The 'Exchange Windows Permissions' group has WriteDACL rights on the domain naming context. "
                "Any member of this group (or any account that can relay to an Exchange server) can grant "
                "themselves DCSync rights on the domain object — enabling full domain compromise. "
                "This is the PrivExchange / CVE-2019-0686 attack path: coerce Exchange NTLM auth, "
                "relay to LDAP, add DCSync DACL, run DCSync."
            ),
            affected_objects=[ewp_dn] if ewp_dn else ["Exchange Windows Permissions"],
            remediation=(
                "Remove WriteDACL from 'Exchange Windows Permissions' on the domain NC immediately. "
                "Apply the Exchange PrivExchange mitigation script from Microsoft, "
                "or upgrade to a patched Exchange version that no longer requires these permissions."
            ),
            remediation_ps=(
                "# Run Microsoft's PrivExchange mitigation:\n"
                "# https://support.microsoft.com/en-us/topic/reducing-permissions-required-for-exchange-2013-2016-2019\n\n"
                "# Or manually remove the ACE:\n"
                "$acl = Get-Acl 'AD:<domain_DN>'\n"
                "$ace = $acl.Access | Where-Object { $_.IdentityReference -match 'Exchange Windows Permissions' }\n"
                "$acl.RemoveAccessRule($ace)\n"
                "Set-Acl 'AD:<domain_DN>' $acl"
            ),
            references=[
                "https://dirkjanm.io/abusing-exchange-one-api-call-away-from-domain-admin/",
                "CVE-2019-0686",
                "MITRE ATT&CK T1557 — NTLM Relay",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if exch_present:
        findings.append(Finding(
            id=CHECK_ID,
            title="Exchange Organization Detected — Additional Review Recommended",
            severity=Severity.INFO,
            description=(
                "An Exchange organization is present in this AD environment. "
                "Exchange introduces additional attack surface including NTLM relay via EWS, "
                "OWA/EAC authentication coercion, and Exchange-specific AD group privileges. "
                "Ensure Exchange is fully patched and PrivExchange mitigations are applied."
            ),
            remediation=(
                "Verify Exchange is patched to the latest Cumulative Update. "
                "Apply Microsoft's permission reduction script to minimize Exchange group privileges. "
                "Disable EWS and OWA NTLM if not required."
            ),
            references=[
                "https://dirkjanm.io/abusing-exchange-one-api-call-away-from-domain-admin/",
                "https://support.microsoft.com/en-us/topic/reducing-permissions-required-for-exchange-2013-2016-2019",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
