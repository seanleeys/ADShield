"""KRB-006: RBCD on Domain Object / DCs

Checks msDS-AllowedToActOnBehalfOfOtherIdentity on:
1. The domain NC head (e.g. DC=corp,DC=local)
2. All Domain Controller computer objects

If this attribute is set on either, the principal(s) listed in the security
descriptor can perform Resource-Based Constrained Delegation (S4U2Proxy)
TO the DC — meaning they can impersonate any domain user against the DC,
equivalent to Domain Admin.

This attribute is typically empty (null) and should NEVER be set on DCs or
the domain object. Any value here should be treated as CRITICAL.

LDAP approach:
- Domain NC head: base search with (objectClass=domain), fetch
  msDS-AllowedToActOnBehalfOfOtherIdentity
- DC objects: (&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))
  fetch msDS-AllowedToActOnBehalfOfOtherIdentity

The attribute is a raw binary security descriptor. Parse via PowerShell:
  $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor(
      $bytes, 0)
  $sd.DiscretionaryAcl | Select-Object SecurityIdentifier, AccessMask

Severity: CRITICAL (any non-empty value on domain NC or DC)

References:
- https://eladshamir.com/2019/01/28/Wagging-the-Dog.html
- https://attack.mitre.org/techniques/T1134/001/
"""

from __future__ import annotations
import textwrap

CHECK_ID    = "KRB-006"
CHECK_TITLE = "RBCD on Domain Object / DCs"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

UAC_SERVER_TRUST_ACCOUNT = 0x2000  # DC flag


def run(ctx: CheckContext) -> list[Finding]:
    """Use PowerShell to check msDS-AllowedToActOnBehalfOfOtherIdentity on DCs and domain NC.

    Binary security descriptor parsing is unreliable in pure Python on Windows AD objects,
    so we delegate to PowerShell which has native SD support.
    """
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop

        $results = [System.Collections.Generic.List[PSCustomObject]]::new()

        function Get-RBCDPrincipals($dn) {
            $obj = Get-ADObject -Identity $dn `
                       -Properties msDS-AllowedToActOnBehalfOfOtherIdentity `
                       -ErrorAction SilentlyContinue
            if (-not $obj) { return @() }
            $raw = $obj.'msDS-AllowedToActOnBehalfOfOtherIdentity'
            if (-not $raw) { return @() }
            try {
                $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor($raw, 0)
                $principals = $sd.DiscretionaryAcl | ForEach-Object {
                    try {
                        $_.SecurityIdentifier.Translate([System.Security.Principal.NTAccount]).Value
                    } catch {
                        $_.SecurityIdentifier.ToString()
                    }
                }
                return @($principals)
            } catch {
                return @('<parse-error>')
            }
        }

        # Check domain NC head
        $dom    = Get-ADDomain -Current LocalComputer
        $domDN  = $dom.DistinguishedName
        $domPrincipals = Get-RBCDPrincipals $domDN
        if ($domPrincipals.Count -gt 0) {
            $results.Add([PSCustomObject]@{
                Object     = "Domain NC ($domDN)"
                Principals = $domPrincipals -join '; '
            })
        }

        # Check all DC computer objects
        $dcs = Get-ADDomainController -Filter * -ErrorAction SilentlyContinue
        foreach ($dc in $dcs) {
            $dcPrincipals = Get-RBCDPrincipals $dc.ComputerObjectDN
            if ($dcPrincipals.Count -gt 0) {
                $results.Add([PSCustomObject]@{
                    Object     = "DC: $($dc.HostName)"
                    Principals = $dcPrincipals -join '; '
                })
            }
        }

        $results
    """).strip()

    findings: list[Finding] = []
    try:
        data = ctx.ps.run(script, as_json=True)
    except Exception as exc:
        return [Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — check error",
            severity=Severity.INFO,
            description=f"Could not query RBCD attributes: {exc}",
            remediation_type="MANUAL",
            remediation_impact="",
        )]

    if not data:
        return []
    if isinstance(data, dict):
        data = [data]

    affected = [
        f"{entry.get('Object', '?')} — principals: {entry.get('Principals', '?')}"
        for entry in data
    ]

    # Build a dynamic bulk remediation script from the affected objects.
    # Object strings are either "DC: hostname.fqdn" or "Domain NC (DN=...)".
    _fix_lines: list[str] = []
    for entry in data:
        obj_label = entry.get("Object", "")
        if obj_label.startswith("DC: "):
            dc_name = obj_label[4:].strip()
            _fix_lines.append(
                f"Set-ADComputer -Identity '{dc_name}' "
                "-Clear msDS-AllowedToActOnBehalfOfOtherIdentity"
            )
        else:
            # Domain NC head
            _fix_lines.append(
                "Set-ADObject -Identity (Get-ADDomain).DistinguishedName "
                "-Clear msDS-AllowedToActOnBehalfOfOtherIdentity"
            )
    _bulk_ps = (
        f"# Clear RBCD attribute from {len(affected)} object(s):\n"
        + "\n".join(_fix_lines)
        + "\nWrite-Output 'Done. Verify with: "
        "Get-ADObject -Identity <dn> -Properties msDS-AllowedToActOnBehalfOfOtherIdentity'"
    )

    return [Finding(
        id=CHECK_ID,
        title="RBCD (msDS-AllowedToActOnBehalfOfOtherIdentity) Set on DC or Domain Object",
        severity=Severity.CRITICAL,
        description=(
            f"msDS-AllowedToActOnBehalfOfOtherIdentity is set on {len(affected)} DC(s) or the "
            "domain NC head. The listed principals can use S4U2Proxy (RBCD) to impersonate ANY "
            "domain user against the DC — equivalent to a full Domain Admin compromise. "
            "This attribute should NEVER be populated on Domain Controllers or the domain object."
        ),
        affected_objects=affected,
        remediation=(
            "Immediately clear msDS-AllowedToActOnBehalfOfOtherIdentity from all affected objects. "
            "Investigate how the attribute was set — this may indicate an active attack or backdoor."
        ),
        remediation_ps=_bulk_ps,
        references=[
            "https://eladshamir.com/2019/01/28/Wagging-the-Dog.html",
            "MITRE ATT&CK T1134.001",
        ],
        remediation_type="AUTO",
        remediation_impact=f"Clears msDS-AllowedToActOnBehalfOfOtherIdentity on {len(affected)} DC(s)/domain object(s) — attribute should be empty; clearing it is safe and fully reversible.",
    )]
