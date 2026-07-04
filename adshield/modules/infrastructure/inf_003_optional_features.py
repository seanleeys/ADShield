"""INF-003: Optional AD Features

Checks for optional Active Directory features that improve security
and recoverability.

Sub-checks:
A. AD Recycle Bin (Tombstone recycling):
   Without Recycle Bin, accidentally deleted objects are unrecoverable
   after the tombstone lifetime expires. With it, deleted objects
   are preserved in a "deleted objects" container and can be restored.
   LDAP: check for 'Recycle Bin Feature' in
   CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,<configNC>
   Specifically: object with msDS-EnabledFeature pointing to the Recycle Bin feature GUID
   Feature GUID: {766ddcd8-acd0-445e-f3b9-a7f9b6744f2a}

B. Privileged Access Management (PAM) Feature:
   Enables time-based shadow principals for just-in-time privileged access.
   Required for: temporary group membership enforcement, MIM PAM integration.
   LDAP: same Optional Features container, PAM feature object.
   Feature GUID: {ec43e873-cce8-4640-b4ab-07ffe4ab5bcd}

Note: Both features require forest functional level 2016 for PAM,
      domain functional level 2008 R2+ for Recycle Bin.

LDAP filter:
  Base: CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,<configNC>
  Filter: (objectClass=msDS-OptionalFeature)
  Attributes: cn, msDS-OptionalFeatureFlags, msDS-OptionalFeatureGUID

Check if msDS-EnabledFeature is set on the forest object pointing to these features.

Severity:
- MEDIUM: AD Recycle Bin not enabled
- LOW:    PAM feature not enabled

References:
- https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-#ad_recycle_bin_mgmt
"""

from __future__ import annotations

CHECK_ID    = "INF-003"
CHECK_TITLE = "Optional AD Features (Recycle Bin, PAM)"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

RECYCLE_BIN_GUID = "766ddcd8-acd0-445e-f3b9-a7f9b6744f2a"
PAM_GUID         = "ec43e873-cce8-4640-b4ab-07ffe4ab5bcd"


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop

        $forest    = Get-ADForest -ErrorAction Stop
        $configNC  = (Get-ADRootDSE).configurationNamingContext

        # Check Optional Features via Get-ADOptionalFeature
        $recycleEnabled = $false
        $pamEnabled     = $false
        try {
            $rb = Get-ADOptionalFeature -Filter {Name -eq "Recycle Bin Feature"} -ErrorAction Stop
            $recycleEnabled = [bool]($rb.EnabledScopes.Count -gt 0)
        } catch {}
        try {
            $pam = Get-ADOptionalFeature -Filter {Name -eq "Privileged Access Management Feature"} -ErrorAction Stop
            $pamEnabled = [bool]($pam.EnabledScopes.Count -gt 0)
        } catch {}

        [PSCustomObject]@{
            RecycleBinEnabled = $recycleEnabled
            PAMEnabled        = $pamEnabled
            ForestFL          = $forest.ForestMode.ToString()
            DomainFL          = (Get-ADDomain -Current LocalComputer).DomainMode.ToString()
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

    recycle_enabled = bool(data.get("RecycleBinEnabled", False))
    pam_enabled     = bool(data.get("PAMEnabled", False))

    if not recycle_enabled:
        findings.append(Finding(
            id=CHECK_ID,
            title="AD Recycle Bin Not Enabled",
            severity=Severity.LOW,
            description=(
                "The Active Directory Recycle Bin is not enabled. Without the Recycle Bin, accidentally "
                "deleted AD objects (users, groups, OUs, computer accounts) cannot be restored after the "
                "tombstone lifetime expires (default 180 days). Recovery requires authoritative restore "
                "from backup — a complex, time-consuming process during incidents. "
                "Attackers who delete accounts to cover tracks or disrupt operations cause permanent damage "
                "without Recycle Bin."
            ),
            remediation=(
                "Enable the AD Recycle Bin via Active Directory Administrative Center (ADAC) or PowerShell. "
                "Requires Domain Functional Level 2008 R2 or higher. This change is irreversible."
            ),
            remediation_ps=(
                "# Enable AD Recycle Bin (irreversible):\n"
                "Enable-ADOptionalFeature 'Recycle Bin Feature' "
                "-Scope ForestOrConfigurationSet -Target (Get-ADForest).Name -Confirm:$false"
            ),
            references=[
                "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-#ad_recycle_bin_mgmt",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if not pam_enabled:
        findings.append(Finding(
            id=CHECK_ID,
            title="Privileged Access Management (PAM) Feature Not Enabled",
            severity=Severity.LOW,
            description=(
                "The Active Directory Privileged Access Management (PAM) optional feature is not enabled. "
                "PAM enables time-based shadow principal memberships, allowing just-in-time (JIT) privileged "
                "access with automatic expiration. This feature is required for MIM PAM integration and "
                "temporal group membership via 'Add-ADGroupMember -MemberTimeToLive'."
            ),
            remediation=(
                "Enable the PAM feature if just-in-time privileged access is planned. "
                "Requires Forest Functional Level 2016."
            ),
            remediation_ps=(
                "# Enable PAM Feature (requires FFL 2016):\n"
                "Enable-ADOptionalFeature 'Privileged Access Management Feature' "
                "-Scope ForestOrConfigurationSet -Target (Get-ADForest).Name -Confirm:$false"
            ),
            references=[
                "https://learn.microsoft.com/en-us/microsoft-identity-manager/pam/privileged-identity-management-for-active-directory-domain-services",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if recycle_enabled and pam_enabled:
        findings.append(Finding(
            id=CHECK_ID,
            title="AD Recycle Bin and PAM Feature Enabled",
            severity=Severity.INFO,
            description="Both the AD Recycle Bin and Privileged Access Management optional features are enabled.",
            remediation="",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
