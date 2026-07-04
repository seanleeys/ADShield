r"""ACL-003: SID History

Finds user and computer accounts with the sIDHistory attribute populated.

sIDHistory is used during domain migrations to preserve access to old
resources. However, it is a persistent privilege-escalation vector:
- SIDs in sIDHistory are included in the Kerberos PAC and NTLM tokens
- If any sIDHistory SID maps to a privileged group (DA, EA, BA, etc.),
  the account has those privileges regardless of its current group memberships
- Domain users can carry EA/DA SIDs from old migrations indefinitely

Severity escalation:
- CRITICAL: any injected SID resolves to Domain Admins, Enterprise Admins,
  Schema Admins, Builtin\Administrators, or other sensitive groups
- HIGH:     sIDHistory populated with unrecognised or external domain SIDs
- MEDIUM:   sIDHistory from the same domain (leftover from internal migration)

LDAP filter:
  (sIDHistory=*)
  Attributes: sAMAccountName, distinguishedName, sIDHistory, memberOf

For each SID in sIDHistory:
- Resolve against domain SID to get RID
- Check if RID matches known privileged group RIDs (512, 519, 518, 544, etc.)
- Also resolve against other trusted domain SIDs for cross-forest SIDs

References:
- https://attack.mitre.org/techniques/T1134/005/
- https://adsecurity.org/?p=1778
"""

from __future__ import annotations

CHECK_ID    = "ACL-003"
CHECK_TITLE = "SID History"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

PRIVILEGED_RIDS = {"512", "518", "519", "544", "548", "549", "550", "551"}


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dom    = Get-ADDomain -Current LocalComputer
        $domSID = $dom.DomainSID.Value
        $forestSIDs = @($dom.DomainSID.Value)
        try {
            $forest = Get-ADForest -ErrorAction SilentlyContinue
            if ($forest) {
                foreach ($d in $forest.Domains) {
                    try {
                        $fdom = Get-ADDomain $d -ErrorAction SilentlyContinue
                        if ($fdom) { $forestSIDs += $fdom.DomainSID.Value }
                    } catch {}
                }
            }
        } catch {}

        $privRIDs = @("512","518","519","544","548","549","550","551","520")

        $critical = [System.Collections.Generic.List[string]]::new()
        $high     = [System.Collections.Generic.List[string]]::new()
        $medium   = [System.Collections.Generic.List[string]]::new()

        $accounts = Get-ADObject -Filter {sIDHistory -like "*"} `
            -Properties sAMAccountName,sIDHistory,objectClass -ErrorAction Stop

        foreach ($acct in $accounts) {
            $sam    = $acct.sAMAccountName
            $hists  = @($acct.sIDHistory)

            foreach ($sid in $hists) {
                $sidStr = $sid.ToString()
                $parts  = $sidStr.Split("-")
                $rid    = $parts[-1]
                # Strip last component to get domain SID prefix
                $sidDomain = ($parts[0..($parts.Length-2)] -join "-")

                $isSameDomain  = ($sidDomain -eq $domSID)
                $isSameForest  = ($forestSIDs -contains $sidDomain)
                $isPrivRID     = ($privRIDs -contains $rid)

                $label = "$sam - SID: $sidStr"

                if ($isPrivRID) {
                    $critical.Add($label)
                } elseif (-not $isSameForest) {
                    $high.Add($label)  # External/unknown domain SID
                } elseif (-not $isSameDomain) {
                    $high.Add($label)  # Same forest but different domain
                } else {
                    $medium.Add($label)  # Same domain (internal migration remnant)
                }
            }
        }

        [PSCustomObject]@{
            Critical = @($critical)
            High     = @($high)
            Medium   = @($medium)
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

    def _list(val) -> list:
        if not val:
            return []
        return [val] if isinstance(val, str) else list(val)

    critical = _list(data.get("Critical"))
    high     = _list(data.get("High"))
    medium   = _list(data.get("Medium"))

    if critical:
        findings.append(Finding(
            id=CHECK_ID,
            title="SID History Contains Privileged Group SIDs",
            severity=Severity.CRITICAL,
            description=(
                f"{len(critical)} account(s) have SID History entries matching privileged groups "
                "(Domain Admins, Enterprise Admins, Schema Admins, Administrators, etc.). "
                "These SIDs are silently included in every Kerberos PAC and NTLM token — "
                "the accounts have those group's privileges without appearing in the group's member list."
            ),
            affected_objects=critical,
            remediation=(
                "Clear the sIDHistory attribute from all affected accounts. "
                "Verify no legitimate access requirement exists before removal."
            ),
            remediation_ps=(
                "# Clear SID history (requires Domain Admin):\n"
                "# Use the Active Directory Migration Tool (ADMT) or:\n"
                "Set-ADUser -Identity samName -Remove @{sIDHistory = 'S-1-5-21-...'}\n\n"
                "# Or clear all SID history:\n"
                "Get-ADUser samName -Properties sIDHistory | ForEach-Object {\n"
                "    Set-ADObject -Identity $_.DistinguishedName -Clear sIDHistory\n"
                "}"
            ),
            references=[
                "MITRE ATT&CK T1134.005 — SID History Injection",
                "https://adsecurity.org/?p=1778",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if high:
        findings.append(Finding(
            id=CHECK_ID,
            title="SID History Contains External / Cross-Forest Domain SIDs",
            severity=Severity.HIGH,
            description=(
                f"{len(high)} account(s) have SID History entries from external or cross-forest domains. "
                "If the source domain is compromised or the trust is overly permissive, these SIDs "
                "may grant access to resources that are no longer intended."
            ),
            affected_objects=high,
            remediation=(
                "Audit each external SID. If the source domain no longer exists or the migration is complete, "
                "clear the sIDHistory attribute."
            ),
            remediation_ps="Set-ADObject -Identity '<DN>' -Clear sIDHistory",
            references=["MITRE ATT&CK T1134.005 — SID History Injection"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if medium:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"SID History Populated (Same Domain — Migration Remnants, {len(medium)} accounts)",
            severity=Severity.MEDIUM,
            description=(
                f"{len(medium)} account(s) have sIDHistory entries from the current domain. "
                "These are typically leftover from internal account migrations and are low-risk, "
                "but represent unnecessary privilege persistence and should be cleaned up."
            ),
            affected_objects=medium[:20],
            remediation="Clear sIDHistory on accounts where the migration was completed successfully.",
            remediation_ps="Set-ADObject -Identity '<DN>' -Clear sIDHistory",
            references=["https://adsecurity.org/?p=1778"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
