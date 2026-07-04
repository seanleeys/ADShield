"""ACL-004: Shadow Credentials (msDS-KeyCredentialLink)

Detects unexpected entries in the msDS-KeyCredentialLink attribute on
user and computer objects. This attribute stores Windows Hello for Business
(WHfB) key credentials that enable certificate-based authentication.

An attacker with WriteProperty rights on a user or computer object can add
their own key credential, then use PKINIT to authenticate as that account
WITHOUT knowing the account's password. The original credential continues
to work — the attack is stealthy and persistent.

Expected:
- On users enrolled in WHfB: entries corresponding to their registered devices
- On computers: usually empty unless WHfB device enrollment is in use
- DCs: should be empty (DCs use AD CS, not WHfB key credentials)

Unexpected / suspicious:
- msDS-KeyCredentialLink on accounts that are not enrolled in WHfB
- Multiple key credentials on a single account (one may be attacker-added)
- Key credentials on sensitive accounts (admins, DCs, service accounts)

LDAP filter:
  (msDS-KeyCredentialLink=*)
  Attributes: sAMAccountName, distinguishedName, msDS-KeyCredentialLink,
              adminCount, userAccountControl

For each entry, parse the blob (KeyCredential structure) to extract:
  - Key Creation Time (DeviceId timestamp)
  - Key Source (0=AD, 1=AzureAD)
  - Key Usage (0=NGC key, 1=FIDO, 2=FEK, etc.)

Severity:
- CRITICAL: key on DC computer objects or adminCount=1 accounts
- HIGH:     key on regular accounts in environments without WHfB

References:
- https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab
"""

from __future__ import annotations

CHECK_ID    = "ACL-004"
CHECK_TITLE = "Shadow Credentials (msDS-KeyCredentialLink)"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop

        # Check if WHfB (Windows Hello for Business) is deployed
        # Presence of a WHfB container in the domain indicates intentional use
        $dom       = Get-ADDomain -Current LocalComputer
        $whfbBase  = "CN=KeyAdmins,CN=Users,$($dom.DistinguishedName)"
        $whfbGroup = Get-ADObject -Filter {distinguishedName -eq $whfbBase} -ErrorAction SilentlyContinue
        $whfbDeployed = [bool]$whfbGroup

        # Find all objects with msDS-KeyCredentialLink populated
        $objects = Get-ADObject -Filter {msDS-KeyCredentialLink -like "*"} `
            -Properties sAMAccountName,adminCount,userAccountControl,objectClass,msDS-KeyCredentialLink `
            -ErrorAction Stop

        $UAC_DC = 0x2000  # SERVER_TRUST_ACCOUNT (DC bit)

        $critical = [System.Collections.Generic.List[string]]::new()
        $high     = [System.Collections.Generic.List[string]]::new()

        foreach ($obj in $objects) {
            $sam      = $obj.sAMAccountName
            $uac      = [int]($obj.userAccountControl)
            $isDC     = [bool]($uac -band $UAC_DC)
            $isAdmin  = [bool]($obj.adminCount -eq 1)
            $keyCount = @($obj."msDS-KeyCredentialLink").Count
            $label    = "$sam ($($obj.objectClass)) - $keyCount key credential(s)"

            if ($isDC -or $isAdmin) {
                $critical.Add($label)
            } else {
                $high.Add($label)
            }
        }

        [PSCustomObject]@{
            WHfBDeployed = $whfbDeployed
            Critical     = @($critical)
            High         = @($high)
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

    whfb_deployed = bool(data.get("WHfBDeployed", False))
    critical = _list(data.get("Critical"))
    high     = _list(data.get("High"))

    if critical:
        findings.append(Finding(
            id=CHECK_ID,
            title="Shadow Credentials on Domain Controllers or Privileged Accounts",
            severity=Severity.CRITICAL,
            description=(
                f"{len(critical)} DC(s) or adminCount=1 account(s) have msDS-KeyCredentialLink populated. "
                "DCs and privileged accounts should never have WHfB key credentials. "
                "An attacker with WriteProperty on these objects can add their own key credential "
                "and use PKINIT to obtain a TGT as the account — without knowing its password. "
                "On DCs this enables immediate DCSync."
            ),
            affected_objects=critical,
            remediation=(
                "Immediately clear msDS-KeyCredentialLink from all DCs and privileged accounts. "
                "Investigate how the keys were added — this is a strong indicator of compromise."
            ),
            remediation_ps=(
                "# Clear all key credentials from an account:\n"
                "Set-ADObject -Identity 'CN=DC01,OU=DCs,DC=corp,DC=local' "
                "-Clear msDS-KeyCredentialLink\n\n"
                "# Or for a user:\n"
                "Set-ADUser -Identity samName -Clear msDS-KeyCredentialLink"
            ),
            references=[
                "https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab",
                "MITRE ATT&CK T1098",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if high and not whfb_deployed:
        findings.append(Finding(
            id=CHECK_ID,
            title="Shadow Credentials on Standard Accounts (WHfB Not Deployed)",
            severity=Severity.HIGH,
            description=(
                f"{len(high)} account(s) have msDS-KeyCredentialLink set in an environment where "
                "Windows Hello for Business does not appear to be deployed. "
                "These key credentials are likely attacker-added and enable PKINIT authentication "
                "as the affected accounts."
            ),
            affected_objects=high,
            remediation=(
                "Audit and clear msDS-KeyCredentialLink from all listed accounts. "
                "If WHfB is not in use, no accounts should have this attribute populated."
            ),
            remediation_ps="Set-ADUser -Identity samName -Clear msDS-KeyCredentialLink",
            references=[
                "https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))
    elif high and whfb_deployed:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Shadow Credentials Present on Standard Accounts ({len(high)} — WHfB Deployed, Review Required)",
            severity=Severity.MEDIUM,
            description=(
                f"{len(high)} standard account(s) have msDS-KeyCredentialLink set. "
                "WHfB appears to be deployed in this environment, so some keys may be legitimate. "
                "However, unexpected or additional keys on sensitive accounts warrant investigation."
            ),
            affected_objects=high[:20],
            remediation=(
                "Cross-reference each key against known WHfB enrollments. "
                "Remove any keys that cannot be attributed to a legitimate device registration."
            ),
            remediation_ps="Set-ADUser -Identity samName -Clear msDS-KeyCredentialLink",
            references=[
                "https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
