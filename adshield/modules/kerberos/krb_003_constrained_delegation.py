"""KRB-003: Constrained Delegation

Audits accounts configured with constrained delegation via
msDS-AllowedToDelegateTo.

Two variants:
A. Protocol transition (S4U2Self enabled):
   UAC flag TrustedToAuthForDelegation (0x1000000)
   → Account can obtain a service ticket on behalf of ANY user,
     including domain admins, without that user needing to authenticate.
     Combined with delegation targets, this is effectively unconstrained
     for the listed services.

B. Standard constrained delegation (no protocol transition):
   msDS-AllowedToDelegateTo populated, TrustedToAuthForDelegation NOT set
   → Still dangerous if delegation targets are high-value services.
     See KRB-005 for dangerous target analysis.

LDAP filter:
  (&(msDS-AllowedToDelegateTo=*))
  Attributes: sAMAccountName, msDS-AllowedToDelegateTo,
              userAccountControl, adminCount

Severity:
- CRITICAL: protocol transition + delegation target includes DC services
- HIGH:     protocol transition (S4U2Self) on any account
- MEDIUM:   standard constrained delegation (targets checked in KRB-005)

References:
- https://attack.mitre.org/techniques/T1134/001/
- https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained
"""

from __future__ import annotations

CHECK_ID    = "KRB-003"
CHECK_TITLE = "Constrained Delegation"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000   # S4U2Self / protocol transition


_DANGEROUS_SERVICES = {"ldap", "cifs", "host", "gc", "krbtgt", "rpc", "dns", "drs"}


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        accounts = ctx.ldap.search(
            "(msDS-AllowedToDelegateTo=*)",
            attributes=["sAMAccountName", "msDS-AllowedToDelegateTo",
                        "userAccountControl", "adminCount", "objectClass"],
        )
    except Exception as exc:
        return [Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — check error",
            severity=Severity.INFO,
            description=f"Could not query constrained delegation: {exc}",
            remediation_type="MANUAL",
            remediation_impact="",
        )]

    if not accounts:
        return []

    proto_transition_dc: list[str] = []
    proto_transition:    list[str] = []
    standard:            list[str] = []

    for acct in accounts:
        sam  = acct.get("sAMAccountName", acct.get("dn", "?"))
        uac  = int(acct.get("userAccountControl", 0) or 0)
        has_proto_transition = bool(uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION)

        targets = acct.get("msDS-AllowedToDelegateTo", [])
        if isinstance(targets, str):
            targets = [targets]

        # Check if any target SPN is a dangerous service
        has_dangerous_target = any(
            spn.split("/")[0].lower() in _DANGEROUS_SERVICES
            for spn in targets
        )

        label = f"{sam} → [{', '.join(targets[:3])}{'...' if len(targets) > 3 else ''}]"

        if has_proto_transition and has_dangerous_target:
            proto_transition_dc.append(label)
        elif has_proto_transition:
            proto_transition.append(label)
        else:
            standard.append(label)

    if proto_transition_dc:
        findings.append(Finding(
            id=CHECK_ID,
            title="Protocol Transition Delegation to Dangerous Services (S4U2Self + DC-class SPNs)",
            severity=Severity.CRITICAL,
            description=(
                f"{len(proto_transition_dc)} account(s) have S4U2Self (protocol transition) enabled "
                "with delegation targets that include high-value service classes (ldap, cifs, host, etc.). "
                "The account can impersonate ANY user — including Domain Admins — against those services "
                "without requiring the user to authenticate first."
            ),
            affected_objects=proto_transition_dc,
            remediation=(
                "Remove TrustedToAuthForDelegation from these accounts immediately. "
                "Switch to RBCD scoped only to the specific services and hosts required."
            ),
            remediation_ps=(
                "# Disable protocol transition:\n"
                "Set-ADUser -Identity samName -TrustedToAuthForDelegation $false\n"
                "Set-ADComputer -Identity 'HOST' -TrustedToAuthForDelegation $false"
            ),
            references=[
                "MITRE ATT&CK T1134.001",
                "https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained",
            ],
            remediation_type="MANUAL",
            remediation_impact="Disabling protocol transition may break services that rely on S4U2Self — validate delegation requirements with application owners before changing.",
        ))

    if proto_transition:
        findings.append(Finding(
            id=CHECK_ID,
            title="Accounts with Protocol Transition (S4U2Self) Delegation",
            severity=Severity.HIGH,
            description=(
                f"{len(proto_transition)} account(s) have TrustedToAuthForDelegation (S4U2Self) set. "
                "They can obtain service tickets on behalf of any user — including privileged accounts — "
                "without requiring the user to have authenticated at all."
            ),
            affected_objects=proto_transition,
            remediation=(
                "Evaluate whether protocol transition is necessary. If delegation is required, "
                "use RBCD scoped to the minimum necessary services."
            ),
            remediation_ps=(
                "# Remove protocol transition:\n"
                "Set-ADAccount -Identity samName -TrustedToAuthForDelegation $false"
            ),
            references=[
                "MITRE ATT&CK T1134.001",
                "https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained",
            ],
            remediation_type="MANUAL",
            remediation_impact="Disabling S4U2Self may break application authentication flows — review each account's delegation requirements with the service owner.",
        ))

    if standard:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Accounts with Standard Constrained Delegation ({len(standard)} total)",
            severity=Severity.MEDIUM,
            description=(
                f"{len(standard)} account(s) have msDS-AllowedToDelegateTo configured without "
                "protocol transition. Delegation targets should be reviewed (see KRB-005 for "
                "dangerous target analysis)."
            ),
            affected_objects=standard,
            remediation=(
                "Audit all delegation targets. Remove entries for decommissioned hosts or services. "
                "Prefer RBCD over traditional constrained delegation where possible."
            ),
            remediation_ps=(
                "# View delegation targets:\n"
                "Get-ADUser -Identity samName -Properties msDS-AllowedToDelegateTo"
            ),
            references=[
                "https://www.thehacker.recipes/ad/movement/kerberos/delegations/constrained",
            ],
            remediation_type="MANUAL",
            remediation_impact="Removing delegation targets may break application-to-application authentication — each SPN target must be validated against running services.",
        ))

    return findings
