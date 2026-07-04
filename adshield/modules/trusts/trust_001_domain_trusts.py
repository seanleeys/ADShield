"""TRUST-001: Domain Trusts

Enumerates all domain trusts and audits their security configuration.

Attributes (on trustedDomain objects):
- trustType:      1=Windows NT downlevel, 2=Active Directory, 3=Kerberos (MIT), 4=DCE
- trustAttributes: bitmask
    0x0001 = NON_TRANSITIVE
    0x0002 = UPLEVEL_ONLY
    0x0004 = QUARANTINED_DOMAIN (SID filtering enabled)  ← key flag
    0x0008 = FOREST_TRANSITIVE
    0x0010 = CROSS_ORGANIZATION
    0x0020 = WITHIN_FOREST
    0x0040 = TREAT_AS_EXTERNAL
    0x0080 = USES_RC4_ENCRYPTION
- trustDirection: 1=Inbound, 2=Outbound, 3=Bidirectional

Sub-checks:
A. Bidirectional trusts: flag all where trustDirection == 3
   One-way trusts are sufficient in most cases; bidirectional doubles exposure.

B. SID Filtering disabled: external/forest trusts without 0x0004 (QUARANTINED_DOMAIN)
   → SID History attacks possible across the trust boundary
   → Attacker in trusted domain can inject DA SIDs from the trusting domain

C. RC4 encryption for trust: 0x0080 (USES_RC4_ENCRYPTION)
   → Trust tickets use RC4 instead of AES → weaker encryption

D. Forest trusts: trustAttributes & FOREST_TRANSITIVE (0x0008)
   → Transitive across the entire trusted forest, very broad

LDAP filter:
  Base: domain NC
  Filter: (objectClass=trustedDomain)
  Attributes: cn, trustType, trustAttributes, trustDirection, securityIdentifier

Severity:
- CRITICAL: external/forest trust with SID filtering disabled
- HIGH:     bidirectional trust OR forest trust
- MEDIUM:   RC4 encryption on trust links

References:
- https://attack.mitre.org/techniques/T1134/005/ (SID History via trusts)
- https://adsecurity.org/?p=1588
"""

from __future__ import annotations

CHECK_ID    = "TRUST-001"
CHECK_TITLE = "Domain Trusts"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

TRUST_DIRECTION_BIDIRECTIONAL = 3
TRUST_ATTR_QUARANTINED        = 0x0004   # SID filtering
TRUST_ATTR_FOREST_TRANSITIVE  = 0x0008
TRUST_ATTR_RC4                = 0x0080


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        trusts = ctx.ldap.search(
            "(objectClass=trustedDomain)",
            attributes=["cn", "trustType", "trustAttributes", "trustDirection", "securityIdentifier"],
        )
    except Exception as exc:
        return [Finding(id=CHECK_ID, title=f"{CHECK_TITLE} — check error",
                        severity=Severity.INFO, description=str(exc),
                        remediation_type="MANUAL", remediation_impact="")]

    if not trusts:
        findings.append(Finding(
            id=CHECK_ID,
            title="No Domain Trusts Configured",
            severity=Severity.INFO,
            description="No trustedDomain objects found. The domain has no external trust relationships.",
            remediation="",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))
        return findings

    no_sid_filter:  list[str] = []
    bidirectional:  list[str] = []
    forest_trusts:  list[str] = []
    rc4_trusts:     list[str] = []

    DIRECTION = {1: "Inbound", 2: "Outbound", 3: "Bidirectional"}

    for t in trusts:
        name      = t.get("cn", "?")
        attrs     = int(t.get("trustAttributes") or 0)
        direction = int(t.get("trustDirection") or 0)
        t_type    = int(t.get("trustType") or 0)

        dir_label = DIRECTION.get(direction, f"direction={direction}")
        is_forest = bool(attrs & TRUST_ATTR_FOREST_TRANSITIVE)
        is_sid_filtered = bool(attrs & TRUST_ATTR_QUARANTINED)
        is_bidir  = (direction == TRUST_DIRECTION_BIDIRECTIONAL)
        is_rc4    = bool(attrs & TRUST_ATTR_RC4)

        label = f"{name} ({dir_label}{'  forest' if is_forest else ''})"

        # SID filtering absent on non-within-forest trust
        WITHIN_FOREST = 0x0020
        if not is_sid_filtered and not (attrs & WITHIN_FOREST):
            no_sid_filter.append(label)

        if is_bidir:
            bidirectional.append(label)

        if is_forest:
            forest_trusts.append(label)

        if is_rc4:
            rc4_trusts.append(f"{name} — RC4 encryption")

    if no_sid_filter:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Domain Trusts Without SID Filtering ({len(no_sid_filter)} trust(s))",
            severity=Severity.CRITICAL,
            description=(
                f"{len(no_sid_filter)} domain trust(s) do not have SID filtering (QUARANTINED_DOMAIN) enabled. "
                "Without SID filtering, an attacker in a trusted domain can add privileged SIDs from the "
                "trusting domain to their SID History attribute and gain those privileges across the trust. "
                "This enables cross-trust Domain Admin escalation using SID History injection."
            ),
            affected_objects=no_sid_filter,
            remediation=(
                "Enable SID filtering (SID quarantine) on all external trusts: "
                "netdom trust <TrustedDomain> /Domain:<ThisDomain> /EnableSIDHistory:no"
            ),
            remediation_ps=(
                "# Enable SID filtering:\n"
                "netdom trust TrustedDomain /Domain:corp.local /EnableSIDHistory:no\n\n"
                "# Or via PowerShell:\n"
                "Set-ADTrust -Identity 'TrustedDomain' -SIDFilteringQuarantined $true"
            ),
            references=[
                "https://attack.mitre.org/techniques/T1134/005/",
                "https://adsecurity.org/?p=1588",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if bidirectional:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Bidirectional Domain Trusts ({len(bidirectional)} trust(s))",
            severity=Severity.HIGH,
            description=(
                f"{len(bidirectional)} trust(s) are bidirectional. Bidirectional trusts allow users "
                "from each domain to authenticate to the other — doubling the attack surface. "
                "If either domain is compromised, attackers can authenticate to the other domain. "
                "One-way trusts should be preferred where reciprocal access is not required."
            ),
            affected_objects=bidirectional,
            remediation=(
                "Review whether bidirectional trust is operationally required. "
                "Convert to one-way trusts where possible."
            ),
            references=["https://adsecurity.org/?p=1588"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if forest_trusts:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Forest Transitive Trusts ({len(forest_trusts)} trust(s))",
            severity=Severity.HIGH,
            description=(
                f"{len(forest_trusts)} forest trust(s) are configured. Forest trusts are transitive "
                "across the entire trusted forest — any user in any domain within the trusted forest "
                "can potentially access resources in the trusting forest. "
                "Compromise of any domain in the trusted forest can pivot to the trusting forest."
            ),
            affected_objects=forest_trusts,
            remediation=(
                "Enable selective authentication on forest trusts to restrict which resources "
                "trusted forest users can access. Review and document all forest trust relationships."
            ),
            remediation_ps=(
                "# Enable selective authentication on forest trust:\n"
                "Set-ADTrust -Identity 'TrustedForest' -SelectiveAuthentication $true"
            ),
            references=["https://adsecurity.org/?p=1588"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if rc4_trusts:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Domain Trusts Using RC4 Encryption ({len(rc4_trusts)} trust(s))",
            severity=Severity.MEDIUM,
            description=(
                f"{len(rc4_trusts)} domain trust(s) use RC4 encryption for inter-realm ticket generation. "
                "RC4-encrypted trust tickets are weaker than AES and can be targeted by offline cracking. "
                "Prefer AES for all domain trust encryption."
            ),
            affected_objects=rc4_trusts,
            remediation=(
                "Remove the USES_RC4_ENCRYPTION flag from trust attributes. "
                "Ensure both domains support AES for Kerberos before making this change."
            ),
            remediation_ps=(
                "# Disable RC4 on trust (requires AES support on both ends):\n"
                "$trust = Get-ADObject -Filter {objectClass -eq 'trustedDomain' -and cn -eq 'TrustedDomain'} "
                "-Properties trustAttributes\n"
                "$trust.trustAttributes = $trust.trustAttributes -band -bnot 0x0080\n"
                "Set-ADObject $trust -Replace @{trustAttributes = $trust.trustAttributes}"
            ),
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if not (no_sid_filter or bidirectional or forest_trusts or rc4_trusts):
        findings.append(Finding(
            id=CHECK_ID,
            title=f"{len(trusts)} Domain Trust(s) Configured — No Issues Found",
            severity=Severity.INFO,
            description=(
                f"{len(trusts)} domain trust(s) are configured with appropriate settings "
                "(SID filtering enabled, no RC4 encryption, no unexpected bidirectional trusts)."
            ),
            remediation="",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
