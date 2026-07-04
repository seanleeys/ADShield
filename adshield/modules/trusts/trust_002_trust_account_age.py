"""TRUST-002: Trust Account Password Age

Checks the age of inter-domain trust account passwords.

Each domain trust relationship has a corresponding trust account whose
password is automatically rotated every 30 days (when both sides are
Windows 2000+ and replication is healthy). The `whenChanged` attribute
on the `trustedDomain` object reflects the last trust password rotation.

If `whenChanged` is older than 30 days, it indicates:
- Broken trust password rotation (replication issues, failed negotiation)
- A manually-managed trust (risky, increases exposure window)
- An orphaned trust to a decommissioned domain

Note: `whenChanged` reflects the last LDAP modification, which includes
password rotation. However, it can also change due to other administrative
modifications. A stale `whenChanged` is a reliable indicator of problems;
a recent one does NOT guarantee the password rotated (it may have been
modified for another reason).

LDAP filter:
  (objectClass=trustedDomain)
  Attributes: cn, flatName, trustDirection, whenChanged, securityIdentifier

Age thresholds:
- > 30 days: HIGH (auto-rotation may be broken)
- > 60 days: CRITICAL (definitely not auto-rotating)

Severity: CRITICAL (> 60 days), HIGH (30–60 days)

References:
- https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
  b645c125-a7da-4097-84a1-2fa7cea07714
"""

from __future__ import annotations
from datetime import datetime, timezone, timedelta

CHECK_ID    = "TRUST-002"
CHECK_TITLE = "Trust Account Password Age"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

WARN_DAYS     = 30
CRITICAL_DAYS = 60


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        trusts = ctx.ldap.search(
            "(objectClass=trustedDomain)",
            attributes=["cn", "trustDirection", "whenChanged"],
        )
    except Exception as exc:
        return [Finding(id=CHECK_ID, title=f"{CHECK_TITLE} — check error",
                        severity=Severity.INFO, description=str(exc),
                        remediation_type="MANUAL", remediation_impact="")]

    if not trusts:
        return []

    now = datetime.now(tz=timezone.utc)
    DIRECTION = {1: "Inbound", 2: "Outbound", 3: "Bidirectional"}

    critical: list[str] = []
    high:     list[str] = []

    for t in trusts:
        name         = t.get("cn", "?")
        direction    = DIRECTION.get(int(t.get("trustDirection") or 0), "Unknown")
        when_changed = t.get("whenChanged")

        if not when_changed:
            high.append(f"{name} ({direction}) — last changed: unknown")
            continue

        # whenChanged may be a datetime object or a string
        if isinstance(when_changed, datetime):
            changed_dt = when_changed if when_changed.tzinfo else when_changed.replace(tzinfo=timezone.utc)
        else:
            try:
                # Parse generalized time: YYYYMMDDHHMMSS.0Z
                changed_dt = datetime.strptime(str(when_changed)[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
            except ValueError:
                high.append(f"{name} ({direction}) — could not parse whenChanged: {when_changed}")
                continue

        age_days = (now - changed_dt).days
        label    = f"{name} ({direction}) — last changed {age_days} days ago ({changed_dt.date()})"

        if age_days > CRITICAL_DAYS:
            critical.append(label)
        elif age_days > WARN_DAYS:
            high.append(label)

    if critical:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Trust Account Passwords Critically Stale ({len(critical)} trust(s) > {CRITICAL_DAYS} days)",
            severity=Severity.CRITICAL,
            description=(
                f"{len(critical)} domain trust(s) have not had their trust account password rotated in "
                f"over {CRITICAL_DAYS} days. Automatic trust password rotation should occur every 30 days. "
                "A stale trust password indicates broken automatic rotation — possibly due to replication "
                "failures, an orphaned trust to a decommissioned domain, or a manually-managed trust. "
                "Stale trust passwords expand the window during which a captured trust ticket remains valid."
            ),
            affected_objects=critical,
            remediation=(
                "Investigate and repair trust password rotation. "
                "For orphaned trusts (decommissioned domain), remove the trust entirely. "
                "For active trusts, use 'netdom trust' to force password reset."
            ),
            remediation_ps=(
                "# Force trust password reset:\n"
                "netdom trust TrustedDomain /Domain:corp.local /PasswordT:<new_password>\n\n"
                "# Remove orphaned trust:\n"
                "Remove-ADTrust -Identity 'OrphanedDomain' -Confirm:$false"
            ),
            references=[
                "https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/b645c125-a7da-4097-84a1-2fa7cea07714",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if high:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Trust Account Passwords Stale ({len(high)} trust(s) > {WARN_DAYS} days)",
            severity=Severity.HIGH,
            description=(
                f"{len(high)} domain trust(s) have not had their whenChanged attribute updated in "
                f"over {WARN_DAYS} days. While this may indicate a non-password change, it warrants "
                "investigation of trust password rotation health. "
                "Check replication health and verify auto-rotation is functioning."
            ),
            affected_objects=high,
            remediation=(
                "Verify trust auto-rotation is working by checking replication health and trust status. "
                "Use 'repadmin /showrepl' and 'netdom trust' to diagnose."
            ),
            remediation_ps="netdom trust TrustedDomain /Domain:corp.local /verify",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
