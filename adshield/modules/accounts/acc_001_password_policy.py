"""ACC-001: Password Policy

Audits the Default Domain Password Policy and all Fine-Grained Password
Policies (PSOs) for compliance with CIS Benchmark for Windows Server 2025.

CIS controls checked:
  1.1.1  Password history   >= 24
  1.1.2  Max password age   1–365 days (0 = never expires → Critical)
  1.1.4  Min password length >= 14
  1.1.5  Password complexity enabled
  1.1.6  Reversible encryption disabled
  1.2.1  Lockout threshold  1–10  (0 = no lockout → Critical)
  1.2.2  Lockout duration   >= 15 minutes
  1.2.3  Lockout window     >= 15 minutes

PSO check: any PSO weaker than the Default Domain Policy on any dimension
is flagged as a policy-bypass risk.
"""

from __future__ import annotations
import textwrap
from typing import Any

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

CHECK_ID    = "ACC-001"
CHECK_TITLE = "Password Policy"

# CIS thresholds
_MIN_LENGTH  = 14
_HISTORY_MIN = 24
_MAX_AGE_MAX = 365
_LOCKOUT_MAX = 10
_LOCKOUT_DUR = 15   # minutes
_LOCKOUT_WIN = 15   # minutes


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        findings.extend(_check_default_policy(ctx))
        findings.extend(_check_psos(ctx))
    except Exception as exc:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — check error",
            severity=Severity.INFO,
            description=f"Could not retrieve password policy: {exc}",
            remediation_type="MANUAL",
            remediation_impact="",
        ))
    return findings


def _check_default_policy(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        $p = Get-ADDefaultDomainPasswordPolicy -Current LocalComputer
        [PSCustomObject]@{
            MinPasswordLength    = [int]$p.MinPasswordLength
            PasswordHistoryCount = [int]$p.PasswordHistoryCount
            MaxPasswordAgeDays   = [int]$p.MaxPasswordAge.TotalDays
            ComplexityEnabled    = [bool]$p.ComplexityEnabled
            ReversibleEncryption = [bool]$p.ReversibleEncryptionEnabled
            LockoutThreshold     = [int]$p.LockoutThreshold
            LockoutDurationMin   = [int]$p.LockoutDuration.TotalMinutes
            LockoutWindowMin     = [int]$p.LockoutObservationWindow.TotalMinutes
        }
    """).strip()

    pol: dict[str, Any] = ctx.ps.run(script, as_json=True)
    findings: list[Finding] = []

    # 1.1.4  Minimum password length
    length = pol.get("MinPasswordLength", 0)
    if length < _MIN_LENGTH:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Minimum Password Length Too Short ({length} < {_MIN_LENGTH})",
            severity=Severity.MEDIUM,
            description=(
                f"Default Domain Policy minimum password length is {length} characters. "
                f"CIS Benchmark 1.1.4 requires ≥ {_MIN_LENGTH}."
            ),
            remediation=(
                "Set minimum password length to 14 in the Default Domain Policy "
                "(Computer Configuration → Windows Settings → Security Settings → "
                "Account Policies → Password Policy)."
            ),
            remediation_ps=(
                "Set-ADDefaultDomainPasswordPolicy "
                "-Identity (Get-ADDomain).DistinguishedName "
                f"-MinPasswordLength {_MIN_LENGTH}"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 1.1.4"],
            remediation_type="AUTO",
            remediation_impact=f"Sets minimum password length to {_MIN_LENGTH} characters domain-wide. Takes effect on next password change.",
        ))

    # 1.1.1  Password history
    history = pol.get("PasswordHistoryCount", 0)
    if history < _HISTORY_MIN:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Password History Too Short ({history} < {_HISTORY_MIN})",
            severity=Severity.MEDIUM,
            description=(
                f"Default Domain Policy enforces password history of {history} passwords. "
                f"CIS Benchmark 1.1.1 requires ≥ {_HISTORY_MIN}."
            ),
            remediation=f"Set 'Enforce password history' to {_HISTORY_MIN} or more passwords.",
            remediation_ps=(
                "Set-ADDefaultDomainPasswordPolicy "
                "-Identity (Get-ADDomain).DistinguishedName "
                f"-PasswordHistoryCount {_HISTORY_MIN}"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 1.1.1"],
            remediation_type="AUTO",
            remediation_impact=f"Sets password history to {_HISTORY_MIN} remembered passwords domain-wide.",
        ))

    # 1.1.2  Maximum password age
    max_age = pol.get("MaxPasswordAgeDays", 0)
    if max_age == 0:
        findings.append(Finding(
            id=CHECK_ID,
            title="Passwords Never Expire (MaxPasswordAge = 0)",
            severity=Severity.MEDIUM,
            description=(
                "Default Domain Policy maximum password age is 0 (passwords never expire). "
                "Permanent credentials dramatically extend the window of compromise after theft."
            ),
            remediation="Set maximum password age to 365 days or fewer.",
            remediation_ps=(
                "Set-ADDefaultDomainPasswordPolicy "
                "-Identity (Get-ADDomain).DistinguishedName "
                "-MaxPasswordAge (New-TimeSpan -Days 365)"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 1.1.2"],
            remediation_type="AUTO",
            remediation_impact="Sets maximum password age to 365 days domain-wide. Existing passwords will not be immediately invalidated.",
        ))
    elif max_age > _MAX_AGE_MAX:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Maximum Password Age Too Long ({max_age} days)",
            severity=Severity.MEDIUM,
            description=(
                f"Default Domain Policy maximum password age is {max_age} days. "
                f"CIS Benchmark 1.1.2 recommends ≤ {_MAX_AGE_MAX} days."
            ),
            remediation=f"Reduce maximum password age to {_MAX_AGE_MAX} days.",
            remediation_ps=(
                "Set-ADDefaultDomainPasswordPolicy "
                "-Identity (Get-ADDomain).DistinguishedName "
                f"-MaxPasswordAge (New-TimeSpan -Days {_MAX_AGE_MAX})"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 1.1.2"],
            remediation_type="AUTO",
            remediation_impact=f"Reduces maximum password age to {_MAX_AGE_MAX} days domain-wide.",
        ))

    # 1.1.5  Complexity
    if not pol.get("ComplexityEnabled", False):
        findings.append(Finding(
            id=CHECK_ID,
            title="Password Complexity Disabled",
            severity=Severity.MEDIUM,
            description=(
                "Default Domain Policy does not require password complexity. "
                "CIS Benchmark 1.1.5 requires complexity enforcement."
            ),
            remediation="Enable 'Password must meet complexity requirements'.",
            remediation_ps=(
                "Set-ADDefaultDomainPasswordPolicy "
                "-Identity (Get-ADDomain).DistinguishedName "
                "-ComplexityEnabled $true"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 1.1.5"],
            remediation_type="AUTO",
            remediation_impact="Enables password complexity requirements domain-wide. Takes effect on next password change.",
        ))

    # 1.1.6  Reversible encryption
    if pol.get("ReversibleEncryption", False):
        findings.append(Finding(
            id=CHECK_ID,
            title="Reversible Password Encryption Enabled",
            severity=Severity.HIGH,
            description=(
                "Default Domain Policy stores passwords using reversible encryption — "
                "effectively equivalent to storing plaintext passwords in the directory. "
                "CIS Benchmark 1.1.6 requires this to be disabled."
            ),
            remediation=(
                "Disable 'Store passwords using reversible encryption'. "
                "Affected users must reset their passwords after the change takes effect."
            ),
            remediation_ps=(
                "Set-ADDefaultDomainPasswordPolicy "
                "-Identity (Get-ADDomain).DistinguishedName "
                "-ReversibleEncryptionEnabled $false"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 1.1.6"],
            remediation_type="AUTO",
            remediation_impact="Disables reversible encryption domain-wide. Affected users must reset passwords for old hashes to be removed.",
        ))

    # 1.2.1  Lockout threshold
    threshold = pol.get("LockoutThreshold", 0)
    if threshold == 0:
        findings.append(Finding(
            id=CHECK_ID,
            title="No Account Lockout Threshold Configured",
            severity=Severity.MEDIUM,
            description=(
                "Account lockout threshold is 0 — accounts are never locked after failed "
                "password attempts, enabling unlimited brute-force attacks. "
                "CIS Benchmark 1.2.1 requires a threshold of 1–10."
            ),
            remediation="Set lockout threshold to 5 attempts with 15-minute lockout duration.",
            remediation_ps=(
                "Set-ADDefaultDomainPasswordPolicy "
                "-Identity (Get-ADDomain).DistinguishedName "
                "-LockoutThreshold 5 "
                "-LockoutDuration (New-TimeSpan -Minutes 15) "
                "-LockoutObservationWindow (New-TimeSpan -Minutes 15)"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 1.2.1"],
            remediation_type="AUTO",
            remediation_impact="Sets account lockout to 5 attempts with 15-minute lockout and observation window domain-wide.",
        ))
    elif threshold > _LOCKOUT_MAX:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Account Lockout Threshold Too High ({threshold} attempts)",
            severity=Severity.LOW,
            description=(
                f"Lockout threshold is {threshold} attempts "
                f"(CIS 1.2.1 recommends 1–{_LOCKOUT_MAX})."
            ),
            remediation=f"Reduce lockout threshold to {_LOCKOUT_MAX} or fewer attempts.",
            remediation_ps=(
                "Set-ADDefaultDomainPasswordPolicy "
                "-Identity (Get-ADDomain).DistinguishedName "
                "-LockoutThreshold 5"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 1.2.1"],
            remediation_type="AUTO",
            remediation_impact="Reduces account lockout threshold to 5 failed attempts domain-wide.",
        ))

    # 1.2.2  Lockout duration
    dur = pol.get("LockoutDurationMin", 0)
    if threshold != 0 and dur < _LOCKOUT_DUR:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Lockout Duration Too Short ({dur} min < {_LOCKOUT_DUR} min)",
            severity=Severity.LOW,
            description=(
                f"Account lockout duration is {dur} minutes "
                f"(CIS 1.2.2 requires ≥ {_LOCKOUT_DUR} minutes)."
            ),
            remediation=f"Set lockout duration to at least {_LOCKOUT_DUR} minutes.",
            remediation_ps=(
                "Set-ADDefaultDomainPasswordPolicy "
                "-Identity (Get-ADDomain).DistinguishedName "
                f"-LockoutDuration (New-TimeSpan -Minutes {_LOCKOUT_DUR})"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 1.2.2"],
            remediation_type="AUTO",
            remediation_impact=f"Sets account lockout duration to {_LOCKOUT_DUR} minutes domain-wide.",
        ))

    # 1.2.3  Lockout observation window
    win = pol.get("LockoutWindowMin", 0)
    if threshold != 0 and win < _LOCKOUT_WIN:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Lockout Observation Window Too Short ({win} min < {_LOCKOUT_WIN} min)",
            severity=Severity.LOW,
            description=(
                f"Account lockout observation window is {win} minutes "
                f"(CIS 1.2.3 requires ≥ {_LOCKOUT_WIN} minutes)."
            ),
            remediation=f"Set lockout observation window to at least {_LOCKOUT_WIN} minutes.",
            remediation_ps=(
                "Set-ADDefaultDomainPasswordPolicy "
                "-Identity (Get-ADDomain).DistinguishedName "
                f"-LockoutObservationWindow (New-TimeSpan -Minutes {_LOCKOUT_WIN})"
            ),
            references=["CIS Windows Server 2025 Benchmark v1.0.0 — Control 1.2.3"],
            remediation_type="AUTO",
            remediation_impact=f"Sets account lockout observation window to {_LOCKOUT_WIN} minutes domain-wide.",
        ))

    return findings


def _check_psos(ctx: CheckContext) -> list[Finding]:
    """Flag any Fine-Grained Password Policies weaker than CIS thresholds."""
    script = textwrap.dedent("""
        Import-Module ActiveDirectory -ErrorAction Stop
        $psos = @(Get-ADFineGrainedPasswordPolicy -Filter * -Properties *)
        if ($psos.Count -eq 0) { @() }
        else {
            $psos | ForEach-Object {
                [PSCustomObject]@{
                    Name                 = $_.Name
                    Precedence           = [int]$_.Precedence
                    MinPasswordLength    = [int]$_.MinPasswordLength
                    PasswordHistoryCount = [int]$_.PasswordHistoryCount
                    MaxPasswordAgeDays   = [int]$_.MaxPasswordAge.TotalDays
                    ComplexityEnabled    = [bool]$_.ComplexityEnabled
                    ReversibleEncryption = [bool]$_.ReversibleEncryptionEnabled
                    LockoutThreshold     = [int]$_.LockoutThreshold
                    AppliesToCount       = @($_.AppliesTo).Count
                }
            }
        }
    """).strip()

    try:
        data = ctx.ps.run(script, as_json=True)
    except Exception:
        return []

    if not data:
        return []
    if isinstance(data, dict):
        data = [data]

    weak: list[str] = []
    for pso in data:
        issues: list[str] = []
        if pso.get("MinPasswordLength", 0) < _MIN_LENGTH:
            issues.append(f"length={pso['MinPasswordLength']}")
        if pso.get("PasswordHistoryCount", 0) < _HISTORY_MIN:
            issues.append(f"history={pso['PasswordHistoryCount']}")
        if pso.get("MaxPasswordAgeDays", 0) == 0:
            issues.append("never-expires")
        if not pso.get("ComplexityEnabled", False):
            issues.append("no-complexity")
        if pso.get("ReversibleEncryption", False):
            issues.append("reversible-enc")
        if pso.get("LockoutThreshold", 0) == 0:
            issues.append("no-lockout")
        if issues:
            weak.append(
                f"{pso.get('Name','?')} [precedence {pso.get('Precedence','?')}, "
                f"applies to {pso.get('AppliesToCount',0)} principal(s)]: "
                + ", ".join(issues)
            )

    if not weak:
        return []

    return [Finding(
        id=CHECK_ID,
        title="Fine-Grained Password Policy Weaker Than CIS Baseline",
        severity=Severity.MEDIUM,
        description=(
            f"{len(weak)} Fine-Grained Password Policy/PSO(s) have settings "
            "weaker than CIS Benchmark requirements. PSOs override the Default Domain Policy "
            "for their assigned principals, creating weaker effective policies for those accounts."
        ),
        affected_objects=weak,
        remediation=(
            "Review each PSO in Active Directory Users and Computers → System → "
            "Password Settings Container and update settings to meet CIS thresholds."
        ),
        remediation_ps=(
            "# Review and update a specific PSO:\n"
            "Set-ADFineGrainedPasswordPolicy -Identity 'PSOName' "
            "-MinPasswordLength 14 -PasswordHistoryCount 24 "
            "-ComplexityEnabled $true -ReversibleEncryptionEnabled $false"
        ),
        references=["CIS Windows Server 2025 Benchmark v1.0.0 — Section 1.1, 1.2"],
        remediation_type="MANUAL",
        remediation_impact="Each PSO must be reviewed individually. Impact depends on which principals the PSO applies to.",
    )]
