"""MISC-001: Miscellaneous Hardening

Consolidates hardening checks that don't belong to a specific category.

Sub-checks:
A. Machine Account Quota (ms-DS-MachineAccountQuota):
   Default = 10 — any authenticated user can add up to 10 computers to the domain.
   Attacker use: add a machine they control → use its account for RBCD attacks.
   LDAP: domain NC root → ms-DS-MachineAccountQuota attribute
   Flag if > 0 (ideally should be 0).

B. Tombstone Lifetime:
   CN=Directory Service,CN=Windows NT,CN=Services,<configNC>
   tombstoneLifetime attribute (default 180 days if not set).
   Flag if < 180 days: backup restoration window is shorter than supported.
   Flag if missing (uses default — confirm separately).

C. Guest Account enabled:
   LDAP: (&(sAMAccountName=Guest)(objectClass=user))
   Check userAccountControl — ACCOUNTDISABLE bit should be set.
   If Guest is enabled: unauthenticated lateral movement risk.

D. Audit Policy (guidance):
   Cannot be fully audited via LDAP; emit an INFO finding pointing to
   categories that should be configured:
   - Account Logon (success+failure)
   - Account Management (success+failure)
   - Directory Service Access (success+failure)
   - Logon/Logoff (success+failure)
   - Privilege Use (success)
   - Object Access (for sensitive data)

E. Schema Admins membership:
   Schema Admins (RID 518) should be empty unless actively making schema changes.
   LDAP: find group by RID 518, check member count > 0.

LDAP attributes on domain NC: ms-DS-MachineAccountQuota
LDAP on config NC: tombstoneLifetime

Severity:
- HIGH:   MachineAccountQuota > 0
- HIGH:   Guest account enabled
- MEDIUM: Schema Admins non-empty
- LOW:    Short tombstone lifetime
"""

from __future__ import annotations

CHECK_ID    = "MISC-001"
CHECK_TITLE = "Miscellaneous Hardening"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

MIN_TOMBSTONE_DAYS = 180


import textwrap


_UAC_DISABLED = 2


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dom      = Get-ADDomain -Current LocalComputer
        $domDN    = $dom.DistinguishedName
        $domSID   = $dom.DomainSID.Value
        $configNC = (Get-ADRootDSE).configurationNamingContext

        # Machine Account Quota
        $maq = (Get-ADObject $domDN -Properties "ms-DS-MachineAccountQuota")."ms-DS-MachineAccountQuota"

        # Tombstone lifetime
        $dsSvc = Get-ADObject "CN=Directory Service,CN=Windows NT,CN=Services,$configNC" `
            -Properties tombstoneLifetime -ErrorAction SilentlyContinue
        $tsl = if ($dsSvc -and $dsSvc.tombstoneLifetime) { [int]$dsSvc.tombstoneLifetime } else { 180 }

        # Guest account status
        $guest = Get-ADUser -Filter {SamAccountName -eq "Guest"} `
            -Properties userAccountControl,Enabled -ErrorAction SilentlyContinue
        $guestEnabled = $guest -and $guest.Enabled

        # Schema Admins (RID 518)
        $schemaAdmins = Get-ADGroup -Filter "SID -eq '$domSID-518'" `
            -Properties Members -ErrorAction SilentlyContinue
        $schemaCount = if ($schemaAdmins) { @($schemaAdmins.Members).Count } else { 0 }
        $schemaMembers = if ($schemaAdmins) {
            @($schemaAdmins.Members | ForEach-Object {
                try { (Get-ADObject $_ -Properties sAMAccountName).sAMAccountName } catch { $_ }
            })
        } else { @() }

        [PSCustomObject]@{
            MachineAccountQuota = [int]$maq
            TombstoneLifetime   = $tsl
            GuestEnabled        = $guestEnabled
            SchemaAdminCount    = $schemaCount
            SchemaAdminMembers  = @($schemaMembers)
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

    def _list(v) -> list:
        if not v:
            return []
        return [v] if isinstance(v, str) else list(v)

    maq           = int(data.get("MachineAccountQuota", 10))
    tombstone     = int(data.get("TombstoneLifetime", 180))
    guest_enabled = bool(data.get("GuestEnabled", False))
    schema_count  = int(data.get("SchemaAdminCount", 0))
    schema_members = _list(data.get("SchemaAdminMembers"))

    if maq > 0:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Machine Account Quota is {maq} (Should Be 0)",
            severity=Severity.HIGH,
            description=(
                f"ms-DS-MachineAccountQuota = {maq}: any authenticated domain user can add up to {maq} "
                "computer accounts to the domain. An attacker can exploit this to add a machine they "
                "control, then use its machine account for Resource-Based Constrained Delegation (RBCD) "
                "attacks to escalate to Domain Admin without requiring elevated privileges."
            ),
            remediation=(
                "Set ms-DS-MachineAccountQuota to 0 on the domain object. "
                "Only designated admin accounts should be able to join machines to the domain "
                "(grant 'Add workstations to domain' right via GPO to specific groups only)."
            ),
            remediation_ps=(
                "# Set Machine Account Quota to 0:\n"
                "Set-ADDomain -Identity $env:USERDNSDOMAIN "
                "-Replace @{'ms-DS-MachineAccountQuota'=0}"
            ),
            references=[
                "MITRE ATT&CK T1136.002 — Create Domain Account",
                "https://adsecurity.org/?p=2102",
            ],
            remediation_type="AUTO",
            remediation_impact="Sets ms-DS-MachineAccountQuota to 0 domain-wide — standard users can no longer join machines to the domain without a delegated admin account.",
        ))

    if guest_enabled:
        findings.append(Finding(
            id=CHECK_ID,
            title="Guest Account Is Enabled",
            severity=Severity.HIGH,
            description=(
                "The built-in Guest account is enabled. The Guest account allows unauthenticated "
                "network access to domain resources depending on share permissions and group policies. "
                "Attackers can use the Guest account for initial reconnaissance without valid credentials."
            ),
            remediation="Disable the Guest account: Disable-ADAccount -Identity Guest",
            remediation_ps="Disable-ADAccount -Identity Guest",
            references=["MITRE ATT&CK T1078 — Valid Accounts"],
            remediation_type="AUTO",
            remediation_impact="Disables the built-in Guest account domain-wide.",
        ))

    if schema_count > 0:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Schema Admins Group Has {schema_count} Member(s) — Should Be Empty",
            severity=Severity.MEDIUM,
            description=(
                f"The Schema Admins group (RID 518) has {schema_count} member(s). "
                "Schema Admins can make irreversible changes to the AD schema that affect all forests. "
                "This group should be empty at all times and populated only during active schema modification projects. "
                "Persistent Schema Admin membership is an unnecessarily elevated standing privilege."
            ),
            affected_objects=schema_members[:20],
            remediation=(
                "Remove all members from Schema Admins. "
                "Add members only when actively modifying the schema, then remove immediately after."
            ),
            remediation_ps=(
                "# Remove all Schema Admins members:\n"
                "Get-ADGroupMember 'Schema Admins' | ForEach-Object {\n"
                "    Remove-ADGroupMember -Identity 'Schema Admins' -Members $_ -Confirm:$false\n"
                "}"
            ),
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if tombstone < MIN_TOMBSTONE_DAYS:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Tombstone Lifetime Too Short ({tombstone} days — minimum {MIN_TOMBSTONE_DAYS})",
            severity=Severity.LOW,
            description=(
                f"The AD tombstone lifetime is {tombstone} days. Microsoft recommends at least "
                f"{MIN_TOMBSTONE_DAYS} days to ensure reliable backup restoration and replication recovery. "
                "A short tombstone lifetime means deleted objects are permanently removed sooner, "
                "reducing the window for recovery from accidental deletion or replication partition recovery."
            ),
            remediation=(
                f"Increase tombstone lifetime to {MIN_TOMBSTONE_DAYS} days via the AD Services configuration."
            ),
            remediation_ps=(
                f"Set-ADObject 'CN=Directory Service,CN=Windows NT,CN=Services,"
                f"(Get-ADRootDSE).configurationNamingContext' "
                f"-Replace @{{tombstoneLifetime={MIN_TOMBSTONE_DAYS}}}"
            ),
            references=[],
            remediation_type="AUTO",
            remediation_impact="Increases the tombstone lifetime to 180 days, reducing risk of lingering objects and backup restoration issues.",
        ))

    return findings
