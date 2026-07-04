"""INF-006: Legacy FRS SYSVOL Replication

Detects whether SYSVOL is still replicating via the deprecated File
Replication Service (FRS) instead of Distributed File System Replication
(DFSR), and identifies stalled mid-migration states.

FRS was deprecated in Windows Server 2008 R2. Environments still using FRS:
- Cannot be migrated to DFL 2008 R2+ (FRS→DFSR migration required first)
- FRS is more prone to journal wraps and USN rollbacks
- FRS uses older, less secure replication protocol

SYSVOL migration states (dfsrLocalSettings on NETLOGON):
  0 = Start         (FRS replicating, DFSR not yet configured)
  1 = Prepared      (DFSR configured but FRS still authoritative)
  2 = Redirected    (DFSR authoritative, FRS still running — transition)
  3 = Eliminated    (FRS stopped, DFSR fully in charge — completed)

Detection:
LDAP: query msDFSR-Flags on NETLOGON DFS replication group members
  OR: check for absence of msDFSR-* objects in configuration

PS approach (most reliable):
  dfsrmig /getmigrationstate
  or:
  Get-ADObject -Filter 'objectClass -eq "msDFSR-LocalSettings"' -SearchBase <config>

Also check:
  LDAP: (objectClass=nTFRSReplicaSet) with name "Domain System Volume (SYSVOL share)"
  Presence → FRS is or was in use

Severity:
- HIGH:   SYSVOL still in FRS state 0 or 1 (FRS authoritative)
- MEDIUM: SYSVOL in migration state 2 (Redirected but not Eliminated)
- INFO:   SYSVOL in state 3 (fully migrated to DFSR)

References:
- https://learn.microsoft.com/en-us/windows-server/storage/dfs-replication/
  migrate-sysvol-to-dfsr
"""

from __future__ import annotations

CHECK_ID    = "INF-006"
CHECK_TITLE = "Legacy FRS SYSVOL Replication"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

FRS_STATE_LABELS = {
    0: "Start (FRS authoritative)",
    1: "Prepared (FRS still replicating)",
    2: "Redirected (transition — DFSR authoritative, FRS running)",
    3: "Eliminated (DFSR fully in use)",
}


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop

        $dom      = Get-ADDomain -Current LocalComputer
        $domDN    = $dom.DistinguishedName

        # Check for FRS replica set (presence = FRS was or is in use)
        $frsPresent = $false
        try {
            $frs = Get-ADObject -Filter {
                (objectClass -eq "nTFRSReplicaSet") -and
                (name -like "*Domain System Volume*")
            } -ErrorAction SilentlyContinue
            $frsPresent = [bool]$frs
        } catch {}

        # dfsrmig migration state
        # 0=Start, 1=Prepared, 2=Redirected, 3=Eliminated
        $migStates = [System.Collections.Generic.List[object]]::new()
        try {
            $out = & dfsrmig /getmigrationstate 2>&1
            # Parse lines like: DC "DCName" - Migration state: Eliminated (3)
            foreach ($line in $out) {
                $m = [regex]::Match($line, 'DC "([^"]+)".*?(\w+)\s*\((\d+)\)')
                if ($m.Success) {
                    $migStates.Add([PSCustomObject]@{
                        DC    = $m.Groups[1].Value
                        State = [int]$m.Groups[3].Value
                        Label = $m.Groups[2].Value
                    })
                }
            }
        } catch {}

        [PSCustomObject]@{
            FRSPresent = $frsPresent
            MigStates  = @($migStates)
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

    frs_present = bool(data.get("FRSPresent", False))
    mig_states  = _list(data.get("MigStates"))
    if isinstance(mig_states, list) and mig_states and isinstance(mig_states[0], dict):
        # list of {DC, State, Label}
        pass
    else:
        mig_states = []

    # Classify by migration state
    frs_auth:    list[str] = []   # state 0 or 1
    redirected:  list[str] = []   # state 2
    eliminated:  list[str] = []   # state 3

    for entry in mig_states:
        if not isinstance(entry, dict):
            continue
        state = int(entry.get("State", -1))
        dc    = entry.get("DC", "?")
        label = FRS_STATE_LABELS.get(state, f"Unknown ({state})")
        desc  = f"{dc} — {label}"
        if state in (0, 1):
            frs_auth.append(desc)
        elif state == 2:
            redirected.append(desc)
        elif state == 3:
            eliminated.append(desc)

    if frs_auth or (frs_present and not mig_states):
        objs = frs_auth if frs_auth else ["FRS replica set detected — migration not started"]
        findings.append(Finding(
            id=CHECK_ID,
            title="SYSVOL Replicating via Legacy FRS (Not DFSR)",
            severity=Severity.HIGH,
            description=(
                "SYSVOL is replicating via the deprecated File Replication Service (FRS). "
                "FRS was deprecated in Windows Server 2008 R2 and is prone to journal wraps, "
                "USN rollbacks, and silent data corruption. FRS also uses an older, less secure "
                "replication protocol and blocks domain functional level upgrades. "
                "FRS is no longer supported on Windows Server 2019+."
            ),
            affected_objects=objs,
            remediation=(
                "Migrate SYSVOL from FRS to DFSR using the dfsrmig tool in four stages: "
                "Start → Prepared → Redirected → Eliminated. "
                "This migration is non-disruptive when performed correctly."
            ),
            remediation_ps=(
                "# Stage 1: Prepared\n"
                "dfsrmig /setglobalstate 1\n\n"
                "# Stage 2: Redirected (after all DCs report Prepared)\n"
                "dfsrmig /setglobalstate 2\n\n"
                "# Stage 3: Eliminated (after all DCs report Redirected)\n"
                "dfsrmig /setglobalstate 3"
            ),
            references=[
                "https://learn.microsoft.com/en-us/windows-server/storage/dfs-replication/migrate-sysvol-to-dfsr",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if redirected:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"SYSVOL Migration Stalled at Redirected State ({len(redirected)} DC(s))",
            severity=Severity.MEDIUM,
            description=(
                f"{len(redirected)} DC(s) are in migration state 2 (Redirected) — DFSR is authoritative "
                "but FRS is still running. The migration should be advanced to Eliminated to complete "
                "the transition and stop FRS. Stalled migrations increase operational complexity."
            ),
            affected_objects=redirected,
            remediation=(
                "After verifying DFSR replication is healthy, advance to Eliminated: dfsrmig /setglobalstate 3"
            ),
            remediation_ps="dfsrmig /setglobalstate 3",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if eliminated and not frs_auth and not redirected:
        findings.append(Finding(
            id=CHECK_ID,
            title="SYSVOL Fully Migrated to DFSR",
            severity=Severity.INFO,
            description="All Domain Controllers are in DFSR Eliminated state — SYSVOL migration is complete.",
            remediation="",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
