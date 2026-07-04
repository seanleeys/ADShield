"""PROTO-003: Pre-Windows 2000 Compatible Access Group

Checks whether the "Pre-Windows 2000 Compatible Access" built-in group
(RID 554) contains Everyone or Anonymous Logon as members.

This group grants read access to all user and group objects via SAMR and
LSARPC without authentication — enabling unauthenticated enumeration of
the entire directory from any network-reachable machine.

When enabled: null session clients can list all users, groups, and their
memberships using tools like enum4linux, rpcclient, BloodHound (anonymous).

Well-known SIDs:
- Everyone:        S-1-1-0
- Anonymous Logon: S-1-5-7

The Pre-Windows 2000 Compatible Access group SID:
  <domain_sid>-554  (or use objectSid filter for builtin domain)
  Actually: S-1-5-32-554 (builtin domain)

LDAP:
  Find the group:
  (&(objectClass=group)(objectSid=S-1-5-32-554))
  Fetch: member attribute
  Check if S-1-1-0 or S-1-5-7 is in the member list.

Note: The member list may use DN format referencing the
CN=S-1-1-0 or CN=S-1-5-7 well-known objects.

Severity:
- CRITICAL: Everyone OR Anonymous Logon is a member

Remediation:
  net localgroup "Pre-Windows 2000 Compatible Access" everyone /delete
  net localgroup "Pre-Windows 2000 Compatible Access" "anonymous logon" /delete

References:
- https://adsecurity.org/?p=4185
"""

from __future__ import annotations

CHECK_ID    = "PROTO-003"
CHECK_TITLE = "Pre-Windows 2000 Compatible Access Group"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

SID_EVERYONE        = "S-1-1-0"
SID_ANONYMOUS       = "S-1-5-7"
SID_PRE_WIN2000_GRP = "S-1-5-32-554"


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop

        # Find the Pre-Windows 2000 Compatible Access group (S-1-5-32-554)
        $grp = Get-ADGroup -Filter "SID -eq 'S-1-5-32-554'" `
            -Properties member -ErrorAction Stop

        $dangerousMembers = [System.Collections.Generic.List[string]]::new()

        foreach ($memberDN in @($grp.member)) {
            # Try to resolve the member as an AD object to get its SID
            try {
                $obj = Get-ADObject $memberDN -Properties objectSid -ErrorAction Stop
                $sid = $obj.objectSid.Value
                if ($sid -eq "S-1-1-0") { $dangerousMembers.Add("Everyone (S-1-1-0)") }
                elseif ($sid -eq "S-1-5-7") { $dangerousMembers.Add("Anonymous Logon (S-1-5-7)") }
            } catch {
                # Member may be a foreign principal by DN like "CN=S-1-1-0,..."
                if ($memberDN -match "CN=S-1-1-0") { $dangerousMembers.Add("Everyone (S-1-1-0)") }
                elseif ($memberDN -match "CN=S-1-5-7") { $dangerousMembers.Add("Anonymous Logon (S-1-5-7)") }
            }
        }

        [PSCustomObject]@{
            GroupName        = $grp.Name
            TotalMembers     = @($grp.member).Count
            DangerousMembers = @($dangerousMembers)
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

    dangerous = _list(data.get("DangerousMembers"))
    total     = int(data.get("TotalMembers", 0))

    if dangerous:
        findings.append(Finding(
            id=CHECK_ID,
            title="Pre-Windows 2000 Compatible Access Group Contains Everyone or Anonymous Logon",
            severity=Severity.CRITICAL,
            description=(
                f"The 'Pre-Windows 2000 Compatible Access' group (S-1-5-32-554) contains: "
                f"{', '.join(dangerous)}. "
                "This group grants read access to all user and group objects in the domain "
                "via SAMR and LSARPC — without any authentication. Any host on the network "
                "can enumerate all domain users, groups, and memberships using null sessions. "
                "Tools like enum4linux, BloodHound (anonymous), and rpcclient exploit this directly."
            ),
            affected_objects=dangerous,
            remediation=(
                "Remove Everyone and Anonymous Logon from the Pre-Windows 2000 Compatible Access group. "
                "Test for application compatibility issues before removing in production."
            ),
            remediation_ps=(
                'net localgroup "Pre-Windows 2000 Compatible Access" everyone /delete\n'
                'net localgroup "Pre-Windows 2000 Compatible Access" "anonymous logon" /delete'
            ),
            references=[
                "https://adsecurity.org/?p=4185",
                "MITRE ATT&CK T1087.002 — Domain Account Discovery",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))
    else:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"Pre-Windows 2000 Compatible Access Group Has No Dangerous Members ({total} total member(s))",
            severity=Severity.INFO,
            description=(
                "The Pre-Windows 2000 Compatible Access group does not contain Everyone or Anonymous Logon. "
                f"The group has {total} member(s) — review if any should be removed."
            ),
            remediation="",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
