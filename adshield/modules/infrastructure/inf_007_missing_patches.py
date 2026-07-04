r"""INF-007: Missing Critical Patches on Domain Controllers

Checks DCs for the absence of patches for the most severe AD-targeting CVEs.
These vulnerabilities allow unauthenticated or low-privilege escalation to
Domain Admin and should be treated as CRITICAL on any unpatched DC.

Patches checked:
  KB3011780  → MS14-068 / CVE-2014-6324  (Kerberos PAC forgery)
  KB4571694  → CVE-2020-1472 / ZeroLogon (Netlogon privilege escalation)
  KB5008380  → CVE-2021-42278 / CVE-2021-42287 (noPac / sAMAccountName spoofing)
  KB5004945  → CVE-2021-34527 / PrintNightmare (Print Spooler RCE + LPE)
  KB4013389  → MS17-010 / CVE-2017-0144  (EternalBlue SMB RCE)
  KB5021131  → CVE-2022-37967 (Kerberos PAC validation bypass)
  KB5020805  → CVE-2022-37966 (RC4-HMAC downgrade / Kerberos session key)

False-positive avoidance
------------------------
Get-HotFix reports *individually installed* KB articles.  On Server 2022 and
2025 many of these fixes shipped as part of the initial OS image or an early
Cumulative Update — the standalone KB was never installed, so Get-HotFix
returns $false even on a fully-patched system.

To avoid flooding modern DCs with spurious CRITICAL findings, the check also
reads the full OS build + UBR (Update Build Revision) from each DC's registry
and skips any KB whose fix is provably integrated at that build level.

INTEGRATED_SINCE table  (os_build_number: min_ubr_to_skip; 0 = all revisions)
  Server 2016  → 14393.x
  Server 2019  → 17763.x
  Server 2022  → 20348.x
  Server 2025  → 26100.x

Severity: CRITICAL (ZeroLogon, noPac, MS14-068 unpatched)
          HIGH (PrintNightmare, EternalBlue, Kerberos CVEs unpatched)
"""

from __future__ import annotations

CHECK_ID    = "INF-007"
CHECK_TITLE = "Missing Critical Patches on DCs"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

import textwrap


# ------------------------------------------------------------------ #
# Patch catalogue
# ------------------------------------------------------------------ #

CRITICAL_PATCHES: dict[str, tuple[str, str, Severity]] = {
    "KB4571694": ("CVE-2020-1472",        "ZeroLogon — Netlogon privilege escalation",    Severity.CRITICAL),
    "KB5008380": ("CVE-2021-42278/42287", "noPac — sAMAccountName spoofing to DA",        Severity.CRITICAL),
    "KB3011780": ("CVE-2014-6324",        "MS14-068 — Kerberos PAC forgery",              Severity.CRITICAL),
    "KB5004945": ("CVE-2021-34527",       "PrintNightmare — Print Spooler RCE/LPE",       Severity.CRITICAL),
    "KB4013389": ("CVE-2017-0144",        "EternalBlue — SMBv1 Remote Code Execution",    Severity.CRITICAL),
    "KB5021131": ("CVE-2022-37967",       "Kerberos PAC validation bypass",               Severity.HIGH),
    "KB5020805": ("CVE-2022-37966",       "RC4-HMAC Kerberos session key downgrade",      Severity.HIGH),
}

# Build numbers where each fix is already integrated into the OS image or an
# early / mandatory CU — {os_build: min_ubr}.  0 means every revision of that
# build ships with the fix.
#
# Rationale:
#   KB3011780 (MS14-068, 2014)  — predates all of Server 2016+; universally safe.
#   KB4571694 (ZeroLogon, Aug 2020) — Server 2022 GA (Oct 2021) shipped after.
#   KB5008380 (noPac, Nov 2021)     — Server 2022 RTM = 20348.169 (Oct 2021),
#                                     Nov 2021 CU = 20348.288 → safe from 288.
#                                     Server 2025 shipped after.
#   KB5004945 (PrintNightmare, Jul 2021) — Server 2022 GA shipped after.
#   KB4013389 (EternalBlue, Mar 2017)   — SMBv1 not installed by default on
#                                         Server 2019+ so the vuln is N/A.
#   KB5021131 / KB5020805 (Nov 2022 Kerberos) — Server 2022 Nov 2022 CU =
#                                         20348.1311 → safe from 1311.
#                                         Server 2025 shipped well after.
INTEGRATED_SINCE: dict[str, dict[int, int]] = {
    "KB3011780": {14393: 0, 17763: 0, 20348: 0, 26100: 0},
    "KB4571694": {20348: 0, 26100: 0},
    "KB5008380": {20348: 288, 26100: 0},
    "KB5004945": {20348: 0, 26100: 0},
    "KB4013389": {17763: 0, 20348: 0, 26100: 0},
    "KB5021131": {20348: 1311, 26100: 0},
    "KB5020805": {20348: 1311, 26100: 0},
}


def _is_integrated(kb: str, build: int, ubr: int) -> bool:
    """Return True if *kb* is already baked into OS *build* at revision *ubr*."""
    thresholds = INTEGRATED_SINCE.get(kb, {})
    if build in thresholds:
        return ubr >= thresholds[build]   # 0 means always True
    return False


# ------------------------------------------------------------------ #
# Check
# ------------------------------------------------------------------ #

def run(ctx: CheckContext) -> list[Finding]:
    kbs_ps = "@(" + ",".join(f'"{kb}"' for kb in CRITICAL_PATCHES) + ")"

    script = textwrap.dedent(rf"""
        Import-Module ActiveDirectory -ErrorAction Stop

        $dcs    = @(Get-ADDomainController -Filter * -ErrorAction Stop |
                    Select-Object -ExpandProperty HostName)
        $patches = {kbs_ps}

        $results = [System.Collections.Generic.List[object]]::new()

        foreach ($dc in $dcs) {{
            $kbStatus = @{{}}
            $osBuild  = 0
            $osUBR    = 0
            try {{
                $info = Invoke-Command -ComputerName $dc -ScriptBlock {{
                    param($plist)
                    $ntk   = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" `
                                 -ErrorAction SilentlyContinue
                    $build = [int]($ntk.CurrentBuildNumber)
                    $ubr   = [int]($ntk.UBR)
                    $out   = @{{ _Build = $build; _UBR = $ubr }}
                    foreach ($kb in $plist) {{
                        $out[$kb] = ($null -ne (Get-HotFix -Id $kb -ErrorAction SilentlyContinue))
                    }}
                    $out
                }} -ArgumentList (,$patches) -ErrorAction Stop

                $osBuild = [int]$info["_Build"]
                $osUBR   = [int]$info["_UBR"]
                foreach ($kb in $patches) {{ $kbStatus[$kb] = $info[$kb] }}

            }} catch {{
                foreach ($kb in $patches) {{ $kbStatus[$kb] = $null }}
            }}

            foreach ($kb in $patches) {{
                $results.Add([PSCustomObject]@{{
                    DC       = $dc
                    KB       = $kb
                    Present  = $kbStatus[$kb]
                    OSBuild  = $osBuild
                    OSUBR    = $osUBR
                }})
            }}
        }}

        $results
    """).strip()

    findings: list[Finding] = []
    try:
        data = ctx.ps.run(script, as_json=True)
    except Exception as exc:
        return [Finding(id=CHECK_ID, title=f"{CHECK_TITLE} — check error",
                        severity=Severity.INFO, description=str(exc),
                        remediation_type="MANUAL", remediation_impact="")]

    if not data:
        return []
    if isinstance(data, dict):
        data = [data]

    missing: dict[str, list[str]] = {kb: [] for kb in CRITICAL_PATCHES}
    unknown: dict[str, list[str]] = {kb: [] for kb in CRITICAL_PATCHES}

    for entry in data:
        if not isinstance(entry, dict):
            continue
        dc      = entry.get("DC", "?")
        kb      = entry.get("KB", "")
        present = entry.get("Present")
        build   = int(entry.get("OSBuild") or 0)
        ubr     = int(entry.get("OSUBR")   or 0)

        if kb not in CRITICAL_PATCHES:
            continue

        if present is None:
            unknown[kb].append(dc)
        elif present is False:
            if _is_integrated(kb, build, ubr):
                # Fix is part of the OS / CU at this build level — not a real gap.
                pass
            else:
                build_label = f"{build}.{ubr}" if build else "unknown build"
                missing[kb].append(f"{dc} (build {build_label})")

    for kb, (cve, desc, sev) in CRITICAL_PATCHES.items():
        dcs_missing = missing.get(kb, [])
        if not dcs_missing:
            continue
        findings.append(Finding(
            id=CHECK_ID,
            title=f"{kb} Missing on {len(dcs_missing)} DC(s) — {cve}: {desc}",
            severity=sev,
            description=(
                f"The patch {kb} addressing {cve} ({desc}) does not appear to be "
                f"installed on {len(dcs_missing)} Domain Controller(s).  "
                "Note: DCs fully current on Cumulative Updates may not have the "
                "individual KB article but are still protected — verify the OS "
                "build number matches or exceeds the patched build for your "
                "Windows Server version before treating this as confirmed."
            ),
            affected_objects=dcs_missing,
            remediation=(
                f"Apply {kb} or a later Cumulative Update that supersedes it to "
                "all listed DCs.  Test in staging first, then deploy via Windows "
                "Update or WSUS."
            ),
            remediation_ps=(
                f"# Verify patch and build status:\n"
                f"Get-HotFix -ComputerName <DC> -Id {kb}\n"
                f"Invoke-Command <DC> {{ (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').UBR }}\n\n"
                "# Install via PSWindowsUpdate:\n"
                f"Install-WindowsUpdate -KBArticleID '{kb.lstrip('KB')}' -AcceptAll"
            ),
            references=[
                f"https://msrc.microsoft.com/update-guide/vulnerability/{cve.split('/')[0]}"
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
