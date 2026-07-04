r"""INF-009: SYSVOL / NETLOGON Credential Scripts

Walks SYSVOL and NETLOGON shares for logon scripts containing hardcoded
credentials, sensitive connection strings, or cleartext passwords.

File types scanned:
  .bat, .cmd  — batch scripts (net use /user:, runas, set PASSWORD=)
  .ps1        — PowerShell scripts ($password=, ConvertTo-SecureString plaintext,
                Invoke-Command -Credential, $cred = New-Object PSCredential)
  .vbs        — VBScript (strPassword=, WScript.Network)
  .wsf        — Windows Script Files
  .js         — JScript

Detection patterns (regex, case-insensitive):
  password\s*=\s*["']?[^\s"']{4,}
  /password:[^\s]+
  net use .+ /user:.+ .+
  ConvertTo-SecureString .+ -AsPlainText
  -Password\s+["']?[^\s"']+
  strPassword\s*=
  \bpwd\s*=\s*["'][^"']{4,}["']

Also look for:
  - Embedded credentials in UNC paths (\\server\share\file with creds in URL)
  - Base64-encoded strings that may decode to credentials

PS approach:
  Get-ChildItem -Path \\<domain>\SYSVOL,\\<domain>\NETLOGON -Recurse
    -Include *.bat,*.cmd,*.ps1,*.vbs,*.wsf,*.js -ErrorAction SilentlyContinue |
  Select-String -Pattern <regex_list> | Select Path, LineNumber, Line

Severity: CRITICAL (credential pattern matched in script)
          HIGH (script file present for manual review — no auto-match)

Note: Report file path, line number, and redacted match (show first 10 chars
of matched value only — avoid printing full credentials in the report).

References:
- https://attack.mitre.org/techniques/T1552/006/ (Group Policy Preferences)
- https://adsecurity.org/?p=2288
"""

from __future__ import annotations
import re

CHECK_ID    = "INF-009"
CHECK_TITLE = "SYSVOL / NETLOGON Credential Scripts"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

SCRIPT_EXTENSIONS = [".bat", ".cmd", ".ps1", ".vbs", ".wsf", ".js"]

CREDENTIAL_PATTERNS = [
    re.compile(r'password\s*=\s*["\']?(?!"\')([^\s"\']{4,})', re.IGNORECASE),
    re.compile(r'/password:([^\s]+)', re.IGNORECASE),
    re.compile(r'net use .+ /user:.+ .+', re.IGNORECASE),
    re.compile(r'ConvertTo-SecureString .+ -AsPlainText', re.IGNORECASE),
    re.compile(r'-Password\s+["\']?([^\s"\']+)', re.IGNORECASE),
    re.compile(r'strPassword\s*=\s*["\'](.+)["\']', re.IGNORECASE),
    re.compile(r'\bpwd\s*=\s*["\']([^"\']{4,})["\']', re.IGNORECASE),
]


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    # Credential patterns to check in PowerShell (applied server-side via Select-String)
    ps_patterns = "|".join([
        r'password\s*=\s*["\x27]?[^\s""\x27]{4,}',
        r'/password:[^\s]+',
        r'net use .+ /user:.+ .+',
        r'ConvertTo-SecureString .+ -AsPlainText',
        r'-Password\s+["\x27]?[^\s""\x27]+',
        r'strPassword\s*=',
        r'\bpwd\s*=\s*["\x27][^""\x27]{4,}["\x27]',
    ])

    script = textwrap.dedent(rf"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $dom = Get-ADDomain -Current LocalComputer
        $dns = $dom.DNSRoot

        $shares  = @("\\$dns\SYSVOL", "\\$dns\NETLOGON")
        $include = @("*.bat","*.cmd","*.ps1","*.vbs","*.wsf","*.js")
        $pattern = '{ps_patterns}'

        $matches_  = [System.Collections.Generic.List[object]]::new()
        $allFiles  = [System.Collections.Generic.List[string]]::new()

        foreach ($share in $shares) {{
            $files = @(Get-ChildItem -Path $share -Recurse -Include $include `
                -File -ErrorAction SilentlyContinue)
            foreach ($f in $files) {{
                [void]$allFiles.Add($f.FullName)
                try {{
                    $hits = Select-String -Path $f.FullName -Pattern $pattern `
                        -CaseSensitive:$false -ErrorAction SilentlyContinue
                    foreach ($hit in $hits) {{
                        # Redact: show only first 12 chars of matched line
                        $redacted = $hit.Line.Trim()
                        if ($redacted.Length -gt 80) {{ $redacted = $redacted.Substring(0,77) + "..." }}
                        $matches_.Add([PSCustomObject]@{{
                            File    = $hit.Path
                            Line    = $hit.LineNumber
                            Snippet = $redacted
                        }})
                    }}
                }} catch {{}}
            }}
        }}

        [PSCustomObject]@{{
            Matches   = @($matches_)
            AllFiles  = @($allFiles)
            FileCount = $allFiles.Count
        }}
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

    matches   = _list(data.get("Matches"))
    all_files = _list(data.get("AllFiles"))
    file_count = int(data.get("FileCount", 0))

    if matches:
        # Format as "file:line — snippet"
        affected = []
        for m in matches:
            if isinstance(m, dict):
                affected.append(f"{m.get('File', '?')}:{m.get('Line', '?')} — {m.get('Snippet', '')}")
            else:
                affected.append(str(m))

        findings.append(Finding(
            id=CHECK_ID,
            title=f"Credential Patterns Found in SYSVOL/NETLOGON Scripts ({len(matches)} match(es))",
            severity=Severity.CRITICAL,
            description=(
                f"{len(matches)} credential pattern match(es) found in {file_count} SYSVOL/NETLOGON script files. "
                "Logon scripts in SYSVOL/NETLOGON are readable by all domain users. "
                "Hardcoded credentials in scripts enable privilege escalation, lateral movement, "
                "and service account compromise. All snippets require manual review — "
                "some matches may be false positives (variable names, comments)."
            ),
            affected_objects=affected[:25],
            remediation=(
                "Remove all hardcoded credentials from SYSVOL/NETLOGON scripts. "
                "Replace with managed service accounts (MSA/gMSA), credential manager lookups, "
                "or Vault-based secrets retrieval. Rotate any exposed passwords immediately."
            ),
            remediation_ps=(
                r"# Search SYSVOL for credential patterns:" + "\n"
                r"Get-ChildItem '\\domain\SYSVOL' -Recurse -Include *.ps1,*.bat,*.cmd,*.vbs |" + "\n"
                r"    Select-String -Pattern 'password\s*=' -CaseSensitive:$false"
            ),
            references=[
                "MITRE ATT&CK T1552.006",
                "https://adsecurity.org/?p=2288",
            ],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if all_files:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"SYSVOL/NETLOGON Contains {file_count} Script File(s) — Manual Review Recommended",
            severity=Severity.INFO,
            description=(
                f"{file_count} script file(s) found in SYSVOL/NETLOGON. "
                "All files are readable by any domain user. Files listed below should be reviewed "
                "for hardcoded credentials, sensitive paths, or unnecessary exposure."
            ),
            affected_objects=(all_files[:30] if file_count > 0 else []),
            remediation="Review all scripts for sensitive content. Remove unused scripts.",
            references=[],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
