"""PowerShell bridge — runs PS commands and returns parsed output.

All PS calls are executed via a hidden pwsh / powershell process.
Output is always requested as JSON (ConvertTo-Json) so we get
structured data back without regex fragility.
"""

from __future__ import annotations
import json
import logging
import subprocess
import tempfile
import textwrap
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger(__name__)

# Prefer PowerShell 7 (pwsh), fall back to Windows PowerShell 5
_PS_EXECUTABLES = ["pwsh", "powershell"]


def _find_ps_executable() -> str:
    import shutil
    for exe in _PS_EXECUTABLES:
        if shutil.which(exe):
            return exe
    raise EnvironmentError(
        "No PowerShell executable found. Install PowerShell 5+ or PowerShell 7."
    )


class PSBridge:
    """Stateless helper that runs PowerShell snippets and returns Python objects."""

    def __init__(self, timeout: int = 120):
        self.timeout    = timeout
        self.executable = _find_ps_executable()
        log.debug("PSBridge using: %s", self.executable)

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def run(
        self,
        script: str,
        as_json: bool = True,
        impersonate: Optional[tuple[str, str]] = None,
    ) -> Any:
        """Execute *script* in PowerShell and return the result.

        Parameters
        ----------
        script      : PowerShell code to run.
        as_json     : Append ``| ConvertTo-Json -Depth 10`` and parse result.
        impersonate : (username, password) — uses ``$cred`` inside the script.
                      The caller is responsible for passing ``-Credential $cred``
                      to any AD cmdlets that need it.

        Returns
        -------
        Parsed JSON (dict/list) if as_json=True, else raw stdout string.
        """
        full_script = self._build_script(script, as_json, impersonate)
        return self._execute(full_script, as_json)

    def run_raw(self, script: str) -> str:
        """Run script and return raw stdout — useful for registry queries."""
        return self._execute(script, parse_json=False)

    # ------------------------------------------------------------------ #
    # Domain discovery helper (used at startup)
    # ------------------------------------------------------------------ #

    def get_forest_domains(self) -> list[dict]:
        """Return list of domain dicts {Name, DNSRoot, NetBIOSName, DomainMode}."""
        script = textwrap.dedent("""
            Import-Module ActiveDirectory -ErrorAction Stop
            $forest = Get-ADForest -Current LocalComputer
            $domains = foreach ($dn in $forest.Domains) {
                $d = Get-ADDomain -Identity $dn
                [PSCustomObject]@{
                    Name         = $d.Name
                    DNSRoot      = $d.DNSRoot
                    NetBIOSName  = $d.NetBIOSName
                    DomainMode   = $d.DomainMode.ToString()
                    PDCEmulator  = $d.PDCEmulator
                    Forest       = $forest.Name
                    IsForestRoot = ($d.DNSRoot -eq $forest.RootDomain)
                }
            }
            $domains
        """).strip()
        result = self.run(script, as_json=True)
        # ConvertTo-Json returns a dict (not list) when there's one object
        if isinstance(result, dict):
            result = [result]
        return result or []

    def get_domain_controllers(self, domain: str) -> list[dict]:
        """Return DCs for the given domain."""
        script = textwrap.dedent(f"""
            Import-Module ActiveDirectory -ErrorAction Stop
            Get-ADDomainController -Filter * -Server '{domain}' |
                Select-Object Name, HostName, IPv4Address, Site,
                              OperatingSystem, IsReadOnly, IsGlobalCatalog
        """).strip()
        result = self.run(script, as_json=True)
        if isinstance(result, dict):
            result = [result]
        return result or []

    def test_connectivity(self, domain: str) -> bool:
        """Quick check — can we query the domain at all?"""
        try:
            script = f"Get-ADDomain -Identity '{domain}' | Select-Object DNSRoot"
            self.run(script, as_json=True)
            return True
        except Exception as exc:
            log.warning("Connectivity test failed for %s: %s", domain, exc)
            return False

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    def _build_script(
        self,
        user_script: str,
        as_json: bool,
        impersonate: Optional[tuple[str, str]],
    ) -> str:
        parts: list[str] = [
            "$ErrorActionPreference = 'Stop'",
            "$ProgressPreference    = 'SilentlyContinue'",
        ]

        if impersonate:
            username, password = impersonate
            parts += [
                f"$secPass = ConvertTo-SecureString '{password}' -AsPlainText -Force",
                f"$cred    = New-Object System.Management.Automation.PSCredential('{username}', $secPass)",
            ]

        parts.append(user_script)
        body = "\n".join(parts)

        if as_json:
            # Wrap in a script block so the pipe is valid in PS 5.1 and PS 7.
            # A bare `\n| ConvertTo-Json` at the start of a line is an
            # "empty pipe element" error in Windows PowerShell 5.1.
            return f"& {{\n{body}\n}} | ConvertTo-Json -Depth 10 -Compress"

        return body

    def _execute(self, script: str, parse_json: bool) -> Any:
        # Write to a temp .ps1 so we avoid argument-length limits and
        # quoting hell in subprocess args.
        with tempfile.NamedTemporaryFile(
            suffix=".ps1", mode="w", encoding="utf-8", delete=False
        ) as tmp:
            tmp.write(script)
            tmp_path = tmp.name

        try:
            cmd = [
                self.executable,
                "-NonInteractive",
                "-NoProfile",
                "-ExecutionPolicy", "Bypass",
                "-File", tmp_path,
            ]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                encoding="utf-8",
                errors="replace",
            )

            if proc.returncode != 0:
                err = proc.stderr.strip()
                raise RuntimeError(
                    f"PowerShell exited {proc.returncode}: {err[:500]}"
                )

            stdout = proc.stdout.strip()
            if not stdout:
                return [] if parse_json else ""

            if parse_json:
                try:
                    return json.loads(stdout)
                except json.JSONDecodeError as exc:
                    log.error("JSON parse error. Raw output:\n%s", stdout[:800])
                    raise RuntimeError(f"Failed to parse PS JSON output: {exc}") from exc

            return stdout

        finally:
            Path(tmp_path).unlink(missing_ok=True)
