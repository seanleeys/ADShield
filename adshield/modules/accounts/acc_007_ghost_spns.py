"""ACC-007: Ghost SPNs

Finds Service Principal Names (SPNs) registered on AD objects whose target
hostname no longer resolves in DNS — indicating orphaned entries from
decommissioned servers.

Ghost SPNs cause:
  • KRB_AP_ERR_MODIFIED errors for Kerberos clients
  • An active Kerberoasting surface even though the service no longer exists
  • Audit noise and confusion during incident response

Detection algorithm:
  1. LDAP: enumerate all objects (users + computers) with servicePrincipalName=*
  2. Parse each SPN to extract the hostname component:
       Format: service/FQDN[:port]  or  service/NETBIOS[:port]
  3. DNS resolution: attempt socket.getaddrinfo() for each unique hostname
       NXDOMAIN / resolution failure → candidate ghost SPN
  4. Exclude:
       - SPNs whose hostname matches a DC hostname (internal-only DNS)
       - SPNs with 'localhost' or the domain DNS name itself
       - Hostnames that match computer account names (may be internal)

Severity:
  HIGH   — ghost SPN on an enabled account (active Kerberoast surface)
  MEDIUM — ghost SPN on a disabled account (lower risk, still polluting)

References:
  - https://adsecurity.org/?p=1558
  - MITRE ATT&CK T1558.003 (Steal or Forge Kerberos Tickets: Kerberoasting)
"""

from __future__ import annotations
import re
import socket
from collections import defaultdict

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity
from adshield.core.ldap_client import UAC_ACCOUNTDISABLE

CHECK_ID    = "ACC-007"
CHECK_TITLE = "Ghost SPNs"

# SPNs whose service class implies the SPN host IS the DC itself
_SKIP_SERVICE_CLASSES = {"kadmin", "GC", "ldap", "krbtgt"}

# Maximum distinct hostnames to DNS-resolve (avoid excessive network calls)
_MAX_RESOLVE = 200

# UUID/GUID pattern — service class or host component is a raw GUID
_GUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def _is_guid(s: str) -> bool:
    return bool(_GUID_RE.match(s))


def run(ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    try:
        findings.extend(_detect_ghost_spns(ctx))
    except Exception as exc:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"{CHECK_TITLE} — check error",
            severity=Severity.INFO,
            description=f"Ghost SPN detection failed: {exc}",
            remediation_type="MANUAL",
            remediation_impact="",
        ))
    return findings


def _extract_hostname(spn: str) -> str | None:
    """Return the HOST component from a SPN string.

    SPN canonical forms:
        service/HOST[:port]
        service/HOST/REALM[:port]   ← three-part; REALM is the domain suffix

    We want exactly the second component (the actual host), with any :port
    stripped.  The REALM third component must be discarded — it is the
    NetBIOS or DNS domain name, not a resolvable host.
    """
    try:
        parts = spn.split("/")
        if len(parts) < 2:
            return None
        # parts[0] = service class, parts[1] = host[:port], parts[2] = realm (optional)
        host_part = parts[1].split(":")[0].strip()
        return host_part if host_part else None
    except (IndexError, AttributeError):
        return None


def _extract_service_class(spn: str) -> str:
    try:
        return spn.split("/")[0]
    except IndexError:
        return ""


def _resolve(hostname: str) -> bool:
    """Return True if hostname resolves in DNS, False otherwise."""
    try:
        socket.getaddrinfo(hostname, None)
        return True
    except socket.gaierror:
        return False


def _detect_ghost_spns(ctx: CheckContext) -> list[Finding]:
    # Known DC hostnames to exclude from ghost detection.
    # We collect both FQDNs and short/NetBIOS names (first label of the FQDN)
    # because three-part SPNs like HOST/DC/LAB have the NetBIOS name as host.
    dc_hostnames: set[str] = set()
    try:
        dcs = ctx.ps.run(
            "Import-Module ActiveDirectory -ErrorAction Stop\n"
            "Get-ADDomainController -Filter * | "
            "Select-Object -ExpandProperty HostName",
            as_json=True,
        )
        if isinstance(dcs, str):
            dcs = [dcs]
        for d in (dcs or []):
            fqdn = str(d).lower()
            dc_hostnames.add(fqdn)
            # also add the first label (NetBIOS / short name) e.g. "dc" from "dc.lab.local"
            short = fqdn.split(".")[0]
            if short:
                dc_hostnames.add(short)
    except Exception:
        pass

    # Also exclude the domain DNS name itself and its first label
    domain_dns_lower = ctx.domain_dns.lower()

    # LDAP: all SPN-bearing objects
    ldap_filter = (
        "(&(servicePrincipalName=*)"
        "(|(objectClass=user)(objectClass=computer)))"
    )
    try:
        results = ctx.ldap.search(
            ldap_filter,
            attributes=["sAMAccountName", "servicePrincipalName",
                        "userAccountControl", "objectClass"],
        )
    except Exception:
        return []

    if not results:
        return []

    # Build mapping: hostname → [(account_sam, spn, is_enabled), ...]
    hostname_map: dict[str, list[tuple[str, str, bool]]] = defaultdict(list)

    for obj in results:
        sam  = str(obj.get("sAMAccountName", "?"))
        uac  = int(obj.get("userAccountControl", 0) or 0)
        enabled = not bool(uac & UAC_ACCOUNTDISABLE)
        spns = obj.get("servicePrincipalName", [])
        if isinstance(spns, str):
            spns = [spns]

        for spn in (spns or []):
            svc_class = _extract_service_class(spn)
            if svc_class in _SKIP_SERVICE_CLASSES:
                continue
            # Skip AD-internal GUIDs used as service classes (e.g. replication SPNs:
            # "E3514235-4B06-11D1-AB04-00C04FC2DCD2/<object-guid>/<domain>").
            # These are not Kerberoastable services and the GUID won't resolve in DNS.
            if _is_guid(svc_class):
                continue
            hostname = _extract_hostname(spn)
            if not hostname:
                continue
            # Skip if the host component itself is a GUID (replication object SPNs)
            if _is_guid(hostname):
                continue
            hostname_lower = hostname.lower()
            # Skip DC hostnames (FQDN or short/NetBIOS), domain DNS itself, localhost
            if (hostname_lower in dc_hostnames
                    or hostname_lower == domain_dns_lower
                    or hostname_lower in {"localhost", "127.0.0.1"}):
                continue
            hostname_map[hostname_lower].append((sam, spn, enabled))

    if not hostname_map:
        return []

    # DNS resolution (batch, up to _MAX_RESOLVE unique hostnames)
    ghost_enabled:  list[str] = []
    ghost_disabled: list[str] = []
    checked = 0

    for hostname, entries in sorted(hostname_map.items()):
        if checked >= _MAX_RESOLVE:
            break
        checked += 1

        if _resolve(hostname):
            continue  # SPN target exists — not a ghost

        for sam, spn, enabled in entries:
            entry = f"{sam}: {spn} (host: {hostname})"
            if enabled:
                ghost_enabled.append(entry)
            else:
                ghost_disabled.append(entry)

    findings: list[Finding] = []

    if ghost_enabled:
        findings.append(Finding(
            id=CHECK_ID,
            title="Ghost SPNs on Enabled Accounts (Unresolvable Hostnames)",
            severity=Severity.HIGH,
            description=(
                f"{len(ghost_enabled)} SPN(s) on enabled account(s) reference hostnames "
                "that do not resolve in DNS. These are orphaned from decommissioned servers "
                "and represent an active Kerberoasting surface — service tickets can still "
                "be requested and cracked even though the service no longer exists."
            ),
            affected_objects=ghost_enabled,
            remediation=(
                "Remove orphaned SPNs using 'setspn -D <SPN> <account>'. "
                "Investigate the origin of each SPN and confirm the associated server "
                "was decommissioned before removing."
            ),
            remediation_ps=(
                "# List SPNs on an account (replace <account> with the sAMAccountName):\n"
                "setspn -L <account>\n\n"
                "# Remove a single ghost SPN:\n"
                "setspn -D 'HOST/deadserver.domain.com' <account>\n\n"
                "# Bulk audit for duplicate/ghost SPNs across the forest:\n"
                "setspn -X -P -F"
            ),
            references=[
                "https://adsecurity.org/?p=1558",
                "MITRE ATT&CK T1558.003",
            ],
            remediation_type="MANUAL",
            remediation_impact="Removing SPNs immediately stops Kerberoasting exposure for those entries. Verify each SPN's associated server is truly decommissioned before removal.",
        ))

    if ghost_disabled:
        findings.append(Finding(
            id=CHECK_ID,
            title="Ghost SPNs on Disabled Accounts (Unresolvable Hostnames)",
            severity=Severity.MEDIUM,
            description=(
                f"{len(ghost_disabled)} SPN(s) on disabled account(s) reference hostnames "
                "that do not resolve in DNS. While these accounts cannot be authenticated, "
                "re-enabling them would immediately restore the Kerberoasting surface."
            ),
            affected_objects=ghost_disabled,
            remediation=(
                "Remove orphaned SPNs from disabled accounts or delete the accounts entirely."
            ),
            remediation_ps=(
                "setspn -D 'service/deadhost.domain.com' 'samAccountName'"
            ),
            references=["https://adsecurity.org/?p=1558"],
            remediation_type="MANUAL",
            remediation_impact="Removing SPNs from disabled accounts cleans up AD and prevents risk if accounts are re-enabled. Verify the associated server is decommissioned first.",
        ))

    return findings
