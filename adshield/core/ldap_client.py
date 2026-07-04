"""LDAP client — thin wrapper around ldap3 for structured AD queries.

Uses SASL GSSAPI (Kerberos) when running as a domain admin with a valid
TGT, or falls back to NTLM with explicit credentials when supplied.
"""

from __future__ import annotations
import logging
from typing import Any, Generator, List, Optional

import ldap3
from ldap3 import (
    ALL_ATTRIBUTES,
    SASL,
    KERBEROS,
    NTLM,
    Connection,
    Server,
    SUBTREE,
    Tls,
)
from ldap3.core.exceptions import LDAPException

log = logging.getLogger(__name__)

# Common attribute shortcuts
ACCOUNT_ATTRS = [
    "sAMAccountName", "distinguishedName", "userAccountControl",
    "pwdLastSet", "lastLogonTimestamp", "servicePrincipalName",
    "msDS-SupportedEncryptionTypes", "adminCount", "memberOf",
    "userPrincipalName", "objectSid",
]

COMPUTER_ATTRS = [
    "sAMAccountName", "distinguishedName", "operatingSystem",
    "operatingSystemVersion", "lastLogonTimestamp", "userAccountControl",
    "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity",
    "servicePrincipalName", "ms-Mcs-AdmPwd",
]

GROUP_ATTRS = [
    "sAMAccountName", "distinguishedName", "member", "memberOf",
    "groupType", "adminCount",
]

# UAC flag constants
UAC_PASSWD_NOTREQD           = 0x0020
UAC_PASSWD_CANT_CHANGE       = 0x0040
UAC_DONT_EXPIRE_PASSWD       = 0x10000
UAC_NO_AUTH_DATA_REQUIRED    = 0x2000000
UAC_TRUSTED_FOR_DELEGATION   = 0x80000
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000
UAC_NOT_DELEGATED            = 0x100000
UAC_USE_DES_KEY_ONLY         = 0x200000
UAC_DONT_REQ_PREAUTH         = 0x400000
UAC_ACCOUNTDISABLE           = 0x2
UAC_REVERSIBLE_ENCRYPTION    = 0x0080
UAC_ENCRYPTED_TEXT_PWD_ALLOWED = 0x0080  # same bit
UAC_SMARTCARD_REQUIRED       = 0x40000


class LDAPClient:
    """Manages a single authenticated LDAP connection to one domain.

    When ldap3 cannot connect (e.g. LDAP signing required by DC policy and
    no LDAPS certificate available), the client automatically falls back to
    routing all LDAP search calls through the PowerShell AD module via the
    supplied *ps_bridge*.  The public API is identical in both modes.
    """

    def __init__(
        self,
        domain_dns: str,
        dc_host: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        use_ssl: bool = False,
        port: int = 389,
        ps_bridge=None,          # PSBridge instance — enables PS fallback
    ):
        self.domain_dns      = domain_dns
        self.dc_host         = dc_host or domain_dns
        self.username        = username
        self.password        = password
        self.use_ssl         = use_ssl
        self.port            = 636 if use_ssl else port
        self._conn: Optional[Connection] = None
        self.base_dn         = self._dns_to_dn(domain_dns)
        self._ps_bridge      = ps_bridge
        self._use_ps_fallback = False

    # ------------------------------------------------------------------ #
    # Connection lifecycle
    # ------------------------------------------------------------------ #

    def connect(self) -> None:
        """Open and bind the LDAP connection.

        Attempt order
        -------------
        1. NTLM (when explicit credentials are supplied).
        2. Kerberos on port 389  →  if DC requires signing, retry on 636.
        3. PowerShell AD-module fallback (when ps_bridge was supplied and
           both ldap3 paths failed).  In this mode every search() call is
           routed through ``Get-ADObject -LDAPFilter`` so the check modules
           don't need changing.
        """
        import ssl as _ssl

        if self.username and self.password:
            tls_cfg = Tls(validate=_ssl.CERT_NONE) if self.use_ssl else None
            server  = Server(
                self.dc_host,
                port=self.port,
                use_ssl=self.use_ssl,
                tls=tls_cfg,
                get_info=ldap3.ALL,
            )
            upn = (
                self.username
                if "@" in self.username or "\\" in self.username
                else f"{self.username}@{self.domain_dns}"
            )
            conn = Connection(
                server,
                user=upn,
                password=self.password,
                authentication=NTLM,
                auto_bind=True,
                raise_exceptions=True,
            )
            log.debug("LDAP connected via NTLM as %s", upn)
            self._conn = conn
            return

        # --- Kerberos path ---
        try:
            self._conn = self._connect_kerberos()
            return
        except Exception as exc:
            if self._ps_bridge:
                log.warning(
                    "ldap3 connect failed (%s); switching to PowerShell "
                    "AD-module fallback for all LDAP queries.", exc
                )
                self._use_ps_fallback = True
                return
            raise

    def _connect_kerberos(self) -> "Connection":
        """Kerberos (GSSAPI) bind using the current Windows logon token.

        Tries plain LDAP on port 389 first.  If the DC requires signing
        (strongerAuthRequired / error 8), retries over LDAPS on port 636
        where the TLS layer already satisfies the integrity requirement.
        """
        import ssl as _ssl

        def _make_server(port: int, use_ssl: bool) -> Server:
            tls = Tls(validate=_ssl.CERT_NONE) if use_ssl else None
            return Server(
                self.dc_host, port=port, use_ssl=use_ssl,
                tls=tls, get_info=ldap3.ALL,
            )

        try:
            server = _make_server(389, False)
            conn = Connection(
                server,
                authentication=SASL,
                sasl_mechanism=KERBEROS,
                auto_bind=True,
                raise_exceptions=True,
            )
            log.debug("LDAP connected via Kerberos on port 389")
            return conn

        except LDAPException as exc:
            msg = str(exc)

            if "gssapi" in msg.lower() or "winkerberos" in msg.lower() or "package" in msg.lower():
                raise LDAPException(
                    "Kerberos LDAP auth requires the 'winkerberos' package on Windows.\n"
                    "Run:  pip install winkerberos\n"
                    "Then restart ADShield.  Alternatively supply --username / --password."
                ) from exc

            # DC has LDAPServerIntegrity = Required (strongerAuthRequired / error 8).
            # LDAPS satisfies the signing requirement via TLS — retry on port 636.
            if "strongerauthreq" in msg.lower() or "00002028" in msg or "integrity" in msg.lower():
                log.debug("DC requires LDAP signing; retrying over LDAPS (636)")
                server = _make_server(636, True)
                conn = Connection(
                    server,
                    authentication=SASL,
                    sasl_mechanism=KERBEROS,
                    auto_bind=True,
                    raise_exceptions=True,
                )
                log.debug("LDAP connected via Kerberos over LDAPS (636)")
                return conn

            raise

    def disconnect(self) -> None:
        if self._use_ps_fallback:
            return
        if self._conn and self._conn.bound:
            self._conn.unbind()

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *_):
        self.disconnect()

    # ------------------------------------------------------------------ #
    # Core query helpers
    # ------------------------------------------------------------------ #

    def search(
        self,
        ldap_filter: str,
        attributes: List[str] = ALL_ATTRIBUTES,
        base: Optional[str] = None,
        scope: str = SUBTREE,
    ) -> list[dict]:
        """Run a paged LDAP search and return list of attribute dicts."""
        if self._use_ps_fallback:
            return self._ps_search(ldap_filter, attributes, base, scope)
        self._ensure_connected()
        search_base = base or self.base_dn
        entries: list[dict] = []
        entry_generator: Generator = self._conn.extend.standard.paged_search(
            search_base=search_base,
            search_filter=ldap_filter,
            search_scope=scope,
            attributes=attributes,
            paged_size=500,
            generator=True,
        )
        for entry in entry_generator:
            if entry.get("type") != "searchResEntry":
                continue
            attrs = dict(entry.get("attributes", {}))
            attrs["dn"] = entry.get("dn", "")
            entries.append(attrs)
        return entries

    def _ps_search(
        self,
        ldap_filter: str,
        attributes,
        base: Optional[str],
        scope,
    ) -> list[dict]:
        """LDAP search via ``Get-ADObject -LDAPFilter`` (PS fallback mode).

        Attribute types returned by the AD PowerShell module differ from
        ldap3 in a few ways; this method normalises them so check modules
        see the same shapes regardless of which path was used:

        * ``ADPropertyValueCollection`` → Python list (single-item or multi)
        * ``SecurityIdentifier``        → SID string  "S-1-5-..."
        * Raw ``byte[]``                → base-64 string
        * Integers / booleans          → kept as-is
        * Everything else              → cast to str
        """
        if self._ps_bridge is None:
            return []

        base_dn  = base or self.base_dn
        scope_ps = {"SUBTREE": "Subtree", "BASE": "Base", "LEVEL": "OneLevel"}.get(
            str(scope).upper(), "Subtree"
        )

        # Normalise attributes argument
        if attributes is None or attributes == "*":
            raw_attrs: List[str] = ["*"]
        elif isinstance(attributes, str):
            raw_attrs = [attributes]
        else:
            raw_attrs = list(attributes)

        use_all = "*" in raw_attrs
        if use_all:
            attrs_ps = '"*"'
        else:
            attrs_ps = ", ".join(f'"{a}"' for a in raw_attrs)

        # Single-quote the LDAP filter for PS (only ' needs escaping inside '')
        safe_filter = ldap_filter.replace("'", "''")

        # Build the PS script.  The first four lines use f-string substitution;
        # the rest is a raw string so PS braces don't need doubling.
        header = (
            f'$_b = "{base_dn}"\n'
            f"$_f = '{safe_filter}'\n"
            f'$_s = "{scope_ps}"\n'
            f'$_a = @({attrs_ps})\n'
        )
        body = r"""
$_objs = @(Get-ADObject -SearchBase $_b -LDAPFilter $_f `
    -SearchScope $_s -Properties $_a -ErrorAction SilentlyContinue)

@($_objs | ForEach-Object {
    $row = [ordered]@{ dn = $_.DistinguishedName }
    if ($_a -contains "*") {
        foreach ($p in $_.PSObject.Properties) {
            if ($p.MemberType -in @("Property","ScriptProperty","NoteProperty")) {
                $row[$p.Name] = $p.Value
            }
        }
    } else {
        foreach ($attr in $_a) {
            $val = $_.$attr
            if ($null -eq $val) {
                $row[$attr] = $null
            } elseif ($val -is [Microsoft.ActiveDirectory.Management.ADPropertyValueCollection]) {
                $items = @($val | ForEach-Object {
                    if ($_ -is [byte[]]) { [System.Convert]::ToBase64String($_) }
                    elseif ($_ -is [System.Security.Principal.SecurityIdentifier]) { $_.ToString() }
                    else { "$_" }
                })
                if     ($items.Count -eq 0) { $row[$attr] = $null }
                elseif ($items.Count -eq 1) { $row[$attr] = $items[0] }
                else                        { $row[$attr] = $items }
            } elseif ($val -is [byte[]]) {
                $row[$attr] = [System.Convert]::ToBase64String($val)
            } elseif ($val -is [System.Security.Principal.SecurityIdentifier]) {
                $row[$attr] = $val.ToString()
            } else {
                $row[$attr] = $val
            }
        }
    }
    [PSCustomObject]$row
})
""".lstrip()

        try:
            data = self._ps_bridge.run(header + body, as_json=True)
            if not data:
                return []
            if isinstance(data, dict):
                data = [data]
            return [dict(item) for item in data if item is not None]
        except Exception as exc:
            log.warning("PS LDAP fallback failed (filter=%r): %s",
                        ldap_filter[:80], exc)
            return []

    def get_domain_object(self, attributes: List[str] = ALL_ATTRIBUTES) -> dict:
        """Fetch the domain NC root object (password policy etc.)."""
        results = self.search(
            ldap_filter="(objectClass=domain)",
            attributes=attributes,
            base=self.base_dn,
            scope=ldap3.BASE,
        )
        return results[0] if results else {}

    def get_default_password_policy(self) -> dict:
        attrs = [
            "minPwdLength", "pwdHistoryLength", "maxPwdAge", "minPwdAge",
            "pwdProperties", "lockoutThreshold", "lockoutDuration",
            "lockoutObservationWindow",
        ]
        return self.get_domain_object(attributes=attrs)

    # ------------------------------------------------------------------ #
    # Convenience query methods used by check modules
    # ------------------------------------------------------------------ #

    def get_users(self, extra_filter: str = "", attributes: Optional[List[str]] = None) -> list[dict]:
        ldap_filter = f"(&(objectCategory=person)(objectClass=user){extra_filter})"
        return self.search(ldap_filter, attributes=attributes or ACCOUNT_ATTRS)

    def get_computers(self, extra_filter: str = "", attributes: Optional[List[str]] = None) -> list[dict]:
        ldap_filter = f"(&(objectClass=computer){extra_filter})"
        return self.search(ldap_filter, attributes=attributes or COMPUTER_ATTRS)

    def get_groups(self, extra_filter: str = "", attributes: Optional[List[str]] = None) -> list[dict]:
        ldap_filter = f"(&(objectClass=group){extra_filter})"
        return self.search(ldap_filter, attributes=attributes or GROUP_ATTRS)

    def get_all_users_with_uac(self, uac_flag: int) -> list[dict]:
        """Return user accounts that have *uac_flag* set in userAccountControl."""
        # Bit-filter: (userAccountControl:1.2.840.113556.1.4.803:=<flag>)
        ldap_filter = (
            f"(&(objectCategory=person)(objectClass=user)"
            f"(userAccountControl:1.2.840.113556.1.4.803:={uac_flag}))"
        )
        return self.search(ldap_filter, attributes=ACCOUNT_ATTRS)

    def get_kerberoastable_users(self) -> list[dict]:
        """Users with SPN set (excluding computer accounts)."""
        ldap_filter = (
            "(&(objectCategory=person)(objectClass=user)"
            "(servicePrincipalName=*))"
        )
        return self.search(ldap_filter, attributes=ACCOUNT_ATTRS + ["servicePrincipalName"])

    def get_asreproastable_users(self) -> list[dict]:
        return self.get_all_users_with_uac(UAC_DONT_REQ_PREAUTH)

    def get_unconstrained_delegation_accounts(self) -> list[dict]:
        """Computers and users with unconstrained delegation (excluding DCs which need it)."""
        ldap_filter = (
            "(&(objectCategory=computer)"
            f"(userAccountControl:1.2.840.113556.1.4.803:={UAC_TRUSTED_FOR_DELEGATION})"
            "(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))"  # exclude DCs
        )
        return self.search(ldap_filter, attributes=COMPUTER_ATTRS)

    def get_group_members(self, group_dn: str, recursive: bool = False) -> list[str]:
        """Return list of member DNs for a group DN."""
        results = self.search(
            ldap_filter=f"(distinguishedName={group_dn})",
            attributes=["member"],
        )
        if not results:
            return []
        members = results[0].get("member", [])
        if isinstance(members, str):
            members = [members]
        return members or []

    def find_group_by_sid(self, well_known_sid_suffix: str) -> Optional[dict]:
        """Find a group by its well-known SID suffix (e.g. '512' for DA)."""
        domain_sid = self._get_domain_sid()
        if not domain_sid:
            return None
        sid = f"{domain_sid}-{well_known_sid_suffix}"
        results = self.search(
            ldap_filter=f"(objectSid={sid})",
            attributes=GROUP_ATTRS,
        )
        return results[0] if results else None

    def get_krbtgt_account(self) -> Optional[dict]:
        results = self.search(
            ldap_filter="(sAMAccountName=krbtgt)",
            attributes=ACCOUNT_ATTRS + ["pwdLastSet", "whenChanged"],
        )
        return results[0] if results else None

    def get_schema_naming_context(self) -> str:
        if self._use_ps_fallback and self._ps_bridge:
            return self._ps_bridge.run_raw(
                "(Get-ADRootDSE).schemaNamingContext"
            ).strip()
        return self._conn.server.info.other.get("schemaNamingContext", [""])[0]

    def get_configuration_naming_context(self) -> str:
        if self._use_ps_fallback and self._ps_bridge:
            return self._ps_bridge.run_raw(
                "(Get-ADRootDSE).configurationNamingContext"
            ).strip()
        return self._conn.server.info.other.get("configurationNamingContext", [""])[0]

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    def _ensure_connected(self) -> None:
        if self._use_ps_fallback:
            return
        if not self._conn or not self._conn.bound:
            self.connect()

    @staticmethod
    def _dns_to_dn(dns: str) -> str:
        return ",".join(f"DC={part}" for part in dns.split("."))

    def _get_domain_sid(self) -> Optional[str]:
        obj = self.get_domain_object(attributes=["objectSid"])
        return obj.get("objectSid") if obj else None
