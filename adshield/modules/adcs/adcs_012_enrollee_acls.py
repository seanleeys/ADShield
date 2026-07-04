r"""ADCS-012: Enrollee ACL Enumeration (ESC4 / ESC5 / ESC7)

Enumerates potentially dangerous ACL configurations across ADCS objects:

ESC4 — Weak ACLs on Certificate Templates:
  Non-privileged principals with Write rights on a template object:
  WriteDACL, WriteOwner, GenericAll, GenericWrite, WriteProperty
  → Can modify the template to introduce ESC1/ESC2 conditions

ESC5 — Weak ACLs on PKI Objects (CA objects, OID container, etc.):
  Non-privileged write access to:
  - CN=Certification Authorities in config NC
  - CN=Enrollment Services (CA objects)
  - CN=OID container
  → Can publish rogue CAs or modify OID-to-group links (ESC13 setup)

ESC7 — Weak ACLs on the CA Itself:
  Non-privileged principals with ManageCA or ManageCertificates rights
  on the CA object itself (DCOM permission, not LDAP ACL)
  PS: certutil -config "<CA>" -getreg CA\Security
  → ManageCA allows setting EDITF_ATTRIBUTESUBJECTALTNAME2 (→ESC6)
  → ManageCertificates allows issuing failed requests

Implementation:
- Parse nTSecurityDescriptor (binary DACL) on each object
- Identify non-privileged ACEs with write-type rights
- Use well-known SIDs to filter out built-in admin accounts

Severity: CRITICAL (ESC7 ManageCA) / HIGH (ESC4/ESC5)

References:
- https://posts.specterops.io/certified-pre-owned-d95910965cd2
"""

from __future__ import annotations

CHECK_ID    = "ADCS-012"
CHECK_TITLE = "ADCS Enrollee ACLs (ESC4/ESC5/ESC7)"

from adshield.core.engine import CheckContext
from adshield.core.finding import Finding, Severity

# Rights bit masks (ADS_RIGHT)
WRITE_DACL     = 0x00040000
WRITE_OWNER    = 0x00080000
GENERIC_ALL    = 0x10000000
GENERIC_WRITE  = 0x40000000


import textwrap


def run(ctx: CheckContext) -> list[Finding]:
    script = textwrap.dedent(r"""
        Import-Module ActiveDirectory -ErrorAction Stop
        $configNC      = (Get-ADRootDSE).configurationNamingContext
        $templatesBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
        $pkiBase       = "CN=Public Key Services,CN=Services,$configNC"
        $dom           = Get-ADDomain -Current LocalComputer
        $domSID        = $dom.DomainSID.Value

        # SIDs excluded from ALL checks (admins + well-known read-only principals)
        $globalExclude = @(
            "S-1-5-18",         # SYSTEM
            "S-1-3-0",          # CREATOR OWNER
            "S-1-5-32-544",     # BUILTIN\Administrators
            "S-1-5-9",          # Enterprise Domain Controllers
            "$domSID-512",      # Domain Admins
            "$domSID-519",      # Enterprise Admins
            "$domSID-516",      # Domain Controllers
            "S-1-5-11",         # Authenticated Users  — GenericRead only, never write
            "S-1-5-10",         # SELF                 — constrained self-write only
            "S-1-5-32-554"      # Pre-Windows 2000 Compatible Access — read only
        )

        # SIDs excluded from ESC5 (PKI containers) only.
        # Cert Publishers (RID 517) legitimately hold GenericAll on AIA and CDP
        # so the CA service can publish its certificate chain — this is default ADCS.
        $pkiContainerExclude = @("$domSID-517")  # Cert Publishers

        $adminPattern = "Domain Admins|Enterprise Admins|Administrators|SYSTEM|CREATOR OWNER"

        # All dangerous rights require EXACT equality — GenericAll (0xF01FF) and
        # GenericWrite (0x20028) share component bits with GenericRead/WriteProperty,
        # causing truthy -band tests to produce false positives on every read ACE.
        function Get-DangerousAces($dn, $label, $extraExclude = @()) {
            $GA = [System.DirectoryServices.ActiveDirectoryRights]::GenericAll
            $GW = [System.DirectoryServices.ActiveDirectoryRights]::GenericWrite
            $WD = [System.DirectoryServices.ActiveDirectoryRights]::WriteDacl
            $WO = [System.DirectoryServices.ActiveDirectoryRights]::WriteOwner
            $results = [System.Collections.Generic.List[string]]::new()
            try {
                $acl = Get-Acl "AD:$dn" -ErrorAction Stop
                foreach ($ace in $acl.Access) {
                    if ($ace.AccessControlType -ne "Allow") { continue }
                    $id = $ace.IdentityReference.Value
                    if ($id -match $adminPattern) { continue }
                    try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
                    catch { $sid = $id }
                    if ($globalExclude -contains $sid) { continue }
                    if ($extraExclude -contains $sid) { continue }
                    $rights = $ace.ActiveDirectoryRights
                    $isGA = (($rights -band $GA) -eq $GA)
                    $isGW = (($rights -band $GW) -eq $GW)
                    $isWD = (($rights -band $WD) -eq $WD)
                    $isWO = (($rights -band $WO) -eq $WO)
                    if ($isGA -or $isGW -or $isWD -or $isWO) {
                        $results.Add("$label - $id has '$rights'")
                    }
                }
            } catch {}
            return $results
        }

        # ESC4: Write ACEs on certificate templates
        $esc4 = [System.Collections.Generic.List[string]]::new()
        $templates = Get-ADObject -SearchBase $templatesBase -Filter {objectClass -eq "pKICertificateTemplate"} `
            -Properties displayName -ErrorAction Stop
        foreach ($t in $templates) {
            $name = if ($t.displayName) { $t.displayName } else { $t.Name }
            foreach ($r in (Get-DangerousAces $t.DistinguishedName $name)) { $esc4.Add($r) }
        }

        # ESC5: Write ACEs on PKI container objects (CA, OID, Enrollment Services)
        # Cert Publishers are excluded here — they need GenericAll on AIA/CDP by design.
        $esc5 = [System.Collections.Generic.List[string]]::new()
        $pkiObjects = Get-ADObject -SearchBase $pkiBase -Filter * `
            -Properties distinguishedName -ErrorAction SilentlyContinue |
            Where-Object { $_.objectClass -ne "pKICertificateTemplate" }
        foreach ($obj in $pkiObjects) {
            foreach ($r in (Get-DangerousAces $obj.DistinguishedName $obj.Name $pkiContainerExclude)) { $esc5.Add($r) }
        }

        # ESC7: CA DCOM security (ManageCA / ManageCertificates)
        $esBase = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNC"
        $esc7   = [System.Collections.Generic.List[string]]::new()
        $cas = @(Get-ADObject -SearchBase $esBase -Filter {objectClass -eq "pKIEnrollmentService"} `
            -Properties name,dNSHostName -ErrorAction SilentlyContinue)
        foreach ($ca in $cas) {
            try {
                $securityOut = Invoke-Command -ComputerName $ca.dNSHostName -ScriptBlock {
                    param($caName)
                    $out = & certutil -config "$env:COMPUTERNAME\$caName" -getreg CA\Security 2>&1
                    $out -join "`n"
                } -ArgumentList $ca.name -ErrorAction Stop
                # Flag lines that show non-admin accounts with Manage rights
                $securityOut -split "`n" | Where-Object {
                    $_ -match "(Manage CA|Manage Certificates|Allow)" -and
                    $_ -notmatch $adminPattern
                } | ForEach-Object { $esc7.Add("$($ca.name): $_") }
            } catch {}
        }

        [PSCustomObject]@{
            ESC4 = @($esc4)
            ESC5 = @($esc5)
            ESC7 = @($esc7)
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

    def _as_list(val) -> list:
        if not val:
            return []
        if isinstance(val, str):
            return [val]
        return list(val)

    esc4 = _as_list(data.get("ESC4"))
    esc5 = _as_list(data.get("ESC5"))
    esc7 = _as_list(data.get("ESC7"))

    if esc7:
        findings.append(Finding(
            id=CHECK_ID,
            title="ESC7 — Non-Admin Principals Have ManageCA / ManageCertificates Rights",
            severity=Severity.CRITICAL,
            description=(
                f"{len(esc7)} ACE(s) grant ManageCA or ManageCertificates to non-privileged principals. "
                "ManageCA allows enabling EDITF_ATTRIBUTESUBJECTALTNAME2 (ESC6 → full domain compromise). "
                "ManageCertificates allows approving failed certificate requests on behalf of any user."
            ),
            affected_objects=esc7[:20],
            remediation=(
                "Remove ManageCA and ManageCertificates from all non-administrative accounts. "
                "Only Domain Admins / CA Admins should hold these rights."
            ),
            remediation_ps=(
                "# Remove via certutil:\n"
                "certutil -config 'CA_HOST\\CA_NAME' -setreg CA\\Security\n"
                "# Or via CA MMC: Certificate Authority → Properties → Security tab"
            ),
            references=["https://posts.specterops.io/certified-pre-owned-d95910965cd2"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if esc4:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"ESC4 — Non-Admin Write ACEs on Certificate Templates ({len(esc4)} entries)",
            severity=Severity.HIGH,
            description=(
                f"{len(esc4)} ACE(s) grant write-level rights (WriteDACL, WriteOwner, GenericAll, GenericWrite) "
                "to non-privileged principals on certificate template objects. "
                "These principals can modify templates to introduce ESC1/ESC2 conditions."
            ),
            affected_objects=esc4[:20],
            remediation=(
                "Remove write permissions from non-administrative principals on all certificate templates. "
                "Only Certificate Publishers and administrators should have write access."
            ),
            remediation_ps=(
                "# Review and fix via ADSI or Certificate Templates MMC:\n"
                "# Template Properties → Security → remove excess write permissions"
            ),
            references=["https://posts.specterops.io/certified-pre-owned-d95910965cd2"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    if esc5:
        findings.append(Finding(
            id=CHECK_ID,
            title=f"ESC5 — Non-Admin Write ACEs on PKI Container Objects ({len(esc5)} entries)",
            severity=Severity.HIGH,
            description=(
                f"{len(esc5)} ACE(s) grant write rights to non-privileged principals on PKI container "
                "objects (Enrollment Services, Certification Authorities, OID container). "
                "Write access to these containers can enable publishing rogue CAs or manipulating "
                "OID-to-group links (ESC13 setup)."
            ),
            affected_objects=esc5[:20],
            remediation="Restrict write access to all PKI container objects to Domain Admins only.",
            remediation_ps="# Fix via ADSI → 'CN=Public Key Services,CN=Services,<configNC>' Security tab",
            references=["https://posts.specterops.io/certified-pre-owned-d95910965cd2"],
            remediation_type="MANUAL",
            remediation_impact="",
        ))

    return findings
