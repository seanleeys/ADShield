# ADShield

Active Directory security auditor with a terminal UI. Runs 57 checks across 9 categories and produces JSON, CSV, and HTML reports.

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Platform: Windows](https://img.shields.io/badge/platform-Windows-blue)

---

## Requirements

| Requirement | Notes |
|-------------|-------|
| Python 3.10+ | Must be installed on the machine running the audit |
| Windows domain-joined host | The audit machine must be domain-joined |
| Domain Admin (or equivalent) | Required to read protected AD attributes and run remote PS commands |
| PowerShell 5.1 / 7+ | `pwsh` or `powershell` must be on PATH |
| Active Directory RSAT | `ActiveDirectory` and `GroupPolicy` PS modules must be installed |
| Network access to DCs | LDAP (389/636), SMB (445), RPC (135) to domain controllers |

> **Note:** Some checks (patch detection, SMB settings, registry reads) use `Invoke-Command` to connect to remote DCs. WinRM must be enabled on DCs for those checks to work. Checks that fail gracefully return an INFO finding rather than crashing the scan.

---

## Installation

### 1. Clone or extract the project

```
git clone https://github.com/yourorg/adshield.git
cd adshield
```

Or extract the zip and `cd` into the `ADShield` folder.

### 2. Create a virtual environment (recommended)

```
python -m venv .venv
.venv\Scripts\activate
```

### 3. Install dependencies

```
pip install -r requirements.txt
```

Optional — only needed if you want GPP cpassword decryption (GPO-004):

```
pip install cryptography
```

### 4. Install RSAT on the audit host

The `ActiveDirectory` and `GroupPolicy` PowerShell modules must be available. On Windows 10/11:

```powershell
Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0
```

On Windows Server:

```powershell
Install-WindowsFeature RSAT-AD-PowerShell, GPMC
```

---

## Running ADShield

**Interactive TUI (recommended):**

```
python -m adshield
```

**With debug logging:**

```
python -m adshield --debug --log-file adshield.log
```

**Print version:**

```
python -m adshield version
```

The TUI will:
1. Detect the current forest and list all domains
2. Let you select a domain to audit
3. Run all 58 checks with a live progress display
4. Show findings grouped by severity
5. Save reports to the current directory

---

## Reports

Reports are written to the current working directory on scan completion. Three formats are produced automatically:

| Format | Filename | Contents |
|--------|----------|----------|
| HTML | `adshield_<domain>_<timestamp>.html` | Full report with executive summary, severity cards, grouped findings, remediation steps, and PowerShell fix snippets |
| JSON | `adshield_<domain>_<timestamp>.json` | Machine-readable output for SIEM ingestion or scripting |
| CSV | `adshield_<domain>_<timestamp>.csv` | One row per affected object, suitable for Excel/ticketing import |

---

## Check Categories

| Category | Checks | Coverage |
|----------|--------|----------|
| Accounts | ACC-001 – ACC-007 | Password policy, privileged accounts, stale accounts, service accounts, Protected Admins, passwords in descriptions, ghost SPNs |
| Kerberos | KRB-001 – KRB-008 | Kerberoasting, unconstrained/constrained delegation, RC4 downgrade, dangerous delegation targets, RBCD on DCs, AS-REP roasting, ticket lifetime |
| ADCS | ADCS-001 – ADCS-012 | ESC1–ESC15, weak key sizes, enrollee ACLs |
| ACL | ACL-001 – ACL-005 | DCSync rights, AdminSDHolder backdoor, SID History, shadow credentials, foreign security principals |
| GPO | GPO-001 – GPO-006 | GPO hygiene, LAPS detection, LAPS coverage, GPP cpassword (MS14-025), AppLocker/WDAC, audit policy gaps |
| Infrastructure | INF-001 – INF-009 | DNS/LLMNR, DC health, optional features, replication, orphaned subnets, FRS/SYSVOL, missing patches, DC network exposure, SYSVOL scripts |
| Protocols | PROTO-001 – PROTO-004 | LDAP signing/channel binding, NTLMv1/WDigest, SMBv1/signing/null sessions, Pre-Win2000 group, Spooler/WebClient/WPAD/IPv6 |
| Trusts | TRUST-001 – TRUST-002 | Trust configuration (SID filtering, RC4, bidirectional), trust password age |
| Misc | MISC-001 – MISC-004 | Machine account quota, Guest account, Schema Admins, EOL operating systems, Exchange/PrivExchange, shared local admin risk |

---

## Authentication

ADShield uses Kerberos GSSAPI by default (automatic when running as a domain admin with a valid TGT). NTLM with explicit credentials is used as a fallback if GSSAPI is unavailable.

Run from a domain-joined host logged in as a Domain Admin (or account with equivalent read access) for full coverage. Some checks require additional privileges:

- **ADCS checks**: read access to `CN=Public Key Services,CN=Services,<configNC>` — default for Domain Admins
- **Registry/patch checks**: WinRM access to DCs (`Invoke-Command`)
- **SYSVOL checks**: SMB read access to `\\<domain>\SYSVOL` and `\\<domain>\NETLOGON`

---

## Troubleshooting

**`Import-Module ActiveDirectory` fails:**
Install RSAT (see step 4 above). Run `Get-Module -ListAvailable ActiveDirectory` to verify.

**LDAP connection refused:**
Confirm the audit host can reach DC port 389. Check firewall rules and that the DC's LDAP service is running.

**Checks return INFO with "check error":**
Each check catches exceptions individually. Run with `--debug --log-file adshield.log` and review the log for the specific error. Most common causes: WinRM not enabled, access denied, or a DC is offline.

**WinRM not enabled on DCs:**
Checks that use `Invoke-Command` will fail gracefully. To enable WinRM on DCs:
```powershell
Enable-PSRemoting -Force
```

**`cryptography` package missing (GPP cpassword decryption):**
```
pip install cryptography
```
Without it, the cpassword check will still detect files containing `cpassword` — it just cannot decrypt the values.
