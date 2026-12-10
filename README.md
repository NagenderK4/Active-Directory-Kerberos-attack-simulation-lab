# Active Directory Kerberos Exploitation & Blue-Team Hardening Lab

![Platform](https://img.shields.io/badge/Platform-Windows%20Server%202022%20%7C%20Kali%20Linux-blue)
![Domain](https://img.shields.io/badge/Domain-NagLab.local-indigo)
![Telemetry](https://img.shields.io/badge/Telemetry-Windows%20Security%20Logs%20(4768%20%7C%204769)%20%7C%20Splunk-orange)
![Framework](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red)

## Executive Summary
This project demonstrates end-to-end attack simulation, Windows Event Log and Splunk SIEM detection, Group Policy remediation, and post-hardening validation for two high-impact Active Directory Kerberos vulnerabilities: **AS-REP Roasting (MITRE ATT&CK T1558.004)** and **Kerberoasting (MITRE ATT&CK T1558.003)**. Using an isolated virtualized enterprise domain (`NagLab.local`), I simulated credential extraction from a Kali Linux attack machine, analyzed Windows Security telemetry (Event IDs `4768` and `4769`) to identify pre-authentication bypasses (`PreAuthType: 0`) and RC4 encryption downgrades (`0x17`), implemented defense-in-depth Group Policy hardening, and re-tested both attack vectors—validating via Kali output, Windows Event Viewer, and Splunk Enterprise that AS-REP Roasting was blocked and Kerberos service tickets shifted to AES-256 (`0x12`), making offline password cracking significantly harder.

---

## Lab Architecture & Environment

All virtual machines run on an isolated VirtualBox NAT network (`10.0.2.0/24`):

| Component | Hostname / Identifier | IP Address | OS / Platform | Role |
| :--- | :--- | :--- | :--- | :--- |
| **Domain Controller** | `DC-01.NagLab.local` | `10.0.2.3` | Windows Server 2022 | AD DS, DNS, KDC, Audit Logging, Local Splunk Ingestion |
| **Attack Machine** | `kali` | `10.0.2.15` | Kali Linux | Impacket Suite (`GetNPUsers`, `GetUserSPNs`), Hashcat |
| **Target Account 1** | `NagLab\svc_asrep` | — | Domain User | Configured with *Do not require Kerberos preauthentication* |
| **Target Account 2** | `NagLab\svc_sql` | — | Domain Service Account | Registered SPN: `MSSQLSvc/dc-01.NagLab.local:1433` |

---

## Phase 1: Attack Surface Configuration
To replicate common enterprise misconfigurations, two domain accounts were provisioned in Active Directory Users and Computers (`dsa.msc`):

1. **Pre-Authentication Bypass (`svc_asrep`):** Enabled the *"Do not require Kerberos preauthentication"* flag under Account Options, permitting unauthenticated attackers to request encrypted AS-REP material for offline brute-forcing.
2. **Service Principal Name Binding (`svc_sql`):** Registered a Microsoft SQL Server Service Principal Name (SPN) to a standard domain user account, making its password hash retrievable via any authenticated domain user's TGS request:
   ```cmd
   setspn -U -S MSSQLSvc/dc-01.NagLab.local:1433 NagLab\svc_sql
   ```

![AS-REP Pre-Auth Misconfiguration](screenshots/01_asrep_setting.png)
![SPN Registration](screenshots/02_spn_registered.png)

---

## Phase 2: Red-Team Exploitation (MITRE ATT&CK T1558)

### 1. AS-REP Roasting (`T1558.004`)
Using `impacket-GetNPUsers`, I queried `DC-01` (`10.0.2.3`) for `svc_asrep` without supplying domain credentials and extracted the encrypted TGT material (`$krb5asrep$23$`) in Hashcat-ready format:

```bash
echo "svc_asrep" > users.txt
impacket-GetNPUsers NagLab.local/ -usersfile users.txt -format hashcat -dc-ip 10.0.2.3
```

![AS-REP Roasting Output](screenshots/03_asrep_roasting.png)

*(Note: In a real engagement, the captured `$krb5asrep$23$` hash is cracked offline using `hashcat -m 18200 asrep.hash rockyou.txt`. Because `svc_asrep` was provisioned specifically for this lab with a throwaway credential, I proceeded directly to Phase 2.2 using the known lab credential.)*

---

### 2. Kerberoasting (`T1558.003`)
Leveraging the `svc_asrep` account (using a throwaway credential created strictly for this isolated lab), I enumerated domain SPNs via LDAP and requested a Kerberos Ticket Granting Service (TGS) ticket for `svc_sql`, capturing the RC4-encrypted service ticket hash (`$krb5tgs$23$`):

```bash
impacket-GetUserSPNs NagLab.local/svc_asrep:Password123! -dc-ip 10.0.2.3 -request
```

![Kerberoasting Output](screenshots/04_kerberoasting.png)

*(Note: In production red-team workflows, the `$krb5tgs$23$` ticket hash is cracked offline with `hashcat -m 13100 tgs.hash rockyou.txt`.)*

---

## Phase 3: Blue-Team Detection & Log Analysis

### Audit Policy Configuration
To guarantee full telemetry across both successful and failed ticket requests on `DC-01`, I explicitly enabled success and failure auditing for Kerberos Authentication Service and Kerberos Service Ticket Operations via `auditpol`:

```cmd
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
```

### Indicators of Compromise (IoCs) — Windows Event IDs `4768` & `4769`
Inspecting **Windows Logs → Security** in Event Viewer (`eventvwr.msc`) on `DC-01` exposed clear behavioral telemetry for both attacks:

- **AS-REP Roasting Telemetry (`Event ID 4768` — *A Kerberos authentication ticket (TGT) was requested*):**
  - **TargetUserName:** `svc_asrep` (`NAGLAB.LOCAL`)
  - **PreAuthType:** `0` (*Logon without Pre-Authentication* — definitive indicator of an account vulnerable to or targeted by AS-REP Roasting)
  - **TicketEncryptionType:** `0x17` (RC4-HMAC)
  - **IpAddress:** `::ffff:10.0.2.15`

![Event ID 4768 Detection](screenshots/07_event_4768_detection.png)

- **Kerberoasting Telemetry (`Event ID 4769` — *A Kerberos service ticket was requested*):**
  - **TargetUserName (Requestor):** `svc_asrep@NAGLAB.LOCAL`
  - **ServiceName:** `svc_sql` (`MSSQLSvc/dc-01.NagLab.local:1433`)
  - **TicketEncryptionType:** `0x17` (**RC4-HMAC** — a high-confidence detection signal for Impacket/Rubeus encryption downgrade requests, as modern Windows environments default to `0x12` AES-256)

![Event ID 4769 Detection](screenshots/05_event_4769_detection.png)

### SIEM Hunting Rule (Splunk SPL)
Because `DC-01.NagLab.local` Windows Security logs are ingested locally by Splunk Enterprise `v10.6.2.5` on the same host in my [Splunk & Sysmon SOC Threat Detection Lab](https://github.com/NagenderK4/Splunk-SOC-Threat-Detection-Lab), Kerberoasting RC4 downgrade activity across non-machine service principals can be hunted using the verified `WinEventLog:Security` field schema (`Ticket_Encryption_Type`, `Service_Name`, `Account_Name`, `Client_Address`):

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4769 Ticket_Encryption_Type=0x17 Service_Name!="krbtgt" Service_Name!="*$"
| table _time, Account_Name, Service_Name, Client_Address, Ticket_Encryption_Type
```

---

## Phase 4: Remediation & Defense-in-Depth Hardening

To remediate both vulnerabilities and harden the `NagLab.local` domain against offline credential cracking, the following controls were applied in Group Policy Management (`gpmc.msc`) and Active Directory Users and Computers (`dsa.msc`), then enforced via `gpupdate /force`:

| Control | Implementation Path | Security Impact |
| :--- | :--- | :--- |
| **Enforce Kerberos Pre-Authentication** | ADUC → `svc_asrep` → Account → Unchecked *Do not require Kerberos preauthentication* | Eliminates unauthenticated AS-REP Roasting (`T1558.004`); KDC now rejects TGT requests lacking encrypted timestamp pre-auth (`KRB5KDC_ERR_PREAUTH_REQUIRED`). |
| **Disable Legacy DES & RC4 Encryption** | Default Domain Policy → Security Options → *Configure encryption types allowed for Kerberos* (`AES128`, `AES256`, `Future` only) | Prevents `0x17` RC4 downgrade requests and forces computationally expensive `0x12` AES-256 encryption (`$krb5tgs$18$`). |
| **Enable AES Support on Service Accounts** | ADUC → `svc_sql` → Account → Checked *This account supports Kerberos AES 128/256 bit encryption* | Ensures service tickets are issued with AES-256 rather than falling back to weak RC4 hashes. |
| **Strengthen Domain Password Policy** | Default Domain Policy → Password Policy → Minimum length: `14` chars; Maximum age: `45` days; Complexity: `Enabled` | Increases password entropy to resist offline GPU cracking on standard user accounts. |
| **Enterprise Architecture Recommendation** | Migrate static service accounts to **Group Managed Service Accounts (gMSAs)** | Automates 240-byte (120-character) cryptographically random password rotation every 30 days without service downtime. |

![GPO Hardening](screenshots/06_gpo_hardening.png)

---

## Phase 5: Post-Hardening Validation (Before vs. After)

After applying Group Policy (`gpupdate /force`) and resetting `svc_sql` key material to generate AES-256 keys, both attacks were re-executed from Kali (`10.0.2.15`) and validated via Kali output, Windows Event Viewer, and Splunk Enterprise:

| Attack Vector | Pre-Hardening Result | Post-Hardening Result | Validation Evidence |
| :--- | :--- | :--- | :--- |
| **AS-REP Roasting (`T1558.004`)** | Extracted `$krb5asrep$23$` RC4 hash without credentials (`Event ID 4768`, `PreAuthType: 0`) | **Blocked:** `[-] User svc_asrep doesn't have UF_DONT_REQUIRE_PREAUTH set` | `08_post_hardening_kali.jpg` |
| **Kerberoasting (`T1558.003`)** | Extracted weak `$krb5tgs$23$` RC4 ticket (`Event ID 4769`, `TicketEncryptionType: 0x17`) | **Hardened:** KDC issued AES-256 ticket (`$krb5tgs$18$`); Event `4769` logged `TicketEncryptionType: 0x12` in Event Viewer and Splunk | `08_post_hardening_kali.jpg`, `09_event_4769_aes_validation.png`, `10_splunk_4769_validation.png` |

![Post-Hardening Kali Attack Validation](screenshots/08_post_hardening_kali.jpg)

![Post-Hardening Event ID 4769 AES Validation](screenshots/09_event_4769_aes_validation.png)

### Validated Splunk Telemetry (`Ticket_Encryption_Type=0x12`)
Querying Splunk Enterprise `v10.6.2.5` on `DC-01` confirms that `EventCode=4769` requests for `svc_sql` from `::ffff:10.0.2.15` now negotiate `0x12` (AES-256):

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4769 Service_Name=svc_sql
| table _time, Account_Name, Service_Name, Client_Address, Ticket_Encryption_Type
```

![Splunk Event ID 4769 AES Validation](screenshots/10_splunk_4769_validation.png)

---

## Engineering Challenges, Lessons Learned & Limitations

1. **Kerberos Time Synchronization (`KRB_AP_ERR_SKEW`):** During initial exploitation, `DC-01` rejected the TGS request with `KRB_AP_ERR_SKEW (Clock skew too great)` because the VM system clock drifted beyond Kerberos's strict 5-minute replay-prevention window. Aligning `DC-01` (`tzutil /s "Eastern Standard Time"`) with Kali resolved the error and underscored why NTP synchronization is mandatory for AD authentication and SIEM log correlation.
2. **Legacy Compatibility Trade-Offs When Disabling RC4:** Enforcing AES-only Kerberos encryption (`0x11` / `0x12`) in production can break legacy applications, older Linux Samba/NFS integrations, or third-party appliances that only negotiate RC4 (`0x17`). In enterprise rollouts, administrators audit `Event ID 4769` for `0x17` usage across all service principals before disabling RC4 domain-wide.
3. **Password Rotation Standards (NIST SP 800-63B Context):** While this lab configured a 45-day maximum password age to model traditional compliance baselines, modern **NIST SP 800-63B** guidelines advise against arbitrary periodic password expiration for human users (which often leads to predictable incremental passwords) in favor of long passphrases, breached-password screening, and automated **gMSA** rotation for service accounts.
4. **Lab Scope & Environment Isolation:** All attacks and Group Policy changes were executed in an isolated VirtualBox lab (`NagLab.local`) using throwaway test accounts (`svc_asrep`, `svc_sql`).

---

## Repository Structure

```text
├── README.md
└── screenshots/
    ├── 01_asrep_setting.png
    ├── 02_spn_registered.png
    ├── 03_asrep_roasting.png
    ├── 04_kerberoasting.png
    ├── 05_event_4769_detection.png
    ├── 06_gpo_hardening.png
    ├── 07_event_4768_detection.png
    ├── 08_post_hardening_kali.jpg
    ├── 09_event_4769_aes_validation.png
    └── 10_splunk_4769_validation.png
```
