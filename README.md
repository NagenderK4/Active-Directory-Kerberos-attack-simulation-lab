# Active Directory Kerberos Exploitation & Blue-Team Hardening Lab

## Executive Summary
This project demonstrates end-to-end attack simulation, SIEM/Event Log detection, and Group Policy remediation for two high-impact Active Directory Kerberos vulnerabilities: **AS-REP Roasting (MITRE ATT&CK T1558.004)** and **Kerberoasting (MITRE ATT&CK T1558.003)**. Using a virtualized enterprise domain (`NagLab.local`), I simulated credential extraction from a Kali Linux attack machine, analyzed Windows Security telemetry (Event ID 4769) to identify RC4 encryption downgrades (`0x17`), and implemented defense-in-depth Group Policy hardening to eliminate offline password cracking vectors.

---

## Lab Architecture & Environment

| Component | Hostname / Identifier | IP Address | OS / Platform | Role |
| :--- | :--- | :--- | :--- | :--- |
| **Domain Controller** | `DC-01.NagLab.local` | `10.0.2.3` | Windows Server 2022 | AD DS, DNS, KDC, Audit Logging |
| **Attack Machine** | `kali` | `10.0.2.x` | Kali Linux | Impacket Suite (`GetNPUsers`, `GetUserSPNs`) |
| **Target Account 1** | `NagLab\svc_asrep` | — | Domain User | Configured with *Do not require Kerberos preauthentication* |
| **Target Account 2** | `NagLab\svc_sql` | — | Domain Service Account | Registered SPN: `MSSQLSvc/dc-01.NagLab.local:1433` |

---

## Phase 1: Attack Surface Configuration
To replicate common enterprise misconfigurations, two domain accounts were provisioned in Active Directory Users and Computers (`dsa.msc`):

1. **Pre-Authentication Bypass (`svc_asrep`):** Enabled the *"Do not require Kerberos preauthentication"* flag under Account Options, permitting unauthenticated attackers to request encrypted AS-REP material for offline brute-forcing.
2. **Service Principal Name Binding (`svc_sql`):** Registered a Microsoft SQL Server Service Principal Name (SPN) to a standard domain user account, making its password hash retrievable via any authenticated domain user's TGS request:
   ```cmd
   setspn -U -S MSSQLSvc/dc-01.NagLab.local:1433 NagLab\svc_sql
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
![AS-REP Roasting Output](screenshots/03_asrep_roasting.jpg)

---

### 2. Kerberoasting (`T1558.003`)
Leveraging the compromised `svc_asrep` credentials, I enumerated domain SPNs via LDAP and requested a Kerberos Ticket Granting Service (TGS) ticket for `svc_sql`, capturing the RC4-encrypted service ticket hash (`$krb5tgs$23$`):

```bash
impacket-GetUserSPNs NagLab.local/svc_asrep:Password123! -dc-ip 10.0.2.3 -request
```
![Kerberoasting Output](screenshots/04_kerberoasting.jpg)

---

**Operational Troubleshooting Note:** During initial execution, `DC-01` rejected the TGS request with `KRB_AP_ERR_SKEW (Clock skew too great)` due to a timezone and system clock offset exceeding Kerberos's strict 5-minute replay-prevention tolerance. Aligning `DC-01` (`tzutil /s "Eastern Standard Time"` and `time`) with the Kali VM resolved the skew error and allowed successful ticket extraction.

---

## Phase 3: Blue-Team Detection & Log Analysis

### Audit Policy Configuration
Because Windows Server does not log granular Kerberos Service Ticket Operations by default, advanced auditing was enabled on `DC-01` via `auditpol` and Group Policy:

```cmd
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
```
### Indicators of Compromise (IoCs) — Windows Event ID 4769
Inspecting **Windows Logs → Security** in Event Viewer (`eventvwr.msc`) captured clear behavioral telemetry of the Kerberoasting attack:

* **Event ID:** `4769` (*A Kerberos service ticket was requested*)
* **TargetUserName (Requestor):** `svc_asrep@NAGLAB.LOCAL`
* **ServiceName:** `svc_sql` (`MSSQLSvc/dc-01.NagLab.local:1433`)
* **TicketEncryptionType:** `0x17` (**RC4-HMAC** — a high-confidence detection signal for Impacket/Rubeus encryption downgrade requests, as modern Windows environments default to `0x12` AES-256)

![Event ID 4769 Detection](screenshots/05_event_4769_detection.png)

---

## Phase 4: Remediation & Defense-in-Depth Hardening

To remediate both vulnerabilities and harden the `NagLab.local` domain against offline credential cracking, the following controls were applied in Group Policy Management (`gpmc.msc`) and Active Directory Users and Computers (`dsa.msc`), then enforced via `gpupdate /force`:

| Control | Implementation Path | Security Impact |
| :--- | :--- | :--- |
| **Enforce Kerberos Pre-Authentication** | ADUC → `svc_asrep` → Account → Unchecked *Do not require Kerberos preauthentication* | Eliminates unauthenticated AS-REP Roasting (`T1558.004`). |
| **Disable Legacy DES & RC4 Encryption** | Default Domain Policy → Security Options → *Configure encryption types allowed for Kerberos* (`AES128`, `AES256`, `Future` only) | Prevents `0x17` RC4 downgrade attacks and enforces computationally expensive AES-256 encryption. |
| **Enable AES Support on Service Accounts** | ADUC → `svc_sql` → Account → Checked *This account supports Kerberos AES 128/256 bit encryption* | Ensures service tickets are encrypted using AES rather than weak RC4 hashes. |
| **Strengthen Domain Password Policy** | Default Domain Policy → Password Policy → Minimum length: `14` chars; Maximum age: `45` days; Complexity: `Enabled` | Increases entropy against offline brute-force attacks and limits credential exposure windows. |
| **Enterprise Architecture Recommendation** | Migrate static service accounts to **Group Managed Service Accounts (gMSAs)** | Automates 240-character cryptographic password rotation every 30 days without manual intervention or service downtime. |

![GPO Hardening](screenshots/06_gpo_hardening.png)

---

## Repository Structure

```text
Active-Directory-Kerberos-attack-simulation-lab/
├── README.md
└── screenshots/
    ├── 01_asrep_setting.png
    ├── 02_spn_registered.png
    ├── 03_asrep_roasting.png
    ├── 04_kerberoasting.png
    ├── 05_event_4769_detection.png
    └── 06_gpo_hardening.png
```





