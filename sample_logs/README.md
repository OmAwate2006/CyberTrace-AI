# Sample log files for testing CyberTrace AI

All data here is made up for testing. The attacker addresses come from IP ranges reserved for documentation.
Open the site, click **Upload Logs**, enter any organization name, drop in a file, and click **Investigate**.

| File | Organization story | What you should see |
|---|---|---|
| `01_hospital_rdp_bruteforce_to_patient_db.csv` | Hospital: attacker guesses the password of an internet-exposed reception PC, then moves PC → PC → server → patient database and steals data | Attacker → RECEPTION-PC → NURSE-PC-03 → FILE-SRV-01 → PATIENT-DB → attacker; 9 steps; data stolen |
| `02_school_phishing_caught_early.csv` | School: a teacher opens a fake fee invoice; malware calls home, but the attacker never spreads | Attacker → TEACHER-PC-07; 3 steps; no lateral movement, no data stolen |
| `03_shop_normal_traffic_no_attack.csv` | Small shop: ordinary daily traffic only | "No attack activity found" (a false alarm) |
| `04_company_full_apt_siem.csv` | Company: phishing → PC-01 → PC-02 → SERVER-01 → DATABASE → data stolen (SIEM view) | 10 steps, 5 machines, data stolen |
| `05_company_full_apt_edr.json` | The same company attack, seen by the endpoint security agent (EDR) | Upload it **together with file 04** in one case: the two sources are merged into one story |

## Making your own test file

Use the same CSV columns:

```
timestamp,event_id,source_ip,dest_ip,source_port,dest_port,protocol,event_type,severity,asset_id,user,action,details
```

These `event_type` values (and the matching words in `details`) are detected as attack steps:

| event_type | Needed in `details` | Detected as |
|---|---|---|
| `Mail_Inbound` | `.exe` or `invoice` | Phishing email |
| `Logon_Failure` | – | Password guessing |
| `Process_Create` | `powershell`, `base64` or `hidden` | Malicious PowerShell |
| `Network_Beacon` | – | Command-and-control connection |
| `LSASS_Access` | – | Password theft from memory |
| `Remote_Service_Install` / `Logon_Type_3` | `PSEXESVC`, `NTLM hash` or `pass-the-hash` | Moving to another computer |
| `Remote_Exec` | – | Remote command execution (WinRM) |
| `DCSync_Query` | – | Domain password theft |
| `DB_Bulk_Select` | – | Bulk data collection |
| `Data_Exfiltration` | – | Data stolen |

Any other `event_type` (DNS_Query, Web_Access, …) is treated as normal traffic. Normal rows that carry
`asset_id` plus `source_ip` teach the tool which IP belongs to which machine, so the route shows names
such as `PC-01` instead of bare IP addresses.
