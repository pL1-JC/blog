/**
 * Post: Hunting an APT across a game studio
 */
window.PL1_POSTS.push({
  slug: "obsidianpossum-investigation-writeup",
  title: "Hunting an APT across a game studio",
  subtitle: "A full walkthrough of the OBSIDIANPOSSUM investigation, from intel-driven quick wins to catching a mid-intrusion goal shift with KQL.",
  date: "2026-08-28",
  readTime: "14 min read",
  category: ["THREAT HUNTING", "WRITE-UP"],
  mitre: ["T1566.001", "T1059.001", "T1555.003", "T1021.002", "T1053.005", "T1041"],
  summary: "Complete hunt activities from tracing spearphishing to browser credential theft, exfiltration and a silent pivot onto DFS-GAMES-SRV.",
  sections: [
    {
      id: "scenario-and-intel",
      heading: "01. Scenario & Starting Threat Intelligence",
      blocks: [
        {
          type: "p",
          text: "KC7's **OBSIDIANPOSSUM** module puts you inside **Don't Focus Studios**, an indie game studio running an in-game currency called **Kibble** alongside a recent investor wave and a high-profile sponsorship deal. Using the `DontFocus` Azure Data Explorer database (`kc7001.eastus/DontFocus`), the goal is to determine whether the threat group **ObsidianPossum** breached the studio and how their objectives shifted mid-intrusion."
        },
        {
          type: "p",
          text: "The starting threat intel report (*ObsidianPossum: Evolving Tactics in the Gaming Supply Chain*) profiles a China-based group active since 2019 targeting gaming studios, anti-cheat systems, build pipelines, and digital economies. It provides several high-confidence IOCs to jump-start triage: `inout_beacon_monitor.exe`, `output_beacon_monitor.exe`, `stolen_browser_creds.sqlite`, `stolen_chrome_creds.db`, lure/payload domains like `devtelemetrysync.org`, and staging IPs including `185.210.94.1`."
        },
        {
          type: "callout",
          variant: "note",
          label: "INVESTIGATION CHECKPOINTS",
          text: "Section 1 starts with `press_start` (Q1) and `ready_to_hunt` (Q2), and ends with `follow-the-trail` (Q6). Every answer in this write-up was verified directly against the KC7 challenge workbench for a 24/24 (2,270 pt) completion."
        }
      ]
    },
    {
      id: "section-1-quick-wins",
      heading: "02. Section 1: Intel Quick Wins",
      blocks: [
        {
          type: "p",
          text: "Starting from the threat intel report lets you score immediate wins before reconstructing the full kill chain. Querying `ProcessEvents` for `inout_beacon_monitor.exe` shows its earliest execution at `2025-08-11 09:22:51Z` on **`RDVX-LAPTOP`** (user `samuina`, spawned by `WINWORD.EXE`), before spreading to `MRZK-MACHINE`, `GEK5-LAPTOP`, and `MNKI-DESKTOP`."
        },
        {
          type: "p",
          text: "Next, pivoting the report's staging IP list across `AuthenticationEvents` surfaces a `Successful Login` from **`185.210.94.1`** onto **`FINANCE-SRV`** (`10.10.16.6`) as `finance_admin` at `2025-08-14 06:24:06Z`. Finally, searching `ProcessEvents` for `curl` reveals how the actor staged `HighValueTransactions.csv` and `Quarterly_Summary.xlsx` into **`Finance_Exports.zip`** and uploaded it via `curl -T` to `HambulgelerHustler.cn`."
        },
        {
          type: "code",
          language: "kql",
          title: "s1_intel_quick_wins.kql",
          code: `// Q3: Earliest host running the ObsidianPossum beacon
ProcessEvents
| where process_name has_any ("inout_beacon_monitor.exe", "output_beacon_monitor.exe")
| project timestamp, hostname, username, parent_process_name, process_name, process_commandline
| order by timestamp asc

// Q4: Staging IP authenticating to an internal server
AuthenticationEvents
| where src_ip in ("185.210.94.1", "185.210.94.2", "185.210.94.3", "185.210.94.4", "185.210.94.13", "185.210.94.21", "203.93.42.7", "203.93.42.8")
| order by timestamp asc

// Q5: Exfiltration via curl
ProcessEvents
| where process_name has "curl" or process_commandline has "curl"
| project timestamp, hostname, username, parent_process_name, process_name, process_commandline`
        }
      ]
    },
    {
      id: "section-2-pivot",
      heading: "03. Section 2: Following the Adversary's Path",
      blocks: [
        {
          type: "p",
          text: "Pivoting backward from `samuina` (`salvador_muina@dontfocus-studios.com`) into the `Email` table exposes the initial spearphish sent on `2025-08-11 01:13:00Z` from `plasterconfiscating@yahoo.com` with the subject **`[EXTERNAL] Urgent: Build Server Credential Alert`** and attachment `fraud_credential_audit_report.docx`. Expanding the search across all lure attachments and domains shows **`9`** phishing emails sent to 5 employees, though only **`4`** opened the attachments (`samuina`, `rofriedman`, `mipiercy`, `mawalters`). Notably, Nettie Goodspeed ignored and reported her email to security."
        },
        {
          type: "p",
          text: "When Salvador opened the Word doc on `RDVX-LAPTOP`, a Base64-encoded PowerShell command downloaded `inout_beacon_monitor.exe` from **`devtelemetrysync.org`**. From there, the actor tried to access `\\\\KIBBLESTASH\\IPC$` using `currency_admin` and password **`d34tHC0n2025`**, and copied Firefox and Chrome credential databases into **`C:\\Windows\\Temp`** (`stolen_browser_creds.sqlite` and `stolen_chrome_creds.db`)."
        },
        {
          type: "p",
          text: "Checking `AuthenticationEvents` against `KibbleStash` confirms **`0`** successful ObsidianPossum logins: the vault held. However, on `GEK5-LAPTOP`, PowerShell parsed `stolen_browser_creds.sqlite` and printed `Found credentials for: FINANCE-SRV\\finance_admin`. That explains the `FINANCE-SRV` breach at **`2025-08-14T06:24:06Z`**, traced directly to **`Michael Piercy`** (`mipiercy`, MFA disabled)."
        },
        {
          type: "code",
          language: "kql",
          title: "s2_phishing_and_credential_pivot.kql",
          code: `// Q1 & Q2: Trace all campaign phishing emails
Email
| where tostring(attachments) has_any ("fraud_credential_audit_report.docx", "KibbleStash_Audit_Report_v1.docx")
   or tostring(links) has_any ("ks-telemetry-sync.org", "kibblestash-reports.net", "buildrelay-studio.tech")
| project timestamp, sender, recipient, subject, attachments
| order by timestamp asc

// Q5 & Q6: KibbleStash IPC$ password & browser credential dump path
ProcessEvents
| where hostname == "RDVX-LAPTOP" and process_commandline has_any ("KIBBLESTASH", "stolen_browser_creds", "stolen_chrome_creds")
| project timestamp, hostname, username, process_commandline
| order by timestamp asc

// Q9: Identify the employee behind the stolen FINANCE-SRV credentials
ProcessEvents
| where process_commandline has "finance_admin" and process_commandline has "stolen_browser_creds"
| join kind=inner (Employees | project username, name, role, hostname) on username
| project timestamp, hostname, username, name, role, process_commandline`
        }
      ]
    },
    {
      id: "section-3-goal-shift",
      heading: "04. Section 3: Hunting the Mid-Intrusion Goal Shift",
      blocks: [
        {
          type: "p",
          text: "Blocked from KibbleStash, ObsidianPossum went quiet for nearly two months before shifting infrastructure and objectives (`playing_possum`, `time_to_hunt`, `gonna_bag_me_a_possum`). On `2025-10-08`, a new IP (`103.72.90.41`) reused `rofriedman` (compromised back in August) to log into **`ASST-MGMT-1000`**, where the attacker found and exfiltrated **`plaintextcreds.txt`** sitting in `C:\\Users\\Public\\Desktop\\plaintextcreds.txt`."
        },
        {
          type: "p",
          text: "Armed with fresh credentials, a second external IP (`103.72.90.42`, linked via `PassiveDns` to **`kb-update-tools.org`**) tested accounts across `KibbleStash`, `DC-01`, and `DFS-GAMES-SRV`. Charlene Patterson (`chpatterson`) had MFA enabled and blocked them, but **`Barry Shmelly`** (`bashmelly`, Build/Deployment Engineer, MFA disabled) succeeded on **`DFS-GAMES-SRV`** on `2025-11-03 01:38:48Z`."
        },
        {
          type: "p",
          text: "On `DFS-GAMES-SRV`, ObsidianPossum dumped `lsass.dmp` via `comsvcs.dll`, saved `SAM` and `SYSTEM` registry hives, and created an `ONSTART` scheduled task running **`game_service_monitor.ps1`** from `C:\\Windows\\System32\\`. Three days later, they pivoted from finance theft to game IP and ransomware: exfiltrating `GameKeys.json`, `ReleaseCreds.json`, and `lsass.dmp` to **`kb-update-tools.org`**, then staging `death_lock.exe` before closing out the module with `possum_is_now_dead`."
        },
        {
          type: "code",
          language: "kql",
          title: "s3_goal_shift_hunting.kql",
          code: `// Q3 & Q4: Hunt desktop credential discovery across workstations
ProcessEvents
| where process_commandline has "Desktop" and process_name !in ("excel.exe", "dumpit.exe")
| project timestamp, hostname, username, process_name, process_commandline
| order by timestamp asc

// Q5: Hunt persistence scripts & scheduled tasks after October
ProcessEvents
| where process_name =~ "schtasks.exe" or process_commandline has_any ("schtasks", "ONSTART", ".ps1")
| where timestamp > datetime(2025-10-01)
| project timestamp, hostname, username, process_commandline
| order by timestamp asc

// Q6 & Q7: Correlate Phase 3 logins and DFS-GAMES-SRV tooling downloads
AuthenticationEvents
| where src_ip startswith "103.72.90."
| join kind=leftouter (Employees | project username, name, role, mfa_enabled) on username
| project timestamp, hostname, src_ip, username, name, mfa_enabled, result
| order by timestamp asc`
        }
      ]
    },
    {
      id: "answer-key-and-takeaways",
      heading: "05. Complete Answer Key & Defensive Takeaways",
      blocks: [
        {
          type: "table",
          headers: ["Challenge", "Question Summary", "Verified Answer"],
          rows: [
            [
              "S1 Q1 / Q2 / Q6",
              "Workshop checkpoints",
              "`press_start`, `ready_to_hunt`, `follow-the-trail`"
            ],
            ["S1 Q3", "First host with beaconing implant", "`RDVX-LAPTOP`"],
            ["S1 Q4", "External IP authenticating internally", "`185.210.94.1`"],
            ["S1 Q5", "File exfiltrated via curl", "`Finance_Exports.zip`"],
            ["S2 Q1", "First phishing email subject", "`[EXTERNAL] Urgent: Build Server Credential Alert`"],
            ["S2 Q2", "Total phishing emails sent", "`9`"],
            ["S2 Q3", "Employees who opened attachment", "`4`"],
            ["S2 Q4", "Domain hosting PowerShell payload", "`devtelemetrysync.org`"],
            ["S2 Q5", "KibbleStash IPC$ share password", "`d34tHC0n2025`"],
            ["S2 Q6", "Stolen browser credentials drop path", "`C:\\Windows\\Temp`"],
            ["S2 Q7", "Successful logins to KibbleStash", "`0`"],
            ["S2 Q8", "Timestamp of FINANCE-SRV login", "`2025-08-14T06:24:06Z`"],
            ["S2 Q9", "Employee whose device leaked finance_admin", "`Michael Piercy`"],
            [
              "S2 Q10 / S3 Q1 / Q2 / Q8",
              "Section checkpoints",
              "`playing_possum`, `time_to_hunt`, `gonna_bag_me_a_possum`, `possum_is_now_dead`"
            ],
            ["S3 Q3", "Hostname with desktop passwords", "`ASST-MGMT-1000`"],
            ["S3 Q4", "Filename containing leftover passwords", "`plaintextcreds.txt`"],
            ["S3 Q5", "Persistence script on final target", "`game_service_monitor.ps1`"],
            ["S3 Q6", "Compromised employee on final target", "`Barry Shmelly`"],
            ["S3 Q7", "Phase 3 tooling & exfil domain", "`kb-update-tools.org`"]
          ]
        },
        {
          type: "callout",
          variant: "tip",
          label: "DEFENSIVE TAKEAWAY",
          text: "Three controls would have broken this entire chain: enforcing MFA on every employee and build engineer (blocking both Michael Piercy and Barry Shmelly credential reuse), rotating any credentials on hosts touched by `inout_beacon_monitor.exe` in August, and eliminating `plaintextcreds.txt` from shared desktop folders."
        }
      ]
    }
  ]
});
