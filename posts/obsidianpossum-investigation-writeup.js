window.PL1_POSTS.push({
  slug: "obsidianpossum-investigation-writeup",
  title: "Hunting an APT across a game studio",
  subtitle: "Following the OBSIDIANPOSSUM intrusion in KC7's DontFocus dataset: starting from a threat intel brief, tracing stolen browser creds, and catching a late goal shift.",
  date: "2025-11-10",
  readTime: "14 min read",
  category: ["KC7", "WRITE-UP"],
  mitre: ["T1566.001", "T1059.001", "T1555.003", "T1021.002", "T1053.005", "T1041"],
  summary: "Pivoting from a threat intel brief across endpoint, email, and auth logs in KC7's DontFocus dataset, and what I tested once the attacker went dark and changed targets.",
  sections: [
    {
      id: "starting-with-intel",
      heading: "01. Starting with the intel brief",
      blocks: [
        {
          type: "p",
          text: "When you drop into KC7's `DontFocus` dataset (Don't Focus Studios, an indie game studio running an in-game currency called **Kibble**), there is an intel brief on **ObsidianPossum** waiting for you. Rather than scrolling `ProcessEvents` blind, I always test the actor's known habits first to see if they are actually in the network."
        },
        {
          type: "p",
          text: "The brief gave three starting hooks: two custom beacon names (`inout_beacon_monitor.exe` and `output_beacon_monitor.exe`), a list of staging IPs (`185.210.94.x` and `203.93.42.x`), and `curl` exfiltration. Sorting everything ascending keeps patient zero at the top:"
        },
        {
          type: "code",
          language: "kql",
          title: "01_intel_triage_pivots.kql",
          code: `// Sort ascending to find the earliest beacon execution
ProcessEvents
| where process_name has_any ("inout_beacon_monitor.exe", "output_beacon_monitor.exe")
| project timestamp, hostname, username, parent_process_name, process_name, process_commandline
| order by timestamp asc

// Check if any known staging IP logged directly into an internal host
AuthenticationEvents
| where src_ip in ("185.210.94.1", "185.210.94.2", "185.210.94.3", "185.210.94.4", "185.210.94.13", "185.210.94.21", "203.93.42.7", "203.93.42.8")
| order by timestamp asc

// Check curl activity
ProcessEvents
| where process_name has "curl" or process_commandline has "curl"
| project timestamp, hostname, username, parent_process_name, process_name, process_commandline`
        },
        {
          type: "p",
          text: "Those three queries map out the August wave immediately. First, `inout_beacon_monitor.exe` ran on **`RDVX-LAPTOP`** (`samuina`) at `2025-08-11 09:22:51Z`, then showed up on `MRZK-MACHINE`, `GEK5-LAPTOP`, and `MNKI-DESKTOP`. Second, `185.210.94.1` logged directly into **`FINANCE-SRV`** as `finance_admin` on `2025-08-14 06:24:06Z`. Third, minutes earlier (`06:17:30Z`), the actor packed `HighValueTransactions.csv` and `Quarterly_Summary.xlsx` into **`Finance_Exports.zip`** and pushed it out via `curl -T` to `HambulgelerHustler.cn`."
        },
        {
          type: "callout",
          variant: "note",
          label: "PARENT PROCESS PIVOT",
          text: "On `RDVX-LAPTOP`, `inout_beacon_monitor.exe` had `parent_process_name == \"WINWORD.EXE\"`, which points straight to a malicious attachment in `Email`."
        }
      ]
    },
    {
      id: "working-backward-phishing",
      heading: "02. Tracing the phishing wave",
      blocks: [
        {
          type: "p",
          text: "Looking up `samuina` in `Employees` gives `salvador_muina@dontfocus-studios.com`. Checking `Email` right before `2025-08-11 09:22Z` turns up an email at `2025-08-11 01:13:00Z` from `plasterconfiscating@yahoo.com` with subject **`[EXTERNAL] Urgent: Build Server Credential Alert`** and attachment `fraud_credential_audit_report.docx`."
        },
        {
          type: "p",
          text: "Just filtering on `plasterconfiscating@yahoo.com` misses rotated burner accounts, so I pivoted on the attachment names and lure link domains instead. That brought back 9 phishing emails across three senders (`yahoo.com`, `protonmail.com`, `hotmail.com`) targeting five employees:"
        },
        {
          type: "code",
          language: "kql",
          title: "02_scope_phishing_and_clicks.kql",
          code: `// Pivot on attachment names and lure domains across all senders
Email
| where tostring(attachments) has_any ("fraud_credential_audit_report.docx", "KibbleStash_Audit_Report_v1.docx")
   or tostring(links) has_any ("ks-telemetry-sync.org", "kibblestash-reports.net", "buildrelay-studio.tech")
| project timestamp, sender, recipient, subject, attachments
| order by timestamp asc

// Check who actually opened the lure doc
ProcessEvents
| where process_commandline has_any ("fraud_credential_audit_report.docx", "KibbleStash_Audit_Report_v1.docx")
| project timestamp, hostname, username, process_name, process_commandline
| order by timestamp asc`
        },
        {
          type: "p",
          text: "Out of the five targeted users, 4 opened the `.docx` lures (`samuina`, `rofriedman`, `mipiercy`, `mawalters`), while Nettie Goodspeed ignored hers and reported it in `SecurityAlerts`. Looking at `RDVX-LAPTOP` around `09:22:51Z` also catches a Base64 PowerShell dropper (`-Command \"$enc = ...\"`) that pulled `inout_beacon_monitor.exe` from **`devtelemetrysync.org`**."
        }
      ]
    },
    {
      id: "kibblestash-dead-end-to-finance",
      heading: "03. The KibbleStash dead end and the finance pivot",
      blocks: [
        {
          type: "p",
          text: "Checking `ProcessEvents` on `RDVX-LAPTOP` after `09:22Z` shows two moves: they tried mounting **`\\\\KIBBLESTASH\\IPC$`** as `currency_admin` with password **`d34tHC0n2025`**, and they copied Firefox (`*.sqlite`) and Chrome (`Login Data`) credential databases into **`C:\\Windows\\Temp`** (`stolen_browser_creds.sqlite` and `stolen_chrome_creds.db`)."
        },
        {
          type: "p",
          text: "`AuthenticationEvents` for `KibbleStash` shows zero successful attacker logins, meaning `KibbleStash` held. That left me wondering how `185.210.94.1` already had valid `finance_admin` credentials for `FINANCE-SRV` three days later, so I checked the stolen browser DB filenames across all four compromised workstations:"
        },
        {
          type: "code",
          language: "kql",
          title: "03_trace_stolen_finance_creds.kql",
          code: `// Confirm KibbleStash login attempts failed
AuthenticationEvents
| where hostname =~ "KibbleStash"
| where result == "Successful Login"
| project timestamp, src_ip, username, description

// Follow stolen browser DB filenames across all compromised hosts
ProcessEvents
| where process_commandline has_any ("stolen_browser_creds", "stolen_chrome_creds")
| join kind=inner (Employees | project username, name, role) on username
| project timestamp, hostname, username, name, role, process_commandline
| order by timestamp asc`
        },
        {
          type: "p",
          text: "That solved it: on `2025-08-13 06:27:38Z`, on **`GEK5-LAPTOP`** (Game Currency Analyst **Michael Piercy**, `mipiercy`), PowerShell parsed `C:\\Windows\\Temp\\stolen_browser_creds.sqlite` and printed `Found credentials for: FINANCE-SRV\\finance_admin`. With no MFA on `FINANCE-SRV`, `185.210.94.1` logged right in at **`2025-08-14T06:24:06Z`** and grabbed `Finance_Exports.zip`."
        }
      ]
    },
    {
      id: "hunting-goal-shift",
      heading: "04. When the intel goes cold",
      blocks: [
        {
          type: "p",
          text: "After mid-August, every indicator from the intel brief goes completely silent. Before assuming they packed up after stealing `Finance_Exports.zip`, I checked three things in sequence."
        },
        {
          type: "p",
          text: "First, I checked if the four August victims (`samuina`, `rofriedman`, `mipiercy`, `mawalters`) had any logins in September through November, in case the studio never rotated their passwords. That caught **`rofriedman`** logging into **`ASST-MGMT-1000`** on `2025-10-08 06:24:57Z` from a new IP (`103.72.90.41`), where PowerShell grabbed **`plaintextcreds.txt`** off `C:\\Users\\Public\\Desktop\\` and posted it to **`kb-update-tools.org`**."
        },
        {
          type: "p",
          text: "Second, I pivoted on the `103.72.90.*` subnet (`PassiveDns` links `kb-update-tools.org` to `103.72.90.42`) and joined `AuthenticationEvents` against employee MFA status. They tried their new `plaintextcreds.txt` list against `KibbleStash`, `DC-01`, and **`DFS-GAMES-SRV`**. Charlene Patterson (`chpatterson`) had MFA enabled and blocked them, whereas Build/Deployment Engineer **Barry Shmelly** (`bashmelly`, no MFA) let them straight onto **`DFS-GAMES-SRV`** on `2025-11-03 01:38:48Z`."
        },
        {
          type: "p",
          text: "Third, I pulled `ProcessEvents` on `DFS-GAMES-SRV` from November onward. Once inside the build server, their objective shifted completely from finance to game IP and disruption: they dumped LSASS via `comsvcs.dll` (`lsass.dmp`), exported `SAM` and `SYSTEM` hives, added an `ONSTART` scheduled task running **`game_service_monitor.ps1`**, exfiltrated `GameKeys.json` and `ReleaseCreds.json` to `kb-update-tools.org`, and staged `death_lock.exe` in `C:\\Windows\\Temp\\`."
        },
        {
          type: "code",
          language: "kql",
          title: "04_hypothesis_driven_goal_shift.kql",
          code: `// 1. Check August victims for later logins (credential reuse)
AuthenticationEvents
| where username in ("samuina", "rofriedman", "mipiercy", "mawalters")
| where timestamp > datetime(2025-09-01)
| order by timestamp asc

// 2. Pivot on the new attacker subnet + MFA status
AuthenticationEvents
| where src_ip startswith "103.72.90."
| join kind=leftouter (Employees | project username, name, role, mfa_enabled) on username
| project timestamp, hostname, src_ip, username, name, mfa_enabled, result
| order by timestamp asc

// 3. Check commands run on DFS-GAMES-SRV
ProcessEvents
| where hostname == "DFS-GAMES-SRV" and timestamp > datetime(2025-11-01)
| project timestamp, username, parent_process_name, process_name, process_commandline
| order by timestamp asc`
        }
      ]
    },
    {
      id: "timeline",
      heading: "05. Full intrusion timeline",
      blocks: [
        {
          type: "table",
          headers: ["Phase", "Window (UTC)", "Host(s)", "What happened"],
          rows: [
            ["Initial Phish", "2025-08-11 to 08-15", "4 workstations (`RDVX-LAPTOP` first)", "9 spearphish emails sent; 4 users opened `.docx` lures downloading `inout_beacon_monitor.exe` from `devtelemetrysync.org`"],
            ["Cred Theft & Pivot", "2025-08-12 to 08-14", "`RDVX-LAPTOP`, `GEK5-LAPTOP`, `FINANCE-SRV`", "KibbleStash `IPC$` failed (`d34tHC0n2025`); stolen browser DB on `GEK5-LAPTOP` yielded `finance_admin`, enabling `Finance_Exports.zip` exfil via `185.210.94.1`"],
            ["Silence & Reuse", "2025-10-08", "`ASST-MGMT-1000`", "After 2 months quiet, `103.72.90.41` reused `rofriedman` and stole `C:\\Users\\Public\\Desktop\\plaintextcreds.txt`"],
            ["Goal Shift & Staging", "2025-11-03 to 11-06", "`DFS-GAMES-SRV`", "`103.72.90.42` logged in as `bashmelly` (no MFA), dumped LSASS/SAM, added `game_service_monitor.ps1` persistence, stole `GameKeys.json` to `kb-update-tools.org`, and staged `death_lock.exe`"]
          ]
        },
        {
          type: "p",
          text: "Seeing `chpatterson` stop the login while `bashmelly` without MFA gave up the build server says it all, and leaving compromised August accounts (`rofriedman`) without a password reset is what gave the actor a free re-entry point two months later."
        }
      ]
    }
  ]
});
