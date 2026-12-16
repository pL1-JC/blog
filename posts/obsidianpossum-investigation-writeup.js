/**
 * Post: Hunting an APT across a game studio
 */
window.PL1_POSTS.push({
  slug: "obsidianpossum-investigation-writeup",
  title: "Hunting an APT across a game studio",
  subtitle: "Walking through the OBSIDIANPOSSUM intrusion step by step: starting from threat intel pivots, tracing credential theft, and catching a mid-intrusion goal shift once static IOCs go cold.",
  date: "2025-11-10",
  readTime: "15 min read",
  category: ["THREAT HUNTING", "WRITE-UP"],
  mitre: ["T1566.001", "T1059.001", "T1555.003", "T1021.002", "T1053.005", "T1041"],
  summary: "How to pivot from a threat intel report across endpoint, email, and auth logs, and what hypotheses to test when an attacker goes dark and changes targets.",
  sections: [
    {
      id: "starting-with-intel",
      heading: "01. Starting With Intel (and Knowing Where Intel Stops)",
      blocks: [
        {
          type: "p",
          text: "When you drop into a new dataset like KC7's `DontFocus` database for Don't Focus Studios (an indie game studio running an in-game currency called **Kibble**), it is tempting to immediately start scrolling through `ProcessEvents` at random. Don't. If you have a threat intelligence brief on the actor (**ObsidianPossum**), the fastest way to prove whether they are actually inside your environment is to test their known habits first."
        },
        {
          type: "p",
          text: "The intel brief gave us three concrete starting hooks: two custom beacon names (`inout_beacon_monitor.exe` and `output_beacon_monitor.exe`), a handful of staging IPs (`185.210.94.x` and `203.93.42.x`), and a habit of exfiltrating data with `curl`. Notice the goal here isn't just finding a hit, it is sorting chronologically so we know where the intrusion started."
        },
        {
          type: "code",
          language: "kql",
          title: "01_intel_triage_pivots.kql",
          code: `// 1. Sort ascending so we isolate patient zero instead of a later lateral hop
ProcessEvents
| where process_name has_any ("inout_beacon_monitor.exe", "output_beacon_monitor.exe")
| project timestamp, hostname, username, parent_process_name, process_name, process_commandline
| order by timestamp asc

// 2. Check whether any known staging IP ever authenticated directly to an internal host
AuthenticationEvents
| where src_ip in ("185.210.94.1", "185.210.94.2", "185.210.94.3", "185.210.94.4", "185.210.94.13", "185.210.94.21", "203.93.42.7", "203.93.42.8")
| order by timestamp asc

// 3. Look for curl usage, since defenders rarely see servers uploading zips via curl
ProcessEvents
| where process_name has "curl" or process_commandline has "curl"
| project timestamp, hostname, username, parent_process_name, process_name, process_commandline`
        },
        {
          type: "p",
          text: "Those three queries immediately establish our baseline timeline. First, `inout_beacon_monitor.exe` ran on **`RDVX-LAPTOP`** (`samuina`) at `2025-08-11 09:22:51Z`, before showing up on three more workstations (`MRZK-MACHINE`, `GEK5-LAPTOP`, and `MNKI-DESKTOP`). Second, `185.210.94.1` logged directly into **`FINANCE-SRV`** as `finance_admin` on `2025-08-14 06:24:06Z`. Third, minutes before that login (`06:17:30Z`), the attacker bundled `HighValueTransactions.csv` and `Quarterly_Summary.xlsx` into **`Finance_Exports.zip`** and pushed it out via `curl -T` to `HambulgelerHustler.cn`."
        },
        {
          type: "callout",
          variant: "note",
          label: "WHY PARENT PROCESS MATTERS",
          text: "Notice that on `RDVX-LAPTOP`, `inout_beacon_monitor.exe` had `parent_process_name == \"WINWORD.EXE\"`. Whenever an implant spawns directly out of Office, your very next pivot should be the `Email` table for that user."
        }
      ]
    },
    {
      id: "working-backward-phishing",
      heading: "02. Working Backward to Initial Access",
      blocks: [
        {
          type: "p",
          text: "Seeing `WINWORD.EXE` tells us how the beacon got there: a malicious document. Querying `Employees` for `samuina` gives us `salvador_muina@dontfocus-studios.com`, so we check `Email` right before `2025-08-11 09:22Z`. That surfaces a message at `2025-08-11 01:13:00Z` from `plasterconfiscating@yahoo.com` with subject **`[EXTERNAL] Urgent: Build Server Credential Alert`** and attachment `fraud_credential_audit_report.docx`."
        },
        {
          type: "p",
          text: "A common mistake here is only querying for `sender == \"plasterconfiscating@yahoo.com\"`. Attackers rotate burner webmail accounts across waves. Instead, pivot on the **attachment names and lure link domains** you just found inside that first email. Doing that reveals **9** phishing emails sent across three different senders (`yahoo.com`, `protonmail.com`, `hotmail.com`) to five employees."
        },
        {
          type: "code",
          language: "kql",
          title: "02_scope_phishing_and_clicks.kql",
          code: `// Broaden beyond the first sender by pivoting on attachments and link domains
Email
| where tostring(attachments) has_any ("fraud_credential_audit_report.docx", "KibbleStash_Audit_Report_v1.docx")
   or tostring(links) has_any ("ks-telemetry-sync.org", "kibblestash-reports.net", "buildrelay-studio.tech")
| project timestamp, sender, recipient, subject, attachments
| order by timestamp asc

// Never assume delivery equals compromise: check who actually opened the doc
ProcessEvents
| where process_commandline has_any ("fraud_credential_audit_report.docx", "KibbleStash_Audit_Report_v1.docx")
| project timestamp, hostname, username, process_name, process_commandline
| order by timestamp asc`
        },
        {
          type: "p",
          text: "Checking `ProcessEvents` separates delivery from execution: out of the five targeted employees, **4** actually opened the attachments (`samuina`, `rofriedman`, `mipiercy`, and `mawalters`), while Nettie Goodspeed ignored hers and reported it in `SecurityAlerts`. Inspecting `RDVX-LAPTOP` right around `09:22:51Z` also catches a Base64-encoded PowerShell dropper (`-Command \"$enc = ...\"`). Decoding that Base64 string shows it pulled `inout_beacon_monitor.exe` from **`devtelemetrysync.org`**."
        }
      ]
    },
    {
      id: "kibblestash-dead-end-to-finance",
      heading: "03. The Dead End on KibbleStash and the Side-Door to Finance",
      blocks: [
        {
          type: "p",
          text: "Once the beacon landed on `RDVX-LAPTOP`, we want to know what the attacker actually tried to do on the host. Filtering `ProcessEvents` on `RDVX-LAPTOP` after `09:22Z` shows two clear moves: first, they tried mounting **`\\\\KIBBLESTASH\\IPC$`** as `currency_admin` using password **`d34tHC0n2025`** (an obvious attempt to reach the in-game currency vault). Second, they copied Firefox (`*.sqlite`) and Chrome (`Login Data`) credential databases into **`C:\\Windows\\Temp`** (`stolen_browser_creds.sqlite` and `stolen_chrome_creds.db`)."
        },
        {
          type: "p",
          text: "So did they ever crack `KibbleStash`? Checking `AuthenticationEvents` for `KibbleStash` shows only failed logins (**0** successful logins by the actor). That raises an important question: if `KibbleStash` held, how did `185.210.94.1` already have valid `finance_admin` credentials for `FINANCE-SRV` three days later?"
        },
        {
          type: "code",
          language: "kql",
          title: "03_trace_stolen_finance_creds.kql",
          code: `// Verify whether the attacker ever succeeded on KibbleStash
AuthenticationEvents
| where hostname =~ "KibbleStash"
| where result == "Successful Login"
| project timestamp, src_ip, username, description

// Pivot on the stolen browser DB filenames across ALL compromised hosts
ProcessEvents
| where process_commandline has_any ("stolen_browser_creds", "stolen_chrome_creds")
| join kind=inner (Employees | project username, name, role) on username
| project timestamp, hostname, username, name, role, process_commandline
| order by timestamp asc`
        },
        {
          type: "p",
          text: "Running that second query across all four infected machines solves the puzzle: on `2025-08-13 06:27:38Z`, on **`GEK5-LAPTOP`** (owned by Game Currency Analyst **Michael Piercy**, `mipiercy`), PowerShell parsed `C:\\Windows\\Temp\\stolen_browser_creds.sqlite` and printed `Found credentials for: FINANCE-SRV\\finance_admin`. Because `FINANCE-SRV` had no MFA blocking `185.210.94.1`, the attacker walked right in at **`2025-08-14T06:24:06Z`** and exfiltrated `Finance_Exports.zip`."
        }
      ]
    },
    {
      id: "hunting-the-goal-shift",
      heading: "04. When the Intel Runs Dry: Hunting the Goal Shift",
      blocks: [
        {
          type: "p",
          text: "Here is where most analysts stop, and where the real hunt begins. After mid-August, every indicator from the threat intel report goes completely quiet. Did ObsidianPossum pack up after stealing `Finance_Exports.zip`, or did they switch infrastructure and objectives because `KibbleStash` blocked them?"
        },
        {
          type: "p",
          text: "Instead of waiting for new IOCs, we test three behavioral hypotheses in sequence:"
        },
        {
          type: "p",
          text: "**Hypothesis 1: Re-check the 4 compromised August accounts for late activity.** If the studio never rotated passwords for `samuina`, `rofriedman`, `mipiercy`, and `mawalters`, the actor still holds valid keys. Querying `AuthenticationEvents` for those usernames in September through November immediately catches **`rofriedman`** logging into **`ASST-MGMT-1000`** on `2025-10-08 06:24:57Z` from a brand-new IP (`103.72.90.41`). Inspecting `ProcessEvents` on `ASST-MGMT-1000` shows PowerShell copying **`plaintextcreds.txt`** off `C:\\Users\\Public\\Desktop\\` and posting it to a new domain: **`kb-update-tools.org`**."
        },
        {
          type: "p",
          text: "**Hypothesis 2: Pivot on the new subnet (`103.72.90.*`) joined with employee MFA status.** Now that we have `103.72.90.41` (and `PassiveDns` links `kb-update-tools.org` to `103.72.90.42`), checking every login attempt from `103.72.90.*` shows the attacker testing their newly stolen `plaintextcreds.txt` list against `KibbleStash`, `DC-01`, and **`DFS-GAMES-SRV`**. Charlene Patterson (`chpatterson`) stopped them because MFA was enabled on her account, whereas Build/Deployment Engineer **Barry Shmelly** (`bashmelly`, MFA disabled) let them straight onto **`DFS-GAMES-SRV`** on `2025-11-03 01:38:48Z`."
        },
        {
          type: "code",
          language: "kql",
          title: "04_hypothesis_driven_goal_shift.kql",
          code: `// Hypothesis 1: Check August victims for later logins (credential reuse)
AuthenticationEvents
| where username in ("samuina", "rofriedman", "mipiercy", "mawalters")
| where timestamp > datetime(2025-09-01)
| order by timestamp asc

// Hypothesis 2: Pivot on the new attacker subnet + check who lacks MFA
AuthenticationEvents
| where src_ip startswith "103.72.90."
| join kind=leftouter (Employees | project username, name, role, mfa_enabled) on username
| project timestamp, hostname, src_ip, username, name, mfa_enabled, result
| order by timestamp asc

// Hypothesis 3: Inspect what they ran once inside DFS-GAMES-SRV
ProcessEvents
| where hostname == "DFS-GAMES-SRV" and timestamp > datetime(2025-11-01)
| project timestamp, username, parent_process_name, process_name, process_commandline
| order by timestamp asc`
        },
        {
          type: "p",
          text: "**Hypothesis 3: Check `DFS-GAMES-SRV` for persistence, credential dumping, and impact.** Once on `DFS-GAMES-SRV`, the actor's goal completely shifted from finance to game IP and disruption. They dumped LSASS with `comsvcs.dll` (`lsass.dmp`), exported `SAM` and `SYSTEM` hives, installed an `ONSTART` scheduled task running **`game_service_monitor.ps1`**, exfiltrated `GameKeys.json` and `ReleaseCreds.json` to `kb-update-tools.org`, and finally staged `death_lock.exe` in `C:\\Windows\\Temp\\`."
        }
      ]
    },
    {
      id: "timeline-and-lessons",
      heading: "05. Intrusion Timeline & Defensive Takeaways",
      blocks: [
        {
          type: "table",
          headers: ["Phase", "Window (UTC)", "Key Host(s)", "What Happened"],
          rows: [
            ["Initial Phish", "2025-08-11 to 08-15", "4 workstations (`RDVX-LAPTOP` first)", "9 spearphish emails sent; 4 users opened `.docx` lures downloading `inout_beacon_monitor.exe` from `devtelemetrysync.org`"],
            ["Cred Theft & Pivot", "2025-08-12 to 08-14", "`RDVX-LAPTOP`, `GEK5-LAPTOP`, `FINANCE-SRV`", "KibbleStash `IPC$` failed (`d34tHC0n2025`); stolen browser DB on `GEK5-LAPTOP` yielded `finance_admin`, enabling `Finance_Exports.zip` exfil via `185.210.94.1`"],
            ["Dormancy & Reuse", "2025-10-08", "`ASST-MGMT-1000`", "After 2 months quiet, `103.72.90.41` reused `rofriedman` and stole `C:\\Users\\Public\\Desktop\\plaintextcreds.txt`"],
            ["Goal Shift & Staging", "2025-11-03 to 11-06", "`DFS-GAMES-SRV`", "`103.72.90.42` logged in as `bashmelly` (no MFA), dumped LSASS/SAM, added `game_service_monitor.ps1` persistence, stole `GameKeys.json` to `kb-update-tools.org`, and staged `death_lock.exe`"]
          ]
        },
        {
          type: "callout",
          variant: "tip",
          label: "LESSONS FOR DEFENDERS",
          text: "Three boring fixes break this whole chain: (1) require MFA on every account, especially build engineers (notice how MFA saved `chpatterson` while no-MFA `bashmelly` cost the build server); (2) force password resets on every user whose host ran an implant, not just the server that lost data; and (3) hunt for `plaintextcreds.txt` and `comsvcs.dll` MiniDump behavior proactively instead of relying only on last month's IOCs."
        }
      ]
    }
  ]
});
