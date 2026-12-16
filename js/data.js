/**
 * pL1 // Security Researcher, Blog Data
 * ============================================================================
 * Edit `profile` and `posts` below to customize your blog.
 * Loaded via <script defer> onto `window.PL1_DATA` so the site works directly
 * over `file://` as well as any static web host.
 */

window.PL1_DATA = {
  // --------------------------------------------------------------------------
  // PROFILE
  // --------------------------------------------------------------------------
  profile: {
    handle: "pL1",
    headline: "Security researcher with a focus on internal and behavioral threats.",
    linkedin: "https://www.linkedin.com/in/jeanchristopheauclair/",
    aboutIntro: [
      "Security researcher with 15+ years in cybersecurity. After working across offensive security and detection engineering, my current research is about preventing internal & behavioral threats and hypothesis-driven hunting.",
      "Bilingual IT professional with a strong interest in the video game, education, and finance industries."
    ]
  },

  // --------------------------------------------------------------------------
  // BLOG POSTS (Newest to Oldest)
  // --------------------------------------------------------------------------
  posts: [
    {
      slug: "preventing-insider-exfiltration-early-staging-signals",
      title: "Preventing Insider Exfiltration Before It Happens: Spotting Extension Spoofing & Pre-Exfil Staging",
      subtitle:
        "Waiting for sensitive data to cross the perimeter is too late. Catching weird file renames, extension changes, and local staging lets you intervene before loss occurs.",
      date: "2026-12-12",
      readTime: "8 min read",
      category: "INSIDER THREAT",
      mitre: ["T1036.008", "T1074.001", "T1027", "T1567"],
      summary:
        "Before an insider exfiltrates data, they almost always leave pre-exfil footprints, renaming spreadsheets to .jpg or .txt, stripping file names, or staging copies in local folders. Here is how to turn those at-risk behaviors into preventive guardrails.",
      sections: [
        {
          id: "shift-left-prevention",
          heading: "01. Shifting Left: From Post-Incident Forensics to Early Prevention",
          blocks: [
            {
              type: "p",
              text: "Most insider threat programs focus heavily on **the moment of egress**, like an upload to personal cloud storage, an external email attachment, or a USB write. By the time an egress alert fires, sensitive intellectual property or customer data may already be outside your control. A stronger model shifts left to **pre-exfiltration staging and obfuscation**."
            },
            {
              type: "p",
              text: "When employees prepare to bypass DLP controls, they exhibit telltale friction-avoidance behaviors: renaming `Q4_Client_Roster.xlsx` to `notes.txt` or `wallpaper.jpg`, stripping sensitive prefixes across dozens of PDFs, or copying files into hidden staging folders before compressing them. Because these steps happen **before** data leaves the endpoint, spotting them early gives you time to apply adaptive blocks, step-up authentication, or an automated user nudge."
            },
            {
              type: "callout",
              variant: "note",
              label: "PREVENTION MINDSET",
              text: "Early behavioral signals are not just for catching malice, they also catch careless mistakes (like an employee renaming a database export to send over chat) so automated coaching or temporary restrictions stop the leak before it happens."
            }
          ]
        },
        {
          id: "at-risk-behaviors",
          heading: "02. At-Risk Pre-Exfiltration Behaviors & Preventive Actions",
          blocks: [
            {
              type: "table",
              headers: ["At-Risk Behavior", "What It Indicates", "Preventive Guardrail / Action"],
              rows: [
                ["Extension spoofing (`.xlsx`/`.pdf`/`.zip` -> `.jpg`/`.txt`/`.tmp`)", "Attempt to evade extension-based DLP or upload filters", "Trigger real-time DLP content/magic-byte inspection and pause external uploads"],
                ["Bulk weird renaming (generic IDs, stripped prefixes, random hashes)", "Preparing a dataset for stealthy egress or obscuring origin", "Escalate endpoint policy to block removable media & unsanctioned web upload"],
                ["Magic-byte vs. extension mismatch (`PK\\x03\\x04` or `%PDF` inside `.png`)", "Deliberate masquerading of archives or documents", "Quarantine staged copy or require manager/SOC justification before transfer"],
                ["Rapid staging copy into `Desktop\\tmp`, `AppData`, or `Users\\Public`", "Consolidating cross-folder records into one outbound bundle", "Apply adaptive session friction (step-up MFA + read-only cloud sync warning)"]
              ]
            }
          ]
        },
        {
          id: "rename-spoof-sigma",
          heading: "03. Sigma Rule: Bulk Renaming & Sensitive Extension Spoofing",
          blocks: [
            {
              type: "p",
              text: "Employees spoofing file extensions often rely on PowerShell (`Rename-Item`), batch loops (`ren`), or quick scripts to disguise spreadsheets, archives, and databases as harmless text or image files."
            },
            {
              type: "code",
              language: "yaml",
              title: "proc_creation_win_insider_extension_spoofing_rename.yml",
              code: `title: Suspicious File Extension Spoofing via CLI Rename
id: 2c88b510-7d12-4c4e-9b22-18a4e90c31f0
status: experimental
description: >
  Detects command-line renaming of sensitive document or archive extensions
  (.xlsx, .pdf, .csv, .zip, .7z, .sql) to benign media or text extensions
  (.jpg, .png, .txt, .tmp, .dat), indicative of pre-exfiltration DLP evasion.
author: pL1
date: 2026-12-12
references:
  - https://www.linkedin.com/in/jeanchristopheauclair/
tags:
  - attack.defense_evasion
  - attack.collection
  - attack.t1036.008
  - attack.t1074.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_rename_cmd:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
      - '\\cmd.exe'
    CommandLine|contains:
      - 'Rename-Item'
      - 'ren '
      - 'move '
  selection_sensitive_ext:
    CommandLine|contains:
      - '.xlsx'
      - '.docx'
      - '.pdf'
      - '.csv'
      - '.zip'
      - '.7z'
      - '.sql'
  selection_decoy_ext:
    CommandLine|contains:
      - '.jpg'
      - '.png'
      - '.txt'
      - '.tmp'
      - '.dat'
      - '.bak'
  filter_build_tools:
    ParentImage|endswith:
      - '\\msbuild.exe'
      - '\\devenv.exe'
  condition: selection_rename_cmd and selection_sensitive_ext and selection_decoy_ext and not filter_build_tools
falsepositives:
  - Automated software packaging or developer test-fixture scripts
level: medium`
            }
          ]
        },
        {
          id: "adaptive-prevention-kql",
          heading: "04. KQL Adaptive Prevention Trigger: Extension Downgrades & Rename Bursts",
          blocks: [
            {
              type: "p",
              text: "CLI commands only catch scripted renames, and many insiders simply rename files in Windows Explorer. In Microsoft Defender for Endpoint, `DeviceFileEvents` (`ActionType == \"FileRenamed\"`) logs both `PreviousFileName` and the new `FileName`, making it possible to catch GUI-driven extension spoofing in near real time and feed adaptive containment."
            },
            {
              type: "code",
              language: "kql",
              title: "prevent_insider_extension_spoofing_file_renames.kql",
              code: `// Detect sensitive-to-decoy extension spoofing and bulk weird renames (GUI + CLI)
// Author: pL1
let SensitiveExt = dynamic(["xlsx", "xls", "docx", "pdf", "csv", "zip", "7z", "rar", "sql", "bak"]);
let DecoyExt = dynamic(["txt", "jpg", "jpeg", "png", "gif", "tmp", "dat", "log", "bin"]);
DeviceFileEvents
| where Timestamp > ago(24h)
| where ActionType == "FileRenamed"
| where FolderPath has_any ("\\Users\\", "\\Desktop\\", "\\Documents\\", "\\Downloads\\")
| extend OldExt = tolower(tostring(split(PreviousFileName, ".")[-1]))
| extend NewExt = tolower(tostring(split(FileName, ".")[-1]))
| extend ExtChanged = OldExt != NewExt
| extend SpoofedExtension = (OldExt in (SensitiveExt) and NewExt in (DecoyExt))
| summarize
    TotalRenames = count(),
    SpoofedRenames = countif(SpoofedExtension),
    SamplePairs = make_set(strcat(PreviousFileName, " -> ", FileName), 10)
    by DeviceName, InitiatingProcessAccountName, FolderPath
| where SpoofedRenames >= 2 or TotalRenames >= 30
| sort by SpoofedRenames desc, TotalRenames desc`
            },
            {
              type: "callout",
              variant: "tip",
              label: "ADAPTIVE PREVENTION PLAYBOOK",
              text: "Pipe `SpoofedRenames >= 2` into a tiered response: **Tier 1 (automated)**: immediately enforce strict magic-byte DLP inspection and block unapproved cloud/USB transfers for that device for 24 hours; **Tier 2 (human)**: open a priority behavioral triage case before any data leaves the host."
            }
          ]
        }
      ]
    },
    {
      slug: "detecting-employee-sabotage-logic-bombs",
      title: "Spotting Insider Sabotage Before It Detonates: Hunting Delayed Tasks, Destructive Scripts & Backup Destruction",
      subtitle:
        "How disgruntled employees stage post-departure logic bombs, purge cloud snapshots, and blind alerting, and the behavioral detections that catch them early.",
      date: "2026-12-04",
      readTime: "9 min read",
      category: "INSIDER THREAT",
      mitre: ["T1053.005", "T1485", "T1490", "T1562.001"],
      summary:
        "Unlike ransomware crews that detonate immediately, malicious insiders often plant time-delayed scripts or quietly erode backup retention weeks before leaving. Here is how to surface sabotage prep in endpoint and cloud audit logs.",
      sections: [
        {
          id: "sabotage-anatomy",
          heading: "01. The Anatomy of Pre-Departure Sabotage",
          blocks: [
            {
              type: "p",
              text: "When an internal engineer, sysadmin, or DevOps operator turns hostile, they rarely drop noisy third-party malware. They already know where the crown jewels live, how change windows work, and which recovery vaults keep the business alive. Sabotage typically unfolds across two phases: **quietly weakening recovery/alerting**, followed by **planting a delayed trigger** tied to a calendar date or an inactive account condition."
            },
            {
              type: "callout",
              variant: "note",
              label: "RESEARCH NOTE",
              text: "All rules, query thresholds, and identifiers in this post are synthetic/defanged behavioral templates for defensive detection engineering."
            },
            {
              type: "p",
              text: "Because legitimate administrators also modify scheduled tasks and prune old snapshots, pure allow/deny rules generate alert fatigue. The edge comes from hunting **destructive intent paired with anomalous timing or missing change-ticket context**."
            }
          ]
        },
        {
          id: "sabotage-telemetry",
          heading: "02. High-Signal Sabotage Telemetry",
          blocks: [
            {
              type: "table",
              headers: ["Telemetry Plane", "Sabotage Behavior", "Defensive Signal"],
              rows: [
                ["Endpoint Scheduling", "`schtasks /create` or `Register-ScheduledTask` with future date + destructive cmdlet", "Execution offset > 7 days or `Remove-Item -Recurse -Force` inside action"],
                ["Cloud Storage / Backups", "Shortening immutable retention, deleting Recovery Services vaults, or disabling versioning", "Sudden policy downgrade outside approved Terraform/CI principal"],
                ["Monitoring / SIEM", "Muting alert rules, raising ingestion filters, or stopping log forwarders", "Control-plane writes to SIEM/EDR health by non-SOC admin"],
                ["Repository / CI", "Force-pushing empty trees or dropping production DB migration history", "Protected branch override followed by immediate token revocation"]
              ]
            }
          ]
        },
        {
          id: "sabotage-sigma",
          heading: "03. Sigma Rule: Delayed Tasks & Destructive Shadow/Backup Commands",
          blocks: [
            {
              type: "p",
              text: "This Sigma rule watches for scheduled task creation embedding destructive wipe flags or future start dates alongside interactive user sessions, an uncommon combination outside automated provisioning pipelines."
            },
            {
              type: "code",
              language: "yaml",
              title: "proc_creation_win_insider_sabotage_scheduled_wipe.yml",
              code: `title: Potential Insider Sabotage via Scheduled Destructive Task or Backup Purge
id: 9b21c440-18e2-4f7a-9a12-83d104e6b210
status: experimental
description: >
  Detects interactive creation of scheduled tasks containing destructive wipe
  commands, or manual deletion of shadow copies and backup catalogs by an admin user.
author: pL1
date: 2026-12-04
references:
  - https://www.linkedin.com/in/jeanchristopheauclair/
tags:
  - attack.execution
  - attack.impact
  - attack.t1053.005
  - attack.t1485
  - attack.t1490
logsource:
  category: process_creation
  product: windows
detection:
  selection_schtasks_create:
    Image|endswith: '\\schtasks.exe'
    CommandLine|contains: '/create'
    CommandLine|contains:
      - 'Remove-Item'
      - 'rmdir'
      - 'del /f'
      - 'cipher /w'
      - 'sdelete'
      - 'vssadmin delete'
  selection_backup_purge:
    Image|endswith:
      - '\\vssadmin.exe'
      - '\\wbadmin.exe'
      - '\\diskshadow.exe'
    CommandLine|contains:
      - 'delete shadows'
      - 'delete catalog'
      - 'delete systemstatebackup'
  filter_automation:
    User|startswith:
      - 'NT AUTHORITY\\SYSTEM'
      - 'SVC_'
  condition: (selection_schtasks_create or selection_backup_purge) and not filter_automation
falsepositives:
  - Emergency disk cleanup performed manually by infrastructure engineers
level: high`
            }
          ]
        },
        {
          id: "sabotage-kql",
          heading: "04. KQL Hunt: Cloud Backup, Retention & Mass-Deletion Anomalies",
          blocks: [
            {
              type: "p",
              text: "On the cloud and SaaS side, inspect `CloudAppEvents` and `AzureActivity` for interactive humans modifying backup vaults, disabling SharePoint/blob versioning, or executing high-velocity delete bursts."
            },
            {
              type: "code",
              language: "kql",
              title: "hunt_insider_backup_tampering_and_mass_delete.kql",
              code: `// Hunt for interactive backup/retention downgrades and mass file deletions
// Author: pL1
let Lookback = 14d;
let SabotageOps = dynamic([
    "DeleteVault",
    "DisableSoftDelete",
    "DeleteBackupItem",
    "UpdateRetentionPolicy",
    "FileDeleted",
    "FolderDeleted"
]);
CloudAppEvents
| where Timestamp > ago(Lookback)
| where ActionType in (SabotageOps)
| summarize
    OpCount = count(),
    DistinctActions = make_set(ActionType, 10),
    SampleTargets = make_set(ObjectName, 10),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by AccountObjectId, AccountDisplayName, IPAddress, UserAgent
| where DistinctActions has_any ("DeleteVault", "DisableSoftDelete", "DeleteBackupItem", "UpdateRetentionPolicy")
   or OpCount >= 150
| sort by OpCount desc`
            },
            {
              type: "callout",
              variant: "tip",
              label: "TRIAGE PIVOT",
              text: "Cross-check any `DeleteVault` or `FileDeleted` spike against recent HR/IAM lifecycle changes and whether the operator simultaneously cleared personal bash/PowerShell history."
            }
          ]
        }
      ]
    },
    {
      slug: "hunting-insider-data-staging-exfil",
      title: "Detecting Quiet Exfiltration: Behavioral Hunting for Insider Data Staging & Cloud Sync Abuse",
      subtitle:
        "Why static DLP alerts miss slow-burn internal threats, and how to catch archive staging, rclone/CLI cloud sync, and 30-day behavioral baseline deviations.",
      date: "2026-11-18",
      readTime: "10 min read",
      category: "INSIDER THREAT",
      mitre: ["T1074.001", "T1560.001", "T1567.002", "T1052.001"],
      summary:
        "Departing or compromised insiders rarely trip keyword DLP policies. Here is how to model multi-step staging behavior, from bulk SharePoint downloads to encrypted archive creation and unsanctioned cloud sync.",
      sections: [
        {
          id: "why-dlp-misses",
          heading: "01. Why Static DLP Misses Quiet Insiders",
          blocks: [
            {
              type: "p",
              text: "Traditional DLP policies focus on content inspection, matching credit card patterns, sensitivity labels, or exact file hashes leaving a corporate proxy. A deliberate insider or compromised internal account avoids those tripwires with minimal effort: bundling source directories into password-protected `.7z` or `.zip` archives, renaming extensions before upload, or staging data off-hours before syncing through a personal browser profile or portable CLI tool."
            },
            {
              type: "callout",
              variant: "note",
              label: "HUNTING NOTE",
              text: "All telemetry examples, thresholds, and identifiers in this post are synthetic/defanged templates designed for behavioral detection engineering."
            },
            {
              type: "p",
              text: "Instead of chasing file contents alone, behavioral detection engineering focuses on **sequence and deviation**: a sudden spike in read/download volume relative to a user's 30-day baseline, followed closely by local compression in user-writable staging paths and outbound transfer to unapproved storage."
            }
          ]
        },
        {
          id: "behavioral-signals",
          heading: "02. Behavioral Signals & Baseline Deviations",
          blocks: [
            {
              type: "p",
              text: "High-fidelity insider threat hunts correlate identity, endpoint, and cloud-app signals within a tight rolling window (typically 2 to 24 hours)."
            },
            {
              type: "table",
              headers: ["Signal Layer", "Observed Behavior", "Why It Matters"],
              rows: [
                ["CloudAppEvents", "Bulk SharePoint/OneDrive `FileDownloaded` burst > 4x 30d median", "Indicates pre-departure collection or account takeover"],
                ["Endpoint Process", "`7z.exe`, `tar.exe`, or `Compress-Archive` targeting `%TEMP%` / `AppData`", "Encrypted or split archives blind network content DLP"],
                ["Network / CLI", "Portable `rclone.exe`, `megasync`, or renamed cloud sync binaries", "Bypasses managed browser CASB controls"],
                ["Removable Media", "Sudden `DeviceFileEvents` write burst to USB volume outside IT role", "Physical exfiltration fallback when web upload is blocked"]
              ]
            }
          ]
        },
        {
          id: "insider-sigma-rule",
          heading: "03. Sigma Rule: Archive Staging & Unsanctioned Cloud Sync",
          blocks: [
            {
              type: "p",
              text: "This Sigma rule flags archive utilities writing password-protected or split archives into non-standard staging directories (`\\AppData\\Local\\Temp`, `\\Users\\Public`, `\\ProgramData`), or invoking CLI cloud-sync binaries commonly abused for quiet exfiltration."
            },
            {
              type: "code",
              language: "yaml",
              title: "proc_creation_win_insider_archive_staging_or_rclone.yml",
              code: `title: Suspicious Archive Staging or Unsanctioned Cloud Sync Tooling
id: 4a18e920-91c2-4d3b-8e44-19c0a8b72d05
status: experimental
description: >
  Detects potential internal data staging via encrypted/split archive creation
  in user-writable staging folders or execution of CLI cloud-sync tools such as rclone.
author: pL1
date: 2026-11-18
references:
  - https://www.linkedin.com/in/jeanchristopheauclair/
tags:
  - attack.collection
  - attack.exfiltration
  - attack.t1074.001
  - attack.t1560.001
  - attack.t1567.002
logsource:
  category: process_creation
  product: windows
detection:
  selection_archiver:
    Image|endswith:
      - '\\7z.exe'
      - '\\7za.exe'
      - '\\rar.exe'
    CommandLine|contains:
      - ' -p'
      - ' -v'
    CommandLine|contains:
      - '\\Users\\Public\\'
      - '\\AppData\\Local\\Temp\\'
      - '\\ProgramData\\'
  selection_rclone_cli:
    OriginalFileName: 'rclone.exe'
    CommandLine|contains:
      - ' copy '
      - ' sync '
      - ' move '
  filter_it_backups:
    User|startswith: 'SVC_BACKUP'
    ParentImage|endswith: '\\scheduled_backup_runner.exe'
  condition: (selection_archiver or selection_rclone_cli) and not filter_it_backups
falsepositives:
  - Authorized IT engineering or backup scripts using encrypted archives
  - Approved DevOps artifact sync workflows
level: medium`
            }
          ]
        },
        {
          id: "insider-kql-baseline",
          heading: "04. KQL Behavioral Baseline Hunt (30-Day Deviation)",
          blocks: [
            {
              type: "p",
              text: "Static volume thresholds (e.g., \"alert on >100 downloads\") break constantly for legal, finance, or engineering teams. Comparing the past 24 hours against each user's own 30-day daily average makes the hunt self-calibrating across departments."
            },
            {
              type: "code",
              language: "kql",
              title: "hunt_insider_cloud_download_baseline_deviation.kql",
              code: `// Compare 24h cloud file download bursts against each user's 30-day baseline
// Author: pL1
let BaselineDays = 30d;
let Baseline =
    CloudAppEvents
    | where Timestamp between (ago(BaselineDays) .. ago(1d))
    | where ActionType in ("FileDownloaded", "FileSyncDownloadedFull")
    | summarize TotalBaseline = count(), ActiveDays = dcount(bin(Timestamp, 1d)) by AccountObjectId, AccountDisplayName
    | extend DailyAvg = todouble(TotalBaseline) / max_of(ActiveDays, 1);
let Recent24h =
    CloudAppEvents
    | where Timestamp > ago(1d)
    | where ActionType in ("FileDownloaded", "FileSyncDownloadedFull")
    | summarize
        Downloads24h = count(),
        DistinctIPs = dcount(IPAddress),
        SampleFiles = make_set(ObjectName, 10)
        by AccountObjectId, AccountDisplayName;
Recent24h
| join kind=leftouter Baseline on AccountObjectId
| extend BaselineAvg = coalesce(DailyAvg, 5.0)
| extend AnomalyRatio = round(todouble(Downloads24h) / max_of(BaselineAvg, 1.0), 2)
| where Downloads24h >= 75 and AnomalyRatio >= 4.0
| project AccountDisplayName, Downloads24h, BaselineAvg = round(BaselineAvg, 1), AnomalyRatio, DistinctIPs, SampleFiles
| sort by AnomalyRatio desc`
            },
            {
              type: "callout",
              variant: "tip",
              label: "CONTEXT ENRICHMENT",
              text: "Join high-ratio hits against HR notice/offboarding flags or `IdentityLogonEvents` off-hours VPN anomalies. Behavioral staging paired with an organizational risk event turns a medium hunt lead into an actionable investigation."
            }
          ]
        }
      ]
    },
    {
      slug: "detecting-privileged-insider-shadow-access",
      title: "Detecting Privileged Insider Abuse: Shadow Admin Accounts, Quiet ACL Backdoors & Audit Tampering",
      subtitle:
        "When a malicious insider already holds administrative privileges, traditional perimeter alerts stay silent. Here is how to detect hidden delegation, rogue service-principal secrets, and log-clearing.",
      date: "2026-10-29",
      readTime: "9 min read",
      category: "DETECTIONS",
      mitre: ["T1098.001", "T1136.003", "T1070.001", "T1098.002"],
      summary:
        "Privileged employees looking to retain access after termination, or read sensitive executive mail, rarely create obvious Domain Admins. They plant app secrets, grant silent mailbox delegation, and wipe local audit trails.",
      sections: [
        {
          id: "admin-keys-problem",
          heading: "01. When the Adversary Already Holds Admin Keys",
          blocks: [
            {
              type: "p",
              text: "Detecting a malicious administrator is one of the hardest problems in detection engineering because their normal job looks like high-privilege change activity. Rather than dropping exploits, a compromised or malicious insider abuses legitimate control planes: adding a second client secret to an existing Entra ID enterprise app, granting `FullAccess` on an executive mailbox without automapping, or quietly inserting a secondary recovery account into an on-prem security group."
            },
            {
              type: "callout",
              variant: "warning",
              label: "DESIGN PRINCIPLE",
              text: "Do not alert on every admin action. Alert on **persistence-shaping actions** (secret additions, silent delegations, audit suppression) combined with **lack of peer review, off-hours execution, or self-granting**."
            }
          ]
        },
        {
          id: "shadow-access-signals",
          heading: "02. Shadow Access & Track-Covering Signals",
          blocks: [
            {
              type: "table",
              headers: ["Control Plane", "Malicious Admin Action", "Why It Signals Insider Abuse"],
              rows: [
                ["Entra ID / OAuth", "Adding a new client secret/certificate to an existing Service Principal", "Creates non-interactive API persistence that survives user offboarding"],
                ["Exchange / Mail", "`Add-MailboxPermission` with `-AutoMapping $false` or hidden inbox rule", "Lets an admin read sensitive mail without triggering Outlook UI clues"],
                ["Active Directory", "Modifying ACLs (`WriteDacl`/`GenericAll`) on OU/AdminSDHolder", "Grants future privilege escalation without visible group membership"],
                ["Endpoint / EventLog", "`wevtutil cl`, `Clear-EventLog`, or `auditpol /set /subcategory:... /success:disable`", "Direct attempt by an insider to blind forensic reconstruction"]
              ]
            }
          ]
        },
        {
          id: "sigma-audit-tampering",
          heading: "03. Sigma Rule: Audit Log Clearing & Policy Suppression",
          blocks: [
            {
              type: "p",
              text: "A privileged insider covering their tracks before or after unauthorized access often disables specific Windows audit subcategories (`Logon`, `File System`, `Removable Storage`) or clears the Security/PowerShell operational logs."
            },
            {
              type: "code",
              language: "yaml",
              title: "proc_creation_win_insider_audit_tampering.yml",
              code: `title: Windows Audit Policy Suppression or Event Log Clearing
id: 7c94b218-3f4a-4e2c-9b11-62f81d0a4e19
status: experimental
description: >
  Detects attempts to blind Windows forensic telemetry by clearing event logs
  or disabling audit subcategories via wevtutil, PowerShell, or auditpol.
author: pL1
date: 2026-10-29
references:
  - https://www.linkedin.com/in/jeanchristopheauclair/
tags:
  - attack.defense_evasion
  - attack.t1070.001
  - attack.t1562.002
logsource:
  category: process_creation
  product: windows
detection:
  selection_wevtutil:
    Image|endswith: '\\wevtutil.exe'
    CommandLine|contains:
      - ' cl '
      - ' clear-log '
      - ' sl '
    CommandLine|contains:
      - 'Security'
      - 'Microsoft-Windows-PowerShell'
      - 'Microsoft-Windows-Sysmon'
  selection_auditpol:
    Image|endswith: '\\auditpol.exe'
    CommandLine|contains: '/set'
    CommandLine|contains: 'disable'
  selection_ps_clear:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
    CommandLine|contains:
      - 'Clear-EventLog'
      - 'Remove-EventLog'
  condition: 1 of selection_*
falsepositives:
  - Rare lab reset or imaging scripts (exclude dedicated build VMs)
level: high`
            }
          ]
        },
        {
          id: "kql-shadow-access",
          heading: "04. KQL Detection: Rogue App Credentials & Silent Mailbox Delegation",
          blocks: [
            {
              type: "p",
              text: "In Microsoft 365 / Entra ID, pair `CloudAppEvents` administrative operations to catch two classic insider backdoors: adding new credentials to existing applications and granting mailbox access to another user or themselves."
            },
            {
              type: "code",
              language: "kql",
              title: "detect_insider_shadow_app_creds_and_mailbox_delegation.kql",
              code: `// Detect rogue service-principal credentials and silent mailbox delegation
// Author: pL1
let Lookback = 7d;
CloudAppEvents
| where Timestamp > ago(Lookback)
| where ActionType in (
    "Add service principal credentials.",
    "Update application - Certificates and secrets management",
    "Add-MailboxPermission",
    "Add-RecipientPermission"
)
| extend Raw = parse_json(RawEventData)
| extend Target = coalesce(tostring(Raw.ObjectId), tostring(Raw.Target[0].ID), ObjectName)
| extend Params = tostring(Raw.Parameters)
| project
    Timestamp,
    Actor = AccountDisplayName,
    ActorIP = IPAddress,
    ActionType,
    Target,
    AutoMappingDisabled = Params has "AutoMapping" and Params has "False",
    Params
| sort by Timestamp desc`
            },
            {
              type: "callout",
              variant: "note",
              label: "TUNING ADVICE",
              text: "Separate normal IT helpdesk mailbox delegation from high-risk hits by flagging cases where `Actor` grants access **to themselves**, targets an executive/HR mailbox, or sets `AutoMappingDisabled == true`."
            }
          ]
        }
      ]
    },
    {
      slug: "behavioral-signals-pre-departure-exfil",
      title: "The 30-Day Departure Window: Correlating Multi-Signal Behavioral Risk Across Cloud, Email & Endpoint",
      subtitle:
        "No single weak signal proves malicious intent. Combining external auto-forwarding, personal webmail uploads, and after-hours USB writes surfaces the full story.",
      date: "2026-10-08",
      readTime: "8 min read",
      category: "INSIDER THREAT",
      mitre: ["T1114.003", "T1567", "T1052.001", "T1074"],
      summary:
        "Most insider exfiltration cases happen quietly in the weeks leading up to a resignation. Here is a practical composite-scoring model that turns noisy weak signals into high-confidence behavioral alerts.",
      sections: [
        {
          id: "weak-signals-problem",
          heading: "01. Why Single-Event Alerts Fail on Slow-Burn Insiders",
          blocks: [
            {
              type: "p",
              text: "Employees email themselves a pay stub, plug in a USB charger, or save a presentation to PDF every day. Alerting on any one of those behaviors floods analysts with benign noise. Yet when the **same user** sets up an external inbox forwarding rule, exports a customer list to CSV, and uploads archives to personal cloud storage over a 10-day span, the combined behavioral signature is unmistakable."
            },
            {
              type: "callout",
              variant: "note",
              label: "PRIVACY & GOVERNANCE",
              text: "Behavioral risk scoring should track **metadata and action patterns** (action type, volume anomaly, destination domain), not blanket content surveillance, and escalate through documented Security + HR/Legal review workflows."
            }
          ]
        },
        {
          id: "composite-risk-table",
          heading: "02. Composite Behavioral Risk Signals",
          blocks: [
            {
              type: "table",
              headers: ["Signal", "Weight", "Behavioral Rationale"],
              rows: [
                ["External email auto-forwarding or silent redirect rule", "+35", "Automated exfiltration channel that persists after work hours"],
                ["Personal cloud / webmail upload (`drive.google`, `dropbox`, `wetransfer`)", "+25", "Moving internal documents outside corporate tenant boundaries"],
                ["Removable USB storage write outside IT/approved device list", "+30", "Offline copy creation bypassing web proxy inspection"],
                ["Off-hours bulk file export / print-to-PDF burst", "+20", "Attempting to evade daytime peer observation or copy-paste controls"]
              ]
            }
          ]
        },
        {
          id: "usb-browser-sigma",
          heading: "03. Sigma Rule: Unmanaged Browser Profile Launch & USB Staging",
          blocks: [
            {
              type: "p",
              text: "Employees bypassing managed browser policies sometimes launch a secondary browser profile (`--user-data-dir` or `--profile-directory`) or portable browser binary from AppData to log into personal cloud drives."
            },
            {
              type: "code",
              language: "yaml",
              title: "proc_creation_win_insider_custom_browser_profile_or_portable.yml",
              code: `title: Portable Browser Execution or Custom Profile Data Directory
id: 3f71a104-6e2b-4a99-8c31-51a9d0b4e772
status: experimental
description: >
  Detects browsers launched with non-default user-data-dir paths or directly
  from user-writable folders, a common bypass for managed browser DLP controls.
author: pL1
date: 2026-10-08
references:
  - https://www.linkedin.com/in/jeanchristopheauclair/
tags:
  - attack.exfiltration
  - attack.defense_evasion
  - attack.t1567
logsource:
  category: process_creation
  product: windows
detection:
  selection_portable_browser:
    Image|endswith:
      - '\\chrome.exe'
      - '\\msedge.exe'
      - '\\brave.exe'
      - '\\firefox.exe'
    Image|contains:
      - '\\Users\\'
    Image|contains:
      - '\\Downloads\\'
      - '\\Desktop\\'
      - '\\AppData\\Local\\Temp\\'
  selection_custom_datadir:
    Image|endswith:
      - '\\chrome.exe'
      - '\\msedge.exe'
    CommandLine|contains: '--user-data-dir='
  filter_dev_automation:
    CommandLine|contains:
      - '--headless'
      - '--remote-debugging-port'
  condition: (selection_portable_browser or selection_custom_datadir) and not filter_dev_automation
falsepositives:
  - QA/frontend developers testing isolated browser profiles
level: low`
            }
          ]
        },
        {
          id: "composite-kql",
          heading: "04. KQL Hunt: Multi-Signal Behavioral Risk Scoring",
          blocks: [
            {
              type: "p",
              text: "Combine distinct risk indicators per user over a 14-day sliding window and surface only users who cross at least **two independent signal families** (for example, external forwarding + cloud upload or USB write)."
            },
            {
              type: "code",
              language: "kql",
              title: "hunt_insider_composite_behavioral_risk.kql",
              code: `// Correlate multiple weak insider-risk signals across a 14-day window
// Author: pL1
let Window = 14d;
let MailForwarding =
    CloudAppEvents
    | where Timestamp > ago(Window)
    | where ActionType in ("New-InboxRule", "Set-InboxRule", "Set-Mailbox")
    | where tostring(RawEventData) has_any ("ForwardTo", "RedirectTo", "ForwardingSmtpAddress")
    | project Timestamp, User = AccountDisplayName, Signal = "MailForwarding", Score = 35;
let CloudUploads =
    DeviceNetworkEvents
    | where Timestamp > ago(Window)
    | where RemoteUrl has_any ("wetransfer.com", "mega.nz", "mediafire.com", "dropbox.com")
    | project Timestamp, User = InitiatingProcessAccountName, Signal = "PersonalCloudUpload", Score = 25;
let UsbWrites =
    DeviceFileEvents
    | where Timestamp > ago(Window)
    | where ActionType == "FileCreated" and FolderPath matches regex @"^[D-Zd-z]:\\\\"
    | where FolderPath !startswith "C:\\\\"
    | summarize UsbFiles = count() by bin(Timestamp, 1h), User = InitiatingProcessAccountName
    | where UsbFiles >= 20
    | project Timestamp, User, Signal = "UsbBulkWrite", Score = 30;
union MailForwarding, CloudUploads, UsbWrites
| summarize
    TotalScore = sum(Score),
    Signals = make_set(Signal, 10),
    SignalFamilies = dcount(Signal),
    LastActivity = max(Timestamp)
    by User
| where SignalFamilies >= 2 and TotalScore >= 55
| sort by TotalScore desc`
            }
          ]
        }
      ]
    },
    {
      slug: "hunting-insider-source-code-theft",
      title: "Hypothesis-Driven Hunting for Source Code & IP Theft: Git Clone Bursts, PAT Abuse & Personal Remotes",
      subtitle:
        "How malicious or departing developers quietly harvest proprietary repositories, and how to detect out-of-scope cloning, token minting, and external `git push` activity.",
      date: "2026-09-14",
      readTime: "9 min read",
      category: "THREAT HUNTING",
      mitre: ["T1213.003", "T1528", "T1567.002", "T1074.001"],
      summary:
        "Engineering teams clone repos constantly, making static download rules useless. By hunting per-developer repository breadth, personal access token creation, and external git remotes, you can catch IP theft without slowing down developers.",
      sections: [
        {
          id: "code-theft-problem",
          heading: "01. How Engineers Quietly Walk Out With Source Code",
          blocks: [
            {
              type: "p",
              text: "Intellectual property theft rarely looks like a brute-force attack. A departing developer or compromised contractor already has read access to GitHub Enterprise, GitLab, or Azure Repos. Instead of cloning one service they actively maintain, they script a loop to mirror **dozens of repositories across unrelated teams**, mint a broad Personal Access Token (PAT) from an unmanaged home IP, or add a personal remote (`git remote add backup ...`) to push mirrored branches out."
            },
            {
              type: "p",
              text: "The key hunting hypothesis is **breadth and destination shift**: legitimate developers work deeply in 2 to 6 repositories; IP harvesters touch 20+ repositories in a single afternoon or push upstream to non-corporate origins."
            }
          ]
        },
        {
          id: "repo-telemetry-table",
          heading: "02. Repo Telemetry & Behavioral Pivots",
          blocks: [
            {
              type: "table",
              headers: ["Telemetry Source", "Behavioral Hypothesis", "High-Signal Pivot"],
              rows: [
                ["Git / SCM Audit Log", "Developer clones > 4x their 30-day distinct repository count", "Check if cloned repos belong to outside business units"],
                ["IAM / SCM Tokens", "New long-lived PAT created with `repo` / `read_repository` scope", "Correlate with clone burst from non-corporate or VPN-exit IP"],
                ["Endpoint Process", "`git remote add` or `git push --mirror` to external host", "Compare remote URL against approved corporate SCM domains"],
                ["Filesystem / Archive", "Scripting `Remove-Item .git` or compressing `src/` trees into `%TEMP%`", "Stripping `.git` history before upload is a classic staging step"]
              ]
            }
          ]
        },
        {
          id: "git-remote-sigma",
          heading: "03. Sigma Rule: External Git Remote Additions & Mirror Pushes",
          blocks: [
            {
              type: "p",
              text: "On managed developer workstations, `git.exe` command-line telemetry catches attempts to attach personal GitHub, GitLab, or Bitbucket remotes or mirror an internal repository outward."
            },
            {
              type: "code",
              language: "yaml",
              title: "proc_creation_win_insider_git_external_remote_or_mirror.yml",
              code: `title: Suspicious Git External Remote Addition or Mirror Push
id: 6d40e812-2a9c-4b71-9015-4c88e3f1a904
status: experimental
description: >
  Detects git remote additions or mirror pushes pointing to public code hosting
  platforms outside approved corporate Git instances, indicative of source code theft.
author: pL1
date: 2026-09-14
references:
  - https://www.linkedin.com/in/jeanchristopheauclair/
tags:
  - attack.collection
  - attack.exfiltration
  - attack.t1213.003
  - attack.t1567.002
logsource:
  category: process_creation
  product: windows
detection:
  selection_git:
    Image|endswith: '\\git.exe'
    CommandLine|contains:
      - 'remote add '
      - 'remote set-url '
      - 'push --mirror'
      - 'push --all'
  selection_public_hosts:
    CommandLine|contains:
      - 'github.com'
      - 'gitlab.com'
      - 'bitbucket.org'
      - 'codeberg.org'
  filter_corp_org:
    CommandLine|contains:
      - 'github.com/your-corp-org/'
  condition: selection_git and selection_public_hosts and not filter_corp_org
falsepositives:
  - Open-source maintainers pushing personal or public OSS projects on work devices
level: medium`
            }
          ]
        },
        {
          id: "git-clone-kql",
          heading: "04. KQL Hunt: Per-Developer Repo Clone Baseline Deviation",
          blocks: [
            {
              type: "p",
              text: "Using SCM audit events ingested into Sentinel (`GitHubAuditLogs_CL` or generic `CloudAppEvents`), measure **distinct repositories cloned/downloaded per user** over 24 hours against their 30-day rolling baseline."
            },
            {
              type: "code",
              language: "kql",
              title: "hunt_insider_git_clone_burst_baseline.kql",
              code: `// Hunt for developers cloning an anomalous breadth of repositories in 24h
// Author: pL1
let BaselineWindow = 30d;
let Baseline =
    CloudAppEvents
    | where Timestamp between (ago(BaselineWindow) .. ago(1d))
    | where Application == "GitHub" and ActionType in ("git.clone", "git.fetch", "repo.download_zip")
    | summarize BaselineRepos = dcount(ObjectName), ActiveDays = dcount(bin(Timestamp, 1d)) by AccountDisplayName
    | extend AvgReposPerDay = todouble(BaselineRepos) / max_of(ActiveDays, 1);
CloudAppEvents
| where Timestamp > ago(1d)
| where Application == "GitHub" and ActionType in ("git.clone", "git.fetch", "repo.download_zip")
| where AccountDisplayName !endswith "[bot]"
| summarize
    DistinctRepos24h = dcount(ObjectName),
    TotalOps = count(),
    Repos = make_set(ObjectName, 20),
    SourceIPs = make_set(IPAddress, 5)
    by AccountDisplayName
| join kind=leftouter Baseline on AccountDisplayName
| extend Ratio = round(todouble(DistinctRepos24h) / max_of(AvgReposPerDay, 1.0), 2)
| where DistinctRepos24h >= 12 and Ratio >= 4.0
| sort by DistinctRepos24h desc`
            },
            {
              type: "callout",
              variant: "tip",
              label: "TUNING NOTE",
              text: "Exclude CI/CD service bots (`[bot]`), newly onboarded engineers in their first 14 days, and platform-engineering dependency sweepers to keep false positives near zero."
            }
          ]
        }
      ]
    },
    {
      slug: "hunting-insider-snooping-database-abuse",
      title: "Hunting Internal Snooping & Legitimate-Access Abuse: Catching Unauthorized Lookups on VIP, HR & Customer Records",
      subtitle:
        "The hardest insider problem: authorized employees using valid credentials to snoop on coworkers, VIPs, or customer databases, and how peer-group anomaly hunting exposes them.",
      date: "2026-08-22",
      readTime: "8 min read",
      category: "THREAT HUNTING",
      mitre: ["T1213", "T1078.002", "T1530"],
      summary:
        "No malware, no exploit, no exfil tool, just an employee querying records they are technically permitted to view without a business need. Here is how to hunt snooping via sequential enumeration, off-hours lookups, and Python peer-group z-scores.",
      sections: [
        {
          id: "authorized-abuse",
          heading: "01. The Hardest Internal Threat: Authorized Access, Malicious Intent",
          blocks: [
            {
              type: "p",
              text: "In finance, healthcare, education, and SaaS support, thousands of employees hold legitimate read access to sensitive customer or employee records. When a curious or bribed insider starts looking up celebrities, neighbors, ex-partners, or bulk customer contact lists, **access-control checks pass 100% of the time**."
            },
            {
              type: "p",
              text: "Catching legitimate-access abuse requires hunting **business-context mismatch**: lookups outside working hours, sequential ID walking, queries targeting VIP/restricted cohorts, and volume spikes compared against peers in the exact same job role."
            }
          ]
        },
        {
          id: "snooping-hypotheses",
          heading: "02. Behavioral Hypotheses for Access Abuse",
          blocks: [
            {
              type: "table",
              headers: ["Hypothesis", "Telemetry Indicator", "Why It Separates Malice From Work"],
              rows: [
                ["VIP / Co-worker Curiosity", "Employee queries record sharing last name, postal code, or VIP flag", "Legitimate support queues are assigned, not self-selected by personal relation"],
                ["List Harvesting", "High ratio of distinct customer IDs viewed vs. tickets/cases updated", "Normal agents read 1 to 3 profiles per ticket; harvesters browse hundreds with zero edits"],
                ["Sequential Scraping", "Monotonic or rapid pagination across `customer_id` / `employee_id`", "Indicates manual or scripted enumeration of a directory"],
                ["Peer-Group Outlier", "User's daily record views > 3.5x MAD above same-department peers", "Self-normalizes for high-volume teams vs. low-volume back-office roles"]
              ]
            }
          ]
        },
        {
          id: "snooping-kql",
          heading: "03. KQL Hunt: Off-Hours & High-Read / Zero-Ticket Lookups",
          blocks: [
            {
              type: "p",
              text: "This KQL pattern models an internal application audit table (`AppRecordAudit_CL`) to find employees viewing an unusually high number of distinct records without corresponding case/ticket modifications, or querying VIP-flagged accounts."
            },
            {
              type: "code",
              language: "kql",
              title: "hunt_insider_crm_snooping_and_scraping.kql",
              code: `// Hunt for read-heavy record browsing without ticket activity or targeting VIP records
// Author: pL1
let Lookback = 7d;
AppRecordAudit_CL
| where TimeGenerated > ago(Lookback)
| summarize
    DistinctRecordsViewed = dcountif(RecordId_s, Action_s == "ViewRecord"),
    RecordUpdates = countif(Action_s in ("UpdateCase", "AddNote", "CloseTicket")),
    VipViews = countif(IsVip_b == true),
    OffHoursViews = countif(hourofday(TimeGenerated) < 6 or hourofday(TimeGenerated) > 21)
    by ActorEmail_s, Department_s
| extend ReadToWorkRatio = round(todouble(DistinctRecordsViewed) / max_of(RecordUpdates, 1), 1)
| where (DistinctRecordsViewed >= 80 and ReadToWorkRatio >= 15.0)
   or VipViews >= 3
   or OffHoursViews >= 25
| sort by ReadToWorkRatio desc`
            }
          ]
        },
        {
          id: "peer-group-python",
          heading: "04. Peer-Group Anomaly Scoring in Python (MAD / Robust Z-Score)",
          blocks: [
            {
              type: "p",
              text: "Mean and standard deviation get skewed when one scraper inflates the department average. Using **Median Absolute Deviation (MAD)** gives a robust peer-group baseline that reliably isolates outliers inside a team."
            },
            {
              type: "code",
              language: "python",
              title: "score_peer_group_anomalies.py",
              code: `import statistics

def robust_z_scores(counts_by_user: dict[str, int]) -> list[tuple[str, int, float]]:
    values = list(counts_by_user.values())
    med = statistics.median(values)
    abs_devs = [abs(v - med) for v in values]
    mad = statistics.median(abs_devs) or 1.0  # avoid zero-division on uniform peers

    scored = []
    for user, count in counts_by_user.items():
        # 0.6745 scales MAD to match normal standard deviation
        rz = 0.6745 * (count - med) / mad
        scored.append((user, count, round(rz, 2)))
    return sorted(scored, key=lambda item: item[2], reverse=True)

if __name__ == "__main__":
    dept_daily_views = {
        "analyst_01": 18,
        "analyst_02": 22,
        "analyst_03": 15,
        "analyst_04": 19,
        "analyst_05": 21,
        "suspect_06": 194,
    }
    for user, views, rz in robust_z_scores(dept_daily_views):
        flag = " <-- HUNT LEAD" if rz >= 3.5 else ""
        print(f"{user:12s} views={views:3d}  robust_z={rz:6.2f}{flag}")`
            },
            {
              type: "callout",
              variant: "warning",
              label: "INVESTIGATION GUARDRAIL",
              text: "Never automate disciplinary action from an anomaly score alone. Treat a high `robust_z` as a **hunting lead** to verify whether the employee had an undocumented cross-team project, audit assignment, or compromised session."
            }
          ]
        }
      ]
    },
    {
      slug: "sports-betting-arbitrage-arbing",
      title: "Arbitrage in Sports Betting: Exploiting Odds Discrepancies",
      subtitle:
        "How cross-bookmaker implied probabilities below 100% turn opposing wagers into a math problem instead of a gamble, plus stake sizing, American odds, and real-world limits.",
      date: "2023-06-05",
      readTime: "5 min read",
      category: "RANDOM",
      mitre: [],
      summary:
        "A cleaner breakdown of sports betting arbitrage (arb'ing): why single-bookmaker bets always favor the house, how cross-bookmaker discrepancies create guaranteed margins, and why bookies eventually ban you for it.",
      sections: [
        {
          id: "gamblers-dilemma",
          heading: "01. Arbitrage vs. The Classic Gambler's Dilemma",
          blocks: [
            {
              type: "p",
              text: "Arbitrage, often called **arb'ing**, exploits pricing discrepancies across competing sportsbooks on the exact same event. Every bookmaker builds a built-in margin (the vig/overround) into its odds so that the sum of implied probabilities (`1 / decimal_odds`) exceeds 100%. Backing both sides on a single platform guarantees a loss, and picking only one side is plain gambling."
            },
            {
              type: "p",
              text: "For example, if DraftKings prices a tennis match at **1.90** for Player A and **1.75** for Player B, betting $100 on each side costs $200 but returns only $190 or $175. Even with sharper lines like `1.80` / `2.15` (`1/1.80 + 1/2.15 = 102%`) or Bet99 at `1.68` / `2.30` (`103%`), a single book always keeps the edge."
            }
          ]
        },
        {
          id: "cross-book-math",
          heading: "02. Cross-Bookmaker Math & Stake Sizing",
          blocks: [
            {
              type: "p",
              text: "When two bookmakers disagree enough on the favorite and underdog, taking the best price on each side across **separate** books can push the combined implied probability **below 100%**, locking in a risk-free return regardless of who wins."
            },
            {
              type: "table",
              headers: ["Bookmaker", "Player A Odds", "Player B Odds", "Single-Book Implied Prob."],
              rows: [
                ["DraftKings", "**1.80** (best)", "2.15", "`1/1.80 + 1/2.15 = 102.07%` (loss)"],
                ["Bet99", "1.68", "**2.30** (best)", "`1/1.68 + 1/2.30 = 103.00%` (loss)"],
                ["Cross-Book Arb", "**1.80 (DraftKings)**", "**2.30 (Bet99)**", "`1/1.80 + 1/2.30 = 99.03%` (profit)"]
              ]
            },
            {
              type: "p",
              text: "To size each wager, divide your target payout (say **$500**) by each leg's decimal odds: `$500 / 1.80 = $277.78` on Player A (DraftKings) and `$500 / 2.30 = $217.39` on Player B (Bet99). Total stake is **$495.17**, and either outcome pays **$500**, for a guaranteed ~$4.83 (~1%) return."
            },
            {
              type: "code",
              language: "python",
              title: "arb_calculator.py",
              code: `def evaluate_two_way_arb(odds_a: float, odds_b: float, target_payout: float = 500.0) -> dict:
    implied = (1.0 / odds_a) + (1.0 / odds_b)
    stake_a = round(target_payout / odds_a, 2)
    stake_b = round(target_payout / odds_b, 2)
    total_stake = round(stake_a + stake_b, 2)
    profit = round(target_payout - total_stake, 2)

    return {
        "implied_prob_pct": round(implied * 100, 2),
        "is_arb": implied < 1.0,
        "stake_a": stake_a,
        "stake_b": stake_b,
        "total_stake": total_stake,
        "guaranteed_profit": profit,
    }

if __name__ == "__main__":
    print(evaluate_two_way_arb(1.80, 2.30, 500.0))`
            }
          ]
        },
        {
          id: "american-odds-scanning",
          heading: "03. Reading American Odds & Finding Discrepancies",
          blocks: [
            {
              type: "p",
              text: "Many North American sportsbooks display American moneyline odds instead of decimal odds: **`-125`** means you risk **$125** to profit **$100** (`$225` total return, or `1.80` decimal), while **`+130`** means a **$100** stake profits **$130** (`$230` total return, or `2.30` decimal)."
            },
            {
              type: "p",
              text: "Because profitable windows vanish in seconds as lines move, finding live discrepancies requires either writing your own odds-scraping bot across bookmaker feeds or paying for a real-time odds comparison platform."
            }
          ]
        },
        {
          id: "caveats-warnings",
          heading: "04. Reminders/Warnings",
          blocks: [
            {
              type: "callout",
              variant: "warning",
              label: "REMINDERS / WARNINGS",
              items: [
                "Don't gamble.",
                "Some bookmakers will limit the amout you can bet, which can mess up your hedged bet or profit.",
                "You will eventually get banned by the casinos."
              ]
            }
          ]
        }
      ]
    }
  ]
};
