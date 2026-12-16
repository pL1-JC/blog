/**
 * Post: Detecting Quiet Exfiltration: Behavioral Hunting for Insider Data Staging & Cloud Sync Abuse
 */
window.PL1_POSTS.push({
  slug: "hunting-insider-data-staging-exfil",
  title: "Quiet Exfiltration: Behavioral Hunting for Insider Data Staging & Cloud Sync Abuse",
  subtitle: "Why static DLP alerts miss slow-burn internal threats, and how to catch archive staging, rclone/CLI cloud sync, and 30-day behavioral baseline deviations.",
  date: "2026-11-18",
  readTime: "10 min read",
  category: ["THREAT HUNTING", "INSIDER THREAT"],
  mitre: ["T1074.001", "T1560.001", "T1567.002", "T1052.001"],
  summary: "Departing or compromised insiders rarely trip keyword DLP policies. Here is how to model multi-step staging behavior, from bulk SharePoint downloads to encrypted archive creation and unsanctioned cloud sync.",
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
            [
              "CloudAppEvents",
              "Bulk SharePoint/OneDrive `FileDownloaded` burst > 4x 30d median",
              "Indicates pre-departure collection or account takeover"
            ],
            [
              "Endpoint Process",
              "`7z.exe`, `tar.exe`, or `Compress-Archive` targeting `%TEMP%` / `AppData`",
              "Encrypted or split archives blind network content DLP"
            ],
            [
              "Network / CLI",
              "Portable `rclone.exe`, `megasync`, or renamed cloud sync binaries",
              "Bypasses managed browser CASB controls"
            ],
            [
              "Removable Media",
              "Sudden `DeviceFileEvents` write burst to USB volume outside IT role",
              "Physical exfiltration fallback when web upload is blocked"
            ]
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
});
