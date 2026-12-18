window.PL1_POSTS.push({
  slug: "hunting-insider-data-staging-exfil",
  title: "Detecting quiet insider exfiltration and cloud sync abuse",
  subtitle: "Static DLP rules rarely catch a slow internal leak. Hunting archive staging, portable CLI sync tools, and 30-day download baselines works much better.",
  date: "2026-01-05",
  readTime: "9 min read",
  category: "THREAT HUNTING",
  mitre: ["T1074.001", "T1560.001", "T1567.002", "T1052.001"],
  summary: "How I hunt quiet data staging and exfil when DLP misses it: bulk SharePoint download spikes, encrypted archives in temp folders, and rclone CLI usage.",
  sections: [
    {
      id: "why-dlp-misses",
      heading: "Where static DLP falls short",
      blocks: [
        {
          type: "p",
          text: "Most DLP policies spend all their effort inspecting file contents: credit card regexes, sensitivity labels, or known file hashes crossing a proxy. Anyone inside the network who actually wants to take data without getting paged just avoids sending raw files. Password-protect a `.7z` or `.zip`, change a few filenames, stage things locally off-hours, or sync through a personal browser profile or portable binary, and content inspection goes blind."
        },
        {
          type: "p",
          text: "When I hunt this kind of activity, I care less about what is inside a single file and more about the sequence around it. A jump in SharePoint or OneDrive downloads compared to that user's normal 30-day baseline, local archiving into a temp or public folder, and an outbound push from an unusual binary usually tell the whole story."
        }
      ]
    },
    {
      id: "behavioral-signals",
      heading: "What I correlate together",
      blocks: [
        {
          type: "p",
          text: "On their own, a user downloading files or running `7z.exe` is mostly noise. Pulling identity, endpoint, and cloud-app logs into the same 2 to 24 hour window is what cuts the false positives down:"
        },
        {
          type: "table",
          headers: ["Telemetry", "What I look for", "Why it helps"],
          rows: [
            [
              "CloudAppEvents",
              "SharePoint or OneDrive `FileDownloaded` burst above 4x the user's 30-day daily average",
              "Catches bulk pre-departure grabbing or account misuse without hardcoding a global threshold"
            ],
            [
              "Endpoint process",
              "`7z.exe`, `tar.exe`, or `Compress-Archive` writing encrypted or split archives under `%TEMP%`, `AppData`, or `ProgramData`",
              "Password-protected or split archives hide contents from network DLP"
            ],
            [
              "CLI sync tools",
              "Portable `rclone.exe`, `megasync`, or renamed sync utilities running `copy`, `sync`, or `move`",
              "Skips managed browser CASB controls completely"
            ],
            [
              "Removable media",
              "Large `DeviceFileEvents` write bursts to a USB drive from a non-IT role",
              "Common fallback when cloud storage domains are blocked at the proxy"
            ]
          ]
        }
      ]
    },
    {
      id: "insider-sigma-rule",
      heading: "Sigma rule for archive staging and rclone",
      blocks: [
        {
          type: "p",
          text: "This is a starting Sigma rule for endpoint process creation. It watches for `7z` or `rar` creating password-protected (`-p`) or split (`-v`) archives inside common staging paths, or `rclone` running sync commands. You will definitely need to tune out your own IT backup service accounts and any approved DevOps tooling before putting this into alerting."
        },
        {
          type: "code",
          language: "yaml",
          title: "proc_creation_win_insider_archive_staging_or_rclone.yml",
          code: `title: Suspicious Archive Staging or Unsanctioned Cloud Sync Tooling
id: 4a18e920-91c2-4d3b-8e44-19c0a8b72d05
status: experimental
description: >
  Detects potential internal data staging via encrypted or split archive creation
  in user-writable staging folders or execution of CLI cloud-sync tools such as rclone.
author: pL1
date: 2026-11-18
references:
  - https://pl1.ca/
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
  selection_archiver_flags:
    Image|endswith:
      - '\\7z.exe'
      - '\\7za.exe'
      - '\\rar.exe'
    CommandLine|contains:
      - ' -p'
      - ' -v'
  selection_archiver_paths:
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
  condition: (selection_archiver_flags and selection_archiver_paths) or selection_rclone_cli
falsepositives:
  - Authorized IT backup scripts or service accounts using encrypted archives
  - Approved DevOps artifact sync workflows
level: medium`
        }
      ]
    },
    {
      id: "insider-kql-baseline",
      heading: "30-day cloud download baseline in KQL",
      blocks: [
        {
          type: "p",
          text: "Hardcoding something like \"alert over 100 downloads\" falls apart immediately if you have legal, finance, or engineering teams pulling batches of documents every day. Comparing the last 24 hours against each person's own 30-day active daily average handles different departments without manual allowlists:"
        },
        {
          type: "code",
          language: "kql",
          title: "hunt_insider_cloud_download_baseline_deviation.kql",
          code: `// Compare 24h cloud file download bursts against each user's 30-day baseline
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
          type: "p",
          text: "If `Downloads24h >= 75` and `AnomalyRatio >= 4.0` is too noisy in a large tenant, bump `Downloads24h` first before raising the ratio, otherwise you miss slow multi-day pulls by users who normally download almost nothing. Happy hunting :-)"
        }
      ]
    }
  ]
});
