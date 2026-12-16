/**
 * Post: The 30-Day Departure Window: Correlating Multi-Signal Behavioral Risk Across Cloud, Email & Endpoint
 */
window.PL1_POSTS.push({
  slug: "behavioral-signals-pre-departure-exfil",
  title: "The 30-Day Departure Window: Correlating Multi-Signal Behavioral Risk Across Cloud, Email & Endpoint",
  subtitle: "No single weak signal proves malicious intent. Combining external auto-forwarding, personal webmail uploads, and after-hours USB writes surfaces the full story.",
  date: "2026-10-08",
  readTime: "8 min read",
  category: "INSIDER THREAT",
  mitre: ["T1114.003", "T1567", "T1052.001", "T1074"],
  summary: "Most insider exfiltration cases happen quietly in the weeks leading up to a resignation. Here is a practical composite-scoring model that turns noisy weak signals into high-confidence behavioral alerts.",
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
            [
              "External email auto-forwarding or silent redirect rule",
              "+35",
              "Automated exfiltration channel that persists after work hours"
            ],
            [
              "Personal cloud / webmail upload (`drive.google`, `dropbox`, `wetransfer`)",
              "+25",
              "Moving internal documents outside corporate tenant boundaries"
            ],
            [
              "Removable USB storage write outside IT/approved device list",
              "+30",
              "Offline copy creation bypassing web proxy inspection"
            ],
            [
              "Off-hours bulk file export / print-to-PDF burst",
              "+20",
              "Attempting to evade daytime peer observation or copy-paste controls"
            ]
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
});
