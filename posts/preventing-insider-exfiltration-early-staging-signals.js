/**
 * Post: Preventing Insider Exfiltration Before It Happens: Spotting Extension Spoofing & Pre-Exfil Staging
 */
window.PL1_POSTS.push({
  slug: "preventing-insider-exfiltration-early-staging-signals",
  title: "Preventing Insider Exfiltration Before It Happens: Spotting Extension Spoofing & Pre-Exfil Staging",
  subtitle: "Waiting for sensitive data to cross the perimeter is too late. Catching weird file renames, extension changes, and local staging lets you intervene before loss occurs.",
  date: "2026-12-12",
  readTime: "8 min read",
  category: "INSIDER THREAT",
  mitre: ["T1036.008", "T1074.001", "T1027", "T1567"],
  summary: "Before an insider exfiltrates data, they almost always leave pre-exfil footprints, renaming spreadsheets to .jpg or .txt, stripping file names, or staging copies in local folders. Here is how to turn those at-risk behaviors into preventive guardrails.",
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
            [
              "Extension spoofing (`.xlsx`/`.pdf`/`.zip` -> `.jpg`/`.txt`/`.tmp`)",
              "Attempt to evade extension-based DLP or upload filters",
              "Trigger real-time DLP content/magic-byte inspection and pause external uploads"
            ],
            [
              "Bulk weird renaming (generic IDs, stripped prefixes, random hashes)",
              "Preparing a dataset for stealthy egress or obscuring origin",
              "Escalate endpoint policy to block removable media & unsanctioned web upload"
            ],
            [
              "Magic-byte vs. extension mismatch (`PK\\x03\\x04` or `%PDF` inside `.png`)",
              "Deliberate masquerading of archives or documents",
              "Quarantine staged copy or require manager/SOC justification before transfer"
            ],
            [
              "Rapid staging copy into `Desktop\\tmp`, `AppData`, or `Users\\Public`",
              "Consolidating cross-folder records into one outbound bundle",
              "Apply adaptive session friction (step-up MFA + read-only cloud sync warning)"
            ]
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
});
