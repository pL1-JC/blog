window.PL1_POSTS.push({
  slug: "preventing-insider-exfiltration-early-staging-signals",
  title: "Preventing insider exfiltration by spotting early staging signals",
  subtitle: "Waiting until data hits the proxy or a USB stick is already late. Weird file renames and extension spoofing give you an earlier window to step in.",
  date: "2026-12-12",
  readTime: "7 min read",
  category: "THREAT HUNTING",
  mitre: ["T1036.008", "T1074.001", "T1027", "T1567"],
  summary: "Before an insider moves data out, they often leave footprints locally: renaming spreadsheets to .jpg or .txt, stripping filenames, or staging copies. Turning those habits into early guardrails.",
  sections: [
    {
      id: "shift-left-prevention",
      heading: "Catching prep work before egress",
      blocks: [
        {
          type: "p",
          text: "A lot of insider threat coverage revolves around the actual egress event: a personal cloud upload, a Gmail attachment, or a USB write. Once the file crosses that line, you are already doing cleanup instead of prevention. Looking earlier in the chain at how people prepare files before moving them buys you time to intervene."
        },
        {
          type: "p",
          text: "When employees try to work around DLP or upload restrictions, they tend to leave clunky local footprints. Someone renames `Q4_Client_Roster.xlsx` to `notes.txt` or `wallpaper.jpg`, strips company prefixes across a folder of PDFs, or copies a batch of documents into a temp directory before packing them up. Sometimes it is malicious, and sometimes it is just an employee trying to send a database export over chat without thinking twice. Either way, spotting it early lets you slow things down before anything leaves."
        }
      ]
    },
    {
      id: "at-risk-behaviors",
      heading: "Early staging signals and responses",
      blocks: [
        {
          type: "p",
          text: "Here are the three pre-exfil file behaviors I focus on most, along with what makes sense to do when they fire:"
        },
        {
          type: "table",
          headers: ["Behavior", "Why people do it", "Response options"],
          rows: [
            [
              "Extension spoofing (`.xlsx`, `.pdf`, `.zip` renamed to `.jpg`, `.txt`, `.tmp`)",
              "Trying to slip past extension-based DLP or web upload blocks",
              "Block removable media and outbound emails, pause external uploads while investigating, and contact the employee's manager if possible"
            ],
            [
              "Bulk weird renaming (generic IDs, stripped prefixes, random hashes)",
              "Hiding document context or prepping a batch for quiet transfer",
              "Temporarily restrict external transfers and USB writes while reviewing the folder activity, and check in with their manager if the context looks off"
            ],
            [
              "Magic-byte vs. extension mismatch (`PK\\x03\\x04` or `%PDF` inside `.png`)",
              "Disguising an archive or document as harmless media",
              "Hold or quarantine the staged copy and verify intent with the user or SOC before letting it leave"
            ]
          ]
        },
        {
          type: "callout",
          variant: "note",
          label: "WATCH OUT FOR LEGITIMATE WORKFLOWS",
          text: "Developers and QA engineers rename test fixtures and archives all the time, so always scope this to non-dev user directories or filter out build tools before tying it to any automated block."
        }
      ]
    },
    {
      id: "rename-spoof-sigma",
      heading: "Detecting scripted extension spoofing with Sigma",
      blocks: [
        {
          type: "p",
          text: "If someone is renaming dozens of files at once, they often fall back on PowerShell (`Rename-Item`) or `cmd.exe` (`ren` / `move`) to swap extensions across a directory:"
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
  - https://pl1.ca/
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
      heading: "Catching GUI renames in Defender for Endpoint",
      blocks: [
        {
          type: "p",
          text: "Process creation rules miss someone just clicking `F2` in Windows Explorer. In Defender for Endpoint, `DeviceFileEvents` (`ActionType == \"FileRenamed\"`) records both `PreviousFileName` and `FileName`, so you can catch GUI extension swaps and sudden rename bursts in the same query:"
        },
        {
          type: "code",
          language: "kql",
          title: "prevent_insider_extension_spoofing_file_renames.kql",
          code: `// Detect sensitive-to-decoy extension spoofing and bulk renames (GUI + CLI)
let SensitiveExt = dynamic(["xlsx", "xls", "docx", "pdf", "csv", "zip", "7z", "rar", "sql", "bak"]);
let DecoyExt = dynamic(["txt", "jpg", "jpeg", "png", "gif", "tmp", "dat", "log", "bin"]);
DeviceFileEvents
| where Timestamp > ago(24h)
| where ActionType == "FileRenamed"
| where FolderPath has_any ("\\Users\\", "\\Desktop\\", "\\Documents\\", "\\Downloads\\")
| extend OldExt = tolower(tostring(split(PreviousFileName, ".")[-1]))
| extend NewExt = tolower(tostring(split(FileName, ".")[-1]))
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
          type: "p",
          text: "In practice, `SpoofedRenames >= 2` tends to be high-signal enough to review directly, while `TotalRenames >= 30` catches bulk name-stripping when extensions stay the same."
        },
         {
          type: "p",
          text: "Happy hunting :-)"
        }
      ]
    }
  ]
});
