/**
 * Post: Spotting Insider Sabotage Before It Detonates: Hunting Delayed Tasks, Destructive Scripts & Backup Destruction
 */
window.PL1_POSTS.push({
  slug: "detecting-employee-sabotage-logic-bombs",
  title: "Spotting Insider Sabotage Before It Detonates: Hunting Delayed Tasks, Destructive Scripts & Backup Destruction",
  subtitle: "How disgruntled employees stage post-departure logic bombs, purge cloud snapshots, and blind alerting, and the behavioral detections that catch them early.",
  date: "2026-12-04",
  readTime: "9 min read",
  category: "INSIDER THREAT",
  mitre: ["T1053.005", "T1485", "T1490", "T1562.001"],
  summary: "Unlike ransomware crews that detonate immediately, malicious insiders often plant time-delayed scripts or quietly erode backup retention weeks before leaving. Here is how to surface sabotage prep in endpoint and cloud audit logs.",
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
            [
              "Endpoint Scheduling",
              "`schtasks /create` or `Register-ScheduledTask` with future date + destructive cmdlet",
              "Execution offset > 7 days or `Remove-Item -Recurse -Force` inside action"
            ],
            [
              "Cloud Storage / Backups",
              "Shortening immutable retention, deleting Recovery Services vaults, or disabling versioning",
              "Sudden policy downgrade outside approved Terraform/CI principal"
            ],
            [
              "Monitoring / SIEM",
              "Muting alert rules, raising ingestion filters, or stopping log forwarders",
              "Control-plane writes to SIEM/EDR health by non-SOC admin"
            ],
            [
              "Repository / CI",
              "Force-pushing empty trees or dropping production DB migration history",
              "Protected branch override followed by immediate token revocation"
            ]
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
});
