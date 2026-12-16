/**
 * Post: Detecting Privileged Insider Abuse: Shadow Admin Accounts, Quiet ACL Backdoors & Audit Tampering
 */
window.PL1_POSTS.push({
  slug: "detecting-privileged-insider-shadow-access",
  title: "Detecting Privileged Insider Abuse: Shadow Admin Accounts, Quiet ACL Backdoors & Audit Tampering",
  subtitle: "When a malicious insider already holds administrative privileges, traditional perimeter alerts stay silent. Here is how to detect hidden delegation, rogue service-principal secrets, and log-clearing.",
  date: "2026-10-29",
  readTime: "9 min read",
  category: "DETECTIONS",
  mitre: ["T1098.001", "T1136.003", "T1070.001", "T1098.002"],
  summary: "Privileged employees looking to retain access after termination, or read sensitive executive mail, rarely create obvious Domain Admins. They plant app secrets, grant silent mailbox delegation, and wipe local audit trails.",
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
            [
              "Entra ID / OAuth",
              "Adding a new client secret/certificate to an existing Service Principal",
              "Creates non-interactive API persistence that survives user offboarding"
            ],
            [
              "Exchange / Mail",
              "`Add-MailboxPermission` with `-AutoMapping $false` or hidden inbox rule",
              "Lets an admin read sensitive mail without triggering Outlook UI clues"
            ],
            [
              "Active Directory",
              "Modifying ACLs (`WriteDacl`/`GenericAll`) on OU/AdminSDHolder",
              "Grants future privilege escalation without visible group membership"
            ],
            [
              "Endpoint / EventLog",
              "`wevtutil cl`, `Clear-EventLog`, or `auditpol /set /subcategory:... /success:disable`",
              "Direct attempt by an insider to blind forensic reconstruction"
            ]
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
});
