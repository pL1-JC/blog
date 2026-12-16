/**
 * Post: Hypothesis-Driven Hunting for Source Code & IP Theft: Git Clone Bursts, PAT Abuse & Personal Remotes
 */
window.PL1_POSTS.push({
  slug: "hunting-insider-source-code-theft",
  title: "Hypothesis-Driven Hunting for Source Code & IP Theft: Git Clone Bursts, PAT Abuse & Personal Remotes",
  subtitle: "How malicious or departing developers quietly harvest proprietary repositories, and how to detect out-of-scope cloning, token minting, and external `git push` activity.",
  date: "2026-09-14",
  readTime: "9 min read",
  category: "THREAT HUNTING",
  mitre: ["T1213.003", "T1528", "T1567.002", "T1074.001"],
  summary: "Engineering teams clone repos constantly, making static download rules useless. By hunting per-developer repository breadth, personal access token creation, and external git remotes, you can catch IP theft without slowing down developers.",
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
            [
              "Git / SCM Audit Log",
              "Developer clones > 4x their 30-day distinct repository count",
              "Check if cloned repos belong to outside business units"
            ],
            [
              "IAM / SCM Tokens",
              "New long-lived PAT created with `repo` / `read_repository` scope",
              "Correlate with clone burst from non-corporate or VPN-exit IP"
            ],
            [
              "Endpoint Process",
              "`git remote add` or `git push --mirror` to external host",
              "Compare remote URL against approved corporate SCM domains"
            ],
            [
              "Filesystem / Archive",
              "Scripting `Remove-Item .git` or compressing `src/` trees into `%TEMP%`",
              "Stripping `.git` history before upload is a classic staging step"
            ]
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
});
