/**
 * Post: Hunting Internal Snooping & Legitimate-Access Abuse: Catching Unauthorized Lookups on VIP, HR & Customer Records
 */
window.PL1_POSTS.push({
  slug: "hunting-insider-snooping-database-abuse",
  title: "Hunting Internal Snooping & Legitimate-Access Abuse: Catching Unauthorized Lookups on VIP, HR & Customer Records",
  subtitle: "The hardest insider problem: authorized employees using valid credentials to snoop on coworkers, VIPs, or customer databases, and how peer-group anomaly hunting exposes them.",
  date: "2026-08-22",
  readTime: "8 min read",
  category: "THREAT HUNTING",
  mitre: ["T1213", "T1078.002", "T1530"],
  summary: "No malware, no exploit, no exfil tool, just an employee querying records they are technically permitted to view without a business need. Here is how to hunt snooping via sequential enumeration, off-hours lookups, and Python peer-group z-scores.",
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
            [
              "VIP / Co-worker Curiosity",
              "Employee queries record sharing last name, postal code, or VIP flag",
              "Legitimate support queues are assigned, not self-selected by personal relation"
            ],
            [
              "List Harvesting",
              "High ratio of distinct customer IDs viewed vs. tickets/cases updated",
              "Normal agents read 1 to 3 profiles per ticket; harvesters browse hundreds with zero edits"
            ],
            [
              "Sequential Scraping",
              "Monotonic or rapid pagination across `customer_id` / `employee_id`",
              "Indicates manual or scripted enumeration of a directory"
            ],
            [
              "Peer-Group Outlier",
              "User's daily record views > 3.5x MAD above same-department peers",
              "Self-normalizes for high-volume teams vs. low-volume back-office roles"
            ]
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
});
