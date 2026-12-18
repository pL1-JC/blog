// post stub
window.PL1_POSTS.push({
  slug: "post-slug",
  title: "Post title",
  subtitle: "Short subtitle.",
  date: "2026-12-20",
  readTime: "6 min read",
  category: ["THREAT HUNTING", "WRITE-UP"], // WRITE-UP | THREAT HUNTING | CTF | KC7 | RANDOM
  mitre: ["T1074.001"],
  summary: "Short summary for the index.",
  sections: [
    {
      id: "notes",
      heading: "Notes",
      blocks: [
        {
          type: "p",
          text: "Body text. Supports **bold** and `code`."
        },
        {
          type: "callout",
          variant: "note", // note | warning | tip
          label: "NOTE",
          text: "Optional callout."
        },
        {
          type: "code",
          language: "kql", // kql | yaml | python | yara | json | bash
          title: "query.kql",
          code: `DeviceEvents
| where Timestamp > ago(7d)
| take 10`
        }
      ]
    }
  ]
});
