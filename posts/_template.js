/**
 * Starter template for adding a new blog post.
 * 1. Copy this file to `posts/<your-slug>.js`
 * 2. Fill in the fields below
 * 3. Add `<script src="posts/<your-slug>.js" defer></script>` to `index.html`
 */
window.PL1_POSTS.push({
  slug: "my-new-post-slug",
  title: "Post Title Here",
  subtitle: "One-sentence summary of what this post covers.",
  date: "2026-12-20",
  readTime: "6 min read",
  category: ["INSIDER THREAT", "DETECTIONS"], // string or array: INSIDER THREAT | DETECTIONS | THREAT HUNTING | WRITE-UP | RANDOM
  mitre: ["T1074.001"],
  summary: "Short preview shown on the homepage post list.",
  sections: [
    {
      id: "overview",
      heading: "01. Overview",
      blocks: [
        {
          type: "p",
          text: "Write your paragraph here. Supports **bold** and `inline code`."
        },
        {
          type: "callout",
          variant: "note", // note | warning | tip
          label: "NOTE",
          text: "Optional callout block."
        },
        {
          type: "code",
          language: "kql", // kql | yaml | python | yara | json
          title: "example_query.kql",
          code: `DeviceEvents
| where Timestamp > ago(7d)
| take 10`
        }
      ]
    }
  ]
});
