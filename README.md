# Plugin Safety Check

Public GitHub repository scanner for AI plugins, MCP servers, and agent skills. It explains possible capabilities with file and line evidence. Results are a review aid, not a safety certification.

## Delivery plan

1. Accept an exact public GitHub repository URL, resolve its default branch to an immutable commit, and inspect source, configuration, SKILL.md, and hooks.
2. Detect filesystem, credentials, network, command execution, and installation behavior. Show line evidence with likely secrets redacted.
3. Show GitHub owner and repository provenance signals. Account dates are clues, not verified identity. Owner change history is unavailable in the MVP.
4. Compare a fresh scan to the last report saved in this browser. Durable history, alerts, approval lists, and install blocking require a later backend.
5. Harden with test fixtures, Unicode and obfuscation coverage, GitHub API handling, webhook update ingestion, and organization policy.

## Architecture and limits

Static HTML/CSS/JavaScript UI and a Vercel Node API at /api/scan. The API uses the public GitHub REST API, never runs repository code, and scans at most 60 candidate files, 180 KB each, 1 MB in total. Skipped, oversized, binary, or failed files make coverage incomplete. GitHub API rate limits apply. Pattern matching cannot prove safety or detect every behavior. No plugin installation, blocking, or continuous monitoring occurs.
