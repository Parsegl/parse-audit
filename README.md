# parse-audit (MIT)

Zero-dependency AI-readability, agent-endpoint, and **free keyless Parse public-index** auditor for websites, CI pipelines, and coding agents.

## Quickstart

Audit any live site and pull its free Parse public-index snapshot (Mention rate, Recommendation rate, Agent readiness rungs, top competitors, editorial gap pages, and cited community threads) with **no account and no API key**:

```bash
npx -y github:Parsegl/parse-audit linear.app
```

Or pull a zero-install compact Markdown/JSON receipt straight from Parse's keyless endpoint:

```bash
curl -s https://agent.parse.gl/check/linear.app
```

Audit a local build output directory before deploy (with SARIF v2.1.0 output for GitHub Code Scanning):

```bash
npx -y github:Parsegl/parse-audit --dir dist --brand acme.com --format sarif > parse-audit.sarif
```

Run strictly offline in air-gapped CI:

```bash
npx -y github:Parsegl/parse-audit --dir dist --do-not-claim do-not-claim.json --offline
```

## GitHub Action (zero API key, zero npm install)

Drop `Parsegl/parse-audit` into any repository workflow to audit `robots.txt`, `/llms.txt`, non-JS readability, JSON-LD, and Parse's keyless public index on pull requests:

```yaml
name: AI Visibility Audit
on:
  pull_request:
    paths: ["public/robots.txt", "public/llms.txt", "app/**", "src/**"]

permissions:
  contents: read
  pull-requests: write

jobs:
  parse-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Parsegl/parse-audit@main
        with:
          domain: linear.app
          comment-on-pr: true
```

Pass `dir: dist` to audit a local build directory alongside `brand: yourdomain.com`, or `sarif-file: parse-audit.sarif` for GitHub Code Scanning.

## What it checks

1. **AI search crawlers (`robots.txt`)**: RFC 9309 check for `OAI-SearchBot`, `Googlebot`, `PerplexityBot`, and `Claude-SearchBot` (training-only bots like `GPTBot`, `ClaudeBot`, and `CCBot` are intentionally not flagged).
2. **Indexing blocks**: `<meta name="robots" content="noindex">` and HTTP `X-Robots-Tag: noindex`.
3. **Non-JS readability**: Requires at least 500 characters of visible text without executing JavaScript.
4. **`/llms.txt`**: Checks presence and non-empty Markdown content (rejecting HTML soft-404s).
5. **JSON-LD structured data**: Parses `<script type="application/ld+json">` and flags malformed JSON or missing structured data.
6. **Agent endpoint discovery**: Inspects `/.well-known/mcp/server-card.json`, `/.well-known/mcp.json`, `/.well-known/agent-card.json`, HTML `<link rel="...">`, and RFC 8288 HTTP `Link` headers (`mcp`, `agent-card`, `llms-txt`, `api-catalog`).
7. **Forbidden phrases (optional)**: Pass `--do-not-claim <file.json|txt>`, a file of yours, to fail builds that say one. Without it no phrase is checked.

## Built-in free Parse usage ($0, keyless)

Unless `--offline` is passed, `parse-audit` queries Parse's public logged-out REST endpoints at `https://agent.parse.gl/v1/tools/`:

- `check_brand` (`{ subject }`) for 90-day Mention rate, Recommendation rate (only when at least 20 answers exist), top competitors, and 3-rung Agent readiness.
- `search_cited_pages` (`{ filter: { brand: [brandId] }, pages: "third_party", listsBrand: false }`) for up to 5 sample cited editorial pages omitting the brand.
- `search_cited_pages` (`{ filter: { brand: [brandId] }, pages: "community" }`) for up to 5 sample cited Reddit, Quora, Hacker News, Stack Exchange, GitHub, and forum threads.

Want ongoing weekly tracking or full Issues and Proof?

- Inspect curated live brand workspaces read-only at [parse.gl/workspace](https://parse.gl/workspace).
- Stage a free unclaimed workspace from your terminal or coding agent with `npx -y @parse-gl/cli start` and `npx -y @parse-gl/cli claim --email <you>` (Weekly ChatGPT tracking for 1 brand is free).
- Read the agent onboarding guide at [parse.gl/docs/onboard-with-your-agent](https://parse.gl/docs/onboard-with-your-agent).

## Use as an Agent Skill

Copy `SKILL.md` into your coding agent's skills directory (Claude Code, Cursor, Codex, OpenCode, or Antigravity).

## License

MIT. See [LICENSE](./LICENSE).
