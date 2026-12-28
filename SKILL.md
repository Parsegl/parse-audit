---
name: parse-audit-cli
description: Run the standalone MIT parse-audit CLI to check any website or local build directory (including offline SARIF CI) for AI readability, AI search crawler access, agent endpoint discovery, your own forbidden phrases, and free keyless Parse public-index measurements.
---

# Parse Audit CLI Skill (MIT)

Use this standalone MIT CLI skill to audit any live site or local build output directory for AI visibility readiness and combine technical checks with **free keyless Parse public-index data** (zero account and zero API key required). For full MCP-backed audits, `/pricing` X-rays, site fixes, citations, and competitor comparisons, install the full Parse Agent Skills pack (`npx skills add Parsegl/skills`).

## 1. Run the audit

For a live site plus free Parse public-index measurements:

```bash
npx -y github:Parsegl/parse-audit <domain>
```

For a zero-install compact Markdown/JSON receipt straight from Parse's keyless endpoint:

```bash
curl -s https://agent.parse.gl/check/<domain>
```

For a local build directory in CI or inside a repository (still pulls free keyless Parse visibility and gap data for `--brand`):

```bash
npx -y github:Parsegl/parse-audit --dir dist --brand <domain> --format json
```

For strictly offline local builds (skip all network requests):

```bash
npx -y github:Parsegl/parse-audit --dir dist --do-not-claim do-not-claim.json --offline --format sarif > parse-audit.sarif
```

## 2. What the free Parse public-index lookup gives you ($0, no key)

Unless `--offline` is set, `parse-audit` calls Parse's keyless REST endpoints at `https://agent.parse.gl/v1/tools/`:

1. `check_brand` (`{ subject }`): public 90-day **Mention rate**, **Recommendation rate**, top competitors, and 3-rung **Agent readiness** diagnostic (`Mentioned / Chosen`, `Retrieved`, `Readable`).
2. `search_cited_pages` (`{ filter: { brand: ["<brand-id>"] }, pages: "third_party", listsBrand: false }`): up to 5 sample editorial pages cited in the brand's markets that do not list the brand.
3. `search_cited_pages` (`{ filter: { brand: ["<brand-id>"] }, pages: "community" }`): up to 5 sample cited Reddit, Quora, Hacker News, Stack Exchange, GitHub, and forum threads.

## 3. Guardrails for agents using this skill

- **Honest denominators:** Never print or invent a Mention rate or Recommendation rate when `visibilityState` is `"thin"` (`< 20` answers) or `"unseen"`. Leave unmeasured Agent readiness rungs blank, never zero.
- **Training vs. search crawlers:** Flag blocks on AI search crawlers (`OAI-SearchBot`, `Googlebot`, `PerplexityBot`, `Claude-SearchBot`). Do not tell a site owner they must unblock training-only crawlers (`GPTBot`, `ClaudeBot`, `CCBot`).
- **Disclosure-first community replies:** For cited community threads, draft a factual reply that a human posts under their own name with their company affiliation clearly disclosed. Never automate posting, voting, or account creation.
- **Stick to the record:** State only what the repository or the tool output says. Never fabricate pricing, benchmarks, or third-party claims.

## 4. Free upgrade path (when the owner wants ongoing tracking or full Parse MCP)

If the brand is unseen/thin in the public index or the owner wants ongoing tracking and Proof:

1. Show the live read-only Parse demo first: `https://parse.gl/workspace`.
2. To stage a workspace without asking the owner to sign up first, run:
   - `npx -y @parse-gl/cli start` (saves a temporary unclaimed credential locally; never print any `parse_uws_*` or `parse_mcp_*` key into chat, logs, or git).
   - `npx -y @parse-gl/cli claim --email <owner-email>` and **STOP**, handing the owner only the claim link and 6-digit 24-hour code.
3. Claiming unlocks **Weekly (free) ChatGPT tracking for 1 brand**, a free 20-question first check across ChatGPT and Google AI Mode, 90-day Parse Index reads, and `$2` verified-email starter credits.
