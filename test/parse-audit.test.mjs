import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";

import {
  extractAgentDiscoveryLinks,
  extractVisibleText,
  formatJson,
  formatMarkdown,
  formatSarif,
  formatText,
  hasHeaderNoindex,
  hasMetaNoindex,
  isCrawlerAllowed,
  runAudit,
  validateAuditUrl,
} from "../src/audit.mjs";
import { fetchFreeParseSnapshot, normalizeDomain } from "../src/parse-free.mjs";
import {
  PR_COMMENT_MARKER,
  runGithubAction,
  upsertPullRequestComment,
} from "../bin/github-action.mjs";
import { main, parseArgs } from "../bin/parse-audit.mjs";
import { readFileSync } from "node:fs";

const tempDirs = [];
const servers = [];

function makeTempDir() {
  const dir = mkdtempSync(path.join(os.tmpdir(), "parse-audit-test-"));
  tempDirs.push(dir);
  return dir;
}

async function startServer(handler) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  servers.push(server);
  const { port } = server.address();
  return `http://127.0.0.1:${port}`;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop(), { recursive: true, force: true });
  }
  while (servers.length > 0) {
    const server = servers.pop();
    await new Promise((resolve) => server.close(resolve));
  }
});

const LONG_BODY =
  "Fieldset provides developer-first observability, audit trails, and structured verification across distributed teams. ".repeat(
    8,
  );

describe("RFC 9309 robots.txt AI search crawler rules", () => {
  it("flags blocked AI search crawlers while ignoring training-only bots like GPTBot and ClaudeBot", () => {
    const robots = [
      "User-agent: GPTBot",
      "Disallow: /",
      "",
      "User-agent: ClaudeBot",
      "Disallow: /",
      "",
      "User-agent: OAI-SearchBot",
      "Allow: /",
      "",
      "User-agent: PerplexityBot",
      "Disallow: /pricing",
    ].join("\n");

    assert.equal(isCrawlerAllowed(robots, "OAI-SearchBot", "/"), true);
    assert.equal(isCrawlerAllowed(robots, "Googlebot", "/"), true);
    assert.equal(isCrawlerAllowed(robots, "PerplexityBot", "/"), true);
    assert.equal(isCrawlerAllowed(robots, "PerplexityBot", "/pricing"), false);
    assert.equal(isCrawlerAllowed(robots, "Claude-SearchBot", "/"), true);
  });

  it("prefers longest matching rule, breaks ties in favor of Allow, and handles hostile wildcard rules in linear time (ReDoS-safe)", () => {
    const robots = [
      "User-agent: *",
      "Disallow: /docs",
      "Allow: /docs/public",
      "Disallow: /same",
      "Allow: /same",
      `Disallow: /${"a*".repeat(25)}b$`,
    ].join("\n");
    const started = Date.now();
    assert.equal(
      isCrawlerAllowed(robots, "OAI-SearchBot", `/${"a".repeat(80)}c`),
      true,
    );
    assert.ok(Date.now() - started < 200);
    assert.equal(
      isCrawlerAllowed(robots, "OAI-SearchBot", "/docs/private"),
      false,
    );
    assert.equal(
      isCrawlerAllowed(robots, "OAI-SearchBot", "/docs/public/a"),
      true,
    );
    assert.equal(isCrawlerAllowed(robots, "OAI-SearchBot", "/same"), true);

    const wildcardPrefixRobots = [
      "User-agent: *",
      "Disallow: /*.pdf",
      "Disallow: /foo*bar",
      "Disallow: /*.json$",
    ].join("\n");
    assert.equal(
      isCrawlerAllowed(
        wildcardPrefixRobots,
        "OAI-SearchBot",
        "/guide.pdf?download=1",
      ),
      false,
    );
    assert.equal(
      isCrawlerAllowed(wildcardPrefixRobots, "OAI-SearchBot", "/foobar/baz"),
      false,
    );
    assert.equal(
      isCrawlerAllowed(wildcardPrefixRobots, "OAI-SearchBot", "/data.json?v=1"),
      true,
    );
    assert.equal(
      isCrawlerAllowed(wildcardPrefixRobots, "OAI-SearchBot", "/data.json"),
      false,
    );
  });
});

describe("HTML, X-Robots-Tag, and RFC 8288 discovery helpers", () => {
  it("strips scripts/styles (including whitespace before >) and measures visible non-JS text", () => {
    const html = `<html><head><style>.a{color:red}</style ><script>window.x=1</script ></head><body><h1>Hello &amp; Welcome</h1><p>${LONG_BODY}</p></body></html>`;
    const visible = extractVisibleText(html);
    assert.ok(visible.includes("Hello & Welcome"));
    assert.ok(!visible.includes("window.x"));
    assert.ok(visible.length >= 500);
  });

  it("detects AI search bot meta/header noindex while ignoring training-only X-Robots-Tag", () => {
    assert.equal(
      hasMetaNoindex('<meta name="OAI-SearchBot" content="noindex">'),
      true,
    );
    assert.equal(
      hasMetaNoindex('<meta name="GPTBot" content="noindex">'),
      false,
    );
    assert.equal(hasHeaderNoindex("GPTBot: noindex"), false);
    assert.equal(hasHeaderNoindex("GPTBot: nofollow, noindex"), false);
    assert.equal(hasHeaderNoindex("GPTBot: noindex, Googlebot: noindex"), true);
    assert.equal(hasHeaderNoindex("max-snippet:-1, noindex"), true);
    assert.equal(hasHeaderNoindex("OAI-SearchBot: noindex"), true);
    assert.equal(hasHeaderNoindex("noindex, nofollow"), true);
  });

  it("extracts agent discovery links from HTML <link> and RFC 8288 Link headers without matching quoted params or broken escapes", () => {
    const html = `<link rel="mcp api-catalog" href="/.well-known/mcp/server-card.json">`;
    const linkHeader = `</ignored>; title="foo; rel=mcp", </.well-known/agent-card.json>; title="Agents\\\\"; rel="agent-card", </llms.txt>; rel=llms-txt`;
    const links = extractAgentDiscoveryLinks(html, linkHeader);
    assert.deepEqual(links, [
      { source: "html", rel: "mcp", href: "/.well-known/mcp/server-card.json" },
      {
        source: "html",
        rel: "api-catalog",
        href: "/.well-known/mcp/server-card.json",
      },
      {
        source: "header",
        rel: "agent-card",
        href: "/.well-known/agent-card.json",
      },
      { source: "header", rel: "llms-txt", href: "/llms.txt" },
    ]);
  });

  it("rejects non-HTTP schemes and private hosts unless explicitly opted in", () => {
    assert.throws(() => validateAuditUrl("file:///etc/passwd"));
    assert.throws(() =>
      validateAuditUrl("http://169.254.169.254/latest/meta-data"),
    );
    assert.throws(() => validateAuditUrl("http://127.0.0.1:8080/"));
    assert.throws(() => validateAuditUrl("http://[fc00::1]/"));
    assert.throws(() => validateAuditUrl("http://[fe80::1]/"));
    assert.equal(validateAuditUrl("https://fda.gov/").hostname, "fda.gov");
    assert.equal(validateAuditUrl("https://fcb.com/").hostname, "fcb.com");
    assert.equal(
      validateAuditUrl("http://127.0.0.1:8080/", { allowPrivateHosts: true })
        .hostname,
      "127.0.0.1",
    );
  });
});

describe("local directory & Do not claim offline audit", () => {
  it("passes a clean static build and uses word boundaries for Do not claim rules", async () => {
    const dir = makeTempDir();
    mkdirSync(path.join(dir, ".well-known/mcp"), { recursive: true });
    writeFileSync(
      path.join(dir, "index.html"),
      `<!doctype html><html><head><script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"Fieldset"}</script></head><body><main>Our product helps teams. ${LONG_BODY}</main></body></html>`,
    );
    writeFileSync(
      path.join(dir, "robots.txt"),
      "User-agent: GPTBot\nDisallow: /\n",
    );
    writeFileSync(
      path.join(dir, "llms.txt"),
      "# Fieldset\n\n> Developer observability platform.\n",
    );
    writeFileSync(
      path.join(dir, ".well-known/mcp/server-card.json"),
      JSON.stringify({ name: "fieldset", version: "1.0" }),
    );
    const rulesFile = path.join(dir, "do-not-claim.json");
    // "pro" must NOT falsely flag the word "product".
    writeFileSync(
      rulesFile,
      JSON.stringify({ doNotClaim: ["unlimited free seats", "pro"] }),
    );

    const report = await runAudit({
      dir,
      doNotClaimPath: rulesFile,
      brand: "fieldset.io",
      offline: true,
    });

    assert.equal(report.summary.errors, 0);
    assert.equal(report.summary.warnings, 0);
    assert.equal(report.summary.notes, 0);
    assert.equal(report.parseIndex.status, "offline");
    assert.ok(
      report.summary.discoveredEndpoints.includes(
        "/.well-known/mcp/server-card.json",
      ),
    );
  });

  it("reports robots blocks, noindex, thin non-JS HTML, bad JSON-LD, and Do not claim violations in SARIF v2.1.0", async () => {
    const dir = makeTempDir();
    writeFileSync(
      path.join(dir, "index.html"),
      `<!doctype html><html><head><meta name="robots" content="noindex,nofollow"><script type="application/ld+json">{bad json</script></head><body><div id="app">We offer unlimited free seats forever.</div></body></html>`,
    );
    writeFileSync(
      path.join(dir, "robots.txt"),
      "User-agent: OAI-SearchBot\nDisallow: /\nUser-agent: Claude-SearchBot\nDisallow: /\n",
    );
    const rulesFile = path.join(dir, "do-not-claim.txt");
    writeFileSync(rulesFile, "# Prohibited copy\n- unlimited free seats\n");

    const report = await runAudit({
      dir,
      doNotClaimPath: rulesFile,
      offline: true,
    });

    const ruleIds = report.findings.map((f) => f.ruleId);
    assert.ok(ruleIds.includes("parse-audit/robots-ai-search"));
    assert.ok(ruleIds.includes("parse-audit/noindex"));
    assert.ok(ruleIds.includes("parse-audit/visible-html"));
    assert.ok(ruleIds.includes("parse-audit/json-ld"));
    assert.ok(ruleIds.includes("parse-audit/llms-txt"));
    assert.ok(ruleIds.includes("parse-audit/do-not-claim"));
    assert.ok(report.summary.errors >= 5);

    const sarif = JSON.parse(formatSarif(report));
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].tool.driver.name, "parse-audit");
    assert.equal(sarif.runs[0].results.length, report.findings.length);

    const json = JSON.parse(formatJson(report));
    assert.equal(json.summary.errors, report.summary.errors);
  });
});

describe("live HTTP audit + free keyless Parse public-index integration", () => {
  it("audits a live site, sends real { subject } and array filter.brand payloads, and parses real check_brand + gap responses", async () => {
    const siteOrigin = await startServer((req, res) => {
      if (req.url === "/") {
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          Link: '</.well-known/mcp/server-card.json>; rel="mcp"',
        });
        res.end(
          `<!doctype html><html><head><script type="application/ld+json">{"@type":"WebSite","name":"Linear"}</script></head><body><main>${LONG_BODY}</main></body></html>`,
        );
        return;
      }
      if (req.url === "/robots.txt") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("User-agent: *\nAllow: /\n");
        return;
      }
      if (req.url === "/llms.txt") {
        res.writeHead(200, { "Content-Type": "text/markdown" });
        res.end(
          "# Linear\n\n> Issue tracking built for high-velocity teams.\n",
        );
        return;
      }
      if (req.url === "/.well-known/mcp.json") {
        res.writeHead(200, { "Content-Type": "text/html" });
        res.end("<!doctype html><html><body>SPA fallback</body></html>");
        return;
      }
      if (req.url === "/.well-known/mcp/server-card.json") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ name: "linear-mcp" }));
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });

    const parseCalls = [];
    const parseOrigin = await startServer(async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      parseCalls.push({ url: req.url, body });

      if (req.url === "/v1/tools/check_brand") {
        assert.deepEqual(body, { subject: "linear.app" });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            data: {
              kind: "measured",
              brand: { id: "brd_linear", name: "Linear", domain: "linear.app" },
              markets: [
                {
                  market: {
                    id: "mkt_agile",
                    name: "Agile Project and Issue Management Software",
                  },
                  share_named: { value: 0.68, answers: 4355 },
                  share_recommended: { value: 0.34, answers: 4355 },
                },
              ],
              rivals: {
                rows: [
                  { brand: { id: "brd_jira", name: "Jira" } },
                  { brand: { id: "brd_shortcut", name: "Shortcut" } },
                ],
              },
              agentReadiness: {
                headline: "Readable and retrieved; expand third-party proof",
              },
            },
            meta: { costCredits: 0 },
          }),
        );
        return;
      }

      if (
        req.url === "/v1/tools/search_cited_pages" &&
        body.pages === "third_party"
      ) {
        assert.deepEqual(body.filter, {
          brand: ["brd_linear"],
          brandRule: "not_named",
          market: ["mkt_agile"],
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            data: {
              rows: [
                {
                  url: "https://review.example/best-issue-trackers",
                  site: "review.example",
                  citations: 14,
                },
              ],
            },
          }),
        );
        return;
      }

      if (
        req.url === "/v1/tools/search_cited_pages" &&
        body.pages === "community"
      ) {
        assert.deepEqual(body.filter, {
          brand: ["brd_linear"],
          market: ["mkt_agile"],
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            data: {
              rows: [
                {
                  url: "https://www.reddit.com/r/softwareengineering/comments/abc/linear_vs_jira/",
                  site: "reddit.com",
                  communityPlatform: "reddit",
                  citations: 9,
                },
              ],
            },
          }),
        );
        return;
      }

      res.writeHead(404);
      res.end("{}");
    });

    const report = await runAudit({
      url: `${siteOrigin}/`,
      brand: "linear.app",
      allowPrivateHosts: true,
      parseApiOrigin: parseOrigin,
    });

    assert.equal(report.summary.errors, 0);
    assert.equal(report.summary.warnings, 0);
    assert.ok(
      report.summary.discoveredEndpoints.includes(
        "/.well-known/mcp/server-card.json",
      ),
    );
    assert.ok(
      !report.summary.discoveredEndpoints.includes("/.well-known/mcp.json"),
    );

    assert.equal(report.parseIndex.status, "ok");
    assert.equal(report.parseIndex.costCredits, 0);
    assert.equal(report.parseIndex.visibilityState, "measured");
    assert.equal(report.parseIndex.primaryMarket.mentionedRate, 0.68);
    assert.equal(report.parseIndex.primaryMarket.recommendedRate, 0.34);
    assert.deepEqual(report.parseIndex.competitors, ["Jira", "Shortcut"]);
    assert.equal(report.parseIndex.editorialGaps.length, 1);
    assert.equal(report.parseIndex.communityThreads.length, 1);
    assert.equal(parseCalls.length, 3);

    const text = formatText(report);
    assert.ok(text.includes("Mention rate: 68%"));
    assert.ok(text.includes("Recommendation rate: 34%"));
    assert.ok(text.includes("https://review.example/best-issue-trackers"));
    assert.ok(text.includes("reddit.com"));
    assert.ok(text.includes("npx -y @parse-gl/cli start"));
  });

  it("withholds percentage shares and skips extra gap calls when Parse index answers are below the 20-answer floor", async () => {
    let callCount = 0;
    const parseOrigin = await startServer((_req, res) => {
      callCount += 1;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          data: {
            kind: "thin",
            brand: { id: "brd_tiny", name: "TinyCo", domain: "tiny.example" },
            markets: [
              {
                market: { id: "mkt_dev", name: "Developer Tools" },
                share_named: { value: 0.55, answers: 11 },
                share_recommended: { value: 0.27, answers: 11 },
              },
            ],
          },
          meta: { costCredits: 0 },
        }),
      );
    });

    const snap = await fetchFreeParseSnapshot({
      domain: "https://www.tiny.example/pricing",
      origin: parseOrigin,
      includeGaps: true,
    });
    assert.equal(
      normalizeDomain("https://www.tiny.example/pricing"),
      "tiny.example",
    );
    assert.equal(snap.status, "ok");
    assert.equal(snap.visibilityState, "thin");
    assert.equal(snap.primaryMarket.meetsFloor, false);
    assert.equal(snap.primaryMarket.mentionedRate, null);
    assert.equal(snap.primaryMarket.recommendedRate, null);
    // Thin brands must not waste 2 extra gap requests.
    assert.equal(callCount, 1);
  });

  it("handles HTTP 429 rate-limit responses gracefully without crashing", async () => {
    const parseOrigin = await startServer((_req, res) => {
      res.writeHead(429, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          error: {
            code: "rate_limited",
            message: "Daily keyless allowance reached.",
            hint: "Sign in free to continue.",
          },
        }),
      );
    });

    const snap = await fetchFreeParseSnapshot({
      domain: "linear.app",
      origin: parseOrigin,
    });
    assert.equal(snap.status, "rate_limited");
    assert.equal(snap.httpStatus, 429);
    assert.ok(snap.message.includes("Daily keyless allowance reached."));
  });
});

describe("CLI argument parsing and exit codes", () => {
  it("accepts a bare domain as positional argument and defaults to HTTPS + keyless Parse lookup", () => {
    const parsed = parseArgs(["linear.app", "--format", "sarif", "--strict"]);
    assert.equal(parsed.url, "https://linear.app");
    assert.equal(parsed.brand, "linear.app");
    assert.equal(parsed.format, "sarif");
    assert.equal(parsed.strict, true);
    assert.equal(parsed.offline, false);
  });

  it("rejects unknown options and invalid formats", () => {
    assert.throws(() => parseArgs(["--bogus"]));
    assert.throws(() => parseArgs(["linear.app", "--format", "xml"]));
  });

  it("returns exit code 0 on passing offline audit, 1 on errors or --strict warnings, and 2 on invalid flags/files", async () => {
    const dir = makeTempDir();
    writeFileSync(
      path.join(dir, "index.html"),
      `<!doctype html><html><head><script type="application/ld+json">{"@type":"Organization","name":"Ok"}</script></head><body><main>${LONG_BODY}</main></body></html>`,
    );
    writeFileSync(path.join(dir, "robots.txt"), "User-agent: *\nAllow: /\n");

    const origOut = process.stdout.write.bind(process.stdout);
    const origErr = process.stderr.write.bind(process.stderr);
    let captured = "";
    process.stdout.write = (chunk) => {
      captured += String(chunk);
      return true;
    };
    process.stderr.write = () => true;
    try {
      const okCode = await main([
        "--dir",
        dir,
        "--offline",
        "--format",
        "json",
      ]);
      assert.equal(okCode, 0);
      assert.equal(JSON.parse(captured).summary.warnings, 1);

      captured = "";
      const strictCode = await main([
        "--dir",
        dir,
        "--offline",
        "--strict",
        "--format",
        "json",
      ]);
      assert.equal(strictCode, 1);

      const badFlagCode = await main(["--not-a-real-flag"]);
      assert.equal(badFlagCode, 2);

      const badSchemeCode = await main([
        "--url",
        "file:///etc/passwd",
        "--offline",
      ]);
      assert.equal(badSchemeCode, 2);

      writeFileSync(
        path.join(dir, "robots.txt"),
        "User-agent: OAI-SearchBot\nDisallow: /\n",
      );
      captured = "";
      const errCode = await main([
        "--dir",
        dir,
        "--offline",
        "--format",
        "sarif",
      ]);
      assert.equal(errCode, 1);
      assert.equal(JSON.parse(captured).version, "2.1.0");
    } finally {
      process.stdout.write = origOut;
      process.stderr.write = origErr;
    }
  });
});

describe("GitHub Action, Markdown output, and rivals.market alignment", () => {
  it("aligns primaryMarket and editorial gap filter with data.rivals.market.id", async () => {
    const calls = [];
    const mockFetcher = async (url, init) => {
      const body = JSON.parse(init.body);
      calls.push({ url: String(url), body });
      if (String(url).endsWith("/v1/tools/check_brand")) {
        return new Response(
          JSON.stringify({
            data: {
              kind: "measured",
              brand: { id: "brd_1", name: "Acme", domain: "acme.io" },
              markets: [
                {
                  market: { id: "mkt_broad", name: "Broad Category" },
                  answers: 500,
                  share_named: { value: 0.05 },
                  share_recommended: { value: 0.02 },
                },
                {
                  market: { id: "mkt_focused", name: "Focused Category" },
                  answers: 100,
                  share_named: { value: 0.45 },
                  share_recommended: { value: 0.31 },
                },
              ],
              rivals: {
                market: { id: "mkt_focused", name: "Focused Category" },
                rows: [{ brand: { name: "RivalCo" } }],
              },
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({
          data: {
            rows: [
              {
                url: "https://guides.example/best-focused",
                title: "Best Focused",
                answers: 8,
              },
            ],
          },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    };

    const snap = await fetchFreeParseSnapshot({
      domain: "acme.io",
      fetcher: mockFetcher,
    });
    assert.equal(snap.status, "ok");
    assert.equal(snap.primaryMarket.id, "mkt_focused");
    assert.equal(snap.primaryMarket.name, "Focused Category");
    assert.equal(snap.primaryMarket.mentionedRate, 0.45);
    const editorialCall = calls.find((c) => c.body?.pages === "third_party");
    assert.deepEqual(editorialCall.body.filter.market, ["mkt_focused"]);
    assert.equal(editorialCall.body.filter.brandRule, "not_named");
  });

  it("renders Markdown report and runs GitHub Action with summary, outputs, SARIF, and sticky PR comments", async () => {
    const dir = makeTempDir();
    writeFileSync(
      path.join(dir, "index.html"),
      `<!doctype html><html><head><script type="application/ld+json">{"@type":"Organization","name":"Ok"}</script></head><body><main>${LONG_BODY}</main></body></html>`,
    );
    writeFileSync(path.join(dir, "robots.txt"), "User-agent: *\nAllow: /\n");
    writeFileSync(
      path.join(dir, "llms.txt"),
      "# Acme\n\n> Developer observability platform and documentation index.\n",
    );
    mkdirSync(path.join(dir, ".well-known", "mcp"), { recursive: true });
    writeFileSync(
      path.join(dir, ".well-known", "mcp", "server-card.json"),
      JSON.stringify({ name: "ok" }),
    );

    const summaryFile = path.join(dir, "summary.md");
    const outputFile = path.join(dir, "github-output.txt");
    const sarifFile = path.join(dir, "out", "audit.sarif");
    const eventFile = path.join(dir, "event.json");
    writeFileSync(
      eventFile,
      JSON.stringify({ pull_request: { number: 42 } }),
      "utf8",
    );

    const ghComments = [];
    const ghApiUrl = await startServer((req, res) => {
      let raw = "";
      req.on("data", (chunk) => {
        raw += chunk;
      });
      req.on("end", () => {
        if (
          req.method === "GET" &&
          req.url?.startsWith("/repos/acme/web/issues/42/comments")
        ) {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(ghComments));
          return;
        }
        if (
          req.method === "POST" &&
          req.url === "/repos/acme/web/issues/42/comments"
        ) {
          const parsed = JSON.parse(raw);
          const item = { id: 901, body: parsed.body };
          ghComments.push(item);
          res.writeHead(201, { "content-type": "application/json" });
          res.end(JSON.stringify(item));
          return;
        }
        if (
          req.method === "PATCH" &&
          req.url === "/repos/acme/web/issues/comments/901"
        ) {
          const parsed = JSON.parse(raw);
          ghComments[0].body = parsed.body;
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(ghComments[0]));
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });

    const baseEnv = {
      INPUT_DIR: dir,
      INPUT_BRAND: "acme.io",
      INPUT_OFFLINE: "true",
      INPUT_SARIF_FILE: sarifFile,
      INPUT_COMMENT_ON_PR: "true",
      GITHUB_TOKEN: "ghs_test_token",
      GITHUB_REPOSITORY: "acme/web",
      GITHUB_EVENT_PATH: eventFile,
      GITHUB_STEP_SUMMARY: summaryFile,
      GITHUB_OUTPUT: outputFile,
      GITHUB_API_URL: ghApiUrl,
    };

    const code1 = await runGithubAction({
      env: baseEnv,
      stdout: () => {},
      stderr: () => {},
    });
    assert.equal(code1, 0);
    assert.equal(ghComments.length, 1);
    assert.ok(ghComments[0].body.includes(PR_COMMENT_MARKER));
    assert.ok(
      ghComments[0].body.includes(
        "Parse AI-Visibility & Readiness Audit (acme.io)",
      ),
    );
    assert.ok(
      ghComments[0].body.includes(
        "https://parse.gl/register?from=agent&brand=acme.io",
      ),
    );
    assert.ok(
      readFileSync(summaryFile, "utf8").includes(
        "All checked AI-readability rules passed",
      ),
    );
    assert.ok(readFileSync(outputFile, "utf8").includes("errors=0"));
    assert.equal(JSON.parse(readFileSync(sarifFile, "utf8")).version, "2.1.0");

    // Second run updates the existing sticky comment rather than duplicating it.
    const code2 = await runGithubAction({
      env: baseEnv,
      stdout: () => {},
      stderr: () => {},
    });
    assert.equal(code2, 0);
    assert.equal(ghComments.length, 1);

    // Pagination: when a PR already has 100 comments on page 1, find & PATCH
    // the sticky comment on page 2 instead of posting a duplicate.
    const patchedBodies = [];
    const pagedRes = await upsertPullRequestComment({
      body: "Updated audit body",
      repo: "acme/web",
      prNumber: 99,
      token: "ghs_test",
      apiUrl: "https://api.github.test",
      fetcher: async (url, init) => {
        const parsedUrl = new URL(String(url));
        const page = parsedUrl.searchParams.get("page");
        if ((!init?.method || init.method === "GET") && page === "1") {
          const filler = Array.from({ length: 100 }, (_, i) => ({
            id: i + 1,
            body: `unrelated comment ${i + 1}`,
          }));
          return new Response(JSON.stringify(filler), { status: 200 });
        }
        if ((!init?.method || init.method === "GET") && page === "2") {
          return new Response(
            JSON.stringify([{ id: 555, body: `${PR_COMMENT_MARKER}\nold` }]),
            { status: 200 },
          );
        }
        if (
          init?.method === "PATCH" &&
          parsedUrl.pathname.endsWith("/issues/comments/555")
        ) {
          patchedBodies.push(JSON.parse(init.body).body);
          return new Response(JSON.stringify({ id: 555 }), { status: 200 });
        }
        throw new Error(`Unexpected request: ${init?.method ?? "GET"} ${url}`);
      },
    });
    assert.equal(pagedRes.ok, true);
    assert.equal(pagedRes.action, "updated");
    assert.equal(pagedRes.commentId, 555);
    assert.equal(patchedBodies.length, 1);

    // Format helper directly emits Markdown.
    const report = await runAudit({ dir, brand: "acme.io", offline: true });
    assert.ok(
      formatMarkdown(report).includes(
        "curl -s https://agent.parse.gl/check/acme.io",
      ),
    );

    // Security invariant: action.yml never interpolates ${{ inputs.* }} inside run: blocks.
    const actionYaml = readFileSync(
      path.resolve(
        path.dirname(new URL(import.meta.url).pathname),
        "../action.yml",
      ),
      "utf8",
    );
    const runLines = actionYaml
      .split(/\r?\n/u)
      .filter((line) => /^\s*run:/u.test(line));
    assert.ok(runLines.length > 0);
    for (const line of runLines) {
      assert.equal(
        line.includes("${{"),
        false,
        `Unsafe interpolation in run line: ${line}`,
      );
    }
  });
});

describe("a page that cannot be read", () => {
  it("is reported as not read, and the GitHub Action finishes", async () => {
    const summaryPath = path.join(makeTempDir(), "summary.md");
    const fetcher = async () => new Response("no", { status: 403 });
    const report = await runAudit({
      url: "https://acme.example/pricing",
      offline: true,
      allowPrivateHosts: true,
      fetcher,
    });
    assert.equal(report.summary.visibleChars, null);
    assert.match(formatMarkdown(report), /Visible non-JS text:\*\* not read/u);

    await runGithubAction({
      env: {
        INPUT_URL: "https://acme.example/pricing",
        INPUT_OFFLINE: "true",
        INPUT_ALLOW_PRIVATE: "true",
        GITHUB_STEP_SUMMARY: summaryPath,
      },
      fetcher,
      stdout: () => {},
      stderr: () => {},
    });
    assert.match(readFileSync(summaryPath, "utf8"), /not read/u);
  });
});
