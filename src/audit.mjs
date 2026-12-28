import { existsSync, readFileSync } from "node:fs";
import path from "node:path";

import {
  DEFAULT_PARSE_API_ORIGIN,
  fetchFreeParseSnapshot,
  normalizeDomain,
} from "./parse-free.mjs";

export const PROBE_MIN_VISIBLE_CHARS = 500;
const MAX_FETCH_BYTES = 2 * 1024 * 1024;
const MAX_ROBOTS_RULES = 5_000;
const MAX_ROBOTS_RULE_LENGTH = 2_048;

/** AI search crawlers required for answer-engine retrieval (training-only bots
 * like GPTBot, ClaudeBot, and CCBot are intentionally excluded). */
export const AI_SEARCH_CRAWLERS = [
  { token: "OAI-SearchBot", engine: "ChatGPT" },
  { token: "Googlebot", engine: "Google AI Mode" },
  { token: "PerplexityBot", engine: "Perplexity" },
  { token: "Claude-SearchBot", engine: "Claude" },
];

const NOINDEX_META_NAMES = new Set([
  "robots",
  "googlebot",
  "oai-searchbot",
  "chatgpt-user",
  "perplexitybot",
  "claude-searchbot",
]);

export const AGENT_DISCOVERY_PATHS = [
  "/.well-known/mcp.json",
  "/.well-known/mcp/server-card.json",
  "/.well-known/agent-card.json",
];

export const AGENT_DISCOVERY_RELS = new Set([
  "mcp",
  "agent-card",
  "llms-txt",
  "api-catalog",
]);

export const AUDIT_RULES = {
  "parse-audit/http-status": {
    id: "parse-audit/http-status",
    shortDescription: "Target URL must return HTTP 2xx",
    defaultLevel: "error",
  },
  "parse-audit/robots-ai-search": {
    id: "parse-audit/robots-ai-search",
    shortDescription: "Allow AI search crawlers in robots.txt",
    defaultLevel: "error",
  },
  "parse-audit/noindex": {
    id: "parse-audit/noindex",
    shortDescription:
      "Do not set noindex on public pages meant for AI retrieval",
    defaultLevel: "error",
  },
  "parse-audit/visible-html": {
    id: "parse-audit/visible-html",
    shortDescription:
      "Serve at least 500 characters of visible text without executing JavaScript",
    defaultLevel: "error",
  },
  "parse-audit/llms-txt": {
    id: "parse-audit/llms-txt",
    shortDescription: "Publish a non-empty /llms.txt index for language models",
    defaultLevel: "warning",
  },
  "parse-audit/json-ld": {
    id: "parse-audit/json-ld",
    shortDescription: "Include valid JSON-LD structured data",
    defaultLevel: "warning",
  },
  "parse-audit/agent-discovery": {
    id: "parse-audit/agent-discovery",
    shortDescription:
      "Expose an agent or MCP discovery document or link relation",
    defaultLevel: "note",
  },
  "parse-audit/do-not-claim": {
    id: "parse-audit/do-not-claim",
    shortDescription: "Audited content must not say a forbidden phrase",
    defaultLevel: "error",
  },
};

/* ── Linear-time RFC 9309 robots.txt evaluation (ReDoS-safe) ─────────────── */

function parseRobots(text) {
  const groups = [];
  let current = null;
  let lastWasAgent = false;
  let totalRules = 0;

  for (const rawLine of text.split(/\r?\n/u)) {
    const line = rawLine.replace(/#.*$/u, "").trim();
    const match = /^([A-Za-z-]+)\s*:\s*(.*)$/u.exec(line);
    if (!match) continue;
    const field = match[1].toLowerCase();
    const value = match[2].trim();
    if (field === "user-agent") {
      if (!current || !lastWasAgent) {
        current = { agents: [], rules: [] };
        groups.push(current);
      }
      current.agents.push(value.toLowerCase());
      lastWasAgent = true;
      continue;
    }
    if (field !== "allow" && field !== "disallow") continue;
    lastWasAgent = false;
    if (!current || !value) continue;
    if (totalRules >= MAX_ROBOTS_RULES) break;
    if (value.length > MAX_ROBOTS_RULE_LENGTH) continue;
    totalRules += 1;
    current.rules.push({ allow: field === "allow", pattern: value });
  }
  return groups;
}

/** O(n * m) two-pointer RFC 9309 wildcard matcher (`*` and trailing `$`),
 * immune to catastrophic backtracking from hostile robots.txt files. */
function robotsRuleMatches(pattern, targetPath) {
  const anchored = pattern.endsWith("$");
  const pat = anchored ? pattern.slice(0, -1) : pattern;
  let pIdx = 0;
  let tIdx = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (tIdx < targetPath.length) {
    if (!anchored && pIdx === pat.length) {
      return true;
    }
    if (pIdx < pat.length && pat[pIdx] === "*") {
      starIdx = pIdx;
      pIdx += 1;
      matchIdx = tIdx;
    } else if (pIdx < pat.length && pat[pIdx] === targetPath[tIdx]) {
      pIdx += 1;
      tIdx += 1;
    } else if (starIdx !== -1) {
      pIdx = starIdx + 1;
      matchIdx += 1;
      tIdx = matchIdx;
    } else {
      return false;
    }
  }

  while (pIdx < pat.length && pat[pIdx] === "*") pIdx += 1;
  return pIdx === pat.length;
}

/** Return whether `crawlerToken` is allowed to read `targetPath` under RFC 9309. */
export function isCrawlerAllowed(robotsText, crawlerToken, targetPath = "/") {
  const groups = parseRobots(robotsText);
  const lower = crawlerToken.toLowerCase();
  const specific = groups.filter((g) => g.agents.includes(lower));
  const applicable =
    specific.length > 0
      ? specific
      : groups.filter((g) => g.agents.includes("*"));

  let winner = null;
  for (const group of applicable) {
    for (const rule of group.rules) {
      if (!robotsRuleMatches(rule.pattern, targetPath)) continue;
      if (
        !winner ||
        rule.pattern.length > winner.pattern.length ||
        (rule.pattern.length === winner.pattern.length && rule.allow)
      ) {
        winner = rule;
      }
    }
  }
  return winner ? winner.allow : true;
}

/* ── HTML & header inspection ────────────────────────────────────────────── */

function readTagAttribute(tag, attrName) {
  const re = new RegExp(
    `(?:^|\\s)${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>` +
      "`" +
      `]+))`,
    "iu",
  );
  const match = re.exec(tag);
  return match ? (match[1] ?? match[2] ?? match[3] ?? "") : null;
}

export function extractVisibleText(html) {
  return html
    .replace(/<!--[\s\S]*?-->/gu, " ")
    .replace(
      /<(script|style|noscript|template|svg)\b[^>]*>[\s\S]*?<\/\1\s*>/giu,
      " ",
    )
    .replace(/<[^>]+>/gu, " ")
    .replace(/&nbsp;/giu, " ")
    .replace(/&amp;/giu, "&")
    .replace(/&lt;/giu, "<")
    .replace(/&gt;/giu, ">")
    .replace(/&quot;/giu, '"')
    .replace(/&#39;/giu, "'")
    .replace(/\s+/gu, " ")
    .trim();
}

export function hasMetaNoindex(html) {
  const tags = html.match(/<meta\b[^>]*>/giu) ?? [];
  for (const tag of tags) {
    const name = (readTagAttribute(tag, "name") ?? "").toLowerCase().trim();
    if (!NOINDEX_META_NAMES.has(name)) continue;
    const content = (readTagAttribute(tag, "content") ?? "").toLowerCase();
    if (/\bnoindex\b/u.test(content)) return true;
  }
  return false;
}

const PARAMETERIZED_ROBOTS_DIRECTIVES = new Set([
  "max-snippet",
  "max-image-preview",
  "max-video-preview",
  "unavailable_after",
]);

/** Check `X-Robots-Tag` for directives affecting all bots or AI search bots;
 * parses Fetch comma-combined headers across bot scopes so a training-only
 * directive like `GPTBot: noindex` cannot hide a subsequent `Googlebot: noindex`. */
export function hasHeaderNoindex(headerValue) {
  if (typeof headerValue !== "string" || !headerValue.trim()) return false;
  for (const line of headerValue.split(/\r?\n/u)) {
    let activeBot = null;
    for (const rawPart of line.split(",")) {
      const part = rawPart.trim();
      if (!part) continue;
      const scoped = /^([A-Za-z0-9_-]+)\s*:\s*(.*)$/u.exec(part);
      let directives = part;
      if (scoped) {
        const candidate = scoped[1].toLowerCase();
        if (!PARAMETERIZED_ROBOTS_DIRECTIVES.has(candidate)) {
          activeBot = candidate;
          directives = scoped[2];
        }
      }
      const appliesToSearch =
        activeBot === null || NOINDEX_META_NAMES.has(activeBot);
      if (appliesToSearch && /\b(?:noindex|none)\b/iu.test(directives)) {
        return true;
      }
    }
  }
  return false;
}

export function inspectJsonLd(html) {
  const blocks = [];
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/giu;
  let match;
  while ((match = re.exec(html)) !== null) {
    const attrs = match[1] ?? "";
    const type = (readTagAttribute(attrs, "type") ?? "").toLowerCase();
    if (type !== "application/ld+json") continue;
    const raw = (match[2] ?? "").trim();
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw);
      blocks.push({ valid: true, parsed });
    } catch (err) {
      blocks.push({
        valid: false,
        error: err instanceof Error ? err.message : "Invalid JSON-LD",
      });
    }
  }
  return blocks;
}

/** Split an HTTP Link header on commas outside quotes/angle brackets, tracking
 * backslash escape sequences accurately (RFC 8288). */
function splitOutsideQuotes(value, delimiter) {
  const parts = [];
  let current = "";
  let inQuotes = false;
  let escaped = false;
  let inAngles = false;
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i];
    if (inQuotes) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inQuotes = false;
      }
      current += ch;
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
      current += ch;
      continue;
    }
    if (ch === "<") {
      inAngles = true;
      current += ch;
      continue;
    }
    if (ch === ">") {
      inAngles = false;
      current += ch;
      continue;
    }
    if (!inAngles && ch === delimiter) {
      if (current.trim()) parts.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

function unquoteParam(raw) {
  const trimmed = raw.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return trimmed.slice(1, -1).replace(/\\(.)/gu, "$1");
  }
  return trimmed;
}

export function extractAgentDiscoveryLinks(html, linkHeader = "") {
  const found = [];

  const linkTags = html.match(/<link\b[^>]*>/giu) ?? [];
  for (const tag of linkTags) {
    const relRaw = readTagAttribute(tag, "rel");
    const href = readTagAttribute(tag, "href");
    if (!relRaw || !href) continue;
    const rels = relRaw.toLowerCase().split(/\s+/u).filter(Boolean);
    for (const rel of rels) {
      if (AGENT_DISCOVERY_RELS.has(rel)) {
        found.push({ source: "html", rel, href });
      }
    }
  }

  if (typeof linkHeader === "string" && linkHeader.trim()) {
    for (const entry of splitOutsideQuotes(linkHeader, ",")) {
      const segments = splitOutsideQuotes(entry, ";");
      const hrefMatch = /^<([^>]+)>$/u.exec(segments[0] ?? "");
      if (!hrefMatch) continue;
      const href = hrefMatch[1];
      for (const param of segments.slice(1)) {
        const eqIdx = param.indexOf("=");
        if (eqIdx === -1) continue;
        const key = param.slice(0, eqIdx).trim().toLowerCase();
        if (key !== "rel") continue;
        const relVal = unquoteParam(param.slice(eqIdx + 1));
        const rels = relVal.toLowerCase().split(/\s+/u).filter(Boolean);
        for (const rel of rels) {
          if (AGENT_DISCOVERY_RELS.has(rel)) {
            found.push({ source: "header", rel, href });
          }
        }
      }
    }
  }

  return found;
}

function isLikelyHtmlBody(text, contentType = "") {
  if (/text\/html|application\/xhtml\+xml/iu.test(contentType)) return true;
  return /^\s*<!doctype\s+html\b|^\s*<html\b/iu.test(text);
}

function phraseAppearsInText(visibleText, phrase) {
  const escaped = phrase.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
  const startBound = /^[A-Za-z0-9]/u.test(phrase) ? "\\b" : "";
  const endBound = /[A-Za-z0-9]$/u.test(phrase) ? "\\b" : "";
  return new RegExp(`${startBound}${escaped}${endBound}`, "iu").test(
    visibleText,
  );
}

export function loadDoNotClaimRules(filePath) {
  const raw = readFileSync(filePath, "utf8").trim();
  if (!raw) return [];
  if (raw.startsWith("[") || raw.startsWith("{")) {
    const parsed = JSON.parse(raw);
    const list = Array.isArray(parsed)
      ? parsed
      : Array.isArray(parsed?.doNotClaim)
        ? parsed.doNotClaim
        : Array.isArray(parsed?.rules)
          ? parsed.rules
          : [];
    return list
      .map((item) =>
        typeof item === "string"
          ? item.trim()
          : typeof item?.claim === "string"
            ? item.claim.trim()
            : typeof item?.text === "string"
              ? item.text.trim()
              : "",
      )
      .filter(Boolean);
  }
  return raw
    .split(/\r?\n/u)
    .map((line) => line.replace(/^[-*]\s+/u, "").trim())
    .filter((line) => line && !line.startsWith("#"));
}

/* ── Safe HTTP fetch (scheme check, SSRF redirect guard, size cap) ───────── */

function isPrivateOrMetadataHost(hostname) {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/gu, "");
  if (
    lower === "localhost" ||
    lower === "::1" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".internal")
  ) {
    return true;
  }
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/u.exec(lower);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
  }
  if (
    lower.includes(":") &&
    (lower === "::" || /^(fc|fd|fe[89ab]|::ffff:)/iu.test(lower))
  ) {
    return true;
  }
  return false;
}

export function validateAuditUrl(rawUrl, { allowPrivateHosts = false } = {}) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL: "${rawUrl}"`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(
      `Unsupported URL protocol "${parsed.protocol}". Only http: and https: are allowed.`,
    );
  }
  if (!allowPrivateHosts && isPrivateOrMetadataHost(parsed.hostname)) {
    throw new Error(
      `Blocked private/loopback host "${parsed.hostname}". Pass --allow-private for local dev servers.`,
    );
  }
  return parsed;
}

async function readBoundedBody(response) {
  const len = Number(response.headers.get("content-length") ?? "0");
  if (Number.isFinite(len) && len > MAX_FETCH_BYTES) {
    throw new Error(`Response body exceeds ${MAX_FETCH_BYTES} byte limit.`);
  }
  if (!response.body || typeof response.body.getReader !== "function") {
    const text = await response.text();
    if (Buffer.byteLength(text, "utf8") > MAX_FETCH_BYTES) {
      throw new Error(`Response body exceeds ${MAX_FETCH_BYTES} byte limit.`);
    }
    return text;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_FETCH_BYTES) {
      await reader.cancel();
      throw new Error(`Response body exceeds ${MAX_FETCH_BYTES} byte limit.`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function fetchTextSafe(
  rawUrl,
  fetcher,
  timeoutMs,
  { allowPrivateHosts = false } = {},
) {
  let currentUrl = rawUrl;
  try {
    for (let hops = 0; hops < 5; hops += 1) {
      validateAuditUrl(currentUrl, { allowPrivateHosts });
      const response = await fetcher(currentUrl, {
        redirect: "manual",
        headers: { "User-Agent": "parse-audit/0.1.0 (+https://parse.gl)" },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (
        response.status >= 300 &&
        response.status < 400 &&
        response.headers.get("location")
      ) {
        currentUrl = new URL(
          response.headers.get("location"),
          currentUrl,
        ).toString();
        continue;
      }
      const text = await readBoundedBody(response);
      return {
        ok: response.ok,
        status: response.status,
        finalUrl: currentUrl,
        contentType: response.headers.get("content-type") ?? "",
        xRobotsTag: response.headers.get("x-robots-tag") ?? "",
        linkHeader: response.headers.get("link") ?? "",
        text,
        error: null,
      };
    }
    return {
      ok: false,
      status: null,
      finalUrl: currentUrl,
      contentType: "",
      xRobotsTag: "",
      linkHeader: "",
      text: "",
      error: "Too many redirects",
    };
  } catch (err) {
    return {
      ok: false,
      status: null,
      finalUrl: currentUrl,
      contentType: "",
      xRobotsTag: "",
      linkHeader: "",
      text: "",
      error: err instanceof Error ? err.message : "Fetch failed",
    };
  }
}

/* ── Main audit runner ───────────────────────────────────────────────────── */

/**
 * Run site/repo AI-readability + agent-discovery checks and (unless `offline`)
 * enrich the report with free keyless Parse public-index data.
 */
export async function runAudit(options = {}) {
  const {
    url = null,
    dir = null,
    htmlPath = null,
    robotsPath = null,
    llmsPath = null,
    doNotClaimPath = null,
    brand = null,
    offline = false,
    includeGaps = true,
    allowPrivateHosts = false,
    parseApiOrigin = DEFAULT_PARSE_API_ORIGIN,
    fetcher = fetch,
    timeoutMs = 10_000,
  } = options;

  const findings = [];
  const parsedUrl = url ? validateAuditUrl(url, { allowPrivateHosts }) : null;
  let targetOrigin = parsedUrl ? parsedUrl.origin : null;
  let targetPath = parsedUrl
    ? `${parsedUrl.pathname || "/"}${parsedUrl.search}`
    : "/";
  const resolvedBrand =
    normalizeDomain(brand) ||
    (parsedUrl ? normalizeDomain(parsedUrl.href) : "");

  let html = null;
  let htmlLocation = htmlPath ?? url ?? null;
  let xRobotsTag = "";
  let linkHeader = "";
  let robotsText = null;
  let robotsLocation =
    robotsPath ?? (targetOrigin ? `${targetOrigin}/robots.txt` : null);
  let llmsText = null;
  let llmsLocation =
    llmsPath ?? (targetOrigin ? `${targetOrigin}/llms.txt` : null);
  const discoveredEndpoints = [];

  if (htmlPath) {
    html = readFileSync(htmlPath, "utf8");
  } else if (dir) {
    const candidate = path.join(dir, "index.html");
    if (existsSync(candidate)) {
      html = readFileSync(candidate, "utf8");
      htmlLocation = candidate;
    }
  }

  if (robotsPath) {
    robotsText = readFileSync(robotsPath, "utf8");
  } else if (dir) {
    const candidate = path.join(dir, "robots.txt");
    if (existsSync(candidate)) {
      robotsText = readFileSync(candidate, "utf8");
      robotsLocation = candidate;
    }
  }

  if (llmsPath) {
    llmsText = readFileSync(llmsPath, "utf8");
  } else if (dir) {
    const candidate = path.join(dir, "llms.txt");
    if (existsSync(candidate)) {
      llmsText = readFileSync(candidate, "utf8");
      llmsLocation = candidate;
    }
  }

  if (dir) {
    for (const relPath of AGENT_DISCOVERY_PATHS) {
      const localFile = path.join(dir, relPath.replace(/^\/+/u, ""));
      if (existsSync(localFile)) {
        try {
          JSON.parse(readFileSync(localFile, "utf8"));
          discoveredEndpoints.push({ path: relPath, source: "file" });
        } catch {
          findings.push({
            ruleId: "parse-audit/agent-discovery",
            level: "warning",
            location: localFile,
            message: `${relPath} exists in ${dir} but is not valid JSON.`,
          });
        }
      }
    }
  }

  if (parsedUrl && !offline) {
    const pageRes =
      html === null
        ? await fetchTextSafe(parsedUrl.href, fetcher, timeoutMs, {
            allowPrivateHosts,
          })
        : null;

    if (pageRes) {
      if (pageRes.finalUrl) {
        try {
          const finalParsed = new URL(pageRes.finalUrl);
          targetOrigin = finalParsed.origin;
          targetPath = `${finalParsed.pathname || "/"}${finalParsed.search}`;
          robotsLocation = robotsPath ?? `${targetOrigin}/robots.txt`;
          llmsLocation = llmsPath ?? `${targetOrigin}/llms.txt`;
        } catch {
          // Keep initial origin/path if finalUrl is non-standard.
        }
      }
      if (!pageRes.ok) {
        findings.push({
          ruleId: "parse-audit/http-status",
          level: "error",
          location: pageRes.finalUrl || url,
          message: pageRes.status
            ? `Target URL returned HTTP ${pageRes.status}.`
            : `Target URL could not be fetched: ${pageRes.error}.`,
        });
      } else {
        html = pageRes.text;
        xRobotsTag = pageRes.xRobotsTag;
        linkHeader = pageRes.linkHeader;
      }
    }

    const [robotsRes, llmsRes, ...wellKnownRes] = await Promise.all([
      robotsText === null && targetOrigin
        ? fetchTextSafe(`${targetOrigin}/robots.txt`, fetcher, timeoutMs, {
            allowPrivateHosts,
          })
        : Promise.resolve(null),
      llmsText === null && targetOrigin
        ? fetchTextSafe(`${targetOrigin}/llms.txt`, fetcher, timeoutMs, {
            allowPrivateHosts,
          })
        : Promise.resolve(null),
      ...AGENT_DISCOVERY_PATHS.map((relPath) =>
        targetOrigin
          ? fetchTextSafe(`${targetOrigin}${relPath}`, fetcher, timeoutMs, {
              allowPrivateHosts,
            }).then((res) => ({ relPath, res }))
          : Promise.resolve(null),
      ),
    ]);

    if (
      robotsRes &&
      robotsRes.ok &&
      !isLikelyHtmlBody(robotsRes.text, robotsRes.contentType)
    ) {
      robotsText = robotsRes.text;
    }

    if (
      llmsRes &&
      llmsRes.ok &&
      !isLikelyHtmlBody(llmsRes.text, llmsRes.contentType)
    ) {
      llmsText = llmsRes.text;
    }

    for (const item of wellKnownRes) {
      if (!item || !item.res.ok) continue;
      if (isLikelyHtmlBody(item.res.text, item.res.contentType)) continue;
      try {
        JSON.parse(item.res.text);
        discoveredEndpoints.push({ path: item.relPath, source: "well-known" });
      } catch {
        findings.push({
          ruleId: "parse-audit/agent-discovery",
          level: "warning",
          location: `${targetOrigin}${item.relPath}`,
          message: `${item.relPath} returned HTTP ${item.res.status} but was not valid JSON.`,
        });
      }
    }
  }

  // 2. Evaluate robots.txt against AI search crawlers (ignoring training-only bots)
  const blockedCrawlers = [];
  if (robotsText !== null) {
    for (const crawler of AI_SEARCH_CRAWLERS) {
      if (!isCrawlerAllowed(robotsText, crawler.token, targetPath)) {
        blockedCrawlers.push(crawler);
      }
    }
    if (blockedCrawlers.length > 0) {
      findings.push({
        ruleId: "parse-audit/robots-ai-search",
        level: "error",
        location: robotsLocation ?? "robots.txt",
        message: `robots.txt blocks AI search crawler(s) on ${targetPath}: ${blockedCrawlers
          .map((c) => `${c.token} (${c.engine})`)
          .join(", ")}.`,
      });
    }
  }

  // 3. Evaluate HTML readability, noindex, JSON-LD, discovery links, Do not claim
  let visibleChars = null;
  let jsonLdCount = 0;
  let discoveryLinks = [];

  if (html !== null) {
    if (hasMetaNoindex(html) || hasHeaderNoindex(xRobotsTag)) {
      findings.push({
        ruleId: "parse-audit/noindex",
        level: "error",
        location: htmlLocation ?? "index.html",
        message: "Page sets noindex via <meta> or X-Robots-Tag.",
      });
    }

    const visible = extractVisibleText(html);
    visibleChars = visible.length;
    if (visibleChars < PROBE_MIN_VISIBLE_CHARS) {
      findings.push({
        ruleId: "parse-audit/visible-html",
        level: "error",
        location: htmlLocation ?? "index.html",
        message: `Only ${visibleChars} characters of visible text without JavaScript (minimum ${PROBE_MIN_VISIBLE_CHARS}).`,
      });
    }

    const jsonLdBlocks = inspectJsonLd(html);
    jsonLdCount = jsonLdBlocks.filter((b) => b.valid).length;
    const invalidJsonLd = jsonLdBlocks.filter((b) => !b.valid);
    if (invalidJsonLd.length > 0) {
      findings.push({
        ruleId: "parse-audit/json-ld",
        level: "error",
        location: htmlLocation ?? "index.html",
        message: `Found ${invalidJsonLd.length} invalid application/ld+json script block(s): ${invalidJsonLd[0].error}.`,
      });
    } else if (jsonLdCount === 0) {
      findings.push({
        ruleId: "parse-audit/json-ld",
        level: "warning",
        location: htmlLocation ?? "index.html",
        message:
          "No application/ld+json structured data found on the audited page.",
      });
    }

    discoveryLinks = extractAgentDiscoveryLinks(html, linkHeader);

    if (doNotClaimPath) {
      const forbidden = loadDoNotClaimRules(doNotClaimPath);
      if (forbidden.length === 0) {
        findings.push({
          ruleId: "parse-audit/do-not-claim",
          level: "warning",
          location: doNotClaimPath,
          message: "No phrase was checked: the file holds none.",
        });
      }
      for (const phrase of forbidden) {
        if (phraseAppearsInText(visible, phrase)) {
          findings.push({
            ruleId: "parse-audit/do-not-claim",
            level: "error",
            location: htmlLocation ?? "index.html",
            message: `Audited copy says a forbidden phrase: "${phrase}".`,
          });
        }
      }
    }
  }

  // 4. Evaluate llms.txt
  const hasLlmsTxt = Boolean(llmsText && llmsText.trim().length >= 20);
  if (url || dir || llmsPath) {
    if (!hasLlmsTxt) {
      findings.push({
        ruleId: "parse-audit/llms-txt",
        level: "warning",
        location: llmsLocation ?? "/llms.txt",
        message:
          "No non-empty /llms.txt found. Publish a concise Markdown map of your product, pricing, and docs at /llms.txt.",
      });
    }
  }

  // 5. Evaluate agent endpoint discovery
  if (
    (url || dir || htmlPath) &&
    discoveredEndpoints.length === 0 &&
    discoveryLinks.length === 0
  ) {
    findings.push({
      ruleId: "parse-audit/agent-discovery",
      level: "note",
      location: targetOrigin ?? dir ?? htmlLocation ?? ".",
      message:
        "No agent discovery endpoint (/.well-known/mcp/server-card.json, /.well-known/mcp.json, /.well-known/agent-card.json) or discovery link relation detected.",
    });
  }

  // 6. Free keyless Parse public-index usage (skipped only when --offline)
  const parseIndex = offline
    ? {
        status: "offline",
        domain: resolvedBrand || null,
        reason: "Skipped Parse public-index lookup (--offline).",
      }
    : await fetchFreeParseSnapshot({
        domain: resolvedBrand,
        origin: parseApiOrigin,
        fetcher,
        timeoutMs,
        includeGaps,
      });

  const errorCount = findings.filter((f) => f.level === "error").length;
  const warningCount = findings.filter((f) => f.level === "warning").length;
  const noteCount = findings.filter((f) => f.level === "note").length;

  return {
    tool: "parse-audit",
    version: "0.1.0",
    target: {
      url,
      dir,
      htmlPath,
      brand: resolvedBrand || null,
    },
    phrasesChecked: Boolean(doNotClaimPath),
    summary: {
      errors: errorCount,
      warnings: warningCount,
      notes: noteCount,
      visibleChars,
      jsonLdCount,
      hasLlmsTxt,
      blockedCrawlers: blockedCrawlers.map((c) => c.token),
      discoveredEndpoints: [
        ...discoveredEndpoints.map((e) => e.path),
        ...discoveryLinks.map((l) => `${l.rel}:${l.href}`),
      ],
    },
    findings,
    parseIndex,
  };
}

/* ── Output formatters ───────────────────────────────────────────────────── */

function pct(rate) {
  if (typeof rate !== "number" || !Number.isFinite(rate)) return "unmeasured";
  return `${Math.round(rate * 100)}%`;
}

export function formatText(report) {
  const lines = [];
  const label =
    report.target.url ??
    report.target.dir ??
    report.target.htmlPath ??
    report.target.brand ??
    "audit";
  lines.push(`parse-audit v${report.version} (${label})`);
  lines.push(
    `Site checks: ${report.summary.errors} error(s), ${report.summary.warnings} warning(s), ${report.summary.notes} note(s)`,
  );

  if (report.findings.length === 0) {
    lines.push("  [pass] All checked site readiness rules passed.");
  } else {
    for (const f of report.findings) {
      lines.push(`  [${f.level}] ${f.ruleId} (${f.location}): ${f.message}`);
    }
  }
  if (!report.phrasesChecked) {
    lines.push("  Forbidden phrases: not checked, no --do-not-claim file.");
  }

  lines.push("");
  lines.push("Free Parse Public-Index Snapshot (keyless, $0):");
  const pi = report.parseIndex;
  if (!pi || pi.status === "offline" || pi.status === "skipped") {
    lines.push(`  ${pi?.reason ?? "Skipped."}`);
  } else if (pi.status === "rate_limited") {
    lines.push(`  [rate_limited] ${pi.message}`);
    lines.push(
      `  Next: run \`${pi.nextSteps.startUnclaimed}\` or open ${pi.nextSteps.inspectWorkspace}`,
    );
  } else if (pi.status === "error") {
    lines.push(`  [unavailable] ${pi.message}`);
  } else if (pi.visibilityState === "unseen") {
    lines.push(`  ${pi.domain} is not yet in Parse's 90-day public index.`);
    lines.push(
      `  Free next step: start weekly free ChatGPT tracking (${pi.nextSteps.startUnclaimed} then ${pi.nextSteps.claimUnclaimed}).`,
    );
  } else if (pi.visibilityState === "thin") {
    lines.push(
      `  ${pi.brand?.name ?? pi.domain}: thin sample (${pi.primaryMarket?.answers ?? 0} answers; percentages require >= 20 answers).`,
    );
  } else {
    const m = pi.primaryMarket;
    lines.push(
      `  Brand: ${pi.brand.name} (${pi.brand.domain}) in ${m.name} (${m.answers.toLocaleString("en-US")} answers)`,
    );
    lines.push(
      `  Mention rate: ${pct(m.mentionedRate)} | Recommendation rate: ${pct(m.recommendedRate)}`,
    );
    if (pi.competitors.length > 0) {
      lines.push(`  Top competitors: ${pi.competitors.join(", ")}`);
    }
    if (pi.agentReadiness?.headline) {
      lines.push(`  Agent readiness: ${pi.agentReadiness.headline}`);
    }
    if (pi.editorialGaps.length > 0) {
      lines.push("  Top editorial pages omitting this brand (free sample):");
      for (const row of pi.editorialGaps) {
        lines.push(`    - ${row.url}`);
      }
    }
    if (pi.communityThreads.length > 0) {
      lines.push(
        "  Cited community threads (draft disclosed human replies only; never auto-post):",
      );
      for (const row of pi.communityThreads) {
        lines.push(`    - ${row.url}`);
      }
    }
    lines.push(
      `  Free next step: ${pi.nextSteps.freeTrackingSummary} Run \`${pi.nextSteps.startUnclaimed}\` or open ${pi.nextSteps.inspectWorkspace}.`,
    );
  }

  return `${lines.join("\n")}\n`;
}

export function formatJson(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function formatMarkdown(report) {
  const label =
    report.target.brand ??
    report.target.url ??
    report.target.dir ??
    report.target.htmlPath ??
    "site";
  const statusBadge =
    report.summary.errors > 0
      ? `❌ ${report.summary.errors} error(s), ${report.summary.warnings} warning(s)`
      : report.summary.warnings > 0
        ? `⚠️ 0 errors, ${report.summary.warnings} warning(s)`
        : "✅ All checked AI-readability rules passed";

  // Null when the page could not be read, or none was given.
  const { visibleChars, jsonLdCount } = report.summary;
  const read = visibleChars !== null;

  const lines = [
    `### Parse AI-Visibility & Readiness Audit (${label})`,
    "",
    `**Status:** ${statusBadge} · **Visible non-JS text:** ${read ? `${visibleChars.toLocaleString("en-US")} chars` : "not read"} · **JSON-LD blocks:** ${read ? jsonLdCount : "not read"} · **/llms.txt:** ${report.summary.hasLlmsTxt ? "Present" : "Missing"}`,
  ];

  if (report.findings.length > 0) {
    lines.push("", "#### Site readiness findings", "");
    for (const f of report.findings) {
      const icon =
        f.level === "error" ? "❌" : f.level === "warning" ? "⚠️" : "ℹ️";
      lines.push(
        `- ${icon} **\`${f.ruleId}\`** (\`${f.location}\`): ${f.message}`,
      );
    }
  }

  const pi = report.parseIndex;
  const targetDomain = pi?.domain ?? report.target.brand;
  if (pi && pi.status === "ok") {
    lines.push("", "#### Free Parse Public-Index Snapshot ($0, keyless)", "");
    if (pi.visibilityState === "measured" && pi.primaryMarket) {
      const m = pi.primaryMarket;
      lines.push(
        `- **Standing (${m.name}):** Mention rate **${pct(m.mentionedRate)}** · Recommendation rate **${pct(m.recommendedRate)}** (${m.answers.toLocaleString("en-US")} answers)`,
      );
      if (pi.competitors.length > 0) {
        lines.push(`- **Top competitors:** ${pi.competitors.join(", ")}`);
      }
      if (pi.editorialGaps.length > 0) {
        lines.push(
          "- **Top third-party pages cited in answers omitting this brand:**",
        );
        for (const row of pi.editorialGaps.slice(0, 3)) {
          lines.push(`  - ${row.url}`);
        }
      }
    } else if (pi.visibilityState === "thin") {
      lines.push(
        `- **Coverage:** Thin (${pi.primaryMarket?.answers ?? 0} answers; market share requires >= 20 answers).`,
      );
    } else {
      lines.push(
        `- **Coverage:** \`${pi.domain}\` is not yet indexed in Parse's 90-day public panel.`,
      );
    }
  } else if (pi && pi.status === "rate_limited") {
    lines.push("", `> Parse public-index snapshot rate-limited: ${pi.message}`);
  }

  if (targetDomain) {
    const claimUrl =
      pi?.claimUrl ??
      `https://parse.gl/register?from=agent&brand=${encodeURIComponent(targetDomain)}`;
    lines.push(
      "",
      `[Track ${targetDomain} free on Parse (20 buyer questions + $2 starter credit)](${claimUrl}) · Quick CLI check: \`curl -s https://agent.parse.gl/check/${encodeURIComponent(targetDomain)}\``,
    );
  }

  return `${lines.join("\n")}\n`;
}

export function formatSarif(report) {
  const rules = Object.values(AUDIT_RULES).map((rule) => ({
    id: rule.id,
    shortDescription: { text: rule.shortDescription },
    defaultConfiguration: { level: rule.defaultLevel },
  }));

  const results = report.findings.map((finding) => ({
    ruleId: finding.ruleId,
    level: finding.level,
    message: { text: finding.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: finding.location },
        },
      },
    ],
  }));

  return `${JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "parse-audit",
              version: report.version,
              informationUri: "https://parse.gl/docs/agent-readiness",
              rules,
            },
          },
          results,
        },
      ],
    },
    null,
    2,
  )}\n`;
}
