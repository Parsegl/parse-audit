/**
 * Free keyless Parse public-index client (`agent.parse.gl/v1/tools/*`).
 *
 * Calls Parse's logged-out REST endpoints with zero account and zero API key:
 * - `check_brand` (`{ subject }`): public Mention rate, Recommendation rate,
 *   competitors, and 3-rung Agent readiness diagnostic (90-day public index).
 * - `search_cited_pages` (`{ filter: { brand: [id] }, pages: "third_party",
 *   listsBrand: false }`): up to 5 sample editorial pages omitting the brand.
 * - `search_cited_pages` (`{ filter: { brand: [id] }, pages: "community" }`):
 *   up to 5 sample cited Reddit, Quora, Hacker News, Stack Exchange, GitHub,
 *   and forum threads.
 *
 * Never prints a Mention rate or Recommendation rate below the honest
 * denominator floor (`MIN_ANSWERS_FOR_SHARE = 20`).
 */

export const DEFAULT_PARSE_API_ORIGIN = "https://agent.parse.gl";
export const MIN_ANSWERS_FOR_SHARE = 20;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

export const FREE_PARSE_NEXT_STEPS = {
  inspectWorkspace: "https://parse.gl/workspace",
  onboardDocs: "https://parse.gl/docs/onboard-with-your-agent",
  startUnclaimed: "npx -y @parse-gl/cli start",
  claimUnclaimed: "npx -y @parse-gl/cli claim --email <your-email>",
  freeTrackingSummary:
    "Weekly (free) ChatGPT tracking for 1 brand, plus 90-day Parse Index reads and $2 verified-email starter credits.",
};

/** Normalize a domain or URL to a lowercase bare hostname. */
export function normalizeDomain(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if (!trimmed) return "";
  try {
    const withScheme = /^https?:\/\//iu.test(trimmed)
      ? trimmed
      : `https://${trimmed}`;
    return new URL(withScheme).hostname.toLowerCase().replace(/^www\./u, "");
  } catch {
    return trimmed
      .toLowerCase()
      .replace(/^https?:\/\//iu, "")
      .replace(/^www\./u, "")
      .replace(/\/.*$/u, "");
  }
}

function validateHttpOrigin(rawOrigin) {
  const parsed = new URL(rawOrigin);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Unsupported Parse API protocol: ${parsed.protocol}`);
  }
  return parsed.origin;
}

async function readBoundedText(response, maxBytes = MAX_RESPONSE_BYTES) {
  const contentLength = Number(response.headers.get("content-length") ?? "0");
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    throw new Error(`Response exceeded ${maxBytes} byte safety limit.`);
  }
  if (!response.body || typeof response.body.getReader !== "function") {
    const text = await response.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw new Error(`Response exceeded ${maxBytes} byte safety limit.`);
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
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error(`Response exceeded ${maxBytes} byte safety limit.`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function postTool({ origin, tool, body, fetcher, timeoutMs }) {
  const safeOrigin = validateHttpOrigin(origin);
  const url = `${safeOrigin}/v1/tools/${tool}`;
  const response = await fetcher(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "User-Agent": "parse-audit/0.1.0",
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await readBoundedText(response);
  let parsed = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = null;
  }
  return { status: response.status, ok: response.ok, parsed, rawText: text };
}

function errorMessageOf(parsed, fallback) {
  if (parsed && typeof parsed === "object") {
    const err = parsed.error;
    if (err && typeof err === "object" && typeof err.message === "string") {
      return typeof err.hint === "string"
        ? `${err.message} ${err.hint}`
        : err.message;
    }
  }
  return fallback;
}

function answersOfMarketRow(row) {
  if (Number.isSafeInteger(row?.share_named?.answers)) {
    return row.share_named.answers;
  }
  if (Number.isSafeInteger(row?.share_recommended?.answers)) {
    return row.share_recommended.answers;
  }
  if (Number.isSafeInteger(row?.answers)) {
    return row.answers;
  }
  return 0;
}

/** Parse real `check_brand` market rows (`market.name`, `share_named`,
 * `share_recommended`) while honoring the 20-answer denominator floor and
 * aligning with `data.rivals.market.id` when present so standing and rival
 * rates share one market denominator. */
function extractPrimaryMarket(data) {
  const markets = Array.isArray(data?.markets) ? data.markets : [];
  if (markets.length === 0) return null;
  const rivalsMarketId =
    typeof data?.rivals?.market?.id === "string" ? data.rivals.market.id : null;
  const matched = rivalsMarketId
    ? markets.find((row) => row?.market?.id === rivalsMarketId)
    : null;
  const sorted = [...markets].sort(
    (a, b) => answersOfMarketRow(b) - answersOfMarketRow(a),
  );
  const top = matched ?? sorted[0];
  if (!top || typeof top !== "object") return null;

  const answers = answersOfMarketRow(top);
  const meetsFloor = answers >= MIN_ANSWERS_FOR_SHARE;
  const mentionedRaw =
    typeof top.share_named?.value === "number"
      ? top.share_named.value
      : typeof top.mentionedRate === "number"
        ? top.mentionedRate
        : null;
  const recommendedRaw =
    typeof top.share_recommended?.value === "number"
      ? top.share_recommended.value
      : typeof top.recommendedRate === "number"
        ? top.recommendedRate
        : null;

  const name =
    typeof top.market?.name === "string"
      ? top.market.name
      : typeof top.name === "string"
        ? top.name
        : "Primary market";

  return {
    id: typeof top.market?.id === "string" ? top.market.id : null,
    name,
    answers,
    meetsFloor,
    mentionedRate: meetsFloor ? mentionedRaw : null,
    recommendedRate: meetsFloor ? recommendedRaw : null,
  };
}

function extractCompetitors(data) {
  const rivalRows = Array.isArray(data?.rivals?.rows)
    ? data.rivals.rows
    : Array.isArray(data?.competitors)
      ? data.competitors
      : [];
  return rivalRows
    .slice(0, 5)
    .map((row) =>
      typeof row?.brand?.name === "string"
        ? row.brand.name
        : typeof row?.name === "string"
          ? row.name
          : null,
    )
    .filter(Boolean);
}

function extractCitedRows(parsed) {
  const rows = Array.isArray(parsed?.data?.rows)
    ? parsed.data.rows
    : Array.isArray(parsed?.data?.pages)
      ? parsed.data.pages
      : [];
  return rows
    .filter(
      (row) => row && typeof row === "object" && typeof row.url === "string",
    )
    .slice(0, 5)
    .map((row) => ({
      url: row.url,
      site: typeof row.site === "string" ? row.site : null,
      title: typeof row.title === "string" ? row.title : null,
      citations: typeof row.citations === "number" ? row.citations : null,
      answers: typeof row.answers === "number" ? row.answers : null,
      platform:
        typeof row.communityPlatform === "string"
          ? row.communityPlatform
          : typeof row.platform === "string"
            ? row.platform
            : null,
    }));
}

/**
 * Query Parse's free keyless REST endpoints for a brand domain.
 * Never throws on HTTP 429 or network outages; returns a typed status object.
 */
export async function fetchFreeParseSnapshot({
  domain,
  origin = DEFAULT_PARSE_API_ORIGIN,
  fetcher = fetch,
  timeoutMs = 10_000,
  includeGaps = true,
}) {
  const cleanDomain = normalizeDomain(domain);
  if (!cleanDomain) {
    return {
      status: "skipped",
      domain: null,
      reason: "No brand domain provided for Parse public-index lookup.",
      nextSteps: FREE_PARSE_NEXT_STEPS,
    };
  }

  let checkReply;
  try {
    checkReply = await postTool({
      origin,
      tool: "check_brand",
      body: { subject: cleanDomain },
      fetcher,
      timeoutMs,
    });
  } catch (err) {
    return {
      status: "error",
      domain: cleanDomain,
      httpStatus: null,
      message:
        err instanceof Error
          ? err.message
          : "Network request to agent.parse.gl failed.",
      nextSteps: FREE_PARSE_NEXT_STEPS,
    };
  }

  if (checkReply.status === 429) {
    return {
      status: "rate_limited",
      domain: cleanDomain,
      httpStatus: 429,
      message: errorMessageOf(
        checkReply.parsed,
        "Logged-out daily allowance for agent.parse.gl reached for this address.",
      ),
      nextSteps: FREE_PARSE_NEXT_STEPS,
    };
  }

  if (
    !checkReply.ok ||
    !checkReply.parsed ||
    typeof checkReply.parsed !== "object"
  ) {
    return {
      status: "error",
      domain: cleanDomain,
      httpStatus: checkReply.status,
      message: errorMessageOf(
        checkReply.parsed,
        `agent.parse.gl returned HTTP ${checkReply.status}.`,
      ),
      nextSteps: FREE_PARSE_NEXT_STEPS,
    };
  }

  const data = checkReply.parsed.data ?? {};
  const brand =
    data.brand && typeof data.brand === "object"
      ? {
          id: typeof data.brand.id === "string" ? data.brand.id : null,
          name:
            typeof data.brand.name === "string" ? data.brand.name : cleanDomain,
          domain:
            typeof data.brand.domain === "string"
              ? data.brand.domain
              : cleanDomain,
        }
      : null;

  const primaryMarket = extractPrimaryMarket(data);
  const visibilityState =
    data.kind === "unseen" || !brand
      ? "unseen"
      : data.kind === "thin" ||
          data.kind === "unplaced" ||
          !primaryMarket ||
          !primaryMarket.meetsFloor
        ? "thin"
        : "measured";

  const competitors = extractCompetitors(data);
  const agentReadiness =
    data.agentReadiness && typeof data.agentReadiness === "object"
      ? data.agentReadiness
      : null;

  let editorialGaps = [];
  let communityThreads = [];
  let gapsRateLimited = false;

  // Only fetch gap samples for measured brands with a valid brd_ ID.
  if (includeGaps && visibilityState === "measured" && brand?.id) {
    const marketFilter = primaryMarket?.id
      ? { market: [primaryMarket.id] }
      : {};
    const [editorialRes, communityRes] = await Promise.all([
      postTool({
        origin,
        tool: "search_cited_pages",
        body: {
          filter: {
            brand: [brand.id],
            brandRule: "not_named",
            ...marketFilter,
          },
          pages: "third_party",
          listsBrand: false,
        },
        fetcher,
        timeoutMs,
      }).catch(() => null),
      postTool({
        origin,
        tool: "search_cited_pages",
        body: {
          filter: { brand: [brand.id], ...marketFilter },
          pages: "community",
        },
        fetcher,
        timeoutMs,
      }).catch(() => null),
    ]);

    if (editorialRes?.status === 429 || communityRes?.status === 429) {
      gapsRateLimited = true;
    }
    if (editorialRes?.ok && editorialRes.parsed) {
      editorialGaps = extractCitedRows(editorialRes.parsed);
    }
    if (communityRes?.ok && communityRes.parsed) {
      communityThreads = extractCitedRows(communityRes.parsed);
    }
  }

  const liveSiteProbe =
    data.liveSiteProbe && typeof data.liveSiteProbe === "object"
      ? data.liveSiteProbe
      : null;

  return {
    status: "ok",
    costCredits: Number(checkReply.parsed?.meta?.costCredits ?? 0) || 0,
    domain: cleanDomain,
    visibilityState,
    brand,
    primaryMarket,
    competitors,
    agentReadiness,
    liveSiteProbe,
    editorialGaps,
    communityThreads,
    gapsRateLimited,
    claimUrl: `https://parse.gl/register?from=agent&brand=${encodeURIComponent(cleanDomain)}`,
    nextSteps: FREE_PARSE_NEXT_STEPS,
  };
}
