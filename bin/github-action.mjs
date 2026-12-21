#!/usr/bin/env node

import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  formatMarkdown,
  formatSarif,
  formatText,
  runAudit,
} from "../src/audit.mjs";
import { DEFAULT_PARSE_API_ORIGIN } from "../src/parse-free.mjs";

export const PR_COMMENT_MARKER = "<!-- parse-audit-pr-comment -->";

function isTruthy(value) {
  return /^(?:1|true|yes)$/iu.test(String(value ?? "").trim());
}

function cleanStr(value) {
  const s = String(value ?? "").trim();
  return s.length > 0 ? s : null;
}

export function buildAuditOptionsFromEnv(env = process.env) {
  const domain = cleanStr(env.INPUT_DOMAIN);
  const explicitUrl = cleanStr(env.INPUT_URL);
  const dir = cleanStr(env.INPUT_DIR);
  const explicitBrand = cleanStr(env.INPUT_BRAND);

  let url = explicitUrl;
  let brand = explicitBrand;
  if (!url && !dir && domain) {
    url = /^https?:\/\//iu.test(domain) ? domain : `https://${domain}`;
  }
  if (!brand && domain && !/^https?:\/\//iu.test(domain)) {
    brand = domain;
  }

  return {
    url,
    dir,
    htmlPath: cleanStr(env.INPUT_HTML),
    robotsPath: cleanStr(env.INPUT_ROBOTS),
    llmsPath: cleanStr(env.INPUT_LLMS),
    doNotClaimPath: cleanStr(env.INPUT_DO_NOT_CLAIM),
    brand,
    offline: isTruthy(env.INPUT_OFFLINE),
    includeGaps: !isTruthy(env.INPUT_NO_GAPS),
    allowPrivateHosts: isTruthy(env.INPUT_ALLOW_PRIVATE),
    parseApiOrigin: cleanStr(env.INPUT_PARSE_API) ?? DEFAULT_PARSE_API_ORIGIN,
    strict: isTruthy(env.INPUT_STRICT),
    sarifFile: cleanStr(env.INPUT_SARIF_FILE),
    commentOnPr: isTruthy(env.INPUT_COMMENT_ON_PR),
  };
}

function readPullRequestNumber(env) {
  const eventPath = cleanStr(env.GITHUB_EVENT_PATH);
  if (!eventPath || !existsSync(eventPath)) return null;
  try {
    const payload = JSON.parse(readFileSync(eventPath, "utf8"));
    const num =
      payload?.pull_request?.number ??
      (payload?.issue?.pull_request ? payload.issue.number : null);
    return Number.isSafeInteger(num) && num > 0 ? num : null;
  } catch {
    return null;
  }
}

export async function upsertPullRequestComment({
  body,
  repo,
  prNumber,
  token,
  apiUrl = "https://api.github.com",
  fetcher = fetch,
}) {
  const safeBase = apiUrl.replace(/\/+$/u, "");
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "Content-Type": "application/json",
    "User-Agent": "parse-audit-action/0.1.0",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  const markedBody = `${PR_COMMENT_MARKER}\n${body}`;
  const maxPages = 20;
  let existing = null;
  for (let page = 1; page <= maxPages; page += 1) {
    const listUrl = `${safeBase}/repos/${repo}/issues/${prNumber}/comments?per_page=100&page=${page}`;
    const listRes = await fetcher(listUrl, { headers });
    if (!listRes.ok) {
      return { ok: false, action: "list_failed", status: listRes.status };
    }
    const comments = await listRes.json();
    if (!Array.isArray(comments) || comments.length === 0) break;
    existing =
      comments.find(
        (c) =>
          typeof c?.body === "string" && c.body.includes(PR_COMMENT_MARKER),
      ) ?? null;
    if (existing || comments.length < 100) break;
  }

  if (existing && Number.isSafeInteger(existing.id)) {
    const patchRes = await fetcher(
      `${safeBase}/repos/${repo}/issues/comments/${existing.id}`,
      {
        method: "PATCH",
        headers,
        body: JSON.stringify({ body: markedBody }),
      },
    );
    return {
      ok: patchRes.ok,
      action: "updated",
      status: patchRes.status,
      commentId: existing.id,
    };
  }

  const createRes = await fetcher(
    `${safeBase}/repos/${repo}/issues/${prNumber}/comments`,
    {
      method: "POST",
      headers,
      body: JSON.stringify({ body: markedBody }),
    },
  );
  return { ok: createRes.ok, action: "created", status: createRes.status };
}

function writeGithubOutput(outputPath, entries) {
  if (!outputPath) return;
  const lines = Object.entries(entries).map(
    ([key, value]) => `${key}=${String(value ?? "").replace(/[\r\n]+/gu, " ")}`,
  );
  appendFileSync(outputPath, `${lines.join("\n")}\n`, "utf8");
}

export async function runGithubAction({
  env = process.env,
  fetcher = fetch,
  stdout = (s) => process.stdout.write(s),
  stderr = (s) => process.stderr.write(s),
} = {}) {
  const opts = buildAuditOptionsFromEnv(env);
  if (
    !opts.url &&
    !opts.dir &&
    !opts.htmlPath &&
    !opts.robotsPath &&
    !opts.llmsPath &&
    !opts.brand
  ) {
    stderr(
      "parse-audit action requires at least one of: domain, url, dir, html, robots, llms, or brand.\n",
    );
    return 2;
  }

  const report = await runAudit({ ...opts, fetcher });
  const text = formatText(report);
  const markdown = formatMarkdown(report);
  stdout(text);

  const summaryPath = cleanStr(env.GITHUB_STEP_SUMMARY);
  if (summaryPath) {
    appendFileSync(summaryPath, `${markdown}\n`, "utf8");
  }

  if (opts.sarifFile) {
    mkdirSync(path.dirname(path.resolve(opts.sarifFile)), { recursive: true });
    writeFileSync(opts.sarifFile, formatSarif(report), "utf8");
  }

  writeGithubOutput(cleanStr(env.GITHUB_OUTPUT), {
    errors: report.summary.errors,
    warnings: report.summary.warnings,
    "visibility-state":
      report.parseIndex?.visibilityState ??
      report.parseIndex?.status ??
      "skipped",
    "sarif-file": opts.sarifFile ?? "",
  });

  if (opts.commentOnPr) {
    const token = cleanStr(env.GITHUB_TOKEN ?? env.INPUT_GITHUB_TOKEN);
    const repo = cleanStr(env.GITHUB_REPOSITORY);
    const prNumber = readPullRequestNumber(env);
    if (token && repo && prNumber) {
      try {
        const res = await upsertPullRequestComment({
          body: markdown,
          repo,
          prNumber,
          token,
          apiUrl: cleanStr(env.GITHUB_API_URL) ?? "https://api.github.com",
          fetcher,
        });
        if (!res.ok) {
          stderr(
            `parse-audit: skipped PR comment (${res.action}, HTTP ${res.status}).\n`,
          );
        }
      } catch (err) {
        stderr(
          `parse-audit: skipped PR comment (${err instanceof Error ? err.message : String(err)}).\n`,
        );
      }
    }
  }

  if (report.summary.errors > 0) return 1;
  if (opts.strict && report.summary.warnings > 0) return 1;
  return 0;
}

function isDirectInvocation() {
  if (!process.argv[1]) return false;
  try {
    return (
      realpathSync(fileURLToPath(import.meta.url)) ===
      realpathSync(process.argv[1])
    );
  } catch {
    return false;
  }
}

if (isDirectInvocation()) {
  const code = await runGithubAction();
  process.exitCode = code;
}
