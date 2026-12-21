#!/usr/bin/env node

import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

import {
  formatJson,
  formatMarkdown,
  formatSarif,
  formatText,
  runAudit,
} from "../src/audit.mjs";
import { DEFAULT_PARSE_API_ORIGIN } from "../src/parse-free.mjs";

const HELP = `parse-audit (MIT): AI readability, agent discovery, and free Parse public-index audit

Usage:
  parse-audit <domain-or-url> [options]
  parse-audit --dir <build-dir> [--brand <domain>] [options]

Options:
  --url <url>             Live URL to inspect (HTML, robots.txt, llms.txt, /.well-known/*)
  --dir <path>            Local build output directory (index.html, robots.txt, llms.txt, .well-known/)
  --html <file>           Specific local HTML file to inspect
  --robots <file>         Specific local robots.txt file to inspect
  --llms <file>           Specific local llms.txt file to inspect
  --do-not-claim <file>   JSON or newline list of forbidden phrases to fail on
  --brand <domain>        Brand domain for free keyless Parse public-index lookup
  --offline               Skip all network calls (local files only)
  --no-gaps               Skip free editorial/community citation gap lookups
  --allow-private         Allow auditing localhost or private-network URLs
  --parse-api <origin>    Override Parse API origin (default ${DEFAULT_PARSE_API_ORIGIN})
  --format <fmt>          Output format: text (default), markdown, json, or sarif
  --strict                Exit 1 on warnings as well as errors
  --help, -h              Show this help text

Free Parse public-index usage (no account or API key required):
  Unless --offline is passed, parse-audit queries agent.parse.gl keyless REST
  endpoints for Mention rate, Recommendation rate, Agent readiness rungs, top
  competitors, and up to 5 sample editorial/community gap pages.
`;

export function parseArgs(argv) {
  const opts = {
    url: null,
    dir: null,
    htmlPath: null,
    robotsPath: null,
    llmsPath: null,
    doNotClaimPath: null,
    brand: null,
    offline: false,
    includeGaps: true,
    allowPrivateHosts: false,
    parseApiOrigin: DEFAULT_PARSE_API_ORIGIN,
    format: "text",
    strict: false,
    help: false,
  };

  const positionals = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${arg}`);
      i += 1;
      return argv[i];
    };
    if (arg === "--help" || arg === "-h") opts.help = true;
    else if (arg === "--url") opts.url = next();
    else if (arg === "--dir") opts.dir = next();
    else if (arg === "--html") opts.htmlPath = next();
    else if (arg === "--robots") opts.robotsPath = next();
    else if (arg === "--llms") opts.llmsPath = next();
    else if (arg === "--do-not-claim") opts.doNotClaimPath = next();
    else if (arg === "--brand") opts.brand = next();
    else if (arg === "--offline") opts.offline = true;
    else if (arg === "--no-gaps") opts.includeGaps = false;
    else if (arg === "--allow-private") opts.allowPrivateHosts = true;
    else if (arg === "--parse-api") opts.parseApiOrigin = next();
    else if (arg === "--format") opts.format = next();
    else if (arg === "--strict") opts.strict = true;
    else if (arg.startsWith("-")) throw new Error(`Unknown option: ${arg}`);
    else positionals.push(arg);
  }

  if (positionals.length > 0 && !opts.url && !opts.dir && !opts.htmlPath) {
    const target = positionals[0];
    if (/^https?:\/\//iu.test(target)) {
      opts.url = target;
    } else {
      opts.url = `https://${target}`;
      if (!opts.brand) opts.brand = target;
    }
  }

  if (opts.format === "md") opts.format = "markdown";
  if (!["text", "markdown", "json", "sarif"].includes(opts.format)) {
    throw new Error(
      `Invalid --format "${opts.format}". Expected text, markdown, json, or sarif.`,
    );
  }

  return opts;
}

export async function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    process.stderr.write(
      `Error: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    return 2;
  }

  if (
    opts.help ||
    (!opts.url &&
      !opts.dir &&
      !opts.htmlPath &&
      !opts.robotsPath &&
      !opts.llmsPath &&
      !opts.brand)
  ) {
    process.stdout.write(HELP);
    return opts.help ? 0 : 2;
  }

  let report;
  try {
    report = await runAudit(opts);
  } catch (err) {
    process.stderr.write(
      `Error: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    return 2;
  }

  const output =
    opts.format === "json"
      ? formatJson(report)
      : opts.format === "markdown"
        ? formatMarkdown(report)
        : opts.format === "sarif"
          ? formatSarif(report)
          : formatText(report);
  process.stdout.write(output);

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
  const code = await main();
  process.exit(code);
}
