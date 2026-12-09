/**
 * ShipGuard Security Scanner Engine:
 * - Secret pattern detection (16 provider patterns + Supabase service_role JWT decoder)
 * - Live URL audit (HTTPS, security headers, CORS reflection, exposed .env/.git signatures, JS bundle scan)
 * - Local directory scanner for CLI usage (--scan-dir)
 */

import fs from "node:fs";
import path from "node:path";
import { assertSafePublicUrl } from "./ssrf.js";

export const SECRET_PATTERNS = [
  { id: "stripe_live", label: "Stripe Live Secret Key", severity: "CRITICAL", penalty: 40, regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/g },
  { id: "stripe_restricted", label: "Stripe Restricted Live Key", severity: "HIGH", penalty: 28, regex: /\brk_live_[0-9a-zA-Z]{16,}\b/g },
  { id: "openai_project", label: "OpenAI API Key", severity: "CRITICAL", penalty: 40, regex: /\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}\b/g },
  { id: "anthropic_key", label: "Anthropic API Key", severity: "CRITICAL", penalty: 40, regex: /\bsk-ant-api\d{2}-[A-Za-z0-9_-]{20,}\b/g },
  { id: "aws_access_key", label: "AWS Access Key ID", severity: "CRITICAL", penalty: 38, regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { id: "github_pat", label: "GitHub Personal Access Token", severity: "CRITICAL", penalty: 38, regex: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g },
  { id: "slack_token", label: "Slack Bot/User Token", severity: "HIGH", penalty: 30, regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g },
  { id: "private_key_pem", label: "Private Key PEM Block", severity: "CRITICAL", penalty: 45, regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g },
  { id: "postgres_uri", label: "Database Connection String with Password", severity: "CRITICAL", penalty: 40, regex: /\b(?:postgres(?:ql)?|mysql|mongodb\+srv):\/\/[^:\s"']+:[^@\s"']+@[^/\s"']+/gi },
  { id: "resend_key", label: "Resend API Key", severity: "HIGH", penalty: 25, regex: /\bre_[A-Za-z0-9_]{24,}\b/g },
  { id: "sendgrid_key", label: "SendGrid API Key", severity: "HIGH", penalty: 25, regex: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g },
  { id: "google_api_key", label: "Google / Firebase API Key", severity: "MEDIUM", penalty: 8, regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
];

const JWT_REGEX = /\beyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b/g;

function redact(secret) {
  const s = String(secret || "");
  if (s.length <= 12) return `${s.slice(0, 4)}***`;
  return `${s.slice(0, 8)}...${s.slice(-4)}`;
}

function decodeJwtPayload(token) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    return JSON.parse(Buffer.from(padded, "base64").toString("utf8"));
  } catch {
    return null;
  }
}

export function scanTextForSecrets(text, sourceLabel = "inline") {
  const body = String(text || "");
  const findings = [];
  const seen = new Set();

  for (const pat of SECRET_PATTERNS) {
    pat.regex.lastIndex = 0;
    let match;
    while ((match = pat.regex.exec(body)) !== null) {
      const token = match[0];
      const key = `${pat.id}:${token}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        id: pat.id,
        severity: pat.severity,
        penalty: pat.penalty,
        source: sourceLabel,
        title: `${pat.label} exposed in ${sourceLabel}`,
        evidence: redact(token),
        remediation:
          pat.id === "google_api_key"
            ? "Restrict this Google/Firebase key by HTTP referrer and API scope in Google Cloud Console."
            : "Rotate the credential immediately and move it to a server-only environment variable.",
      });
    }
  }

  JWT_REGEX.lastIndex = 0;
  let jwtMatch;
  while ((jwtMatch = JWT_REGEX.exec(body)) !== null) {
    const token = jwtMatch[0];
    const payload = decodeJwtPayload(token);
    if (!payload || typeof payload !== "object") continue;
    const role = String(payload.role || "").toLowerCase();
    const iss = String(payload.iss || "").toLowerCase();
    if (role === "service_role" || (iss.includes("supabase") && role && role !== "anon")) {
      const key = `supabase_service_role:${token}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({
          id: "supabase_service_role",
          severity: "CRITICAL",
          penalty: 45,
          source: sourceLabel,
          title: `Privileged ${role} JWT (Supabase/admin) exposed in ${sourceLabel}`,
          evidence: `${redact(token)} (role=${role})`,
          remediation: "Rotate Supabase service_role key immediately; only ship the anon key to browsers.",
        });
      }
    }
  }

  return findings;
}

function gradeFromScore(score) {
  if (score >= 90) return "A";
  if (score >= 78) return "B";
  if (score >= 62) return "C";
  if (score >= 45) return "D";
  return "F";
}

function riskFromFindings(findings, score) {
  if (findings.some((f) => f.severity === "CRITICAL") || score < 50) return "CRITICAL";
  if (findings.some((f) => f.severity === "HIGH") || score < 75) return "HIGH";
  if (findings.some((f) => f.severity === "MEDIUM") || score < 90) return "MEDIUM";
  return "LOW";
}

function buildControls(findings) {
  const hasId = (id) => findings.some((f) => f.id === id);
  return {
    https: !hasId("insecure_http"),
    hsts: !hasId("missing_hsts"),
    csp: !hasId("missing_csp"),
    clickjackingProtection: !hasId("missing_xfo"),
    nosniff: !hasId("missing_nosniff"),
    corsSafe: !hasId("cors_wildcard_credentials") && !hasId("cors_origin_reflection"),
    noExposedEnvOrGit: !hasId("exposed_env") && !hasId("exposed_git_head") && !hasId("exposed_git_config"),
    noClientSecrets: !findings.some((f) => f.severity === "CRITICAL" && f.source !== "probe"),
  };
}

export function analyzeHttpSurface({
  targetUrl,
  status,
  headers = {},
  html = "",
  corsReflection = null,
  exposedPaths = [],
  bundleScans = [],
  sourcemapDetected = false,
}) {
  const findings = [];
  const normHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) {
    normHeaders[k.toLowerCase()] = String(v);
  }

  const parsed = new URL(targetUrl);
  if (parsed.protocol !== "https:") {
    findings.push({
      id: "insecure_http",
      severity: "HIGH",
      penalty: 25,
      source: "transport",
      title: "Target uses plain HTTP instead of HTTPS",
      evidence: parsed.protocol,
      remediation: "Enforce HTTPS with automatic HTTP->HTTPS redirect.",
    });
  }

  if (parsed.protocol === "https:" && !normHeaders["strict-transport-security"]) {
    findings.push({
      id: "missing_hsts",
      severity: "MEDIUM",
      penalty: 6,
      source: "headers",
      title: "Missing Strict-Transport-Security (HSTS) header",
      evidence: "strict-transport-security absent",
      remediation: "Add Strict-Transport-Security: max-age=63072000; includeSubDomains; preload.",
    });
  }

  const csp = normHeaders["content-security-policy"] || "";
  if (!csp) {
    findings.push({
      id: "missing_csp",
      severity: "MEDIUM",
      penalty: 10,
      source: "headers",
      title: "Missing Content-Security-Policy header",
      evidence: "content-security-policy absent",
      remediation: "Define a strict Content-Security-Policy restricting script-src and connect-src.",
    });
  }

  const hasFrameAncestors = /frame-ancestors\s+/i.test(csp);
  if (!normHeaders["x-frame-options"] && !hasFrameAncestors) {
    findings.push({
      id: "missing_xfo",
      severity: "MEDIUM",
      penalty: 6,
      source: "headers",
      title: "Missing clickjacking defense (X-Frame-Options or CSP frame-ancestors)",
      evidence: "x-frame-options absent",
      remediation: "Set X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
    });
  }

  if ((normHeaders["x-content-type-options"] || "").toLowerCase() !== "nosniff") {
    findings.push({
      id: "missing_nosniff",
      severity: "LOW",
      penalty: 4,
      source: "headers",
      title: "Missing X-Content-Type-Options: nosniff",
      evidence: normHeaders["x-content-type-options"] || "absent",
      remediation: "Add X-Content-Type-Options: nosniff.",
    });
  }

  if (!normHeaders["referrer-policy"]) {
    findings.push({
      id: "missing_referrer_policy",
      severity: "LOW",
      penalty: 3,
      source: "headers",
      title: "Missing Referrer-Policy header",
      evidence: "referrer-policy absent",
      remediation: "Add Referrer-Policy: strict-origin-when-cross-origin.",
    });
  }

  if (normHeaders["x-powered-by"]) {
    findings.push({
      id: "x_powered_by_disclosure",
      severity: "LOW",
      penalty: 3,
      source: "headers",
      title: "Server framework disclosed via X-Powered-By",
      evidence: normHeaders["x-powered-by"],
      remediation: "Disable X-Powered-By (poweredByHeader: false in Next.js).",
    });
  }

  if (corsReflection) {
    const acao = String(corsReflection.acao || "");
    const acac = String(corsReflection.acac || "").toLowerCase() === "true";
    if (acao === "https://evil.shipguard.test" && acac) {
      findings.push({
        id: "cors_origin_reflection",
        severity: "CRITICAL",
        penalty: 35,
        source: "cors",
        title: "Arbitrary CORS Origin reflected with Access-Control-Allow-Credentials: true",
        evidence: `ACAO=${acao}, ACAC=${acac}`,
        remediation: "Replace dynamic origin reflection with a strict static allowlist.",
      });
    } else if (acao === "*" && acac) {
      findings.push({
        id: "cors_wildcard_credentials",
        severity: "HIGH",
        penalty: 20,
        source: "cors",
        title: "Wildcard CORS Access-Control-Allow-Origin paired with Allow-Credentials",
        evidence: `ACAO=*, ACAC=true`,
        remediation: "Do not combine Access-Control-Allow-Credentials: true with wildcard origins.",
      });
    }
  }

  for (const exp of exposedPaths) {
    findings.push(exp);
  }

  if (sourcemapDetected) {
    findings.push({
      id: "exposed_sourcemap",
      severity: "LOW",
      penalty: 4,
      source: "bundles",
      title: "Public sourceMappingURL reference detected in client bundle",
      evidence: "sourceMappingURL comment present",
      remediation: "Disable public production sourcemaps (productionBrowserSourceMaps: false).",
    });
  }

  findings.push(...scanTextForSecrets(html, "html"));
  for (const b of bundleScans) {
    findings.push(...scanTextForSecrets(b.content, b.url));
  }

  const totalPenalty = findings.reduce((sum, f) => sum + (f.penalty || 0), 0);
  const score = Math.max(0, Math.min(100, 100 - totalPenalty));
  const grade = gradeFromScore(score);
  const riskLevel = riskFromFindings(findings, score);

  return {
    targetUrl,
    status,
    score,
    grade,
    riskLevel,
    findingsCount: findings.length,
    controls: buildControls(findings),
    headersChecked: {
      "strict-transport-security": normHeaders["strict-transport-security"] || null,
      "content-security-policy": normHeaders["content-security-policy"] ? "present" : null,
      "x-frame-options": normHeaders["x-frame-options"] || null,
      "x-content-type-options": normHeaders["x-content-type-options"] || null,
      "referrer-policy": normHeaders["referrer-policy"] || null,
    },
    findings,
  };
}

async function safeFetchText(url, { timeoutMs = 6000, maxBytes = 262144, headers = {} } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers: {
        "User-Agent": "ShipGuard-Scanner/1.0 (+https://shipguard.psyverse.fun)",
        ...headers,
      },
    });
    const outHeaders = {};
    res.headers.forEach((v, k) => {
      outHeaders[k] = v;
    });
    const buf = Buffer.from(await res.arrayBuffer());
    const text = buf.subarray(0, maxBytes).toString("utf8");
    return { status: res.status, finalUrl: res.url || url, headers: outHeaders, text };
  } finally {
    clearTimeout(timer);
  }
}

function isRealEnvPayload(body) {
  if (!body || /<!doctype html|<html/i.test(body.slice(0, 300))) return false;
  return /^[A-Z0-9_]{3,40}=[^\r\n]+/m.test(body);
}

function isRealGitHead(body) {
  if (!body || /<!doctype html|<html/i.test(body.slice(0, 300))) return false;
  return /^ref:\s+refs\/heads\/|^[0-9a-f]{40}\b/i.test(body.trim());
}

function isRealGitConfig(body) {
  if (!body || /<!doctype html|<html/i.test(body.slice(0, 300))) return false;
  return /\[core\]/i.test(body) && /repositoryformatversion/i.test(body);
}

function extractScriptUrls(html, baseUrl, limit = 3) {
  const urls = [];
  const seen = new Set();
  const origin = new URL(baseUrl).origin;
  const re = /<script[^>]+src=["']([^"']+)["']/gi;
  let m;
  while ((m = re.exec(html)) !== null && urls.length < limit) {
    try {
      const resolved = new URL(m[1], baseUrl);
      if (resolved.origin !== origin) continue;
      if (seen.has(resolved.href)) continue;
      seen.add(resolved.href);
      urls.push(resolved.href);
    } catch {
      // ignore invalid script src
    }
  }
  return urls;
}

async function probeSensitivePaths(origin, deep = false) {
  const probes = [
    { id: "exposed_env", path: "/.env", title: "Public /.env file exposed", check: isRealEnvPayload, severity: "CRITICAL", penalty: 45 },
    { id: "exposed_git_head", path: "/.git/HEAD", title: "Public /.git/HEAD exposed", check: isRealGitHead, severity: "HIGH", penalty: 30 },
    { id: "exposed_git_config", path: "/.git/config", title: "Public /.git/config exposed", check: isRealGitConfig, severity: "HIGH", penalty: 30 },
  ];
  if (deep) {
    probes.push({
      id: "exposed_env_prod",
      path: "/.env.production",
      title: "Public /.env.production file exposed",
      check: isRealEnvPayload,
      severity: "CRITICAL",
      penalty: 45,
    });
  }

  const exposed = [];
  await Promise.all(
    probes.map(async (p) => {
      try {
        const res = await safeFetchText(`${origin}${p.path}`, { timeoutMs: 3500, maxBytes: 16384 });
        if (res.status === 200 && p.check(res.text)) {
          exposed.push({
            id: p.id,
            severity: p.severity,
            penalty: p.penalty,
            source: "probe",
            title: p.title,
            evidence: `${origin}${p.path} returned HTTP 200 with real signature`,
            remediation: `Block ${p.path} at edge/CDN and rotate any credentials stored inside.`,
          });
        }
      } catch {
        // ignore timeout or blocked probe
      }
    })
  );
  return exposed;
}

export async function runQuickScan(rawUrl, { deep = false } = {}) {
  const parsed = await assertSafePublicUrl(rawUrl, { resolveDns: true });
  const targetUrl = parsed.href;
  const origin = parsed.origin;

  const main = await safeFetchText(targetUrl, {
    timeoutMs: 7000,
    maxBytes: 300_000,
    headers: { Origin: "https://evil.shipguard.test" },
  });

  // Verify redirect target stays safe too
  if (main.finalUrl && main.finalUrl !== targetUrl) {
    await assertSafePublicUrl(main.finalUrl, { resolveDns: true });
  }

  const scriptUrls = extractScriptUrls(main.text, main.finalUrl || targetUrl, deep ? 6 : 2);
  const bundleScans = [];
  let sourcemapDetected = /\/\/[#@]\s*sourceMappingURL=/i.test(main.text);

  await Promise.all(
    scriptUrls.map(async (scriptUrl) => {
      try {
        const js = await safeFetchText(scriptUrl, { timeoutMs: 4000, maxBytes: 200_000 });
        if (/\/\/[#@]\s*sourceMappingURL=/i.test(js.text)) {
          sourcemapDetected = true;
        }
        bundleScans.push({ url: scriptUrl, content: js.text });
      } catch {
        // ignore failed script fetch
      }
    })
  );

  const exposedPaths = await probeSensitivePaths(origin, deep);

  const report = analyzeHttpSurface({
    targetUrl: main.finalUrl || targetUrl,
    status: main.status,
    headers: main.headers,
    html: main.text,
    corsReflection: {
      acao: main.headers["access-control-allow-origin"] || "",
      acac: main.headers["access-control-allow-credentials"] || "",
    },
    exposedPaths,
    bundleScans,
    sourcemapDetected,
  });

  return {
    mode: deep ? "deep_audit" : "quick_scan",
    scannedAt: new Date().toISOString(),
    bundlesInspected: bundleScans.length,
    ...report,
  };
}

export async function runDeepAudit(rawUrl) {
  const base = await runQuickScan(rawUrl, { deep: true });
  return {
    ...base,
    patchSnippets: {
      nextConfigHeaders: `poweredByHeader: false,\nasync headers() { return [{ source: "/(.*)", headers: [{ key: "X-Frame-Options", value: "DENY" }, { key: "X-Content-Type-Options", value: "nosniff" }, { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" }] }]; }`,
      hardeningKitUrl: "https://shipguard.psyverse.fun/#hardening-kit",
    },
  };
}

const SKIP_DIRS = new Set(["node_modules", ".git", ".next", "dist", "build", ".vercel"]);
const TEXT_EXTS = new Set([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", ".env", ".txt", ".md", ".yml", ".yaml", ".py", ".sh"]);

export function scanLocalDirectory(rootDir, maxFiles = 200) {
  const absRoot = path.resolve(rootDir);
  if (!fs.existsSync(absRoot)) {
    throw new Error(`Directory not found: ${absRoot}`);
  }
  const findings = [];
  let filesScanned = 0;

  function walk(dir) {
    if (filesScanned >= maxFiles) return;
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const ent of entries) {
      if (filesScanned >= maxFiles) return;
      if (SKIP_DIRS.has(ent.name)) continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (ent.isFile()) {
        const ext = path.extname(ent.name).toLowerCase();
        const isEnv = ent.name.startsWith(".env");
        if (!isEnv && !TEXT_EXTS.has(ext)) continue;
        const stat = fs.statSync(full);
        if (stat.size > 512_000) continue;
        filesScanned += 1;
        const rel = path.relative(absRoot, full);
        const content = fs.readFileSync(full, "utf8");
        findings.push(...scanTextForSecrets(content, rel));
      }
    }
  }

  walk(absRoot);
  const penalty = findings.reduce((sum, f) => sum + (f.penalty || 0), 0);
  const score = Math.max(0, Math.min(100, 100 - penalty));
  return {
    mode: "local_dir_scan",
    directory: absRoot,
    filesScanned,
    score,
    grade: gradeFromScore(score),
    findingsCount: findings.length,
    findings,
  };
}
