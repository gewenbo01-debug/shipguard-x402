/**
 * Production files packaged dynamically into shipguard-hardening-kit-v1.0.zip ($29).
 */

export function buildHardeningKitFiles() {
  return [
    {
      name: "next-security-headers.mjs",
      content: `// Drop-in Next.js security headers & poweredByHeader config
export const securityHeaders = [
  { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
  {
    key: "Content-Security-Policy",
    value: "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; frame-ancestors 'none'; base-uri 'self';"
  }
];

export default {
  poweredByHeader: false,
  productionBrowserSourceMaps: false,
  async headers() {
    return [{ source: "/(.*)", headers: securityHeaders }];
  }
};
`,
    },
    {
      name: "vercel-hardening.json",
      content: JSON.stringify(
        {
          headers: [
            {
              source: "/(.*)",
              headers: [
                { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },
                { key: "X-Frame-Options", value: "DENY" },
                { key: "X-Content-Type-Options", value: "nosniff" },
                { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
              ],
            },
          ],
          rewrites: [
            { source: "/.env(.*)", destination: "/404" },
            { source: "/.git/(.*)", destination: "/404" },
          ],
        },
        null,
        2
      ),
    },
    {
      name: "ssrf-guard.js",
      content: `import dns from "node:dns/promises";
import net from "node:net";

const BLOCKED_HOSTS = new Set(["localhost", "metadata.google.internal", "169.254.169.254"]);

export function isPrivateIp(ip) {
  const c = String(ip || "").replace(/^::ffff:/, "").toLowerCase();
  if (net.isIPv4(c)) {
    const [a, b] = c.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a >= 224;
  }
  return c === "::" || c === "::1" || c.startsWith("fc") || c.startsWith("fd") || c.startsWith("fe80");
}

export async function assertSafePublicUrl(rawUrl) {
  const u = new URL(rawUrl);
  if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error("Only HTTP/HTTPS allowed");
  if (BLOCKED_HOSTS.has(u.hostname.toLowerCase())) throw new Error("Blocked host");
  const recs = await dns.lookup(u.hostname, { all: true });
  if (recs.some((r) => isPrivateIp(r.address))) throw new Error("Blocked private IP");
  return u;
}
`,
    },
    {
      name: "edge-rate-limiter.js",
      content: `// Lightweight sliding-window per-IP rate limiter for API routes
const buckets = new Map();

export function checkRateLimit(key, { limit = 60, windowMs = 60_000 } = {}) {
  const now = Date.now();
  const entry = buckets.get(key) || { count: 0, resetAt: now + windowMs };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + windowMs;
  }
  entry.count += 1;
  buckets.set(key, entry);
  return {
    allowed: entry.count <= limit,
    remaining: Math.max(0, limit - entry.count),
    resetAt: entry.resetAt,
  };
}
`,
    },
    {
      name: "supabase-rls-audit.sql",
      content: `-- Audit all public tables missing Row-Level Security (RLS) or policies
SELECT
  n.nspname AS schema_name,
  c.relname AS table_name,
  c.relrowsecurity AS rls_enabled,
  COUNT(p.polname) AS policy_count
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_policy p ON p.polrelid = c.oid
WHERE n.nspname = 'public'
  AND c.relkind = 'r'
GROUP BY n.nspname, c.relname, c.relrowsecurity
HAVING c.relrowsecurity = false OR COUNT(p.polname) = 0
ORDER BY c.relname;
`,
    },
    {
      name: "precommit-secret-scan.sh",
      content: `#!/usr/bin/env bash
set -euo pipefail
STAGED=$(git diff --cached --name-only --diff-filter=ACM)
[ -z "$STAGED" ] && exit 0
if echo "$STAGED" | grep -qE '(^|/)\\.env(\\.|$)'; then
  echo "BLOCKED: .env file staged for commit."
  exit 1
fi
for f in $STAGED; do
  [ -f "$f" ] || continue
  if grep -qE '(sk_live_[0-9a-zA-Z]{16,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-api[0-9]{2}-|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)' "$f"; then
    echo "BLOCKED: potential secret detected in $f"
    exit 1
  fi
done
`,
    },
    {
      name: "SHIPGUARD_PRODUCTION_CHECKLIST.md",
      content: `# ShipGuard Production Hardening Checklist

1. Verify zero \`.env*\` or \`.git/*\` exposure via \`npx -y github:gewenbo01-debug/shipguard-x402 --scan https://your-app.example.com\`.
2. Scan your local workspace before deploy: \`npx -y github:gewenbo01-debug/shipguard-x402 --scan-dir .\`.
3. Apply \`next-security-headers.mjs\` or \`vercel-hardening.json\` (CSP, HSTS, X-Frame-Options, nosniff).
4. Run \`supabase-rls-audit.sql\` in Supabase SQL Editor and verify zero public tables lack RLS.
5. Install \`precommit-secret-scan.sh\` at \`.git/hooks/pre-commit && chmod +x .git/hooks/pre-commit\`.
6. Protect outbound fetchers with \`ssrf-guard.js\` and API routes with \`edge-rate-limiter.js\`.
`,
    },
  ];
}
