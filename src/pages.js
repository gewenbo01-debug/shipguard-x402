/**
 * Server-rendered interactive scanner UI and programmatic SEO check pages.
 */

import {
  CANONICAL_URL,
  CHECK_PAGES,
  EVM_PAYMENT_CHAINS,
  GITHUB_REPO_URL,
  GLAMA_BADGE_URL,
  GLAMA_CONNECTOR_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAYPAL_URL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_NAME,
} from "./config.js";
import { getKitManifest } from "./txVerifier.js";

function esc(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function layoutHtml({ title, description, canonicalUrl, extraHead = "", bodyHtml }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${esc(title)}</title>
  <meta name="description" content="${esc(description)}" />
  <meta name="author" content="Gewenbo" />
  <link rel="canonical" href="${esc(canonicalUrl)}" />
  <link rel="alternate" hreflang="en" href="${esc(canonicalUrl)}" />
  <link rel="alternate" hreflang="x-default" href="${esc(canonicalUrl)}" />
  <meta property="og:title" content="${esc(title)}" />
  <meta property="og:description" content="${esc(description)}" />
  <meta property="og:url" content="${esc(canonicalUrl)}" />
  <meta property="og:site_name" content="Psyverse" />
  <meta property="og:type" content="website" />
  <meta property="og:image" content="${CANONICAL_URL}/og.png" />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="${esc(title)}" />
  <meta name="twitter:description" content="${esc(description)}" />
  <meta name="twitter:image" content="${CANONICAL_URL}/og.png" />
  <meta name="theme-color" content="#050a08" />
  <link rel="icon" href="/icon.svg" type="image/svg+xml" />
  <script defer src="https://dashboard.psyverse.fun/tracker.js"></script>
  ${extraHead}
  <style>
    :root { --bg: #050a08; --card: #0c1612; --bd: #1b3127; --ink: #f0fdf4; --muted: #94b3a3; --accent: #10b981; --accent2: #34d399; --warn: #fbbf24; --bad: #f87171; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: radial-gradient(circle at top right, #0d261c 0%, var(--bg) 52%); color: var(--ink); line-height: 1.6; }
    a { color: var(--accent2); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .wrap { max-width: 1040px; margin: 0 auto; padding: 52px 20px 64px; }
    .nav { display: flex; flex-wrap: wrap; gap: 16px; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--bd); padding-bottom: 16px; margin-bottom: 26px; }
    .brand { font-weight: 800; font-size: 1.15rem; color: #fff; display: flex; align-items: center; gap: 8px; }
    .nav-links { display: flex; flex-wrap: wrap; gap: 14px; font-size: 0.9rem; }
    .card { background: var(--card); border: 1px solid var(--bd); border-radius: 14px; padding: 22px; margin-bottom: 20px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
    h1 { font-size: 2.05rem; line-height: 1.2; margin: 0 0 12px; }
    h2 { font-size: 1.28rem; margin: 0 0 12px; }
    p { color: var(--muted); margin: 0 0 12px; }
    input, select, textarea { width: 100%; padding: 11px 14px; border-radius: 10px; border: 1px solid #244033; background: #030705; color: #fff; font-size: 0.95rem; }
    button, .btn { display: inline-block; cursor: pointer; background: var(--accent); color: #02140d; font-weight: 800; border: none; border-radius: 10px; padding: 11px 18px; font-size: 0.94rem; }
    .btn-ghost { background: transparent; border: 1px solid #2b4c3d; color: #d1fae5; }
    .pill { display: inline-block; font-size: 0.78rem; padding: 3px 10px; border-radius: 999px; border: 1px solid #2b4c3d; color: #a7f3d0; margin-right: 6px; margin-bottom: 6px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; }
    pre { background: #030705; border: 1px solid var(--bd); border-radius: 10px; padding: 14px; overflow-x: auto; font-size: 0.84rem; color: #d1fae5; }
    .score-big { font-size: 2.3rem; font-weight: 800; }
    .sev-CRITICAL, .sev-HIGH { color: var(--bad); font-weight: 700; }
    .sev-MEDIUM { color: var(--warn); font-weight: 700; }
    .sev-LOW { color: var(--accent2); font-weight: 700; }
    footer { border-top: 1px solid var(--bd); margin-top: 40px; padding-top: 20px; font-size: 0.86rem; color: var(--muted); display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; align-items: center; }
  </style>
</head>
<body>
  <div class="wrap">
    <nav class="nav">
      <a href="/" class="brand">🛡️ ${esc(SERVICE_NAME)}</a>
      <div class="nav-links">
        <a href="/checks/exposed-env-scanner">.env Scanner</a>
        <a href="/checks/supabase-key-leak-check">Supabase Check</a>
        <a href="/checks/nextjs-security-headers">Headers</a>
        <a href="/openapi.json">OpenAPI</a>
        <a href="/llms.txt">llms.txt</a>
        <a href="${esc(HUB_URL)}" target="_blank" rel="noopener">$59 All-Kit Hub</a>
        <a href="${esc(GITHUB_REPO_URL)}" target="_blank" rel="noopener">GitHub</a>
      </div>
    </nav>
    ${bodyHtml}
    <footer>
      <div>
        Built by <a href="https://github.com/gewenbo01-debug" target="_blank" rel="noopener">gewenbo.eth</a> ·
        <a href="${esc(PAYMENT_PORTAL)}" target="_blank" rel="noopener">Payment Portal</a> ·
        <a href="${esc(GLAMA_CONNECTOR_URL)}" target="_blank" rel="noopener">Glama MCP Connector</a>
      </div>
      <a href="${esc(GLAMA_CONNECTOR_URL)}" target="_blank" rel="noopener">
        <img src="${esc(GLAMA_BADGE_URL)}" alt="ShipGuard x402 MCP connector" height="24" />
      </a>
    </footer>
  </div>
</body>
</html>`;
}

export function renderHomePage(baseUrl = CANONICAL_URL) {
  const manifest = getKitManifest();
  const chainOptions = Object.entries(EVM_PAYMENT_CHAINS)
    .map(([k, v]) => `<option value="${k}">${esc(v.name)} (${Object.keys(v.tokens).join(" / ")})</option>`)
    .join("");

  const jsonLd = `<script type="application/ld+json">${JSON.stringify({
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: SERVICE_NAME,
    applicationCategory: "SecurityApplication",
    operatingSystem: "Web, Node.js, MCP",
    url: CANONICAL_URL,
    offers: { "@type": "Offer", price: String(PRICING.hardeningKitUsd), priceCurrency: "USD" },
  })}</script>`;

  const bodyHtml = `
    <div class="card">
      <div>
        <span class="pill">Live Web Scanner</span>
        <span class="pill">16+ Secret Patterns + Supabase JWT</span>
        <span class="pill">SSRF-Safe Probe</span>
        <span class="pill">x402 Base USDC &amp; MCP</span>
      </div>
      <h1>One Leaked <span style="color:var(--accent2)">.env</span> or <span style="color:var(--accent2)">service_role</span> Key Costs $10,000+ in Burned API Bills—Catch It in 3s</h1>
      <p>
        42% of AI-scaffolded Next.js and Vercel apps ship missing CSP/HSTS headers, permissive CORS reflection, or leaked client secrets.
        After 160 live production audits across 14 days, we built ShipGuard so you can scan any live deployment in 3 seconds,
        scan your local repo with 1 CLI command, or drop in our $${PRICING.hardeningKitUsd} Production Hardening Kit—instead of guessing in production.
      </p>
      <form id="scanForm" style="display:flex;gap:10px;flex-wrap:wrap;margin-top:16px">
        <input id="targetUrl" type="url" value="https://sovereign-ai.psyverse.fun" placeholder="https://your-app.vercel.app" style="flex:1;min-width:240px" required />
        <button type="submit">Scan Live App Free</button>
      </form>
      <div id="scanResult" style="margin-top:18px;display:none"></div>
    </div>

    <div class="grid">
      <div class="card">
        <h2>1. Scan Local Codebase Before Push (CLI / MCP)</h2>
        <p>Run offline on your laptop or in CI/CD before deploying—zero code leaves your machine.</p>
        <pre class="mono">npx -y github:gewenbo01-debug/shipguard-x402 --scan-dir .
npx -y github:gewenbo01-debug/shipguard-x402 --scan https://sovereign-ai.psyverse.fun</pre>
        <p style="font-size:0.86rem">Remote MCP endpoint: <span class="mono">${esc(baseUrl)}/mcp</span></p>
      </div>
      <div class="card">
        <h2>2. x402 Deep Audit API ($0.01 Base USDC)</h2>
        <p>Autonomous agents can inspect up to 6 linked JS bundles, 4 sensitive paths, and remediation patches per call.</p>
        <pre class="mono">GET ${esc(baseUrl)}/api/deep-audit?url=https://your-app.com</pre>
        <p style="font-size:0.86rem">Returns <span class="mono">402 Payment Required</span> with Bazaar schema and Base USDC settlement.</p>
      </div>
    </div>

    <div class="card" id="hardening-kit">
      <h2>ShipGuard Production Hardening Kit — $${PRICING.hardeningKitUsd} (0% Platform Fee · Instant ZIP)</h2>
      <p>
        Skip hours of manual security boilerplate. Unlock ${manifest.totalFiles} battle-tested files (${manifest.totalBytes} bytes)
        instantly after sending $${PRICING.hardeningKitUsd} USDC/USDT on Base, Arbitrum, Polygon, Ethereum, or Optimism to
        <span class="mono">${esc(PAY_TO_ADDRESS)}</span> (<span class="mono">gewenbo.eth</span>).
      </p>
      <div class="grid" style="margin-bottom:14px">
        <div>
          <ul style="margin:0;padding-left:18px;color:var(--muted);font-size:0.9rem">
            ${manifest.files.map((f) => `<li><span class="mono">${esc(f.path)}</span> (${f.lines} lines)</li>`).join("")}
          </ul>
        </div>
        <div>
          <form id="verifyForm" style="display:grid;gap:10px">
            <select id="chainSelect">${chainOptions}</select>
            <input id="txHashInput" type="text" placeholder="0x... (paste USDC/USDT transaction hash)" required />
            <button type="submit">Verify On-Chain &amp; Download ZIP</button>
          </form>
          <div id="verifyResult" style="margin-top:10px;font-size:0.9rem"></div>
          <div style="margin-top:12px;display:flex;gap:10px;flex-wrap:wrap">
            <a class="btn btn-ghost" href="${esc(PAYPAL_URL)}" target="_blank" rel="noopener">Pay $${PRICING.hardeningKitUsd} via PayPal</a>
            <a class="btn btn-ghost" href="${esc(PAYMENT_PORTAL)}" target="_blank" rel="noopener">WeChat / Alipay</a>
            <a class="btn btn-ghost" href="${esc(HUB_URL)}" target="_blank" rel="noopener">Get $59 All-Kit Hub</a>
          </div>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Security Check Guides (Programmatic SEO)</h2>
      <div class="grid">
        ${CHECK_PAGES.map(
          (g) => `<div style="border:1px solid var(--bd);border-radius:10px;padding:14px">
            <a href="/checks/${esc(g.slug)}"><strong>${esc(g.title)}</strong></a>
            <p style="font-size:0.86rem;margin-top:6px">${esc(g.description)}</p>
          </div>`
        ).join("")}
      </div>
    </div>

    <script>
      document.getElementById("scanForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        const box = document.getElementById("scanResult");
        box.style.display = "block";
        box.innerHTML = "<p>Scanning live surface (headers, CORS, .env/.git, JS bundles)...</p>";
        const url = document.getElementById("targetUrl").value.trim();
        try {
          const res = await fetch("/api/scan?url=" + encodeURIComponent(url));
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || "Scan failed");
          const findingsHtml = (data.findings || []).length
            ? data.findings.map((f) =>
                "<div style='border:1px solid #1b3127;border-radius:8px;padding:10px;margin-top:8px'>" +
                "<span class='sev-" + f.severity + "'>[" + f.severity + "]</span> <strong>" + f.title + "</strong>" +
                "<div class='mono' style='color:#94b3a3;margin-top:4px'>Source: " + f.source + " · Evidence: " + f.evidence + "</div>" +
                "<div style='font-size:0.86rem;color:#d1fae5;margin-top:4px'>Fix: " + f.remediation + "</div></div>"
              ).join("")
            : "<p style='color:#34d399'>No exposed secrets, .env/.git leaks, or high-risk header gaps detected.</p>";
          box.innerHTML =
            "<div style='display:flex;gap:18px;align-items:center;flex-wrap:wrap'>" +
            "<div class='score-big'>" + data.grade + " (" + data.score + "/100)</div>" +
            "<div>Risk: <strong>" + data.riskLevel + "</strong> · Bundles checked: " + data.bundlesInspected + " · Findings: " + data.findingsCount + "</div>" +
            "</div>" +
            "<div style='margin-top:12px;padding:12px;border:1px solid #1b3127;border-radius:10px;background:#030705'>" +
            "<div style='font-size:0.86rem;margin-bottom:6px'><strong>Share Report &amp; Embed README Badge:</strong> <a href='/report?url=" + encodeURIComponent(data.targetUrl) + "'>Open Shareable Report →</a></div>" +
            "<pre class='mono' style='margin:0'>[![ShipGuard Security](https://shipguard.psyverse.fun/badge.svg?url=" + encodeURIComponent(data.targetUrl) + ")](https://shipguard.psyverse.fun/report?url=" + encodeURIComponent(data.targetUrl) + ")</pre>" +
            "</div>" + findingsHtml;
        } catch (err) {
          box.innerHTML = "<p style='color:#f87171'>" + err.message + "</p>";
        }
      });

      document.getElementById("verifyForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        const out = document.getElementById("verifyResult");
        out.innerHTML = "Checking EVM RPC receipt...";
        try {
          const res = await fetch("/api/verify-tx", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              chain: document.getElementById("chainSelect").value,
              txHash: document.getElementById("txHashInput").value.trim(),
            }),
          });
          const data = await res.json();
          if (!res.ok || !data.ok) throw new Error(data.error || "Verification failed");
          out.innerHTML = "<a class='btn' href='" + data.downloadUrl + "'>Download shipguard-hardening-kit-v1.0.zip</a>";
        } catch (err) {
          out.innerHTML = "<span style='color:#f87171'>" + err.message + "</span>";
        }
      });
    </script>`;

  return layoutHtml({
    title: `One Leaked .env Costs $10,000+ — ${SERVICE_NAME} 42% Vibe-App Scanner`,
    description:
      "Free SSRF-safe live scanner for exposed .env/.git, leaked API keys, Supabase service_role JWTs, and missing CSP/HSTS/CORS headers + $29 Hardening Kit & x402 MCP.",
    canonicalUrl: CANONICAL_URL,
    extraHead: jsonLd,
    bodyHtml,
  });
}

export function renderCheckPage(guide) {
  const faqSchema = `<script type="application/ld+json">${JSON.stringify({
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: [
      {
        "@type": "Question",
        name: guide.faqQ,
        acceptedAnswer: { "@type": "Answer", text: guide.faqA },
      },
    ],
  })}</script>`;

  const bodyHtml = `
    <div class="card">
      <span class="pill">${esc(guide.keyword)}</span>
      <h1>${esc(guide.title)}</h1>
      <p>${esc(guide.description)}</p>
      <a class="btn" href="/">Run Free 3s Live Scan Now</a>
    </div>
    <div class="card">
      <h2>Production Remediation Checklist</h2>
      <ul style="color:var(--muted)">
        ${guide.tips.map((t) => `<li>${esc(t)}</li>`).join("")}
      </ul>
      <h2 style="margin-top:18px">FAQ: ${esc(guide.faqQ)}</h2>
      <p>${esc(guide.faqA)}</p>
    </div>`;

  return layoutHtml({
    title: `${guide.title} | ${SERVICE_NAME}`,
    description: guide.description,
    canonicalUrl: `${CANONICAL_URL}/checks/${guide.slug}`,
    extraHead: faqSchema,
    bodyHtml,
  });
}

export function renderBadgeSvg({ grade = "A", score = 100, targetHost = "", error = false } = {}) {
  const left = "ShipGuard";
  const right = error ? "Invalid URL" : score === null ? "Scan Free" : `${grade} · ${score}/100`;
  const color = error
    ? "#ef4444"
    : score === null
      ? "#10b981"
      : score >= 90
        ? "#10b981"
        : score >= 75
          ? "#f59e0b"
          : "#ef4444";
  const lw = 76;
  const rw = Math.max(78, right.length * 7.8 + 18);
  const total = lw + rw;
  const label = targetHost ? `${left} (${targetHost}): ${right}` : `${left}: ${right}`;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${total}" height="22" role="img" aria-label="${esc(label)}">
  <title>${esc(label)}</title>
  <rect width="${lw}" height="22" rx="4" fill="#0f172a"/>
  <rect x="${lw}" width="${rw}" height="22" rx="4" fill="${color}"/>
  <rect x="${lw}" width="4" height="22" fill="${color}"/>
  <g fill="#ffffff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11" font-weight="700">
    <text x="${lw / 2}" y="15">${esc(left)}</text>
    <text x="${lw + rw / 2}" y="15" fill="#052e16">${esc(right)}</text>
  </g>
</svg>`;
}

export function renderReportPage({ baseUrl = CANONICAL_URL, targetUrl = "", report = null, error = null } = {}) {
  const safeBase = baseUrl || CANONICAL_URL;
  if (!report) {
    const bodyHtml = `
      <div class="card">
        <span class="pill">Shareable Audit Report</span>
        <h1>${error ? "Scan Failed" : "Generate a Shareable ShipGuard Report &amp; README Badge"}</h1>
        ${error ? `<p style="color:var(--bad)">${esc(error)}</p>` : "<p>Enter any public HTTPS app URL to generate a permanent report URL and live SVG shield badge.</p>"}
        <form action="/report" method="get" style="display:flex;gap:10px;flex-wrap:wrap;margin-top:14px">
          <input name="url" type="url" value="${esc(targetUrl || "https://sovereign-ai.psyverse.fun")}" placeholder="https://your-app.com" style="flex:1;min-width:240px" required />
          <button type="submit">Generate Report</button>
        </form>
      </div>`;
    return layoutHtml({
      title: `Shareable Security Report | ${SERVICE_NAME}`,
      description: "Generate a shareable ShipGuard web security report and embeddable SVG README badge.",
      canonicalUrl: `${CANONICAL_URL}/report`,
      bodyHtml,
    });
  }

  const encoded = encodeURIComponent(report.targetUrl);
  const reportUrl = `${CANONICAL_URL}/report?url=${encoded}`;
  const badgeUrl = `${CANONICAL_URL}/badge.svg?url=${encoded}`;
  const mdSnippet = `[![ShipGuard Security](${badgeUrl})](${reportUrl})`;
  const findingsHtml = (report.findings || []).length
    ? report.findings
        .map(
          (f) => `<div style="border:1px solid var(--bd);border-radius:10px;padding:12px;margin-top:10px">
            <span class="sev-${esc(f.severity)}">[${esc(f.severity)}]</span> <strong>${esc(f.title)}</strong>
            <div class="mono" style="color:var(--muted);margin-top:4px">Source: ${esc(f.source)} · Evidence: ${esc(f.evidence)}</div>
            <div style="font-size:0.88rem;margin-top:4px">Fix: ${esc(f.remediation)}</div>
          </div>`
        )
        .join("")
    : `<p style="color:var(--accent2)">Zero exposed .env/.git files, leaked JS secrets, or high-risk header gaps detected.</p>`;

  const bodyHtml = `
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px">
        <div>
          <span class="pill">Live Security Report</span>
          <h1 style="margin-top:6px">Grade ${esc(report.grade)} (${esc(report.score)}/100) — ${esc(new URL(report.targetUrl).hostname)}</h1>
        </div>
        <img src="/badge.svg?url=${encoded}" alt="ShipGuard Security Badge" height="24" />
      </div>
      <p>Target: <a href="${esc(report.targetUrl)}" target="_blank" rel="noopener">${esc(report.targetUrl)}</a> · Risk Level: <strong>${esc(report.riskLevel)}</strong> · Findings: ${esc(report.findingsCount)}</p>
      <div style="margin-top:12px">
        <p style="margin-bottom:6px"><strong>Embed in GitHub README.md:</strong></p>
        <pre class="mono">${esc(mdSnippet)}</pre>
      </div>
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:14px">
        <a class="btn" href="/#hardening-kit">Fix Gaps in 10 Min ($29 Kit)</a>
        <a class="btn btn-ghost" href="${esc(HUB_URL)}" target="_blank" rel="noopener">Get $59 All-5-Kit Bundle</a>
        <a class="btn btn-ghost" href="/">Scan Another URL</a>
      </div>
    </div>
    <div class="card">
      <h2>Audit Findings (${esc(report.findingsCount)})</h2>
      ${findingsHtml}
    </div>`;

  return layoutHtml({
    title: `Grade ${report.grade} (${report.score}/100) Security Report: ${new URL(report.targetUrl).hostname} | ${SERVICE_NAME}`,
    description: `Live ShipGuard security scan of ${report.targetUrl}: Grade ${report.grade} (${report.score}/100), risk ${report.riskLevel}, ${report.findingsCount} findings.`,
    canonicalUrl: reportUrl,
    bodyHtml,
  });
}
