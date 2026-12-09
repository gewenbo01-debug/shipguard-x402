/**
 * Machine-readable discovery documents:
 * - /.well-known/x402.json
 * - /openapi.json
 * - /llms.txt
 * - /sitemap.xml
 * - /robots.txt
 */

import { CHECK_PAGES, PAY_TO_ADDRESS, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";

export function buildX402Discovery(baseUrl) {
  return {
    version: 2,
    service: SERVICE_ID,
    name: SERVICE_NAME,
    network: "eip155:8453",
    payTo: PAY_TO_ADDRESS,
    resources: [`${baseUrl}/api/deep-audit`],
    endpoints: [
      {
        path: "/api/deep-audit",
        method: "GET",
        priceUsd: "0.01",
        amountAtomic: PRICING.deepAuditAtomic,
        description: "Deep web app security audit (headers, CORS reflection, exposed .env/.git, up to 6 JS bundles, remediation patches).",
      },
    ],
    freeEndpoints: ["/api/health", "/api/scan", "/api/kit-manifest", "/mcp"],
  };
}

export function buildOpenApiSpec(baseUrl) {
  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Live SSRF-safe web app & vibe-code security scanner for exposed .env/.git, client JS API keys, Supabase service_role leaks, and CORS/CSP headers.",
      "x-guidance":
        "Use FREE GET /api/scan?url=... or POST /api/scan-text first. Use PAID GET /api/deep-audit?url=... ($0.01 Base USDC via x402) for multi-bundle JS secret scanning and remediation patches.",
      contact: {
        name: "GeWenbo (gewenbo.eth)",
        url: "https://psyverse.fun/payment",
      },
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: { operationId: "healthCheck", summary: "Service health", security: [], responses: { 200: { description: "OK" } } },
      },
      "/api/scan": {
        get: {
          operationId: "scanWebapp",
          summary: "Free live web app leak & security header scan",
          security: [],
          parameters: [{ name: "url", in: "query", required: true, schema: { type: "string" } }],
          responses: { 200: { description: "Scan report" } },
        },
      },
      "/api/deep-audit": {
        get: {
          operationId: "deepAuditWebapp",
          summary: "Deep web app security audit ($0.01 Base USDC via x402)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.01", currency: "USD" },
          },
          parameters: [{ name: "url", in: "query", required: true, schema: { type: "string" } }],
          responses: {
            200: { description: "Deep security report" },
            402: { description: "x402 Payment Required" },
          },
        },
      },
      "/api/verify-tx": {
        post: {
          operationId: "verifyKitOrder",
          summary: "Verify 5-chain USDC/USDT txHash ($29+) and issue ZIP download token",
          security: [],
          responses: { 200: { description: "Kit token issued" } },
        },
      },
    },
  };
}

export function buildMcpDiscovery(baseUrl) {
  return {
    mcpVersion: "2024-11-05",
    name: SERVICE_NAME,
    serverId: SERVICE_ID,
    version: SERVICE_VERSION,
    transport: "streamable-http",
    endpoint: `${baseUrl}/mcp`,
    openapi: `${baseUrl}/openapi.json`,
    x402: `${baseUrl}/.well-known/x402.json`,
    tools: ["scan_webapp", "scan_secrets_text", "deep_audit_webapp"],
  };
}

export function buildLlmsTxt(baseUrl) {
  return [
    `# ${SERVICE_NAME}`,
    "",
    "> Live SSRF-safe web app & vibe-code security scanner for exposed .env/.git, client JS API keys, Supabase service_role JWTs, and missing CSP/HSTS/CORS headers.",
    "",
    "## Free Endpoints",
    `- Web Scanner UI: ${baseUrl}/`,
    `- Shareable Audit Report: ${baseUrl}/report?url=https://sovereign-ai.psyverse.fun`,
    `- Embeddable Security Badge (SVG): ${baseUrl}/badge.svg?url=https://sovereign-ai.psyverse.fun`,
    `- Live Scan API: ${baseUrl}/api/scan?url=https://sovereign-ai.psyverse.fun`,
    `- Remote MCP (Streamable HTTP): ${baseUrl}/mcp`,
    `- MCP Discovery: ${baseUrl}/.well-known/mcp.json`,
    `- OpenAPI Spec: ${baseUrl}/openapi.json`,
    "",
    "## Paid Endpoints (x402 Base USDC)",
    `- Deep Web App Security Audit ($0.01 USDC): ${baseUrl}/api/deep-audit?url=https://sovereign-ai.psyverse.fun`,
    "",
    "## Production Hardening Kit ($29 USDC/USDT on 5 chains or PayPal)",
    `- Bundle Manifest: ${baseUrl}/api/kit-manifest`,
    `- On-Chain Verify: POST ${baseUrl}/api/verify-tx`,
    `- Sovereign Payment Portal: https://psyverse.fun/payment`,
  ].join("\n");
}

export function buildSitemapXml(baseUrl) {
  const urls = [baseUrl, ...CHECK_PAGES.map((p) => `${baseUrl}/checks/${p.slug}`)];
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...urls.map((u) => `  <url><loc>${u}</loc><changefreq>weekly</changefreq></url>`),
    "</urlset>",
  ].join("\n");
}

export function buildRobotsTxt(baseUrl) {
  return `User-agent: *\nAllow: /\nSitemap: ${baseUrl}/sitemap.xml\n`;
}
