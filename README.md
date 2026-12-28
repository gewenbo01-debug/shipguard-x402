# ShipGuard x402

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-shipguard-x402-b0b2c0d6/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-shipguard-x402-b0b2c0d6)

Live SSRF-safe web app & vibe-code security scanner: detect exposed `.env` / `.git`, client JS API keys, Supabase `service_role` JWTs, CORS origin reflection, and missing CSP/HSTS headers—plus a `$29` Production Hardening Kit ZIP, `$0.01` Base USDC x402 Deep Audit API, and Remote/stdio MCP server.

## Links

- **Live Web Scanner:** [shipguard.psyverse.fun](https://shipguard.psyverse.fun)
- **Remote MCP:** `https://shipguard.psyverse.fun/mcp`
- **Glama Connector:** [io.github.gewenbo01-debug/shipguard-x402](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/shipguard-x402)
- **Payment Portal:** [psyverse.fun/payment](https://psyverse.fun/payment)

## Quick CLI / Local stdio MCP

```bash
npx -y github:gewenbo01-debug/shipguard-x402 --scan https://sovereign-ai.psyverse.fun
npx -y github:gewenbo01-debug/shipguard-x402 --scan-dir .
npx -y github:gewenbo01-debug/shipguard-x402 --stdio
```

## Authorization, Scope & Secret Redaction Controls

- **Operator-authorized public targets & offline mode**: Hosted HTTP checks (`scan_webapp`, `deep_audit_webapp`) only inspect public HTTP/HTTPS surfaces owned or authorized by the caller via non-intrusive passive `GET` requests. For private repos or pre-deploy code, use offline `scan_secrets_text` or zero-network `--scan-dir .` / `--stdio` CLI mode.
- **SSRF & private-network isolation** ([`src/ssrf.js`](src/ssrf.js)): `assertSafePublicUrl()` rejects non-HTTP(S) schemes, localhost, RFC1918 private ranges, link-local/cloud metadata (`169.254.169.254`), and private DNS resolutions before any outbound request or redirect.
- **Mandatory secret redaction & no raw file dumps** ([`src/scanner.js`](src/scanner.js)): Every credential matched by `scanTextForSecrets()` (and privileged JWTs) is masked through `redact()` (`prefix...suffix` or `prefix***`, lines 29–33 & 66/93) before constructing `findings[].evidence`—raw secret values are never returned. Likewise, `probeSensitivePaths()` (lines 366–405) only records a boolean signature detection and HTTP 200 status, never returning raw `.env` or `.git` file contents.

## Production Hardening Kit ($29)

Instant ZIP download verified on-chain across **Base, Arbitrum, Polygon, Ethereum, and Optimism** (USDC & USDT) or via PayPal / WeChat / Alipay:

- `next-security-headers.mjs`
- `vercel-hardening.json`
- `ssrf-guard.js`
- `edge-rate-limiter.js`
- `supabase-rls-audit.sql`
- `precommit-secret-scan.sh`
- `SHIPGUARD_PRODUCTION_CHECKLIST.md`
