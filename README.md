# ShipGuard x402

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

## Production Hardening Kit ($29)

Instant ZIP download verified on-chain across **Base, Arbitrum, Polygon, Ethereum, and Optimism** (USDC & USDT) or via PayPal / WeChat / Alipay:

- `next-security-headers.mjs`
- `vercel-hardening.json`
- `ssrf-guard.js`
- `edge-rate-limiter.js`
- `supabase-rls-audit.sql`
- `precommit-secret-scan.sh`
- `SHIPGUARD_PRODUCTION_CHECKLIST.md`
