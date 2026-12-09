import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { analyzeHttpSurface, scanLocalDirectory, scanTextForSecrets } from "../src/scanner.js";
import { assertSafePublicUrl } from "../src/ssrf.js";
import {
  buildZipBuffer,
  issueKitToken,
  verifyKitToken,
  verifyOnChainStablecoinOrder,
} from "../src/txVerifier.js";
import { routeRequest } from "../src/router.js";

async function runTests() {
  // 1. Secret detection + Supabase service_role JWT vs anon JWT
  const anonPayload = Buffer.from(JSON.stringify({ iss: "supabase", role: "anon" })).toString("base64url");
  const servicePayload = Buffer.from(JSON.stringify({ iss: "supabase", role: "service_role" })).toString("base64url");
  const fakeAnonJwt = `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.${anonPayload}.signaturepart12345`;
  const fakeServiceJwt = `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.${servicePayload}.signaturepart12345`;
  const fakeStripe = ["sk", "live", "51TestSecretValue1234567890"].join("_");

  const secretFindings = scanTextForSecrets(
    `const a="${fakeAnonJwt}"; const b="${fakeServiceJwt}"; const c="${fakeStripe}";`,
    "bundle.js"
  );
  assert.equal(secretFindings.some((f) => f.id === "supabase_service_role"), true);
  assert.equal(secretFindings.some((f) => f.id === "stripe_live"), true);
  assert.equal(secretFindings.length, 2, "anon JWT must not trigger false positive");

  // 2. SSRF guard blocks private & localhost targets
  await assert.rejects(() => assertSafePublicUrl("http://127.0.0.1:8080", { resolveDns: false }));
  await assert.rejects(() => assertSafePublicUrl("http://169.254.169.254/latest/meta-data", { resolveDns: false }));

  // 3. Surface grading & CORS reflection detection
  const report = analyzeHttpSurface({
    targetUrl: "https://example.com/",
    status: 200,
    headers: { "x-powered-by": "Express" },
    html: `<script>const k="${fakeStripe}";</script>`,
    corsReflection: { acao: "https://evil.shipguard.test", acac: "true" },
  });
  assert.equal(report.riskLevel, "CRITICAL");
  assert.ok(report.score < 50);

  // 4. Local dir scanner
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "shipguard-test-"));
  fs.writeFileSync(path.join(tmpDir, "app.js"), `const aws = "${["AKIA", "IOSFODNN7EXAMPLE"].join("")}";\n`);
  const dirReport = scanLocalDirectory(tmpDir);
  assert.equal(dirReport.findingsCount, 1);
  fs.rmSync(tmpDir, { recursive: true, force: true });

  // 5. ZIP buffer & 5-chain USDC/USDT verification mock
  const zip = buildZipBuffer();
  assert.equal(zip.subarray(0, 2).toString(), "PK");
  const token = issueKitToken({
    payer: "0x1111111111111111111111111111111111111111",
    chain: "arbitrum",
    tokenSymbol: "USDT",
    txHash: "0x" + "a".repeat(64),
    amountUsd: 29,
  });
  assert.equal(verifyKitToken(token).valid, true);

  const mockFetcher = async () => ({
    json: async () => ({
      result: {
        status: "0x1",
        logs: [
          {
            address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
            topics: [
              "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
              "0x0000000000000000000000001111111111111111111111111111111111111111",
              "0x000000000000000000000000240c74a953fc04fe8cd713c68b53e94d9b449f8c",
            ],
            data: "0x0000000000000000000000000000000000000000000000000000000001ba8140", // 29_000_000
          },
        ],
      },
    }),
  });
  const verified = await verifyOnChainStablecoinOrder({
    chain: "arbitrum",
    txHash: "0x" + "b".repeat(64),
    fetcher: mockFetcher,
  });
  assert.equal(verified.ok, true);
  assert.equal(verified.tokenSymbol, "USDT");

  // 6. Live HTTP router tests (/, HEAD /, 402-first, MCP tools/list, download-kit)
  const server = http.createServer((req, res) => routeRequest(req, res));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    const home = await fetch(`${base}/`);
    assert.equal(home.status, 200);
    const html = await home.text();
    assert.ok(html.includes("dashboard.psyverse.fun/tracker.js"));

    const headRes = await fetch(`${base}/`, { method: "HEAD" });
    assert.equal(headRes.status, 200);

    const paid402 = await fetch(`${base}/api/deep-audit`);
    assert.equal(paid402.status, 402);
    assert.ok(paid402.headers.get("payment-required"));
    assert.ok((paid402.headers.get("access-control-expose-headers") || "").includes("PAYMENT-RESPONSE"));

    const mcpDiscovery = await fetch(`${base}/.well-known/mcp.json`);
    assert.equal(mcpDiscovery.status, 200);
    const mcpDoc = await mcpDiscovery.json();
    assert.equal(mcpDoc.transport, "streamable-http");

    const badgeRes = await fetch(`${base}/badge.svg`);
    assert.equal(badgeRes.status, 200);
    const badgeSvg = await badgeRes.text();
    assert.ok(badgeSvg.includes("<svg") && badgeSvg.includes("ShipGuard"));

    const reportForm = await fetch(`${base}/report`);
    assert.equal(reportForm.status, 200);
    const reportHtml = await reportForm.text();
    assert.ok(reportHtml.includes("Shareable ShipGuard Report"));

    const mcpRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    const mcpJson = await mcpRes.json();
    assert.equal(mcpJson.result.tools.length, 3);
    assert.equal(mcpJson.result.tools[0].annotations.readOnlyHint, true);

    const dl = await fetch(`${base}/api/download-kit?token=${encodeURIComponent(token)}`);
    assert.equal(dl.status, 200);
    const dlBuf = Buffer.from(await dl.arrayBuffer());
    assert.equal(dlBuf.subarray(0, 2).toString(), "PK");
  } finally {
    server.close();
  }

  // 7. stdio MCP CLI test
  const child = spawn("node", ["bin/cli.mjs", "--stdio"], { stdio: ["pipe", "pipe", "pipe"] });
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 9, method: "initialize" }) + "\n");
  child.stdin.end();
  const out = await new Promise((resolve) => {
    let buf = "";
    child.stdout.on("data", (d) => (buf += d.toString()));
    child.on("close", () => resolve(buf));
  });
  const initResp = JSON.parse(out.trim().split("\n")[0]);
  assert.equal(initResp.result.serverInfo.name, "shipguard-x402");

  console.log("ALL SHIPGUARD TESTS PASSED (7/7)");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
