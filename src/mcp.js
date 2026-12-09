/**
 * Streamable HTTP & stdio MCP Server for ShipGuard x402.
 */

import { PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import { runDeepAudit, runQuickScan, scanTextForSecrets } from "./scanner.js";
import { assertSafePublicUrl } from "./ssrf.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "scan_webapp",
    description:
      "Run a free live SSRF-safe security scan on any public HTTPS web app: checks exposed .env/.git, security headers (CSP, HSTS, XFO), CORS origin reflection, and client JS secret leaks.",
    annotations: {
      title: "Live Web App Security Scanner",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Public HTTPS web app URL to scan" },
      },
      required: ["url"],
    },
  },
  {
    name: "scan_secrets_text",
    description:
      "Scan raw HTML, JavaScript, or .env text offline for leaked OpenAI, Anthropic, Stripe, AWS, GitHub, database URIs, and Supabase service_role JWTs.",
    annotations: {
      title: "Offline Secret Leak Scanner",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", description: "Source code, HTML, or bundle snippet to scan" },
        sourceLabel: { type: "string", description: "Optional filename or source label" },
      },
      required: ["text"],
    },
  },
  {
    name: "deep_audit_webapp",
    description:
      "Deep web app audit ($0.01 Base USDC via x402): scans up to 6 linked JS bundles, 4 sensitive paths, CORS reflection, and returns copy-paste Next.js remediation snippets.",
    annotations: {
      title: "Deep Web App Security Audit (x402)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Public HTTPS web app URL to deep-audit" },
      },
      required: ["url"],
    },
  },
];

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message, data = undefined) {
  const error = { code, message };
  if (data !== undefined) error.data = data;
  return { jsonrpc: "2.0", id: id ?? null, error };
}

export async function handleMcpRequest({ body, headers = {}, baseUrl }) {
  if (!body || typeof body !== "object") {
    return { status: 400, body: jsonRpcError(null, -32600, "Invalid JSON-RPC request") };
  }

  const { id, method, params = {} } = body;

  if (method === "initialize") {
    return {
      status: 200,
      body: jsonRpcResult(id, {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
      }),
    };
  }

  if (method === "notifications/initialized" || method === "ping") {
    return { status: 200, body: jsonRpcResult(id, {}) };
  }

  if (method === "tools/list") {
    return { status: 200, body: jsonRpcResult(id, { tools: TOOL_LIST }) };
  }

  if (method === "tools/call") {
    const toolName = params.name;
    const args = params.arguments || {};

    if (toolName === "scan_webapp") {
      try {
        const report = await runQuickScan(args.url);
        return {
          status: 200,
          body: jsonRpcResult(id, {
            content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
            structuredContent: report,
          }),
        };
      } catch (err) {
        return {
          status: 200,
          body: jsonRpcResult(id, {
            isError: true,
            content: [{ type: "text", text: err.message }],
          }),
        };
      }
    }

    if (toolName === "scan_secrets_text") {
      if (!args.text || typeof args.text !== "string") {
        return {
          status: 200,
          body: jsonRpcResult(id, {
            isError: true,
            content: [{ type: "text", text: "Missing required argument: text" }],
          }),
        };
      }
      const findings = scanTextForSecrets(args.text, args.sourceLabel || "mcp-input");
      const out = { findingsCount: findings.length, findings };
      return {
        status: 200,
        body: jsonRpcResult(id, {
          content: [{ type: "text", text: JSON.stringify(out, null, 2) }],
          structuredContent: out,
        }),
      };
    }

    if (toolName === "deep_audit_webapp") {
      const resourceUrl = `${baseUrl}/api/deep-audit`;
      const paymentPayload = extractPaymentHeader(headers, params._meta);
      if (!paymentPayload) {
        const reqBody = buildPaymentRequiredBody({
          amountAtomic: PRICING.deepAuditAtomic,
          resourceUrl,
          description: "Deep web app security audit via x402 Base USDC",
        });
        return {
          status: 402,
          body: jsonRpcError(id, 402, "x402 Payment Required ($0.01 USDC on Base)", reqBody),
        };
      }

      const settled = await verifyAndSettleX402({
        paymentPayload,
        amountAtomic: PRICING.deepAuditAtomic,
        resourceUrl,
        description: "Deep web app security audit via x402 Base USDC",
        preVerifyFn: async () => {
          if (!args.url) throw new Error("Missing required argument: url");
          await assertSafePublicUrl(args.url);
        },
      });
      if (!settled.ok) {
        return {
          status: settled.status,
          body: jsonRpcError(id, settled.status, settled.error, settled.paymentRequiredBody || settled),
        };
      }

      const report = await runDeepAudit(args.url);
      return {
        status: 200,
        body: jsonRpcResult(id, {
          content: [{ type: "text", text: JSON.stringify({ ...report, settlement: settled }, null, 2) }],
          structuredContent: { ...report, settlement: settled },
        }),
      };
    }

    return { status: 404, body: jsonRpcError(id, -32601, `Unknown tool: ${toolName}`) };
  }

  return { status: 404, body: jsonRpcError(id, -32601, `Method not found: ${method}`) };
}
