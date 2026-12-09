/**
 * Core configuration for ShipGuard x402.
 */

export const SERVICE_ID = "shipguard-x402";
export const SERVICE_NAME = "ShipGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://shipguard.psyverse.fun";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/shipguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/shipguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/shipguard-x402/badges/score.svg";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888";

export const LICENSE_SIGNING_SECRET =
  process.env.SHIPGUARD_LICENSE_SECRET || "shipguard-x402-sovereign-hardening-secret-2026";

export const PRICING = {
  deepAuditAtomic: "10000", // $0.01 USDC on Base
  hardeningKitUsd: 29,
  hardeningKitAtomic: 29_000_000,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    name: "Base Mainnet",
    chainId: 8453,
    rpcUrl: "https://mainnet.base.org",
    tokens: {
      USDC: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6 },
    },
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    name: "Arbitrum One",
    chainId: 42161,
    rpcUrl: "https://arb1.arbitrum.io/rpc",
    tokens: {
      USDC: { address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", decimals: 6 },
      USDT: { address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", decimals: 6 },
    },
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    name: "Polygon PoS",
    chainId: 137,
    rpcUrl: "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: { address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", decimals: 6 },
      USDT: { address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", decimals: 6 },
    },
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    name: "Ethereum Mainnet",
    chainId: 1,
    rpcUrl: "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: { address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6 },
      USDT: { address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", decimals: 6 },
    },
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    name: "Optimism",
    chainId: 10,
    rpcUrl: "https://mainnet.optimism.io",
    tokens: {
      USDC: { address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", decimals: 6 },
      USDT: { address: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", decimals: 6 },
    },
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const CHECK_PAGES = [
  {
    slug: "exposed-env-scanner",
    title: "Exposed .env & .git/HEAD Scanner for Production Web Apps",
    description:
      "Test whether your Next.js, Vercel, or static hosting deployment exposes /.env, /.git/HEAD, or /.git/config before attackers scrape your credentials.",
    keyword: "exposed .env scanner",
    faqQ: "Why do single-page apps sometimes look like they expose .env?",
    faqA: "Many SPAs return HTTP 200 index.html for unknown routes. ShipGuard verifies actual dotenv key=value and git ref signatures instead of trusting status codes.",
    tips: [
      "Add explicit deny/404 rewrite rules for /.env*, /.git/*, and backup files in vercel.json or nginx.",
      "Never place .env files inside public/ or static build output directories.",
      "Run a pre-commit secret scan hook before every git push.",
    ],
  },
  {
    slug: "nextjs-security-headers",
    title: "Next.js & Vercel Security Headers Checker (CSP, HSTS, XFO)",
    description:
      "Audit Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, Referrer-Policy, and Permissions-Policy on live Next.js deployments in 3 seconds.",
    keyword: "nextjs security headers checker",
    faqQ: "Which security headers matter most for AI SaaS apps?",
    faqA: "Content-Security-Policy stops XSS exfiltration of session tokens, Strict-Transport-Security enforces HTTPS, and X-Frame-Options prevents clickjacking.",
    tips: [
      "Configure async headers() in next.config.mjs for /(.*) routes.",
      "Suppress X-Powered-By via poweredByHeader: false.",
      "Pair CSP with strict-origin-when-cross-origin and nosniff.",
    ],
  },
  {
    slug: "supabase-key-leak-check",
    title: "Supabase service_role vs anon Key Leak Detector",
    description:
      "Inspect client HTML and JavaScript bundles to verify you shipped only the public anon key—not a privileged Supabase service_role JWT that bypasses RLS.",
    keyword: "supabase key leak check",
    faqQ: "Is exposing the Supabase anon key a vulnerability?",
    faqA: "No—the anon key is meant for browsers when Row-Level Security (RLS) is enabled. Exposing the service_role JWT bypasses all RLS and exposes every table.",
    tips: [
      "Decode any JWT found in client bundles and block deployments containing role: service_role.",
      "Enable Row-Level Security on every public schema table with explicit policies.",
      "Audit tables missing RLS weekly using SQL metadata queries.",
    ],
  },
  {
    slug: "cors-misconfiguration-tester",
    title: "CORS Wildcard & Origin Reflection Vulnerability Tester",
    description:
      "Detect dangerous Access-Control-Allow-Origin reflection paired with Access-Control-Allow-Credentials: true on live API and web app endpoints.",
    keyword: "cors misconfiguration tester",
    faqQ: "When does Access-Control-Allow-Origin become dangerous?",
    faqA: "Reflecting arbitrary Origin headers alongside Access-Control-Allow-Credentials: true lets third-party sites make authenticated cross-origin reads.",
    tips: [
      "Allowlist exact production origins instead of reflecting req.headers.origin.",
      "Never combine wildcard origins with credentialed cookies or auth headers.",
      "Test preflight OPTIONS and GET responses with an untrusted Origin probe.",
    ],
  },
  {
    slug: "client-js-api-key-scanner",
    title: "Client JS Bundle API Key & Secret Scanner (OpenAI, Stripe, AWS)",
    description:
      "Scan live HTML and linked JavaScript bundles for leaked sk-proj-, sk-ant-, sk_live_, AKIA, ghp_, and database connection strings in seconds.",
    keyword: "client js api key scanner",
    faqQ: "How do vibe-coded apps accidentally leak OpenAI or Stripe keys?",
    faqA: "Prefixing secret keys with NEXT_PUBLIC_ or VITE_ bundles them directly into client JavaScript chunks served to every browser.",
    tips: [
      "Keep all AI provider, Stripe secret, and database credentials strictly in server-only routes.",
      "Never name server secrets with NEXT_PUBLIC_ or VITE_ prefixes.",
      "Audit built JS bundles and disable public production .js.map sourcemaps.",
    ],
  },
];
