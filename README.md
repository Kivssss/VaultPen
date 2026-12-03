# VaultLedger Finance

Full-stack personal and treasury financing web application built on zero-dependency Node.js (`node:http`, `node:sqlite`, `node:crypto`) with hardened authentication, CSRF & brute-force protection, interactive SVG financial analytics, and an AES-256-GCM encrypted vault.

## Quick Start

```bash
node server.js
```

Open `http://127.0.0.1:3456`.

- **Sandbox Demo Credentials**: `demo@vaultledger.io` / `DemoPass123!`
- **Run Automated Security & Ledger Tests**: `node test.js`

## Production Deployment Checklist

1. Copy `.env.example` and set environment variables (`NODE_ENV=production`, strong `VAULT_MASTER_KEY` >= 16 chars).
2. Terminate TLS (HTTPS) via Caddy, Nginx, or Cloudflare and set `TRUST_PROXY=1` so `Secure` cookies and `Strict-Transport-Security` headers activate automatically.
3. Persist the `data/` directory on an encrypted volume and back up `data/vaultledger.db`.
