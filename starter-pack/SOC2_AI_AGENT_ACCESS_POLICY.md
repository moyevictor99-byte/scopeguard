# AI Agent & MCP Access Control Policy (Template)

**Organization:** `[Company Name]`
**Policy Owner:** `[Security Lead / CTO]`
**Effective Date:** `[YYYY-MM-DD]`
**Review Cadence:** Quarterly (every 90 days)
**Mapped Controls:** SOC 2 CC6.1, CC6.2, CC6.3, CC7.2 · ISO/IEC 27001:2022 A.5.15, A.5.18, A.8.25 · EU AI Act Art. 12, Art. 14

---

## 1. Purpose & Scope
This policy governs how employees, contractors, and automated systems connect AI agents, LLM assistants, and Model Context Protocol (MCP) servers to company data, source code, SaaS applications, and infrastructure.

## 2. Inventory & Accountable Ownership
Every connected AI agent or MCP server MUST include a `governance` metadata block specifying:
- `owner`: Named individual or team email accountable for access reviews.
- `dataClassification`: `public`, `internal`, `confidential`, or `restricted`.
- `lastReviewed`: ISO date (`YYYY-MM-DD`) of the most recent review.
- `reviewCadenceDays`: Maximum `90` days (`60` days for `restricted` data).
- `auditLog`: `true` for production and confidential connectors.

Unregistered ("shadow") MCP servers connecting to corporate systems are prohibited.

## 3. Least-Privilege & Authentication Standards
1. **No static plaintext secrets:** Tokens, API keys, and database credentials MUST be injected via environment variables or a secret manager (`${SECRET_NAME}`), never hardcoded in `mcp.json`, CLI args, or repositories.
2. **Authenticated remote endpoints:** All non-localhost remote MCP endpoints MUST enforce HTTPS/TLS and require OAuth 2.1 or scoped Bearer token authentication.
3. **Read-only by default:** Wildcard scopes (`*`), `admin`, `delete`, `drop`, `refund`, `transfer`, and `readwrite.all` scopes are prohibited unless granted via documented exception with expiry.
4. **No raw shell execution:** Unrestricted shell/terminal servers (`bash`, `sh`, `powershell`, `--allow-all`) MUST be disabled or isolated inside ephemeral read-only sandboxes with explicit command allowlists.

## 4. Human Oversight & Exfiltration Prevention
1. **Auto-approval restrictions:** `autoApprove` lists may contain only idempotent read-only operations. Any mutating, financial, external communication, or destructive action requires explicit human confirmation (`requiresHumanApproval: true`).
2. **Cross-server separation:** Agents reading untrusted external content (web fetch, public Slack, incoming email, support tickets) MUST NOT share an ungated profile with both sensitive private data stores and external egress tools ("Lethal Trifecta").

## 5. Supply Chain & Schema Verification
- Dynamic package runners (`npx`, `uvx`) MUST pin exact immutable package versions (e.g., `@scope/server@1.4.2`), never `@latest` or unpinned specs.
- Tool schemas and descriptions MUST be scanned in CI prior to merge for instruction-override or prompt-injection indicators.

## 6. Continuous Enforcement
Pull requests modifying `mcp*.json` or agent manifests MUST pass automated ScopeGuard CI scanning (`--fail-on high`) with SARIF results uploaded to code scanning.

---

**Approved by:** `______________________`  **Date:** `____________`
