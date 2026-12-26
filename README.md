# ScopeGuard — AI Agent & MCP Permission Auditor

**ScopeGuard** is a zero-dependency, local-first security auditor for AI agent and Model Context Protocol (MCP) configurations (`mcp.json`, `claude_desktop_config.json`, or custom agent manifests).

## What It Includes

- **Web App (`index.html`, `src/`)**: Interactive browser workbench with 4 views:
  1. **Auditor** — Live JSON editor, 4 realistic company presets, KPI strip, cross-server "Lethal Trifecta" exfiltration chain banner, filterable findings feed, and server inventory table.
  2. **Compliance** — SOC 2 (2026 proposed AI updates), ISO/IEC 27001:2022, and EU AI Act readiness matrix + Markdown & SARIF exports.
  3. **Auto-Fix** — Side-by-side original vs. hardened least-privilege config diff, live score delta, one-click apply, and GitHub Actions CI YAML template.
  4. **Pricing & GTM** — Transparent self-serve tiers and interactive $1M ARR unit-economics planner.
- **CLI Scanner (`cli/scopeguard.mjs`)**: Run the exact same engine locally or in CI/CD with `table`, `json`, `md`, or `sarif` output and `--fail-on` exit codes.
- **Unit Tests (`test/engine.test.mjs`)**: Node built-in test suite verifying all 9 security rules, secret masking, auto-remediation score jump, and SARIF 2.1.0 output.
- **Marketing Kit (`marketing/MARKETING_KIT.md`)**: Ready-to-publish Show HN post, Product Hunt copy, cold outbound emails, LinkedIn/X thread, SEO keyword clusters, and 90-day GTM plan.

## Quick Start

```bash
# Run unit tests
npm test

# Audit the sample config
node cli/scopeguard.mjs examples/sample-mcp.json

# Generate SARIF for GitHub Code Scanning and fail on critical/high
node cli/scopeguard.mjs examples/sample-mcp.json --format sarif --fail-on high > scopeguard.sarif

# Write a hardened least-privilege config
node cli/scopeguard.mjs examples/sample-mcp.json --fix-out mcp.hardened.json

# Serve the web app locally
python3 -m http.server 4173
```

## Security Rules

| Rule | Severity | Check |
| --- | --- | --- |
| `SG-001` | Critical | Hardcoded secrets, DB URIs w/ passwords, JWTs, API keys (masked in reports) |
| `SG-002` | Critical | Cleartext HTTP or unauthenticated remote MCP endpoints |
| `SG-003` | Critical/High | Unrestricted shell access, bypass flags, overbroad filesystem mounts |
| `SG-004` | High/Medium | Wildcard/destructive scopes or unreviewed write scopes |
| `SG-005` | Critical | Cross-server exfiltration chain ("Lethal Trifecta") |
| `SG-006` | Critical | Tool-description poisoning / prompt-injection directives |
| `SG-007` | Medium | Unpinned `npx`/`uvx` supply-chain execution |
| `SG-008` | Medium | Missing SOC 2 / ISO 27001 / EU AI Act governance metadata |
| `SG-009` | High | `autoApprove` bypass enabled on mutating/destructive tools |
