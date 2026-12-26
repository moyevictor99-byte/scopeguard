# ScopeGuard Go-To-Market & Launch Marketing Kit

> Honest note: This kit contains **ready-to-publish** assets. No posts, emails, or ads have been sent externally, and no live payment processor is attached yet.

## 1. Core Positioning & Messaging

- **Category:** AI Agent & MCP Access Governance (Self-Serve Security)
- **One-liner:** Audit AI agent permissions and MCP servers locally in 10 seconds—generate least-privilege configs and SOC 2 evidence without uploading a single secret.
- **Target Buyer (ICP):**
  - Primary: Head of Security / AppSec Lead / CTO at Series A–C SaaS companies (25–300 employees) going through SOC 2 Type II or ISO 27001 audits while adopting Claude/Cursor/internal AI agents.
  - Secondary: DevOps / Platform Engineers running MCP servers across Postgres, GitHub, Slack, HubSpot, and Stripe.
- **Verified 2026 Proof Points (Hooks):**
  - 33% of 1,000 scanned MCP servers had critical vulnerabilities; ~5.5% showed tool-poisoning patterns (Enkrypt AI, cited June 2026).
  - 24–25% of MCP servers have zero authentication; 50% of builders cite security/access control as their #1 challenge (Zuplo State of MCP Report).
  - Proposed 2026 SOC 2 Trust Services Criteria explicitly include periodic access reviews for AI agents and RPA accounts (A-LIGN, Nov 2026).
  - Enterprise governance suites price at "Contact sales" or $578+/mo (IBM watsonx Orchestrate Essentials); ScopeGuard gives startups a free local scanner and $199–$499/mo self-serve tiers.

---

## 2. Hacker News — "Show HN" Launch Post

**Title:**
`Show HN: ScopeGuard – Local-first auditor for MCP configs & AI agent permissions`

**Body:**
> We kept running into the same pattern while helping teams prep for SOC 2 in 2026: engineers connect Claude/Cursor/internal agents to Postgres, GitHub, Slack, and Stripe via MCP, commit plaintext tokens or wildcard scopes into `mcp.json`, and leave zero audit trail.
>
> So I built **ScopeGuard**, a zero-dependency, 100% local static analyzer (browser UI + Node.js CLI) that catches 9 concrete failure modes:
>
> - Hardcoded secrets in env/headers/args (masked in all outputs)
> - Unauthenticated or cleartext HTTP remote MCP endpoints
> - Unrestricted shell execution & permission-bypass flags
> - Destructive/wildcard OAuth & tool scopes (`*`, `db:admin`, `crm:delete`, `stripe:refund`)
> - Cross-server exfiltration chains ("Lethal Trifecta": sensitive source + untrusted input + ungated egress)
> - Tool-description poisoning / prompt-injection directives
> - Unpinned `npx`/`uvx` supply-chain execution
> - Missing SOC 2 / ISO 27001 / EU AI Act governance metadata
> - Auto-approval bypasses on mutating tools
>
> It also outputs a hardened least-privilege JSON diff, Markdown auditor report, and SARIF 2.1.0 for GitHub Code Scanning CI gates. Nothing leaves your machine.
>
> Repo/CLI: `node cli/scopeguard.mjs mcp.json --format sarif --fail-on high`
>
> Would love feedback on false positives and which MCP/agent schemas (LangGraph, CrewAI, OpenAI Agents SDK, n8n) we should support next.

---

## 3. Product Hunt Launch Draft

- **Tagline (59 chars):** `Audit AI agent & MCP permissions before SOC 2 auditors do.`
- **Maker First Comment:** Focus on the "privacy-first local scan in 10 seconds -> one-click hardened JSON diff -> CI SARIF gate" aha moment. Ask makers to test their anonymized `mcp.json` and share their grade (A–F).
- **Gallery Assets to Capture:**
  1. Hero split workbench showing Series A SaaS preset (Grade F, Lethal Trifecta banner).
  2. Auto-Fix tab jumping score from `0/100 → 100/100` or `12/100 → 92/100`.
  3. Compliance Matrix tab mapped to SOC 2 / ISO 27001 / EU AI Act.
  4. CLI terminal run with SARIF upload into GitHub Actions.

---

## 4. Cold Outbound Email Sequence (B2B Security / CTOs)

### Email 1 — Short Diagnostic Hook (Day 1)
**Subject:** `Quick SOC 2 check on your team's MCP / AI agent configs`

Hi {{FirstName}},

A-LIGN's proposed 2026 SOC 2 updates explicitly call out periodic access reviews for AI agents—right as most teams are wiring Claude/Cursor/internal agents into Slack, GitHub, and production DBs.

In public scans (Zuplo / Enkrypt AI), ~25% of MCP servers had no auth and 33% had critical misconfigurations.

We built a free local scanner (**ScopeGuard**) that runs entirely in your browser (zero upload) and flags hardcoded tokens, wildcard scopes, tool poisoning, and cross-server exfil paths—plus spits out a hardened JSON diff and SOC 2 readiness report in 10 seconds.

Want me to send over the CLI snippet so your AppSec lead can run it in CI this week?

Best,
{{YourName}}

### Email 2 — Concrete Value Follow-up (Day 4)
**Subject:** `Re: Quick SOC 2 check on your team's MCP / AI agent configs`

{{FirstName}}, quick example of what our CLI catches on a typical Series A stack:
- `postgres-prod` with `db:admin` + `autoApprove: ["execute_sql"]`
- Plaintext `sk_live_` / `ghp_` tokens in `mcp.json`
- A "Lethal Trifecta" chain (`CRM` + `web fetch` + ungated `email send`)

Takes 1 command in GitHub Actions and uploads native SARIF alerts to Code Scanning. Happy to run a 15-min walkthrough for your team if SOC 2 renewal is coming up in Q1/Q2.

---

## 5. LinkedIn / X Launch Thread

1. **Hook:** Companies are giving AI agents production DB, Slack, and Stripe keys faster than access reviews can keep up. 25% of MCP servers ship with zero auth. Here's how we turned that into a 10-second local auditor:
2. **The Problem:** Traditional DLP & API gateways can't catch a *cross-server* "Lethal Trifecta": reading private CRM data + ingesting untrusted web/email input + calling an ungated egress tool.
3. **The Fix:** Built **ScopeGuard** — paste any `mcp.json` locally (zero data leaves your browser), catch 9 failure modes, generate a least-privilege diff, and map directly to SOC 2 / ISO 27001 / EU AI Act controls.
4. **CI Gate:** Includes a zero-dep Node.js CLI outputting SARIF 2.1.0 so bad agent PRs never merge.
5. **CTA:** Free forever for local scans. Teams automating quarterly SOC 2 evidence pay $199–$499/mo flat. Try it & drop your Grade (A–F) below.

---

## 6. High-Intent SEO Keyword Clusters

| Intent | Keyword Target | Landing Page / Tool Asset |
| --- | --- | --- |
| Urgent Tool | `mcp security scanner` | Interactive ScopeGuard browser auditor |
| Urgent Tool | `audit claude desktop config json security` | Dedicated preset + upload flow |
| Compliance | `soc 2 ai agent access control checklist 2026` | Printable matrix + free MD export |
| Compliance | `iso 27001 non-human identity access review` | Policy template + JSON governance schema |
| Engineering | `github action mcp sarif scanner` | Copy-paste `scopeguard-ci.yml` guide |
| Comparison | `ai agent governance pricing startup alternative` | Transparent pricing vs IBM/Zenity/Kore.ai |

---

## 7. 90-Day Realistic Execution Roadmap Toward $1M ARR

| Phase | Days | Focus | Concrete Target |
| --- | --- | --- | --- |
| **Validate** | 1–14 | Deploy web app + publish npm CLI + Show HN / Reddit (`r/netsec`, `r/devops`, `r/ClaudeAI`) + 30 manual CTO outreach messages | 500 local scans, 15 discovery calls, 3–5 design partners |
| **Monetize** | 15–45 | Wire Stripe billing + GitHub App PR checks + Slack alerts + SOC 2 evidence PDF export | First $5K–$15K MRR (10–30 paying Startup/Growth orgs) |
| **Scale PLG** | 46–90 | Programmatic SEO pages for every popular MCP server (`postgres`, `slack`, `github`, `stripe`, `hubspot` hardening guides) + partner with SOC 2 auditors/vCISOs (Vanta/Drata ecosystem) | $35K–$60K MRR trajectory toward $1M ARR over 12–18 mo |

**Why partner channels matter for $1M ARR:** At $499/mo Growth pricing, you need **167 paying orgs** (or 110 Growth + 60 Startup + 18 Enterprise). Partnering with 10 boutique vCISO / SOC 2 readiness firms who standardize ScopeGuard for their portfolio clients is the highest-leverage path past $1M ARR.
