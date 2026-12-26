# Quarterly AI Agent & MCP Access Review Checklist

**Quarter / Date:** `[Q1 2027 / YYYY-MM-DD]`
**Reviewer:** `[Name & Role]`
**Evidence Export Attached:** `[scopeguard-audit.md / scopeguard.sarif]`

- [ ] Export active `mcp.json` / agent manifests from all production and developer repos.
- [ ] Run `node cli/scopeguard.mjs <config.json> --format md > audit-evidence.md`.
- [ ] Confirm **0 Critical** findings (`SG-001` secrets, `SG-002` unauth endpoints, `SG-003` shell/root mounts, `SG-005` exfil chains, `SG-006` tool poisoning).
- [ ] Confirm every server declares a named `owner`, `dataClassification`, and `lastReviewed` date within 90 days.
- [ ] Revoke credentials and disable any MCP server no longer actively required.
- [ ] Rotate all long-lived API keys / service tokens older than 90 days.
- [ ] Verify `npx`/`uvx` packages remain pinned to approved versions.
- [ ] Verify `autoApprove` contains zero mutating, send, financial, or delete actions.
- [ ] Archive the signed checklist and `scopeguard-audit.md` inside your SOC 2 / ISO 27001 evidence folder.

**Sign-off:** `______________________`  **Date:** `____________`
