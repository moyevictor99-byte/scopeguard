#!/usr/bin/env node
/**
 * ScopeGuard CLI — Local & CI/CD security auditor for AI agent / MCP configs.
 *
 * Usage:
 *   node cli/scopeguard.mjs <path-to-mcp.json> [--format table|json|md|sarif] [--fail-on critical|high|medium] [--fix-out patched.json]
 */
import fs from 'node:fs';
import path from 'node:path';
import { analyzeConfig, exportMarkdownReport, exportSarif } from '../src/engine.js';

const args = process.argv.slice(2);
if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
  console.log(`ScopeGuard CLI v1.0.0 — AI Agent & MCP Permission Auditor

Usage:
  node cli/scopeguard.mjs <config.json> [options]

Options:
  --format <type>     Output format: table (default), json, md, sarif
  --fail-on <level>   Exit 1 if findings >= level (critical, high, medium)
  --fix-out <file>    Write remediated least-privilege JSON config to file
  --help, -h          Show this help message
`);
  process.exit(0);
}

const filePath = args[0];
const getFlag = (name, fallback) => {
  const idx = args.indexOf(name);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : fallback;
};

const format = getFlag('--format', 'table').toLowerCase();
const failOn = getFlag('--fail-on', 'none').toLowerCase();
const fixOut = getFlag('--fix-out', null);

const resolved = path.resolve(process.cwd(), filePath);
if (!fs.existsSync(resolved)) {
  console.error(`Error: file not found: ${resolved}`);
  process.exit(2);
}

let report;
try {
  const raw = fs.readFileSync(resolved, 'utf8');
  report = analyzeConfig(raw);
} catch (err) {
  console.error(`Error analyzing ${filePath}: ${err.message}`);
  process.exit(2);
}

if (fixOut) {
  const outPath = path.resolve(process.cwd(), fixOut);
  fs.writeFileSync(outPath, JSON.stringify(report.remediatedConfig, null, 2) + '\n');
  console.error(`Wrote remediated config to ${outPath}`);
}

if (format === 'json') {
  console.log(JSON.stringify(report, null, 2));
} else if (format === 'md' || format === 'markdown') {
  console.log(exportMarkdownReport(report));
} else if (format === 'sarif') {
  console.log(JSON.stringify(exportSarif(report), null, 2));
} else {
  console.log(`\nScopeGuard Audit — ${path.basename(resolved)}`);
  console.log(`Posture Score: ${report.postureScore}/100 (Grade ${report.grade}) | SOC 2/ISO/EU AI Readiness: ${report.complianceReadiness}%`);
  console.log(`Servers: ${report.serverCount} | Critical: ${report.counts.CRITICAL} | High: ${report.counts.HIGH} | Medium: ${report.counts.MEDIUM}`);
  if (report.exfiltrationChain) {
    console.log(`\n[!] LETHAL TRIFECTA EXFILTRATION CHAIN DETECTED:`);
    console.log(`    Sources: ${report.exfiltrationChain.sensitiveSources.join(', ')}`);
    console.log(`    Inputs:  ${report.exfiltrationChain.untrustedInputs.join(', ')}`);
    console.log(`    Egress:  ${report.exfiltrationChain.egressChannels.join(', ')}`);
  }
  console.log('');
  for (const f of report.findings) {
    console.log(`  [${f.severity.padEnd(8)}] ${f.ruleId} (${f.server}) — ${f.title}`);
    console.log(`             Fix: ${f.remediation}`);
  }
  if (report.findings.length === 0) {
    console.log('  [PASS] Zero findings detected. Configuration meets least-privilege baseline.');
  }
  console.log('');
}

const shouldFail =
  (failOn === 'critical' && report.counts.CRITICAL > 0) ||
  (failOn === 'high' && (report.counts.CRITICAL > 0 || report.counts.HIGH > 0)) ||
  (failOn === 'medium' && (report.counts.CRITICAL > 0 || report.counts.HIGH > 0 || report.counts.MEDIUM > 0));

process.exit(shouldFail ? 1 : 0);
