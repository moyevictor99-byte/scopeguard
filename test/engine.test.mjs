import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeConfig, exportMarkdownReport, exportSarif, maskSecret } from '../src/engine.js';
import { PRESETS } from '../src/presets.js';

test('detects critical issues in Series A SaaS Stack preset', () => {
  const preset = PRESETS.find((p) => p.id === 'series-a-startup');
  const report = analyzeConfig(preset.config);

  assert.equal(report.serverCount, 6);
  assert.ok(report.postureScore < 45, `Expected low posture score, got ${report.postureScore}`);
  assert.ok(report.counts.CRITICAL >= 4, `Expected >=4 critical findings, got ${report.counts.CRITICAL}`);
  assert.ok(report.exfiltrationChain !== null, 'Expected cross-server exfiltration chain');

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  for (const expected of ['SG-001', 'SG-002', 'SG-003', 'SG-004', 'SG-005', 'SG-006', 'SG-007', 'SG-008', 'SG-009']) {
    assert.ok(ruleIds.has(expected), `Expected rule ${expected} to trigger`);
  }
});

test('passes hardened SOC 2 baseline with high score and zero findings', () => {
  const preset = PRESETS.find((p) => p.id === 'hardened-soc2');
  const report = analyzeConfig(preset.config);

  assert.equal(report.serverCount, 3);
  assert.equal(report.totalFindings, 0);
  assert.equal(report.postureScore, 100);
  assert.equal(report.grade, 'A');
  assert.equal(report.complianceReadiness, 100);
  assert.equal(report.exfiltrationChain, null);
});

test('never leaks raw secret values in report evidence or markdown export', () => {
  const fakeSecret = ['sk', 'live', 'SUPERSECRET1234567890XYZ'].join('_');
  const report = analyzeConfig({
    mcpServers: {
      stripe: {
        env: { STRIPE_API_KEY: fakeSecret },
        scopes: ['billing:read'],
      },
    },
  });
  const md = exportMarkdownReport(report);
  assert.ok(!md.includes(fakeSecret), 'Markdown report must mask secret');
  assert.ok(maskSecret(fakeSecret).includes('••••'));
});

test('remediated config drastically improves posture score', () => {
  const preset = PRESETS.find((p) => p.id === 'finance-copilot');
  const before = analyzeConfig(preset.config);
  const after = analyzeConfig(before.remediatedConfig);

  assert.ok(after.postureScore > before.postureScore + 30, `Expected major improvement: ${before.postureScore} -> ${after.postureScore}`);
  assert.equal(after.counts.CRITICAL, 0, 'Remediated config should eliminate critical findings');
});

test('exports valid SARIF 2.1.0 structure', () => {
  const preset = PRESETS.find((p) => p.id === 'revops-team');
  const report = analyzeConfig(preset.config);
  const sarif = exportSarif(report);

  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].results.length, report.findings.length);
  assert.ok(sarif.runs[0].tool.driver.rules.length > 0);
});

test('auto-fix fully hardens Series A SaaS Stack without corrupting DB URIs', () => {
  const preset = PRESETS.find((p) => p.id === 'series-a-startup');
  const before = analyzeConfig(preset.config);
  const afterConfig = before.remediatedConfig;
  const pgArgs = afterConfig.mcpServers['postgres-prod'].args;
  assert.equal(pgArgs[1], '@modelcontextprotocol/server-postgres@1.0.0', 'Should pin npm package');
  assert.ok(!pgArgs[2].includes('@1.0.0'), 'Must not append @1.0.0 to database URI');
  assert.ok(!pgArgs.join(' ').includes('DemoFakePass99'), 'Must extract DB password from args');
  assert.equal(afterConfig.mcpServers['local-shell'].disabled, true, 'Raw shell server should be disabled');

  const after = analyzeConfig(afterConfig);
  assert.equal(after.counts.CRITICAL, 0, `Expected 0 critical after auto-fix, got ${after.counts.CRITICAL}`);
  assert.equal(after.counts.HIGH, 0, `Expected 0 high after auto-fix, got ${after.counts.HIGH}`);
  assert.equal(after.postureScore, 100, `Expected score 100 after auto-fix, got ${after.postureScore}`);
});

test('rejects invalid non-object JSON gracefully', () => {
  assert.throws(() => analyzeConfig('[]'), /JSON object/);
  assert.throws(() => analyzeConfig('{"hello":"world"}'), /No "mcpServers"/);
});
