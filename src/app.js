import { analyzeConfig, exportMarkdownReport, exportSarif } from './engine.js';
import { PRESETS } from './presets.js';

const CI_WORKFLOW_SNIPPET = `name: ScopeGuard MCP Security Gate
on:
  pull_request:
    paths: ['**/mcp*.json', '**/claude_desktop_config.json']
jobs:
  audit-mcp:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: '22' }
      - run: node cli/scopeguard.mjs mcp.json --format sarif --fail-on high > scopeguard.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: scopeguard.sarif }`;

const PLANS = [
  {
    id: 'free',
    name: 'Local Scanner',
    monthly: 0,
    annual: 0,
    featured: false,
    cta: 'Use Free Now',
    features: [
      'Unlimited in-browser JSON audits',
      '9 deterministic security & poisoning rules',
      'Least-privilege config generator',
      'CLI scanner for local repos',
    ],
  },
  {
    id: 'startup',
    name: 'Startup',
    monthly: 199,
    annual: 166,
    featured: false,
    cta: 'Preview Startup Plan',
    features: [
      'Up to 50 connected MCP servers / agents',
      'GitHub PR checks & SARIF code scanning',
      'Slack alerts on new shadow connectors',
      'Policy-as-code baselines',
    ],
  },
  {
    id: 'growth',
    name: 'Growth / SOC 2',
    monthly: 499,
    annual: 416,
    featured: true,
    cta: 'Preview Growth Plan',
    features: [
      'Up to 250 connected MCP servers / agents',
      'SOC 2, ISO 27001 & EU AI Act evidence packs',
      'Quarterly owner attestation workflows',
      'SSO (SAML) & SCIM directory sync',
    ],
  },
  {
    id: 'enterprise',
    name: 'Enterprise',
    monthly: 1499,
    annual: 1249,
    featured: false,
    cta: 'Preview Enterprise Plan',
    features: [
      'Unlimited agents, repos & workspaces',
      'Self-hosted / air-gapped deployment',
      'Custom Rego / Open Policy Agent rules',
      'Dedicated security engineer SLA',
    ],
  },
];

const state = {
  activePresetId: PRESETS[0].id,
  activeView: 'auditor',
  severityFilter: 'ALL',
  frameworkFilter: 'ALL',
  searchQuery: '',
  billing: 'monthly',
  report: null,
  rawText: JSON.stringify(PRESETS[0].config, null, 2),
  selectedPlan: null,
};

const el = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function showToast(msg) {
  const t = el('toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => { t.hidden = true; }, 2600);
}

function downloadFile(filename, content, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function renderPresets() {
  const container = el('preset-buttons');
  container.innerHTML = PRESETS.map(
    (p) => `<button type="button" class="preset-btn ${p.id === state.activePresetId ? 'active' : ''}" data-preset="${p.id}" title="${escapeHtml(p.subtitle)}">${escapeHtml(p.label)}</button>`
  ).join('');

  container.querySelectorAll('.preset-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const preset = PRESETS.find((p) => p.id === btn.dataset.preset);
      if (!preset) return;
      state.activePresetId = preset.id;
      state.rawText = JSON.stringify(preset.config, null, 2);
      el('config-editor').value = state.rawText;
      renderPresets();
      runAudit(true);
    });
  });
}

function runAudit(silent = false) {
  const raw = el('config-editor').value;
  state.rawText = raw;
  const errBox = el('editor-error');
  const lines = raw.split('\n').length;

  try {
    const report = analyzeConfig(raw);
    state.report = report;
    errBox.hidden = true;
    el('editor-meta').textContent = `JSON · ${lines} lines · ${report.serverCount} servers parsed`;
    renderAllViews();
    if (!silent) showToast(`Audit complete: ${report.totalFindings} finding${report.totalFindings === 1 ? '' : 's'} (Grade ${report.grade})`);
  } catch (err) {
    errBox.textContent = `Invalid configuration: ${err.message}`;
    errBox.hidden = false;
    el('editor-meta').textContent = `JSON parse error · ${lines} lines`;
  }
}

function renderKpis(r) {
  const scoreClass = r.postureScore >= 80 ? 'text-pass' : r.postureScore >= 55 ? 'text-high' : 'text-critical';
  const critClass = r.counts.CRITICAL > 0 ? 'text-critical' : 'text-pass';
  el('kpi-grid').innerHTML = `
    <div class="kpi-card">
      <span class="kpi-label">Posture Score</span>
      <span class="kpi-value ${scoreClass}">${r.postureScore}<span style="font-size:15px;font-weight:600;color:var(--ink-muted)">/100</span></span>
      <span class="kpi-sub">Grade ${r.grade} · ${r.serverCount} server${r.serverCount === 1 ? '' : 's'}</span>
    </div>
    <div class="kpi-card">
      <span class="kpi-label">Critical Findings</span>
      <span class="kpi-value ${critClass}">${r.counts.CRITICAL}</span>
      <span class="kpi-sub">${r.counts.HIGH} High · ${r.counts.MEDIUM} Medium</span>
    </div>
    <div class="kpi-card">
      <span class="kpi-label">Compliance Readiness</span>
      <span class="kpi-value text-accent">${r.complianceReadiness}%</span>
      <span class="kpi-sub">${r.controls.filter((c) => c.status === 'PASS').length}/${r.controls.length} controls passing</span>
    </div>
    <div class="kpi-card">
      <span class="kpi-label">Remediation Effort</span>
      <span class="kpi-value">${r.remediationHours}h</span>
      <span class="kpi-sub">Est. engineering time</span>
    </div>
    <div class="kpi-card">
      <span class="kpi-label">Audit Delay Risk</span>
      <span class="kpi-value ${r.auditDelayRiskWeeks > 0 ? 'text-high' : 'text-pass'}">${r.auditDelayRiskWeeks}w</span>
      <span class="kpi-sub">Model-estimated impact</span>
    </div>
  `;
}

function renderExfilBanner(r) {
  const banner = el('exfil-banner');
  banner.hidden = false;
  if (r.exfiltrationChain) {
    banner.className = 'exfil-banner';
    const { sensitiveSources, untrustedInputs, egressChannels } = r.exfiltrationChain;
    banner.innerHTML = `
      <div class="exfil-title">Cross-Server Data Exfiltration Chain Detected ("Lethal Trifecta")</div>
      <div class="exfil-flow">
        <div class="exfil-node"><strong>1. Sensitive Source</strong>${escapeHtml(sensitiveSources.join(', '))}</div>
        <span class="exfil-arrow" aria-hidden="true">→</span>
        <div class="exfil-node"><strong>2. Untrusted Input</strong>${escapeHtml(untrustedInputs.join(', '))}</div>
        <span class="exfil-arrow" aria-hidden="true">→</span>
        <div class="exfil-node"><strong>3. Ungated Egress</strong>${escapeHtml(egressChannels.join(', '))}</div>
      </div>
    `;
  } else {
    banner.className = 'exfil-banner safe';
    banner.innerHTML = `<div class="exfil-title">No Cross-Server Exfiltration Chains Detected</div>`;
  }
}

function severityBadge(sev) {
  const map = {
    CRITICAL: 'badge-critical',
    HIGH: 'badge-high',
    MEDIUM: 'badge-medium',
    PASS: 'badge-pass',
    WARN: 'badge-high',
    FAIL: 'badge-critical',
  };
  return `<span class="badge ${map[sev] || 'badge-neutral'}">${escapeHtml(sev)}</span>`;
}

function renderFindings(r) {
  const q = state.searchQuery.trim().toLowerCase();
  const filtered = r.findings.filter((f) => {
    if (state.severityFilter !== 'ALL' && f.severity !== state.severityFilter) return false;
    if (!q) return true;
    return (
      f.title.toLowerCase().includes(q) ||
      f.ruleId.toLowerCase().includes(q) ||
      f.server.toLowerCase().includes(q) ||
      f.evidence.toLowerCase().includes(q)
    );
  });

  el('findings-summary').textContent = `Showing ${filtered.length} of ${r.totalFindings} finding${r.totalFindings === 1 ? '' : 's'}`;

  if (filtered.length === 0) {
    el('findings-list').innerHTML = `<div class="empty-state"><strong>${r.totalFindings === 0 ? 'Clean least-privilege configuration.' : 'No findings match your current filter.'}</strong><p>${r.totalFindings === 0 ? 'All 9 ScopeGuard checks passed with zero issues.' : 'Clear search or switch severity filter to view all items.'}</p></div>`;
    return;
  }

  el('findings-list').innerHTML = filtered.map((f) => `
    <article class="finding-item">
      <div class="finding-top">
        <div class="finding-title-wrap">
          ${severityBadge(f.severity)}
          <span class="finding-title">${escapeHtml(f.title)}</span>
        </div>
        <span class="finding-meta">${escapeHtml(f.ruleId)} · ${escapeHtml(f.server)}</span>
      </div>
      <div class="finding-evidence"><code>${escapeHtml(f.evidence)}</code></div>
      <p class="finding-detail"><strong>Impact:</strong> ${escapeHtml(f.impact)}</p>
      <p class="finding-detail"><strong>Fix:</strong> ${escapeHtml(f.remediation)}</p>
      <div class="finding-tags">
        ${f.controls.map((c) => `<span class="badge badge-neutral">${escapeHtml(c)}</span>`).join('')}
      </div>
    </article>
  `).join('');
}

function renderServerTable(r) {
  el('server-table-body').innerHTML = r.servers.map((s) => `
    <tr>
      <td><strong>${escapeHtml(s.name)}</strong></td>
      <td>${escapeHtml(s.transport)}</td>
      <td>${s.scopesCount}</td>
      <td>${escapeHtml(s.owner)}</td>
      <td>${escapeHtml(s.dataClassification)}</td>
      <td>${s.requiresApproval ? '<span class="badge badge-pass">Enforced</span>' : '<span class="badge badge-neutral">Missing</span>'}</td>
      <td><strong>${s.riskScore}</strong>/100</td>
      <td>${severityBadge(s.status)}</td>
    </tr>
  `).join('');
}

function renderCompliance(r) {
  const list = r.controls.filter((c) => state.frameworkFilter === 'ALL' || c.framework === state.frameworkFilter);
  el('compliance-grid').innerHTML = list.map((c) => `
    <div class="control-card">
      <div class="control-head">
        <span class="control-id">${escapeHtml(c.id)}</span>
        ${severityBadge(c.status)}
      </div>
      <h3>${escapeHtml(c.title)}</h3>
      <p>${escapeHtml(c.description)}</p>
      <div class="finding-tags">
        <span class="badge badge-neutral">${escapeHtml(c.framework)}</span>
        <span class="badge badge-neutral">${c.findingCount} finding${c.findingCount === 1 ? '' : 's'}</span>
      </div>
    </div>
  `).join('');

  el('markdown-preview').textContent = exportMarkdownReport(r);
}

function renderAutoFix(r) {
  const afterReport = analyzeConfig(r.remediatedConfig);
  const delta = afterReport.postureScore - r.postureScore;
  el('remediation-summary').innerHTML = `
    <div>
      <strong style="font-size:15px;">Auto-remediation lifts posture score from ${r.postureScore} (Grade ${r.grade}) → ${afterReport.postureScore} (Grade ${afterReport.grade})</strong>
      <p style="margin:4px 0 0;font-size:12.5px;color:var(--ink-secondary);">
        Eliminates ${r.counts.CRITICAL - afterReport.counts.CRITICAL} critical findings and ${r.totalFindings - afterReport.totalFindings} total issues (+${delta} pts). Always review version pins and env names before deploying.
      </p>
    </div>
    <span class="badge badge-pass">${afterReport.complianceReadiness}% Compliance Ready</span>
  `;

  el('diff-before').textContent = JSON.stringify(JSON.parse(state.rawText), null, 2);
  el('diff-after').textContent = JSON.stringify(r.remediatedConfig, null, 2);
  el('diff-before-label').textContent = `Score ${r.postureScore}/100 · ${r.totalFindings} findings`;
  el('diff-after-label').textContent = `Score ${afterReport.postureScore}/100 · ${afterReport.totalFindings} findings`;
  el('ci-preview').textContent = CI_WORKFLOW_SNIPPET;
}

function renderPricing() {
  const isAnnual = state.billing === 'annual';
  el('pricing-grid').innerHTML = PLANS.map((p) => {
    const price = isAnnual ? p.annual : p.monthly;
    return `
      <div class="price-card ${p.featured ? 'featured' : ''}">
        <div>
          <div class="price-name">${escapeHtml(p.name)}</div>
          <div class="price-amount">$${price.toLocaleString()}<span class="price-period">${price === 0 ? '' : '/mo'}</span></div>
          ${isAnnual && price > 0 ? `<div class="panel-sub">Billed $${(price * 12).toLocaleString()}/yr</div>` : `<div class="panel-sub">${price === 0 ? 'Forever free' : 'Cancel anytime'}</div>`}
        </div>
        <ul class="price-features">
          ${p.features.map((f) => `<li>${escapeHtml(f)}</li>`).join('')}
        </ul>
        <button type="button" class="btn ${p.featured ? 'btn-primary' : 'btn-secondary'}" data-plan="${p.id}">${escapeHtml(p.cta)}</button>
      </div>
    `;
  }).join('');

  el('pricing-grid').querySelectorAll('button[data-plan]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const plan = PLANS.find((x) => x.id === btn.dataset.plan);
      if (!plan) return;
      if (plan.id === 'free') {
        switchView('auditor');
        showToast('You are already using the full free Local Scanner.');
        return;
      }
      state.selectedPlan = plan;
      el('modal-plan-desc').textContent = `Selected: ${plan.name} at $${(isAnnual ? plan.annual : plan.monthly).toLocaleString()}/mo (${state.billing} billing).`;
      el('checkout-modal').hidden = false;
    });
  });

  updateArrCalculator();
}

function updateArrCalculator() {
  const s = Number(el('range-startup').value);
  const g = Number(el('range-growth').value);
  const e = Number(el('range-ent').value);
  el('val-startup').textContent = String(s);
  el('val-growth').textContent = String(g);
  el('val-ent').textContent = String(e);

  const mrr = s * 199 + g * 499 + e * 1499;
  const arr = mrr * 12;
  const pct = Math.min(100, Math.round((arr / 1000000) * 100));
  const totalCustomers = s + g + e;

  el('calc-output').innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:8px;">
      <div>
        <div class="kpi-label">Projected ARR</div>
        <div class="kpi-value ${arr >= 1000000 ? 'text-pass' : 'text-accent'}">$${arr.toLocaleString()}</div>
      </div>
      <div style="text-align:right;">
        <div class="kpi-label">MRR</div>
        <div style="font-size:18px;font-weight:700;">$${mrr.toLocaleString()}/mo</div>
      </div>
    </div>
    <div class="arr-bar-track"><div class="arr-bar-fill" style="width:${pct}%;"></div></div>
    <div style="display:flex;justify-content:space-between;font-size:12px;color:var(--ink-secondary);">
      <span>${pct}% of $1,000,000 ARR milestone</span>
      <span>${totalCustomers} paying orgs</span>
    </div>
    <div style="font-size:12px;color:var(--ink-muted);border-top:1px solid var(--border);padding-top:10px;">
      ${arr >= 1000000
        ? `Exceeds $1M ARR target by $${(arr - 1000000).toLocaleString()}/yr. At 80% SaaS gross margin, this yields ~$${Math.round(arr * 0.8).toLocaleString()} gross profit/yr.`
        : `Short by $${(1000000 - arr).toLocaleString()}/yr (≈ ${Math.ceil((1000000 - arr) / (499 * 12))} more Growth orgs).`}
    </div>
  `;
}

function renderAllViews() {
  if (!state.report) return;
  renderKpis(state.report);
  renderExfilBanner(state.report);
  renderFindings(state.report);
  renderServerTable(state.report);
  renderCompliance(state.report);
  renderAutoFix(state.report);
}

function switchView(viewId) {
  state.activeView = viewId;
  document.querySelectorAll('.nav-tab').forEach((t) => {
    t.classList.toggle('active', t.dataset.view === viewId);
  });
  document.querySelectorAll('.view').forEach((v) => {
    v.hidden = v.id !== `view-${viewId}`;
  });
}

function init() {
  el('config-editor').value = state.rawText;
  renderPresets();
  renderPricing();
  runAudit(true);

  document.querySelectorAll('.nav-tab').forEach((tab) => {
    tab.addEventListener('click', () => switchView(tab.dataset.view));
  });

  el('btn-run-audit').addEventListener('click', () => {
    switchView('auditor');
    runAudit(false);
  });

  let debounce;
  el('config-editor').addEventListener('input', () => {
    clearTimeout(debounce);
    debounce = setTimeout(() => runAudit(true), 250);
  });

  el('btn-format-json').addEventListener('click', () => {
    try {
      el('config-editor').value = JSON.stringify(JSON.parse(el('config-editor').value), null, 2);
      runAudit(true);
      showToast('Formatted JSON');
    } catch (e) {
      showToast(`Cannot format: ${e.message}`);
    }
  });

  el('btn-clear-editor').addEventListener('click', () => {
    el('config-editor').value = '{\n  "mcpServers": {}\n}';
    state.activePresetId = '';
    renderPresets();
    runAudit(true);
  });

  el('config-file-input').addEventListener('change', (ev) => {
    const file = ev.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      el('config-editor').value = String(reader.result || '');
      state.activePresetId = '';
      renderPresets();
      runAudit(false);
    };
    reader.readAsText(file);
  });

  el('finding-search').addEventListener('input', (ev) => {
    state.searchQuery = ev.target.value;
    if (state.report) renderFindings(state.report);
  });

  el('severity-filters').querySelectorAll('.seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.severityFilter = btn.dataset.sev;
      el('severity-filters').querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
      if (state.report) renderFindings(state.report);
    });
  });

  el('framework-filters').querySelectorAll('.seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.frameworkFilter = btn.dataset.fw;
      el('framework-filters').querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
      if (state.report) renderCompliance(state.report);
    });
  });

  el('billing-toggle').querySelectorAll('.seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.billing = btn.dataset.billing;
      el('billing-toggle').querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderPricing();
    });
  });

  ['range-startup', 'range-growth', 'range-ent'].forEach((id) => {
    el(id).addEventListener('input', updateArrCalculator);
  });

  el('btn-export-md').addEventListener('click', () => {
    if (!state.report) return;
    downloadFile('scopeguard-audit.md', exportMarkdownReport(state.report), 'text/markdown;charset=utf-8');
    showToast('Downloaded scopeguard-audit.md');
  });

  el('btn-export-sarif').addEventListener('click', () => {
    if (!state.report) return;
    downloadFile('scopeguard.sarif', JSON.stringify(exportSarif(state.report), null, 2), 'application/json');
    showToast('Downloaded scopeguard.sarif');
  });

  el('btn-export-json').addEventListener('click', () => {
    if (!state.report) return;
    downloadFile('scopeguard-report.json', JSON.stringify(state.report, null, 2), 'application/json');
    showToast('Downloaded scopeguard-report.json');
  });

  const copyText = (text, label) => {
    navigator.clipboard?.writeText(text).then(() => showToast(`Copied ${label}`)).catch(() => showToast('Copy unavailable in this browser context'));
  };

  el('btn-copy-md').addEventListener('click', () => state.report && copyText(exportMarkdownReport(state.report), 'Markdown report'));
  el('btn-copy-fix').addEventListener('click', () => state.report && copyText(JSON.stringify(state.report.remediatedConfig, null, 2), 'hardened JSON'));
  el('btn-copy-ci').addEventListener('click', () => copyText(CI_WORKFLOW_SNIPPET, 'GitHub Actions workflow'));

  el('btn-download-fix').addEventListener('click', () => {
    if (!state.report) return;
    downloadFile('mcp.hardened.json', JSON.stringify(state.report.remediatedConfig, null, 2), 'application/json');
    showToast('Downloaded mcp.hardened.json');
  });

  el('btn-apply-fix').addEventListener('click', () => {
    if (!state.report) return;
    el('config-editor').value = JSON.stringify(state.report.remediatedConfig, null, 2);
    switchView('auditor');
    runAudit(false);
  });

  el('btn-close-modal').addEventListener('click', () => { el('checkout-modal').hidden = true; });
  el('checkout-modal').addEventListener('click', (ev) => {
    if (ev.target === el('checkout-modal')) el('checkout-modal').hidden = true;
  });

  el('waitlist-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const email = el('waitlist-email').value.trim();
    if (!email) return;
    try {
      const saved = JSON.parse(localStorage.getItem('scopeguard_waitlist') || '[]');
      saved.push({ email, plan: state.selectedPlan?.id, billing: state.billing, createdAt: new Date().toISOString() });
      localStorage.setItem('scopeguard_waitlist', JSON.stringify(saved));
    } catch { /* ignore storage errors */ }
    el('checkout-modal').hidden = true;
    el('waitlist-email').value = '';
    showToast(`Saved local demo request for ${email}`);
  });
}

init();
