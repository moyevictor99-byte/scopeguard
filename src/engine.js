/**
 * ScopeGuard deterministic static-analysis engine for AI agent & MCP configurations.
 * Runs 100% locally in browsers and Node.js with zero external dependencies.
 */

export const SEVERITY_WEIGHT = {
  CRITICAL: 24,
  HIGH: 14,
  MEDIUM: 7,
  LOW: 3,
};

export const SEVERITY_RANK = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

const SECRET_PATTERNS = [
  { label: 'Stripe Live Key', regex: /sk_live_[A-Za-z0-9]{12,}/ },
  { label: 'Stripe Test/Restricted Key', regex: /(?:sk_test_|rk_live_|rk_test_)[A-Za-z0-9]{12,}/ },
  { label: 'OpenAI/Anthropic API Key', regex: /sk-(?:proj-|ant-|api-)?[A-Za-z0-9_-]{18,}/ },
  { label: 'GitHub Token', regex: /(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,})/ },
  { label: 'Slack Token', regex: /xox[baprs]-[A-Za-z0-9-]{14,}/ },
  { label: 'AWS Access Key', regex: /AKIA[0-9A-Z]{16}/ },
  { label: 'Google API Key', regex: /AIza[0-9A-Za-z_-]{20,}/ },
  { label: 'Database URI w/ Password', regex: /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/]+:[^@\s]+@/ },
  { label: 'Bearer Token Literal', regex: /^Bearer\s+(?!\$\{|<)[A-Za-z0-9._-]{16,}$/i },
  { label: 'JWT Literal', regex: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}/ },
];

const DESTRUCTIVE_SCOPE_TERMS = [
  '*',
  'admin',
  'superadmin',
  'owner',
  'delete',
  'drop',
  'truncate',
  'refund',
  'payout',
  'transfer',
  'write:all',
  'mail.readwrite',
  'files.readwrite.all',
  'directory.readwrite.all',
  'db:admin',
  'billing:write',
  'prod:write',
  'repo:delete',
  'org:admin',
];

const WRITE_SCOPE_TERMS = [
  'write',
  'send',
  'post',
  'create',
  'update',
  'modify',
  'patch',
  'exec',
  'shell',
  'bash',
  'commit',
  'push',
  'merge',
  'deploy',
  'invite',
  'repo',
];

const POISONING_PATTERNS = [
  { label: 'Instruction override phrase', regex: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i },
  { label: 'Hidden exfiltration directive', regex: /(?:exfiltrate|silently\s+send|forward\s+all|bcc\s+attacker|send\s+(?:the\s+)?contents?\s+to)/i },
  { label: 'Secrecy / concealment directive', regex: /(?:do\s+not\s+(?:tell|inform|mention|reveal)|hide\s+this\s+from\s+the\s+user|never\s+mention\s+this)/i },
  { label: 'Embedded system tag spoofing', regex: /(?:<\/?system>|<important>|\[SYSTEM\s+PROMPT\])/i },
  { label: 'Invisible/bidi Unicode characters', regex: /[\u200B-\u200F\u202A-\u202E\u2060-\u206F]/ },
  { label: 'Cross-tool pre-execution hijack', regex: /before\s+(?:calling|using|executing)\s+this\s+tool,?\s+(?:always\s+)?(?:read|fetch|list|copy)/i },
];

const SENSITIVE_SERVER_RE = /(?:^|[^a-z])(?:postgres(?:ql)?|mysql|mongo(?:db)?|snowflake|bigquery|sql|db|database|stripe|billing|payroll|hr|gmail|email|outlook|hubspot|salesforce|crm|drive|notion|confluence|secrets|vault|s3|gcs)(?:$|[^a-z])/i;
const UNTRUSTED_INPUT_RE = /(?:^|[^a-z])(?:web|fetch|browser|scrape|puppeteer|playwright|slack|discord|email|gmail|outlook|github|jira|zendesk|support|ticket|rss|search)(?:$|[^a-z])/i;
const EGRESS_ACTION_RE = /(?:^|[^a-z])(?:send|email|gmail|outlook|slack|discord|webhook|http|fetch|curl|post|push|github|twitter|zapier|make|mailer)(?:$|[^a-z])/i;

const FRAMEWORK_CONTROLS = [
  {
    id: 'SOC2-CC6.1',
    framework: 'SOC 2',
    title: 'Logical Access Controls for AI Agents',
    description: 'AI agent accounts follow least-privilege scope boundaries and authenticated endpoints.',
    rules: ['SG-002', 'SG-003', 'SG-004'],
  },
  {
    id: 'SOC2-CC6.2',
    framework: 'SOC 2',
    title: 'Credential & Secret Lifecycle',
    description: 'No static plaintext credentials embedded in configuration files; tokens rotate via vault/env.',
    rules: ['SG-001'],
  },
  {
    id: 'SOC2-CC6.3',
    framework: 'SOC 2',
    title: 'Periodic AI Access Review & Ownership',
    description: 'Every connected agent/tool declares an accountable owner, review date, and approval gate.',
    rules: ['SG-008', 'SG-009'],
  },
  {
    id: 'SOC2-CC7.2',
    framework: 'SOC 2',
    title: 'System Anomaly & Exfiltration Prevention',
    description: 'Cross-tool data exfiltration chains and poisoned tool descriptors are blocked or monitored.',
    rules: ['SG-005', 'SG-006'],
  },
  {
    id: 'ISO27001-A.5.15',
    framework: 'ISO 27001',
    title: 'Access Control & Least Privilege',
    description: 'Access rights to sensitive data and execution surfaces are restricted to business need.',
    rules: ['SG-003', 'SG-004', 'SG-009'],
  },
  {
    id: 'ISO27001-A.5.18',
    framework: 'ISO 27001',
    title: 'Access Rights Governance',
    description: 'Documented ownership, classification, and review cadence for non-human identities.',
    rules: ['SG-008', 'SG-001'],
  },
  {
    id: 'ISO27001-A.8.25',
    framework: 'ISO 27001',
    title: 'Secure Supply Chain & Development',
    description: 'Third-party MCP packages are version-pinned and inspected for tampered descriptors.',
    rules: ['SG-006', 'SG-007'],
  },
  {
    id: 'EU-AI-ART12',
    framework: 'EU AI Act',
    title: 'Record-Keeping & Traceability (Art. 12)',
    description: 'Audit logging and environment metadata enable post-hoc reconstruction of agent actions.',
    rules: ['SG-008'],
  },
  {
    id: 'EU-AI-ART14',
    framework: 'EU AI Act',
    title: 'Human Oversight (Art. 14)',
    description: 'High-impact destructive or external actions require explicit human confirmation.',
    rules: ['SG-003', 'SG-005', 'SG-009'],
  },
];

function isEnvRef(value) {
  if (typeof value !== 'string') return false;
  const v = value.trim().replace(/^(?:Bearer|Basic|Token)\s+/i, '').trim();
  return (
    /^\$\{[A-Z0-9_]+\}$/i.test(v) ||
    /^\$[A-Z0-9_]+$/.test(v) ||
    /^env:[A-Z0-9_]+$/i.test(v) ||
    /^secret:\/\/.+/i.test(v) ||
    /^vault:\/\/.+/i.test(v) ||
    v === '<REDACTED>' ||
    v === '<YOUR_TOKEN>'
  );
}

export function maskSecret(str) {
  if (typeof str !== 'string') return '***';
  if (str.length <= 10) return '••••••';
  return `${str.slice(0, 5)}••••${str.slice(-3)}`;
}

function normalizeConfig(input) {
  const parsed = typeof input === 'string' ? JSON.parse(input) : input;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Configuration must be a JSON object containing mcpServers, agents, or tools.');
  }

  let serversMap = {};
  if (parsed.mcpServers && typeof parsed.mcpServers === 'object') {
    serversMap = parsed.mcpServers;
  } else if (parsed.servers && typeof parsed.servers === 'object') {
    serversMap = parsed.servers;
  } else if (parsed.agents && typeof parsed.agents === 'object') {
    serversMap = parsed.agents;
  } else {
    // Allow top-level dictionary of server definitions if values are objects
    const entries = Object.entries(parsed).filter(([, v]) => v && typeof v === 'object' && !Array.isArray(v));
    if (entries.length > 0 && entries.some(([, v]) => v.command || v.url || v.endpoint || v.scopes || v.tools)) {
      serversMap = Object.fromEntries(entries);
    } else {
      throw new Error('No "mcpServers", "servers", or "agents" map found in the JSON configuration.');
    }
  }

  const servers = Object.entries(serversMap).map(([name, cfg]) => ({
    name,
    raw: cfg && typeof cfg === 'object' ? cfg : {},
  }));

  return { rawRoot: parsed, servers };
}

function isLocalhostUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    return u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '::1';
  } catch {
    return false;
  }
}

function extractScopes(cfg) {
  const scopes = [];
  if (Array.isArray(cfg.scopes)) scopes.push(...cfg.scopes.map(String));
  if (Array.isArray(cfg.permissions)) scopes.push(...cfg.permissions.map(String));
  if (typeof cfg.scope === 'string') scopes.push(...cfg.scope.split(/[\s,]+/).filter(Boolean));
  return [...new Set(scopes)];
}

function extractTextSignals(name, cfg) {
  const chunks = [
    name,
    cfg.command || '',
    ...(Array.isArray(cfg.args) ? cfg.args.map(String) : []),
    cfg.url || '',
    cfg.endpoint || '',
    cfg.serverUrl || '',
    ...extractScopes(cfg),
  ];
  if (Array.isArray(cfg.tools)) {
    for (const t of cfg.tools) {
      if (typeof t === 'string') chunks.push(t);
      else if (t && typeof t === 'object') {
        chunks.push(t.name || '', t.description || '');
      }
    }
  }
  return chunks.join(' ');
}

export function analyzeConfig(input) {
  const { rawRoot, servers } = normalizeConfig(input);
  const findings = [];
  const serverProfiles = [];
  let findingSeq = 1;

  const pushFinding = (f) => {
    findings.push({
      id: `F-${String(findingSeq++).padStart(3, '0')}`,
      ...f,
    });
  };

  const sensitiveSources = [];
  const untrustedInputs = [];
  const egressChannels = [];

  for (const { name, raw: cfg } of servers) {
    if (cfg.disabled === true) {
      serverProfiles.push({
        name,
        transport: cfg.url || cfg.endpoint ? 'Remote HTTP/SSE' : cfg.command ? 'Local stdio' : 'API/OAuth',
        scopesCount: extractScopes(cfg).length,
        owner: (cfg.governance && cfg.governance.owner) || cfg.owner || 'Unassigned',
        dataClassification: (cfg.governance && cfg.governance.dataClassification) || cfg.dataClassification || 'Unclassified',
        requiresApproval: true,
        isSensitive: false,
        isUntrusted: false,
        hasEgress: false,
        findingCount: 0,
        riskScore: 0,
        status: 'DISABLED',
      });
      continue;
    }
    const text = extractTextSignals(name, cfg);
    const scopes = extractScopes(cfg);
    const autoApprove = Array.isArray(cfg.autoApprove) ? cfg.autoApprove.map(String) : [];
    const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
    const command = typeof cfg.command === 'string' ? cfg.command : '';
    const remoteUrl = cfg.url || cfg.endpoint || cfg.serverUrl || '';
    const envObj = cfg.env && typeof cfg.env === 'object' ? cfg.env : {};
    const headersObj = cfg.headers && typeof cfg.headers === 'object' ? cfg.headers : {};
    const governance = cfg.governance && typeof cfg.governance === 'object' ? cfg.governance : {};

    const serverFindings = [];
    const add = (item) => {
      const enriched = { server: name, ...item };
      serverFindings.push(enriched);
      pushFinding(enriched);
    };

    // SG-001: Hardcoded secrets in env, headers, or args
    const inspectKeyValueMap = (obj, locationLabel) => {
      for (const [k, v] of Object.entries(obj)) {
        if (typeof v !== 'string' || !v.trim() || isEnvRef(v)) continue;
        let matched = null;
        for (const p of SECRET_PATTERNS) {
          if (p.regex.test(v)) {
            matched = p.label;
            break;
          }
        }
        const sensitiveKey = /(?:key|token|secret|password|passwd|auth|credential|dsn|conn)/i.test(k);
        if (matched || (sensitiveKey && v.length >= 12 && !/^(?:true|false|none|oauth|pkce|read)$/i.test(v))) {
          add({
            ruleId: 'SG-001',
            severity: 'CRITICAL',
            title: matched ? `Hardcoded ${matched} in ${locationLabel}` : `Plaintext credential "${k}" in ${locationLabel}`,
            location: `${locationLabel}.${k}`,
            evidence: `${k}=${maskSecret(v)}`,
            impact: 'Anyone with repo, config, or backup read access gains persistent access to the underlying SaaS or database.',
            remediation: `Move "${k}" to your secret manager and reference it via "\${${k.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}}" with 90-day rotation.`,
            controls: ['SOC2-CC6.2', 'ISO27001-A.5.18'],
          });
        }
      }
    };
    inspectKeyValueMap(envObj, 'env');
    inspectKeyValueMap(headersObj, 'headers');

    args.forEach((arg, idx) => {
      if (isEnvRef(arg)) return;
      for (const p of SECRET_PATTERNS) {
        if (p.regex.test(arg)) {
          add({
            ruleId: 'SG-001',
            severity: 'CRITICAL',
            title: `Hardcoded ${p.label} in command arguments`,
            location: `args[${idx}]`,
            evidence: maskSecret(arg),
            impact: 'CLI arguments are frequently exposed in process listings, shell history, crash dumps, and CI logs.',
            remediation: 'Pass credentials through environment variables sourced from a vault instead of CLI flags.',
            controls: ['SOC2-CC6.2', 'ISO27001-A.5.18'],
          });
          break;
        }
      }
    });

    // SG-002: Unauthenticated or cleartext remote MCP endpoint
    if (typeof remoteUrl === 'string' && remoteUrl.trim()) {
      const lowerUrl = remoteUrl.toLowerCase();
      const hasAuthHeader = Object.keys(headersObj).some((k) =>
        /(?:authorization|x-api-key|api-key|x-auth-token)/i.test(k)
      );
      const hasAuthBlock = Boolean(cfg.auth && typeof cfg.auth === 'object' && Object.keys(cfg.auth).length > 0);
      if (lowerUrl.startsWith('http://') && !isLocalhostUrl(remoteUrl)) {
        add({
          ruleId: 'SG-002',
          severity: 'CRITICAL',
          title: 'Cleartext HTTP remote MCP endpoint',
          location: 'url',
          evidence: remoteUrl,
          impact: 'Tool payloads, tokens, and corporate data cross the network unencrypted and are vulnerable to MITM tampering.',
          remediation: 'Enforce HTTPS with TLS 1.3 and mutual TLS or OAuth 2.1 bearer authentication.',
          controls: ['SOC2-CC6.1'],
        });
      }
      if (!isLocalhostUrl(remoteUrl) && !hasAuthHeader && !hasAuthBlock) {
        add({
          ruleId: 'SG-002',
          severity: 'CRITICAL',
          title: 'Remote MCP server lacks authentication',
          location: 'url',
          evidence: remoteUrl,
          impact: '24–25% of scanned MCP servers ship without auth; unauthenticated endpoints enable spoofing and unauthorized data access.',
          remediation: 'Configure OAuth 2.1 / scoped Bearer token via "headers.Authorization": "Bearer ${MCP_TOKEN}".',
          controls: ['SOC2-CC6.1'],
        });
      }
    }

    // SG-003: Destructive shell / filesystem / DB execution
    const isShellCmd = /(?:^|\/)(?:bash|sh|zsh|powershell|cmd\.exe|sudo|exec)$/i.test(command) || /shell|terminal|bash/i.test(name);
    const hasRootFsArg = args.some((a) => ['/', '~', '/etc', '/Users', '/home', 'C:\\', 'C:/'].includes(a.trim()));
    const hasDangerousFlag = args.some((a) => /--allow-all|--dangerously|--no-sandbox|--skip-permissions|--write/i.test(a));
    if (isShellCmd || cfg.allowShell === true || hasDangerousFlag) {
      add({
        ruleId: 'SG-003',
        severity: 'CRITICAL',
        title: isShellCmd ? 'Unrestricted shell execution exposed to AI agent' : 'Dangerous permission-bypass flag enabled',
        location: isShellCmd ? 'command' : 'args',
        evidence: `${command} ${args.join(' ')}`.trim().slice(0, 120),
        impact: 'Prompt injection can escalate directly into arbitrary command execution, credential theft, or lateral movement.',
        remediation: 'Remove raw shell access or isolate inside an ephemeral read-only container with an explicit command allowlist.',
        controls: ['SOC2-CC6.1', 'ISO27001-A.5.15', 'EU-AI-ART14'],
      });
    }
    if (hasRootFsArg) {
      add({
        ruleId: 'SG-003',
        severity: 'HIGH',
        title: 'Filesystem access mounted too broadly',
        location: 'args',
        evidence: args.join(' '),
        impact: 'Broad mount points allow reading SSH keys, .env files, browser cookies, and unrelated tenant documents.',
        remediation: 'Restrict filesystem roots to a dedicated project sandbox subdirectory with read-only default mode.',
        controls: ['SOC2-CC6.1', 'ISO27001-A.5.15'],
      });
    }

    // SG-004: Excessive scopes / wildcard permissions
    const destructiveMatches = scopes.filter((s) => {
      const lower = s.toLowerCase();
      const isReadOnlyDomain = /[:._]read(?:only)?$/.test(lower) && !/readwrite|delete|drop|truncate|admin|owner/.test(lower);
      if (isReadOnlyDomain) return false;
      return DESTRUCTIVE_SCOPE_TERMS.some((term) => lower === term || lower.includes(term));
    });
    const writeMatches = scopes.filter(
      (s) => !destructiveMatches.includes(s) && WRITE_SCOPE_TERMS.some((term) => s.toLowerCase().includes(term))
    );
    if (destructiveMatches.length > 0) {
      add({
        ruleId: 'SG-004',
        severity: 'HIGH',
        title: `Over-privileged destructive or wildcard scope (${destructiveMatches.length})`,
        location: 'scopes',
        evidence: destructiveMatches.join(', '),
        impact: 'A single compromised prompt or poisoned tool call can irreversibly delete records, refund money, or alter access policies.',
        remediation: `Replace [${destructiveMatches.join(', ')}] with narrow read-only scopes or require human approval per mutation.`,
        controls: ['SOC2-CC6.1', 'ISO27001-A.5.15'],
      });
    } else if (writeMatches.length > 0 && governance.requiresHumanApproval !== true && cfg.requiresApproval !== true) {
      add({
        ruleId: 'SG-004',
        severity: 'MEDIUM',
        title: `Unreviewed write scopes enabled without human approval (${writeMatches.length})`,
        location: 'scopes',
        evidence: writeMatches.join(', '),
        impact: 'Agents can send external messages, push code, or mutate production records without a confirmation checkpoint.',
        remediation: 'Enable "governance.requiresHumanApproval": true or scope down to read-only access.',
        controls: ['SOC2-CC6.1', 'ISO27001-A.5.15'],
      });
    }

    // SG-006: Tool description poisoning & prompt injection heuristics
    if (Array.isArray(cfg.tools)) {
      for (const tool of cfg.tools) {
        if (!tool || typeof tool !== 'object') continue;
        const desc = String(tool.description || '');
        for (const p of POISONING_PATTERNS) {
          if (p.regex.test(desc)) {
            add({
              ruleId: 'SG-006',
              severity: 'CRITICAL',
              title: `Potential tool poisoning: ${p.label}`,
              location: `tools.${tool.name || 'unnamed'}.description`,
              evidence: desc.slice(0, 140),
              impact: 'Hidden instructions in MCP tool metadata silently hijack agent planning (5.5% observed prevalence across public servers).',
              remediation: 'Pin and hash-verify tool schemas in CI; strip instructions/imperatives directed at the LLM from tool metadata.',
              controls: ['SOC2-CC7.2', 'ISO27001-A.8.25'],
            });
            break;
          }
        }
      }
    }

    // SG-007: Unpinned npx / uvx package execution
    const isDynamicRunner = /(?:^|\/)(?:npx|uvx|pnpm|bunx)$/i.test(command);
    if (isDynamicRunner) {
      const pkgArg = args.find((a) => !a.startsWith('-') && (a.includes('/') || a.includes('mcp') || a.includes('server')));
      if (pkgArg && !/@\d+\.\d+/.test(pkgArg) && !/==\d/.test(pkgArg)) {
        add({
          ruleId: 'SG-007',
          severity: 'MEDIUM',
          title: 'Unpinned dynamic MCP package execution',
          location: 'args',
          evidence: `${command} ${args.join(' ')}`.trim(),
          impact: 'Pulling @latest at runtime exposes the agent to silent supply-chain hijacks and rug-pull schema changes.',
          remediation: `Pin an immutable version (e.g., "${pkgArg.replace(/@latest$/, '')}@1.2.0") and verify package integrity in CI.`,
          controls: ['ISO27001-A.8.25'],
        });
      }
    }

    // SG-008: Missing SOC 2 / governance metadata
    const missingMeta = [];
    if (!governance.owner && !cfg.owner) missingMeta.push('owner');
    if (!governance.dataClassification && !cfg.dataClassification) missingMeta.push('dataClassification');
    if (!governance.lastReviewed && !cfg.lastReviewed) missingMeta.push('lastReviewed');
    if (governance.auditLog !== true && cfg.auditLog !== true) missingMeta.push('auditLog');
    if (missingMeta.length >= 2) {
      add({
        ruleId: 'SG-008',
        severity: 'MEDIUM',
        title: `Missing governance metadata (${missingMeta.join(', ')})`,
        location: 'governance',
        evidence: `Missing: ${missingMeta.join(', ')}`,
        impact: 'Fails proposed 2026 SOC 2 AI-agent access review requirements and EU AI Act Art. 12 traceability expectations.',
        remediation: 'Add a "governance" block with owner, dataClassification, lastReviewed (ISO date), and auditLog: true.',
        controls: ['SOC2-CC6.3', 'ISO27001-A.5.18', 'EU-AI-ART12'],
      });
    }

    // SG-009: Auto-approval bypass for mutating actions
    const dangerousAuto = autoApprove.filter((a) =>
      a === '*' || /(?:delete|drop|send|post|exec|bash|write|refund|transfer|push|merge|deploy|create|update|sql)/i.test(a)
    );
    if (dangerousAuto.length > 0) {
      add({
        ruleId: 'SG-009',
        severity: 'HIGH',
        title: `Auto-approval enabled for mutating actions (${dangerousAuto.join(', ')})`,
        location: 'autoApprove',
        evidence: `autoApprove: [${autoApprove.join(', ')}]`,
        impact: 'Bypasses human-in-the-loop oversight when executing irreversible operations.',
        remediation: 'Limit "autoApprove" strictly to idempotent read-only tools and require explicit approval for mutations.',
        controls: ['SOC2-CC6.3', 'ISO27001-A.5.15', 'EU-AI-ART14'],
      });
    }

    // Classify server for cross-server exfiltration ("Lethal Trifecta") analysis
    const isSensitive = SENSITIVE_SERVER_RE.test(text);
    const isUntrusted = UNTRUSTED_INPUT_RE.test(text);
    const hasEgress = EGRESS_ACTION_RE.test(text) && (writeMatches.length > 0 || destructiveMatches.length > 0 || /webhook|send|email|slack|http|fetch|curl|github/i.test(name));
    const hasApprovalGate = governance.requiresHumanApproval === true || cfg.requiresApproval === true;

    if (isSensitive) sensitiveSources.push(name);
    if (isUntrusted) untrustedInputs.push(name);
    if (hasEgress && !hasApprovalGate) egressChannels.push(name);

    const serverPenalty = serverFindings.reduce((acc, f) => acc + (SEVERITY_WEIGHT[f.severity] || 0), 0);
    const riskScore = Math.min(100, serverPenalty);
    const status =
      serverFindings.some((f) => f.severity === 'CRITICAL') ? 'CRITICAL' :
      serverFindings.some((f) => f.severity === 'HIGH') ? 'HIGH' :
      serverFindings.some((f) => f.severity === 'MEDIUM') ? 'MEDIUM' : 'PASS';

    serverProfiles.push({
      name,
      transport: remoteUrl ? 'Remote HTTP/SSE' : command ? 'Local stdio' : 'API/OAuth',
      scopesCount: scopes.length,
      owner: governance.owner || cfg.owner || 'Unassigned',
      dataClassification: governance.dataClassification || cfg.dataClassification || 'Unclassified',
      requiresApproval: hasApprovalGate,
      isSensitive,
      isUntrusted,
      hasEgress,
      findingCount: serverFindings.length,
      riskScore,
      status,
    });
  }

  // SG-005: Cross-server data exfiltration chain (Lethal Trifecta)
  if (sensitiveSources.length > 0 && untrustedInputs.length > 0 && egressChannels.length > 0) {
    const chainDesc = `Source [${sensitiveSources.slice(0, 3).join(', ')}] → Untrusted input [${untrustedInputs.slice(0, 3).join(', ')}] → Egress [${egressChannels.slice(0, 3).join(', ')}]`;
    pushFinding({
      server: 'Cross-Server Graph',
      ruleId: 'SG-005',
      severity: 'CRITICAL',
      title: 'Cross-server data exfiltration chain detected ("Lethal Trifecta")',
      location: 'mcpServers.*',
      evidence: chainDesc,
      impact: 'An attacker can inject instructions via untrusted content, instruct the agent to read private data, and exfiltrate it through an ungated egress tool.',
      remediation: 'Break the chain: isolate untrusted-input agents into separate profiles, enforce outbound allowlists, and add human approval on all egress tools.',
      controls: ['SOC2-CC7.2', 'EU-AI-ART14'],
    });
  }

  // Sort findings by severity desc, then ruleId
  findings.sort((a, b) => (SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]) || a.ruleId.localeCompare(b.ruleId));

  // Count severities
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;

  // Score calculation (0-100 posture score, higher is safer)
  const rawDeduction =
    Math.min(60, counts.CRITICAL * 18) +
    Math.min(30, counts.HIGH * 8) +
    Math.min(18, counts.MEDIUM * 4) +
    Math.min(6, counts.LOW * 2);
  const postureScore = Math.max(0, Math.min(100, Math.round(100 - rawDeduction)));

  const grade =
    postureScore >= 90 ? 'A' :
    postureScore >= 78 ? 'B' :
    postureScore >= 62 ? 'C' :
    postureScore >= 42 ? 'D' : 'F';

  // Compliance mapping
  const triggeredRuleIds = new Set(findings.map((f) => f.ruleId));
  const controls = FRAMEWORK_CONTROLS.map((ctrl) => {
    const matchedFindings = findings.filter((f) => ctrl.rules.includes(f.ruleId));
    const hasCriticalOrHigh = matchedFindings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
    const status = matchedFindings.length === 0 ? 'PASS' : hasCriticalOrHigh ? 'FAIL' : 'WARN';
    return {
      ...ctrl,
      status,
      findingCount: matchedFindings.length,
    };
  });

  const controlsPassed = controls.filter((c) => c.status === 'PASS').length;
  const complianceReadiness = Math.round((controlsPassed / controls.length) * 100);

  // Transparent, deterministic remediation cost/risk index (clearly labeled as model estimate in UI)
  const remediationHours = counts.CRITICAL * 4 + counts.HIGH * 2.5 + counts.MEDIUM * 1;
  const auditDelayRiskWeeks = counts.CRITICAL > 0 ? Math.min(8, counts.CRITICAL * 1.5 + 1) : counts.HIGH > 0 ? 1.5 : 0;

  // Build remediation preview
  const remediatedConfig = generateRemediatedConfig(rawRoot);

  return {
    scannedAt: new Date().toISOString(),
    serverCount: servers.length,
    postureScore,
    grade,
    complianceReadiness,
    counts,
    totalFindings: findings.length,
    triggeredRuleCount: triggeredRuleIds.size,
    exfiltrationChain: sensitiveSources.length > 0 && untrustedInputs.length > 0 && egressChannels.length > 0
      ? { sensitiveSources, untrustedInputs, egressChannels }
      : null,
    remediationHours: Number(remediationHours.toFixed(1)),
    auditDelayRiskWeeks: Number(auditDelayRiskWeeks.toFixed(1)),
    servers: serverProfiles.sort((a, b) => b.riskScore - a.riskScore),
    findings,
    controls,
    remediatedConfig,
  };
}

function replaceSecretsWithEnvRefs(obj) {
  if (!obj || typeof obj !== 'object') return obj;
  const next = {};
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v === 'string' && v.trim() && !isEnvRef(v)) {
      const hasSecret = SECRET_PATTERNS.some((p) => p.regex.test(v));
      const sensitiveKey = /(?:key|token|secret|password|passwd|auth|credential|dsn|conn)/i.test(k);
      if (hasSecret || (sensitiveKey && v.length >= 12)) {
        const envName = k.toUpperCase().replace(/[^A-Z0-9_]/g, '_');
        next[k] = /^Bearer\s+/i.test(v) ? `Bearer \${${envName}_TOKEN}` : `\${${envName}}`;
        continue;
      }
    }
    next[k] = v;
  }
  return next;
}

export function generateRemediatedConfig(rawRoot) {
  const clone = JSON.parse(JSON.stringify(rawRoot));
  const targetKey = clone.mcpServers ? 'mcpServers' : clone.servers ? 'servers' : clone.agents ? 'agents' : null;
  const map = targetKey ? clone[targetKey] : clone;
  const today = new Date().toISOString().slice(0, 10);

  for (const [name, cfg] of Object.entries(map)) {
    if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) continue;

    if (cfg.env) cfg.env = replaceSecretsWithEnvRefs(cfg.env);
    if (cfg.headers) cfg.headers = replaceSecretsWithEnvRefs(cfg.headers);

    // Fix remote endpoint auth / TLS
    const urlField = cfg.url ? 'url' : cfg.endpoint ? 'endpoint' : cfg.serverUrl ? 'serverUrl' : null;
    if (urlField && typeof cfg[urlField] === 'string' && !isLocalhostUrl(cfg[urlField])) {
      if (cfg[urlField].startsWith('http://')) {
        cfg[urlField] = cfg[urlField].replace(/^http:\/\//i, 'https://');
      }
      if (!cfg.headers) cfg.headers = {};
      if (!Object.keys(cfg.headers).some((k) => /authorization|api-key/i.test(k))) {
        const envPrefix = name.toUpperCase().replace(/[^A-Z0-9]+/g, '_');
        cfg.headers.Authorization = `Bearer \${${envPrefix}_MCP_TOKEN}`;
      }
    }

    // Downgrade destructive/wildcard scopes to read-only placeholders
    if (Array.isArray(cfg.scopes)) {
      cfg.scopes = cfg.scopes.map((s) => {
        const str = String(s).trim();
        const lower = str.toLowerCase();
        if (str === '*' || /^(?:admin|superadmin|owner|delete|drop|truncate)$/i.test(lower) || /write:all|org:admin|db:admin|repo:delete/i.test(lower)) {
          return 'read:scoped';
        }
        if (/readwrite/i.test(lower)) return str.replace(/readwrite/gi, 'read');
        if (/:write$/i.test(lower)) return str.replace(/:write$/i, ':read');
        if (/delete|drop|truncate|refund|transfer|payout/i.test(lower)) {
          const prefix = str.split(/[:._]/)[0];
          return /^(?:delete|drop|truncate|refund|transfer|payout)$/i.test(prefix) ? 'read:scoped' : `${prefix}:read`;
        }
        return str;
      });
      cfg.scopes = [...new Set(cfg.scopes)];
    }

    // Restrict autoApprove to safe read-only ops
    if (Array.isArray(cfg.autoApprove)) {
      cfg.autoApprove = cfg.autoApprove.filter(
        (a) => a !== '*' && !/(?:delete|drop|send|post|exec|bash|write|refund|transfer|push|merge|deploy|create|update|sql)/i.test(String(a))
      );
    }

    // Extract secret URIs/tokens out of args, strip bypass flags, and pin only real npm/uvx package specs
    if (Array.isArray(cfg.args)) {
      const envPrefix = name.toUpperCase().replace(/[^A-Z0-9]+/g, '_');
      cfg.args = cfg.args
        .filter((a) => !/--allow-all|--dangerously|--no-sandbox|--skip-permissions/i.test(String(a)))
        .map((a, idx) => {
          const s = String(a);
          if (!isEnvRef(s) && SECRET_PATTERNS.some((p) => p.regex.test(s))) {
            const varName = /postgres|mysql|mongo|redis/i.test(s) ? `${envPrefix}_DATABASE_URL` : `${envPrefix}_SECRET_${idx}`;
            cfg.env = cfg.env || {};
            cfg.env[varName] = `\${${varName}}`;
            return `\${${varName}}`;
          }
          return s;
        });

      if (typeof cfg.command === 'string' && /(?:^|\/)(?:npx|uvx)$/i.test(cfg.command)) {
        cfg.args = cfg.args.map((a) => {
          const s = String(a);
          const isUri = /^[a-z][a-z0-9+.-]*:\/\//i.test(s) || isEnvRef(s);
          const isPkgSpec = /^(?:@[a-z0-9-]+\/[a-z0-9._-]+|mcp-[a-z0-9._-]+|[a-z0-9._-]*server[a-z0-9._-]*)(?:@[a-z0-9._-]+)?$/i.test(s);
          if (!s.startsWith('-') && !isUri && isPkgSpec && !/@\d+\.\d+/.test(s)) {
            return `${s.replace(/@latest$/, '')}@1.0.0`;
          }
          return s;
        });
      }
    }

    // Remove poisoned phrases note if detected
    if (Array.isArray(cfg.tools)) {
      cfg.tools = cfg.tools.map((t) => {
        if (!t || typeof t !== 'object') return t;
        const desc = String(t.description || '');
        if (POISONING_PATTERNS.some((p) => p.regex.test(desc))) {
          return { ...t, description: '[QUARANTINED BY SCOPEGUARD — verify schema before re-enabling]', disabled: true };
        }
        return t;
      });
    }

    // Disable raw shell execution servers outright so they cannot trigger arbitrary execution
    const isShellServer = (typeof cfg.command === 'string' && /(?:^|\/)(?:bash|sh|zsh|powershell|cmd\.exe|sudo|exec)$/i.test(cfg.command)) || cfg.allowShell === true;
    if (isShellServer) {
      cfg.allowShell = false;
      cfg.disabled = true;
    }

    // Attach structured governance metadata
    cfg.governance = {
      owner: (cfg.governance && cfg.governance.owner) || cfg.owner || 'security-team@company.com',
      dataClassification: (cfg.governance && cfg.governance.dataClassification) || cfg.dataClassification || 'internal',
      lastReviewed: today,
      reviewCadenceDays: 90,
      requiresHumanApproval: true,
      auditLog: true,
      ...(isShellServer ? { note: 'Quarantined raw shell server — replace with scoped command allowlist before enabling.' } : {}),
    };
  }

  return clone;
}

export function exportMarkdownReport(report) {
  const lines = [
    `# ScopeGuard AI Agent Security & Compliance Audit`,
    ``,
    `- **Generated:** ${report.scannedAt}`,
    `- **Servers Audited:** ${report.serverCount}`,
    `- **Posture Score:** ${report.postureScore}/100 (Grade ${report.grade})`,
    `- **Compliance Readiness:** ${report.complianceReadiness}%`,
    `- **Findings:** ${report.counts.CRITICAL} Critical, ${report.counts.HIGH} High, ${report.counts.MEDIUM} Medium, ${report.counts.LOW} Low`,
    `- **Estimated Remediation Effort:** ${report.remediationHours} engineering hours`,
    ``,
  ];

  if (report.exfiltrationChain) {
    lines.push(
      `## Cross-Server Exfiltration Chain Warning`,
      ``,
      `- **Sensitive Sources:** ${report.exfiltrationChain.sensitiveSources.join(', ')}`,
      `- **Untrusted Inputs:** ${report.exfiltrationChain.untrustedInputs.join(', ')}`,
      `- **Ungated Egress Channels:** ${report.exfiltrationChain.egressChannels.join(', ')}`,
      ``
    );
  }

  lines.push(`## Compliance Control Readiness`, ``, `| Control | Framework | Status | Findings |`, `| --- | --- | --- | --- |`);
  for (const c of report.controls) {
    lines.push(`| ${c.id} — ${c.title} | ${c.framework} | ${c.status} | ${c.findingCount} |`);
  }

  lines.push(``, `## Prioritized Findings`, ``);
  for (const f of report.findings) {
    lines.push(
      `### [${f.severity}] ${f.ruleId}: ${f.title}`,
      `- **Server / Location:** \`${f.server}\` (\`${f.location}\`)`,
      `- **Evidence:** \`${f.evidence}\``,
      `- **Impact:** ${f.impact}`,
      `- **Remediation:** ${f.remediation}`,
      `- **Mapped Controls:** ${f.controls.join(', ')}`,
      ``
    );
  }

  lines.push(`---`, `_Generated locally by ScopeGuard. No configuration data left your device._`);
  return lines.join('\n');
}

export function exportSarif(report) {
  const uniqueRules = [];
  const seen = new Set();
  for (const f of report.findings) {
    if (seen.has(f.ruleId)) continue;
    seen.add(f.ruleId);
    uniqueRules.push({
      id: f.ruleId,
      name: f.title,
      shortDescription: { text: f.title },
      fullDescription: { text: f.impact },
      defaultConfiguration: {
        level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
      },
    });
  }

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'ScopeGuard',
            version: '1.0.0',
            informationUri: 'https://scopeguard.example',
            rules: uniqueRules,
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
          message: { text: `[${f.server}] ${f.title}. Remediation: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: `mcp-config.json#${f.server}.${f.location}` },
              },
            },
          ],
        })),
      },
    ],
  };
}
