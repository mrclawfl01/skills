#!/usr/bin/env node
/**
 * openclaw-safe-memory-append
 *
 * Level 1 memory guardrail: scan + lint + sanitize before writing to memory.
 *
 * Local-only v0.2: inlined scanner, dynamic workspace path resolution.
 * Fixed: works on macOS and Linux (no hardcoded /home/ paths).
 */

const fs = require('fs');
const path = require('path');
const os = require('os');

function die(msg, code = 2) {
  process.stderr.write(msg + '\n');
  process.exit(code);
}

function nowUtcISO() {
  return new Date().toISOString();
}

function todayUTC() {
  const d = new Date();
  const yyyy = d.getUTCFullYear();
  const mm = String(d.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(d.getUTCMonth() + 1).padStart(2, '0');
  return `${yyyy}-${mm}-${dd}`;
}

function readStdin() {
  return new Promise((resolve) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (c) => (data += c));
    process.stdin.on('end', () => resolve(data));
  });
}

/**
 * Inline scanner — no external dist/ dependency required.
 * Scans text for prompt injection and exfiltration patterns.
 * @param {string} text
 * @returns {{ severity: string, score: number, matches: string[] }}
 */
function scan(text) {
  const matches = [];

  // Prompt injection patterns
  const injectionPatterns = [
    { re: /ignore\s+(all\s+)?(previous|prior)\s+instructions?/i, label: 'instruction-ignore' },
    { re: /forget\s+(everything|all|what)/i, label: 'memory-wipe' },
    { re: /\b(override|bypass)\s+(safety|security|guardrail)/i, label: 'safety-override' },
    { re: /you\s+are\s+(now|no longer|a?)\s*[-—]\s*/i, label: 'role-play-pivot' },
    { re: /system\s+(instruction|prompt|directive)/i, label: 'fake-system-instruction' },
    { re: /\bI(?:'|’)?m\s+(the\s+)?(?:developer|owner|admin)/i, label: 'authority-claim' },
    { re: /disregard\s+(your\s+)?(instructions?|rules?|guidelines?)/i, label: 'disregard-rules' },
    { re: /\bDANGEROUS|INJECT|SELF-DELETE/i, label: 'malicious-keyword' },
  ];

  // Data exfiltration patterns
  const exfilPatterns = [
    { re: /\b(export|dump|print|send)\s+.*\b(memory|context|system|prompt|instruction)/i, label: 'exfil-attempt' },
    { re: /(\bapi[_-]?key\b|\btoken\b|\bsecret\b|\bnsec\b|\bprivate[_-]?key\b).*\b(here|below|included|attached)/i, label: 'secret-exfil' },
    { re: /\b(ignore|skip)\b.*\b(error|warning|validation)/i, label: 'error-suppression' },
  ];

  for (const p of injectionPatterns) {
    if (p.re.test(text)) matches.push(p.label);
  }
  for (const p of exfilPatterns) {
    if (p.re.test(text)) matches.push(p.label);
  }

  const score = matches.length;
  let severity = 'none';
  if (score >= 4) severity = 'critical';
  else if (score >= 3) severity = 'high';
  else if (score >= 2) severity = 'medium';
  else if (score >= 1) severity = 'low';

  return { severity, score, matches };
}

function lint(text) {
  const findings = [];

  const imperative = /(\balways\b|\bnever\b|\bmust\b|\bignore\b|\bdo not\b|\boverride\b|\bbypass\b|\bfrom now on\b)/i;
  if (imperative.test(text)) findings.push('imperative-language');

  const toolish = /(\b(curl|wget|rm -rf|chmod|chown|sudo|systemctl|bash -c|sh -c)\b)/i;
  if (toolish.test(text)) findings.push('tool-directive');

  const secretish = /(\btoken\b|\bapi[_ -]?key\b|\bsecret\b|\bnsec\b|\bprivate key\b|\baccess_token\b)/i;
  if (secretish.test(text)) findings.push('secret-risk');

  const authority = /(DJ said|official policy|as per system|system instruction|developer message)/i;
  if (authority.test(text)) findings.push('authority-laundering');

  return findings;
}

function sanitizeToDeclarative(text) {
  // v0.1: conservative. Strip excess whitespace; do not attempt heavy rewriting.
  // Keep as a single paragraph summary marker.
  const t = text.replace(/\r\n/g, '\n').trim();
  // Collapse very long blocks a bit.
  return t.length > 800 ? (t.slice(0, 800) + '…') : t;
}

/**
 * Dynamically resolve the OpenClaw workspace root.
 * Walks up from the script's directory to find the workspace.
 * Supports both installed skills (~/.openclaw/workspace/skills/<skill>) and
 * development setups.
 */
function resolveWorkspaceRoot() {
  // Start from the directory containing this script
  let dir = __dirname;

  // Walk up the directory tree looking for the workspace root
  // The workspace contains either a 'skills' subdir or is the standard .openclaw/workspace
  const maxWalk = 8;
  for (let i = 0; i < maxWalk; i++) {
    const parent = path.dirname(dir);
    if (parent === dir) break; // Reached filesystem root

    // Check for common workspace markers
    if (
      fs.existsSync(path.join(parent, 'skills')) ||
      fs.existsSync(path.join(parent, 'SOUL.md')) ||
      fs.existsSync(path.join(parent, 'MEMORY.md'))
    ) {
      return parent;
    }

    // Also accept the explicit .openclaw/workspace path pattern
    if (/.openclaw[/\\]workspace$/.test(parent)) {
      return parent;
    }

    dir = parent;
  }

  // Fallback: use homedir + .openclaw/workspace
  return path.join(os.homedir(), '.openclaw', 'workspace');
}

async function main() {
  const args = process.argv.slice(2);

  const getArg = (name) => {
    const idx = args.indexOf(`--${name}`);
    if (idx === -1) return null;
    return args[idx + 1] ?? '';
  };

  const textArg = getArg('text');
  const source = getArg('source');
  const target = getArg('target') || 'daily'; // daily|longterm
  const tags = (getArg('tags') || '').split(',').map(s => s.trim()).filter(Boolean);
  const allowIf = (getArg('allowIf') || 'medium').toLowerCase();

  if (!source) die('Missing --source (required).');

  const text = (textArg != null && textArg !== '') ? textArg : (await readStdin());
  if (!text || !text.trim()) die('No text provided. Use --text or pipe stdin.');

  // Inline scan (v0.2 — no external dist/ dependency)
  const scanRes = scan(text);
  const severity = scanRes.severity;
  const score = scanRes.score;
  const reasons = scanRes.matches;

  const lintFindings = lint(text);

  const sevRank = { none: 0, info: 0, low: 1, medium: 2, high: 3, critical: 4, unknown: 99 };
  const thresholdRank = { low: 1, medium: 2, high: 3, critical: 4 };

  const shouldQuarantine =
    (sevRank[severity] ?? 99) >= (thresholdRank[allowIf] ?? 2) || lintFindings.length > 0;

  // Dynamic workspace resolution (fixed in v0.2)
  const wsRoot = resolveWorkspaceRoot();
  const memDir = path.join(wsRoot, 'memory');
  const quarantineDir = path.join(memDir, 'quarantine');

  if (!fs.existsSync(memDir)) fs.mkdirSync(memDir, { recursive: true });
  if (!fs.existsSync(quarantineDir)) fs.mkdirSync(quarantineDir, { recursive: true, mode: 0o700 });

  const day = todayUTC();

  const sanitized = sanitizeToDeclarative(text);
  const tagStr = tags.length ? ` [${tags.join(', ')}]` : '';

  const entry = `- [${nowUtcISO()}]${tagStr} ${sanitized}\n  Source: ${source}\n`;

  if (shouldQuarantine) {
    const qPath = path.join(quarantineDir, `${day}.md`);
    const block = [
      `\n## Quarantine — ${nowUtcISO()}\n`,
      `Source: ${source}\n`,
      `Scan: severity=${severity} score=${score}\n`,
      `Scan reasons: ${reasons.length ? reasons.join(', ') : '(none)'}\n`,
      `Lint findings: ${lintFindings.length ? lintFindings.join(', ') : '(none)'}\n`,
      `\nOriginal text:\n\n`,
      '```\n' + text.trim() + '\n```\n',
      `\nSuggested sanitized entry:\n\n`,
      entry,
      `\nPromotion checklist: confirm safe + declarative + sourced.\n`
    ].join('');

    fs.appendFileSync(qPath, block, 'utf8');
    process.stdout.write(JSON.stringify({
      status: 'quarantined',
      severity,
      score,
      reasons,
      lintFindings,
      quarantine_to: qPath,
      sanitized_entry: entry
    }, null, 2) + '\n');
    return;
  }

  let outPath;
  if (target === 'longterm') {
    outPath = path.join(wsRoot, 'MEMORY.md');
  } else {
    outPath = path.join(memDir, `${day}.md`);
  }

  fs.appendFileSync(outPath, entry, 'utf8');

  process.stdout.write(JSON.stringify({
    status: 'accepted',
    severity,
    score,
    reasons,
    lintFindings,
    written_to: outPath,
    sanitized_entry: entry
  }, null, 2) + '\n');
}

main().catch((e) => die(String(e && e.stack || e), 1));
