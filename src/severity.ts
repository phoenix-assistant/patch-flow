import type { VulnerabilityReport, Severity, SeverityAssessment, SeverityFactor } from './types.js';

const SEVERITY_SCORES: Record<Severity, number> = {
  critical: 1.0,
  high: 0.75,
  medium: 0.5,
  low: 0.25,
  info: 0.1,
};

const EXPLOITABILITY_PATTERNS: Array<{ pattern: RegExp; score: number; reason: string }> = [
  { pattern: /sql\s*inject/i, score: 0.95, reason: 'SQL injection — directly exploitable' },
  { pattern: /command\s*inject|os\s*command/i, score: 0.95, reason: 'Command injection — RCE possible' },
  { pattern: /remote\s*code\s*exec|rce/i, score: 1.0, reason: 'Remote code execution' },
  { pattern: /cross.site\s*script|xss/i, score: 0.7, reason: 'XSS — requires user interaction' },
  { pattern: /path\s*travers|directory\s*travers/i, score: 0.8, reason: 'Path traversal — file access' },
  { pattern: /buffer\s*overflow|heap\s*overflow|stack\s*overflow/i, score: 0.9, reason: 'Memory corruption — potential RCE' },
  { pattern: /deserialization|deserializ/i, score: 0.85, reason: 'Unsafe deserialization' },
  { pattern: /ssrf|server.side\s*request/i, score: 0.8, reason: 'SSRF — internal network access' },
  { pattern: /auth.*bypass|bypass.*auth/i, score: 0.9, reason: 'Authentication bypass' },
  { pattern: /hardcoded.*secret|secret.*hardcoded|api.key.*exposed/i, score: 0.6, reason: 'Hardcoded credentials' },
  { pattern: /denial.of.service|dos|redos/i, score: 0.4, reason: 'DoS — availability impact only' },
  { pattern: /information\s*(disclosure|leak|exposure)/i, score: 0.5, reason: 'Information disclosure' },
];

const REACHABILITY_INDICATORS: Array<{ pattern: RegExp; score: number; reason: string }> = [
  { pattern: /public\s*(api|endpoint|route|function)/i, score: 0.9, reason: 'Public-facing code' },
  { pattern: /user\s*input|request\.(body|query|params|headers)/i, score: 0.85, reason: 'Processes user input' },
  { pattern: /internal|private|admin/i, score: 0.3, reason: 'Internal/admin code — limited exposure' },
  { pattern: /test|spec|mock|fixture/i, score: 0.1, reason: 'Test code — not deployed' },
  { pattern: /deprecated|legacy|unused/i, score: 0.2, reason: 'Deprecated/unused code' },
];

function evaluateFactors(report: VulnerabilityReport): SeverityFactor[] {
  const text = `${report.title} ${report.description} ${report.snippet || ''} ${report.category || ''}`;
  const factors: SeverityFactor[] = [];

  // Exploitability
  let exploitScore = 0.5;
  let exploitReason = 'No specific exploit pattern detected';
  for (const p of EXPLOITABILITY_PATTERNS) {
    if (p.pattern.test(text)) {
      if (p.score > exploitScore) {
        exploitScore = p.score;
        exploitReason = p.reason;
      }
    }
  }
  factors.push({ name: 'exploitability', weight: 0.3, value: exploitScore, reason: exploitReason });

  // Reachability
  let reachScore = 0.5;
  let reachReason = 'Unknown reachability';
  const filePath = report.file || '';
  for (const p of REACHABILITY_INDICATORS) {
    if (p.pattern.test(text) || p.pattern.test(filePath)) {
      reachScore = p.score;
      reachReason = p.reason;
      break;
    }
  }
  factors.push({ name: 'reachability', weight: 0.25, value: reachScore, reason: reachReason });

  // Impact (based on original severity + CWE)
  const impactScore = SEVERITY_SCORES[report.severity] || 0.5;
  factors.push({ name: 'impact', weight: 0.25, value: impactScore, reason: `Original severity: ${report.severity}` });

  // Confidence (scanner confidence or default)
  const confScore = report.confidence ?? 0.7;
  factors.push({ name: 'confidence', weight: 0.2, value: confScore, reason: report.confidence ? `Scanner confidence: ${confScore}` : 'Default confidence (no scanner data)' });

  return factors;
}

function scoreToSeverity(score: number): Severity {
  if (score >= 0.85) return 'critical';
  if (score >= 0.65) return 'high';
  if (score >= 0.4) return 'medium';
  if (score >= 0.2) return 'low';
  return 'info';
}

export function reclassifySeverity(report: VulnerabilityReport): SeverityAssessment {
  const factors = evaluateFactors(report);
  const score = factors.reduce((sum, f) => sum + f.weight * f.value, 0);
  const reclassified = scoreToSeverity(score);

  return {
    original: report.severity,
    reclassified,
    score,
    factors,
  };
}
