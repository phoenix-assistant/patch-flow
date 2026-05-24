import type { VulnerabilityReport, PatchSuggestion } from './types.js';

interface PatchPattern {
  vulnType: string;
  detect: RegExp;
  patterns: Array<{
    match: RegExp;
    replace: string;
    description: string;
    confidence: number;
  }>;
}

const PATCH_PATTERNS: PatchPattern[] = [
  {
    vulnType: 'SQL Injection',
    detect: /sql\s*inject/i,
    patterns: [
      {
        match: /(\w+)\s*\+\s*(['"`])?\s*\+\s*(\w+)/g,
        replace: '? (use parameterized query)',
        description: 'Replace string concatenation with parameterized query',
        confidence: 0.85,
      },
      {
        match: /`[^`]*\$\{(\w+)\}[^`]*`/g,
        replace: 'Use parameterized query with placeholder',
        description: 'Replace template literal with parameterized query',
        confidence: 0.85,
      },
      {
        match: /query\s*\(\s*(['"`])[^'"]*\1\s*\+/g,
        replace: 'query(sql, [params])',
        description: 'Use parameterized query API',
        confidence: 0.9,
      },
    ],
  },
  {
    vulnType: 'XSS',
    detect: /cross.site\s*script|xss/i,
    patterns: [
      {
        match: /innerHTML\s*=\s*/g,
        replace: 'textContent = ',
        description: 'Replace innerHTML with textContent to prevent XSS',
        confidence: 0.8,
      },
      {
        match: /document\.write\s*\(/g,
        replace: 'document.createTextNode(',
        description: 'Replace document.write with safe DOM API',
        confidence: 0.75,
      },
      {
        match: /\$\{.*\}/g,
        replace: '${escapeHtml(...)}',
        description: 'Wrap interpolated values with HTML escaping',
        confidence: 0.7,
      },
    ],
  },
  {
    vulnType: 'Path Traversal',
    detect: /path\s*travers|directory\s*travers/i,
    patterns: [
      {
        match: /path\.(join|resolve)\s*\([^)]*\)/g,
        replace: 'path.resolve(baseDir, path.basename(userInput))',
        description: 'Use path.basename to strip directory traversal',
        confidence: 0.85,
      },
      {
        match: /readFile(Sync)?\s*\(\s*(\w+)/g,
        replace: 'readFile$1(sanitizePath($2)',
        description: 'Add path sanitization before file read',
        confidence: 0.8,
      },
    ],
  },
  {
    vulnType: 'Buffer Overflow',
    detect: /buffer\s*overflow|heap\s*overflow|stack\s*overflow/i,
    patterns: [
      {
        match: /strcpy\s*\(/g,
        replace: 'strncpy(',
        description: 'Replace strcpy with bounds-checked strncpy',
        confidence: 0.9,
      },
      {
        match: /sprintf\s*\(/g,
        replace: 'snprintf(',
        description: 'Replace sprintf with bounds-checked snprintf',
        confidence: 0.9,
      },
      {
        match: /gets\s*\(/g,
        replace: 'fgets(',
        description: 'Replace gets with bounds-checked fgets',
        confidence: 0.95,
      },
    ],
  },
  {
    vulnType: 'Command Injection',
    detect: /command\s*inject|os\s*command/i,
    patterns: [
      {
        match: /exec\s*\(\s*(['"`])/g,
        replace: 'execFile(',
        description: 'Replace exec with execFile to avoid shell interpretation',
        confidence: 0.85,
      },
      {
        match: /child_process\.(exec|execSync)\s*\(/g,
        replace: 'child_process.execFile(',
        description: 'Use execFile instead of exec to prevent command injection',
        confidence: 0.85,
      },
      {
        match: /system\s*\(/g,
        replace: 'execvp( /* use exec family instead of system */ ',
        description: 'Replace system() with exec family',
        confidence: 0.8,
      },
    ],
  },
  {
    vulnType: 'Hardcoded Credentials',
    detect: /hardcoded.*secret|secret.*hardcoded|api.key.*exposed|password.*hardcoded/i,
    patterns: [
      {
        match: /(password|secret|api_key|apiKey|token)\s*[:=]\s*['"][^'"]+['"]/g,
        replace: '$1 = process.env.$1',
        description: 'Move hardcoded credential to environment variable',
        confidence: 0.9,
      },
    ],
  },
];

export function suggestPatches(reports: VulnerabilityReport[]): PatchSuggestion[] {
  const suggestions: PatchSuggestion[] = [];

  for (const report of reports) {
    const text = `${report.title} ${report.description} ${report.category || ''}`;
    const snippet = report.snippet || '';

    for (const pattern of PATCH_PATTERNS) {
      if (!pattern.detect.test(text)) continue;

      for (const p of pattern.patterns) {
        if (snippet && p.match.test(snippet)) {
          // Reset regex lastIndex
          p.match.lastIndex = 0;
          suggestions.push({
            reportId: report.id,
            vulnType: pattern.vulnType,
            description: p.description,
            original: snippet,
            patched: snippet.replace(p.match, p.replace),
            confidence: p.confidence,
          });
          break;
        } else if (!snippet) {
          // No snippet — provide generic suggestion
          suggestions.push({
            reportId: report.id,
            vulnType: pattern.vulnType,
            description: p.description,
            original: '(no code snippet available)',
            patched: p.replace,
            confidence: p.confidence * 0.5,
          });
          break;
        }
      }
      break; // One pattern type per report
    }
  }

  return suggestions;
}
