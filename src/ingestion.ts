import { readFileSync } from 'node:fs';
import { extname } from 'node:path';
import type { VulnerabilityReport, Severity, SarifLog, SarifResult } from './types.js';

function getCsvParser(): (input: string, options?: any) => any[] {
  return (input: string) => {
    const lines = input.trim().split('\n');
    if (lines.length === 0) return [];
    const headers = parseCsvLine(lines[0]);
    return lines.slice(1).filter(l => l.trim()).map(line => {
      const values = parseCsvLine(line);
      const obj: Record<string, string> = {};
      headers.forEach((h, i) => { obj[h] = values[i] || ''; });
      return obj;
    });
  };
}

function parseCsvLine(line: string): string[] {
  const result: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') { current += '"'; i++; }
      else { inQuotes = !inQuotes; }
    } else if (ch === ',' && !inQuotes) {
      result.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  result.push(current.trim());
  return result;
}

function detectFormat(filePath: string): string {
  const ext = extname(filePath).toLowerCase();
  if (ext === '.sarif') return 'sarif';
  if (ext === '.csv') return 'csv';
  // Try to detect from content
  const content = readFileSync(filePath, 'utf-8').trim();
  if (content.startsWith('{')) {
    try {
      const parsed = JSON.parse(content);
      if (parsed.$schema?.includes('sarif') || parsed.version === '2.1.0' && parsed.runs) return 'sarif';
    } catch { /* not json */ }
    return 'json';
  }
  if (content.startsWith('[')) return 'json';
  return 'csv';
}

function generateId(): string {
  return 'pf-' + Math.random().toString(36).substring(2, 10);
}

function normalizeSeverity(level: string | undefined): Severity {
  const l = (level || 'medium').toLowerCase();
  if (l === 'error' || l === 'critical') return 'critical';
  if (l === 'warning' || l === 'high') return 'high';
  if (l === 'note' || l === 'medium') return 'medium';
  if (l === 'low') return 'low';
  return 'info';
}

export function ingestJSON(content: string): VulnerabilityReport[] {
  const parsed = JSON.parse(content);
  const items = Array.isArray(parsed) ? parsed : [parsed];
  return items.map((item: any) => ({
    id: item.id || generateId(),
    title: item.title || item.name || item.ruleId || 'Untitled',
    description: item.description || item.message || '',
    severity: normalizeSeverity(item.severity || item.level),
    cwe: item.cwe || item.cweId,
    cve: item.cve || item.cveId,
    file: item.file || item.path || item.location?.file,
    line: item.line || item.location?.startLine,
    endLine: item.endLine || item.location?.endLine,
    column: item.column || item.location?.startColumn,
    snippet: item.snippet || item.code,
    scanner: item.scanner || item.tool,
    category: item.category || item.type,
    confidence: item.confidence,
    timestamp: item.timestamp || new Date().toISOString(),
    metadata: item.metadata,
  }));
}

export function ingestSARIF(content: string): VulnerabilityReport[] {
  const sarif: SarifLog = JSON.parse(content);
  const reports: VulnerabilityReport[] = [];

  for (const run of sarif.runs || []) {
    const toolName = run.tool?.driver?.name || 'unknown';
    const rules = new Map((run.tool?.driver?.rules || []).map(r => [r.id, r]));

    for (const result of run.results || []) {
      const rule = result.ruleId ? rules.get(result.ruleId) : undefined;
      const loc = result.locations?.[0]?.physicalLocation;

      reports.push({
        id: generateId(),
        title: rule?.shortDescription?.text || result.ruleId || 'Untitled',
        description: result.message?.text || rule?.fullDescription?.text || '',
        severity: normalizeSeverity(result.level || rule?.defaultConfiguration?.level),
        file: loc?.artifactLocation?.uri,
        line: loc?.region?.startLine,
        endLine: loc?.region?.endLine,
        column: loc?.region?.startColumn,
        snippet: loc?.region?.snippet?.text,
        scanner: toolName,
        category: result.ruleId,
        timestamp: new Date().toISOString(),
      });
    }
  }
  return reports;
}

export function ingestCSV(content: string): VulnerabilityReport[] {
  const parse = getCsvParser();
  const records = parse(content, { columns: true, skip_empty_lines: true });
  return records.map((row: any) => ({
    id: row.id || generateId(),
    title: row.title || row.name || row.rule_id || 'Untitled',
    description: row.description || row.message || '',
    severity: normalizeSeverity(row.severity || row.level),
    cwe: row.cwe,
    cve: row.cve,
    file: row.file || row.path,
    line: row.line ? parseInt(row.line, 10) : undefined,
    snippet: row.snippet || row.code,
    scanner: row.scanner || row.tool,
    category: row.category || row.type,
    timestamp: row.timestamp || new Date().toISOString(),
  }));
}

export function ingestFile(filePath: string, format?: string): VulnerabilityReport[] {
  const content = readFileSync(filePath, 'utf-8');
  const fmt = format || detectFormat(filePath);

  switch (fmt) {
    case 'sarif': return ingestSARIF(content);
    case 'csv': return ingestCSV(content);
    case 'json': default: return ingestJSON(content);
  }
}
