import { describe, it, expect } from 'vitest';
import { deduplicateReports } from '../src/dedup.js';
import type { VulnerabilityReport } from '../src/types.js';

function makeReport(overrides: Partial<VulnerabilityReport> = {}): VulnerabilityReport {
  return {
    id: 'pf-' + Math.random().toString(36).substring(2, 8),
    title: 'Test Vulnerability',
    description: 'A test vulnerability description',
    severity: 'medium',
    timestamp: new Date().toISOString(),
    ...overrides,
  };
}

describe('Deduplication', () => {
  it('should return all unique reports when no duplicates', () => {
    const reports = [
      makeReport({ title: 'SQL Injection in login', description: 'Found SQL injection in the login endpoint' }),
      makeReport({ title: 'XSS in search', description: 'Cross-site scripting in search results page' }),
      makeReport({ title: 'Path traversal in file upload', description: 'Directory traversal allows reading arbitrary files' }),
    ];
    const result = deduplicateReports(reports);
    expect(result.unique).toHaveLength(3);
    expect(result.duplicates).toHaveLength(0);
  });

  it('should detect near-duplicate reports', () => {
    const reports = [
      makeReport({ id: 'r1', title: 'SQL Injection in login endpoint', description: 'SQL injection vulnerability found in the user login endpoint allowing data extraction' }),
      makeReport({ id: 'r2', title: 'SQL Injection in login', description: 'SQL injection vulnerability in the login endpoint allows extracting data' }),
    ];
    const result = deduplicateReports(reports, 0.5);
    expect(result.unique).toHaveLength(1);
    expect(result.duplicates).toHaveLength(1);
    expect(result.duplicates[0].duplicateOf).toBe('r1');
  });

  it('should handle empty input', () => {
    const result = deduplicateReports([]);
    expect(result.unique).toHaveLength(0);
    expect(result.duplicates).toHaveLength(0);
  });

  it('should handle single report', () => {
    const result = deduplicateReports([makeReport()]);
    expect(result.unique).toHaveLength(1);
    expect(result.duplicates).toHaveLength(0);
  });

  it('should respect threshold parameter', () => {
    const reports = [
      makeReport({ title: 'Buffer overflow in parser', description: 'Heap buffer overflow in XML parser' }),
      makeReport({ title: 'Buffer overflow in XML parser module', description: 'Heap-based buffer overflow in the XML parsing module' }),
    ];
    // High threshold = more unique
    const strict = deduplicateReports(reports, 0.95);
    expect(strict.unique).toHaveLength(2);

    // Low threshold = more duplicates
    const loose = deduplicateReports(reports, 0.3);
    expect(loose.unique).toHaveLength(1);
  });

  it('should include file and CWE in similarity computation', () => {
    const reports = [
      makeReport({ id: 'r1', title: 'Vulnerability', description: 'Issue', file: 'src/auth.ts', cwe: 'CWE-89' }),
      makeReport({ id: 'r2', title: 'Vulnerability', description: 'Issue', file: 'src/auth.ts', cwe: 'CWE-89' }),
    ];
    const result = deduplicateReports(reports, 0.5);
    expect(result.duplicates.length).toBeGreaterThan(0);
  });
});
