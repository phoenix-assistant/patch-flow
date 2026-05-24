import { describe, it, expect } from 'vitest';
import { generateReport } from '../src/reporter.js';
import type { TriageQueue } from '../src/types.js';

const mockQueue: TriageQueue = {
  items: [
    {
      report: { id: 'r1', title: 'SQL Injection', description: 'SQLi in login', severity: 'high', file: 'src/db.ts', line: 15, timestamp: '2026-01-01' },
      priority: 0.85,
      assessment: { original: 'high', reclassified: 'critical', score: 0.85, factors: [] },
      status: 'pending',
      addedAt: '2026-01-01',
    },
    {
      report: { id: 'r2', title: 'Info Leak', description: 'Verbose error messages', severity: 'low', timestamp: '2026-01-01' },
      priority: 0.3,
      assessment: { original: 'low', reclassified: 'low', score: 0.3, factors: [] },
      status: 'pending',
      addedAt: '2026-01-01',
    },
  ],
  stats: { total: 2, pending: 2, confirmed: 0, dismissed: 0, patched: 0, bySeverity: { critical: 1, high: 0, medium: 0, low: 1, info: 0 } },
};

describe('Reporter', () => {
  it('should generate JSON report', () => {
    const output = generateReport(mockQueue, [], 'json');
    const parsed = JSON.parse(output);
    expect(parsed.stats.total).toBe(2);
    expect(parsed.items).toHaveLength(2);
  });

  it('should generate HTML report', () => {
    const output = generateReport(mockQueue, [], 'html');
    expect(output).toContain('<!DOCTYPE html>');
    expect(output).toContain('SQL Injection');
    expect(output).toContain('PatchFlow');
  });

  it('should generate SARIF report', () => {
    const output = generateReport(mockQueue, [], 'sarif');
    const parsed = JSON.parse(output);
    expect(parsed.version).toBe('2.1.0');
    expect(parsed.runs[0].tool.driver.name).toBe('PatchFlow');
    expect(parsed.runs[0].results).toHaveLength(2);
  });

  it('should include patch suggestions in JSON report', () => {
    const suggestions = [{ reportId: 'r1', vulnType: 'SQL Injection', description: 'Use parameterized query', original: 'bad', patched: 'good', confidence: 0.9 }];
    const output = generateReport(mockQueue, suggestions, 'json');
    const parsed = JSON.parse(output);
    expect(parsed.items[0].suggestion).toBeDefined();
    expect(parsed.items[0].suggestion.vulnType).toBe('SQL Injection');
  });
});
