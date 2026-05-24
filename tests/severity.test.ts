import { describe, it, expect } from 'vitest';
import { reclassifySeverity } from '../src/severity.js';
import type { VulnerabilityReport } from '../src/types.js';

function makeReport(overrides: Partial<VulnerabilityReport> = {}): VulnerabilityReport {
  return {
    id: 'test-1',
    title: 'Test',
    description: 'Test description',
    severity: 'medium',
    timestamp: new Date().toISOString(),
    ...overrides,
  };
}

describe('Severity Reclassification', () => {
  it('should upgrade severity for RCE vulnerabilities', () => {
    const report = makeReport({ title: 'Remote Code Execution', description: 'RCE via deserialization', severity: 'medium' });
    const result = reclassifySeverity(report);
    expect(['critical', 'high']).toContain(result.reclassified);
    expect(result.score).toBeGreaterThan(0.5);
  });

  it('should downgrade severity for test file vulnerabilities', () => {
    const report = makeReport({
      title: 'SQL Injection',
      description: 'SQL injection in test fixture',
      severity: 'high',
      file: 'tests/fixtures/mock.ts',
    });
    const result = reclassifySeverity(report);
    expect(result.score).toBeLessThan(0.8);
  });

  it('should return all four severity factors', () => {
    const result = reclassifySeverity(makeReport());
    expect(result.factors).toHaveLength(4);
    const names = result.factors.map(f => f.name);
    expect(names).toContain('exploitability');
    expect(names).toContain('reachability');
    expect(names).toContain('impact');
    expect(names).toContain('confidence');
  });

  it('should preserve original severity', () => {
    const report = makeReport({ severity: 'low' });
    const result = reclassifySeverity(report);
    expect(result.original).toBe('low');
  });

  it('should score command injection highly', () => {
    const report = makeReport({ title: 'Command Injection', description: 'OS command injection via user input' });
    const result = reclassifySeverity(report);
    expect(result.factors.find(f => f.name === 'exploitability')!.value).toBeGreaterThanOrEqual(0.9);
  });

  it('should score DoS lower than RCE', () => {
    const dos = reclassifySeverity(makeReport({ title: 'Denial of Service', description: 'ReDoS in regex' }));
    const rce = reclassifySeverity(makeReport({ title: 'Remote Code Execution', description: 'RCE via eval' }));
    expect(rce.score).toBeGreaterThan(dos.score);
  });
});
