import { describe, it, expect } from 'vitest';
import { suggestPatches } from '../src/patch-suggester.js';
import type { VulnerabilityReport } from '../src/types.js';

function makeReport(overrides: Partial<VulnerabilityReport> = {}): VulnerabilityReport {
  return {
    id: 'test-1',
    title: 'Test',
    description: 'Test',
    severity: 'high',
    timestamp: new Date().toISOString(),
    ...overrides,
  };
}

describe('Patch Suggester', () => {
  it('should suggest fix for SQL injection with snippet', () => {
    const report = makeReport({
      title: 'SQL Injection',
      description: 'SQL injection in query',
      snippet: 'db.query("SELECT * FROM users WHERE id = " + userId)',
    });
    const suggestions = suggestPatches([report]);
    expect(suggestions.length).toBeGreaterThan(0);
    expect(suggestions[0].vulnType).toBe('SQL Injection');
  });

  it('should suggest fix for XSS with innerHTML', () => {
    const report = makeReport({
      title: 'Cross-site Scripting',
      description: 'XSS via innerHTML',
      snippet: 'element.innerHTML = userInput',
    });
    const suggestions = suggestPatches([report]);
    expect(suggestions.length).toBeGreaterThan(0);
    expect(suggestions[0].patched).toContain('textContent');
  });

  it('should suggest fix for buffer overflow', () => {
    const report = makeReport({
      title: 'Buffer Overflow',
      description: 'Stack buffer overflow',
      snippet: 'strcpy(buffer, input)',
    });
    const suggestions = suggestPatches([report]);
    expect(suggestions.length).toBeGreaterThan(0);
    expect(suggestions[0].patched).toContain('strncpy');
  });

  it('should provide generic suggestion when no snippet', () => {
    const report = makeReport({
      title: 'SQL Injection',
      description: 'SQL injection found',
    });
    const suggestions = suggestPatches([report]);
    expect(suggestions.length).toBeGreaterThan(0);
    expect(suggestions[0].confidence).toBeLessThan(0.5);
  });

  it('should return empty for unrecognized vulnerability types', () => {
    const report = makeReport({
      title: 'Logic Error',
      description: 'Business logic flaw in checkout',
    });
    const suggestions = suggestPatches([report]);
    expect(suggestions).toHaveLength(0);
  });
});
