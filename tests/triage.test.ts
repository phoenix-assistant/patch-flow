import { describe, it, expect } from 'vitest';
import { TriageQueueManager } from '../src/triage.js';
import { reclassifySeverity } from '../src/severity.js';
import type { VulnerabilityReport } from '../src/types.js';

function makeReport(overrides: Partial<VulnerabilityReport> = {}): VulnerabilityReport {
  return {
    id: 'pf-' + Math.random().toString(36).substring(2, 8),
    title: 'Test',
    description: 'Test',
    severity: 'medium',
    timestamp: new Date().toISOString(),
    ...overrides,
  };
}

describe('Triage Queue', () => {
  it('should add items and sort by priority', () => {
    const queue = new TriageQueueManager();
    const low = makeReport({ title: 'Info leak', description: 'Information disclosure', severity: 'low' });
    const high = makeReport({ title: 'RCE', description: 'Remote code execution', severity: 'critical' });
    queue.add(low, reclassifySeverity(low));
    queue.add(high, reclassifySeverity(high));
    const q = queue.getQueue();
    expect(q.items[0].report.title).toBe('RCE');
  });

  it('should track stats correctly', () => {
    const queue = new TriageQueueManager();
    const r1 = makeReport({ severity: 'high' });
    const r2 = makeReport({ severity: 'low' });
    queue.add(r1, reclassifySeverity(r1));
    queue.add(r2, reclassifySeverity(r2));
    const q = queue.getQueue();
    expect(q.stats.total).toBe(2);
    expect(q.stats.pending).toBe(2);
  });

  it('should update status', () => {
    const queue = new TriageQueueManager();
    const r = makeReport({ id: 'test-id' });
    queue.add(r, reclassifySeverity(r));
    queue.updateStatus('test-id', 'confirmed');
    const q = queue.getQueue();
    expect(q.stats.confirmed).toBe(1);
    expect(q.stats.pending).toBe(0);
  });

  it('should filter by status', () => {
    const queue = new TriageQueueManager();
    const r1 = makeReport({ id: 'a' });
    const r2 = makeReport({ id: 'b' });
    queue.add(r1, reclassifySeverity(r1));
    queue.add(r2, reclassifySeverity(r2));
    queue.updateStatus('a', 'patched');
    expect(queue.getByStatus('patched')).toHaveLength(1);
    expect(queue.getByStatus('pending')).toHaveLength(1);
  });

  it('should return top N items', () => {
    const queue = new TriageQueueManager();
    for (let i = 0; i < 5; i++) {
      const r = makeReport();
      queue.add(r, reclassifySeverity(r));
    }
    expect(queue.getTop(3)).toHaveLength(3);
  });
});
