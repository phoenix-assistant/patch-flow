import type { VulnerabilityReport, SeverityAssessment, TriageItem, TriageQueue, Severity } from './types.js';

export class TriageQueueManager {
  private items: TriageItem[] = [];

  add(report: VulnerabilityReport, assessment: SeverityAssessment): void {
    this.items.push({
      report,
      priority: assessment.score,
      assessment,
      status: 'pending',
      addedAt: new Date().toISOString(),
    });
    this.items.sort((a, b) => b.priority - a.priority);
  }

  updateStatus(reportId: string, status: TriageItem['status']): boolean {
    const item = this.items.find(i => i.report.id === reportId);
    if (item) {
      item.status = status;
      return true;
    }
    return false;
  }

  getQueue(): TriageQueue {
    const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    let pending = 0, confirmed = 0, dismissed = 0, patched = 0;

    for (const item of this.items) {
      bySeverity[item.assessment.reclassified]++;
      switch (item.status) {
        case 'pending': pending++; break;
        case 'confirmed': confirmed++; break;
        case 'dismissed': dismissed++; break;
        case 'patched': patched++; break;
      }
    }

    return {
      items: this.items,
      stats: {
        total: this.items.length,
        pending,
        confirmed,
        dismissed,
        patched,
        bySeverity,
      },
    };
  }

  getByStatus(status: TriageItem['status']): TriageItem[] {
    return this.items.filter(i => i.status === status);
  }

  getTop(n: number): TriageItem[] {
    return this.items.slice(0, n);
  }
}
