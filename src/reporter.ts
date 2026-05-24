import type { TriageQueue, PatchSuggestion, OutputFormat, TriageItem } from './types.js';

export function generateReport(
  queue: TriageQueue,
  suggestions: PatchSuggestion[],
  format: OutputFormat
): string {
  switch (format) {
    case 'html': return generateHTML(queue, suggestions);
    case 'sarif': return generateSARIF(queue);
    case 'json': default: return generateJSON(queue, suggestions);
  }
}

function generateJSON(queue: TriageQueue, suggestions: PatchSuggestion[]): string {
  return JSON.stringify({
    generatedAt: new Date().toISOString(),
    stats: queue.stats,
    items: queue.items.map(item => ({
      id: item.report.id,
      title: item.report.title,
      severity: item.assessment.reclassified,
      originalSeverity: item.assessment.original,
      score: item.assessment.score,
      status: item.status,
      file: item.report.file,
      line: item.report.line,
      suggestion: suggestions.find(s => s.reportId === item.report.id),
    })),
  }, null, 2);
}

function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function severityBadge(sev: string): string {
  const colors: Record<string, string> = {
    critical: '#dc2626', high: '#ea580c', medium: '#ca8a04', low: '#2563eb', info: '#6b7280',
  };
  const color = colors[sev] || '#6b7280';
  return `<span style="background:${color};color:white;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:bold">${sev.toUpperCase()}</span>`;
}

function generateHTML(queue: TriageQueue, suggestions: PatchSuggestion[]): string {
  const rows = queue.items.map((item: TriageItem) => {
    const sug = suggestions.find(s => s.reportId === item.report.id);
    return `<tr>
      <td>${severityBadge(item.assessment.reclassified)}</td>
      <td><strong>${escapeHtml(item.report.title)}</strong><br><small>${escapeHtml(item.report.description.slice(0, 120))}</small></td>
      <td>${item.report.file ? escapeHtml(item.report.file) + (item.report.line ? ':' + item.report.line : '') : '—'}</td>
      <td>${(item.assessment.score * 100).toFixed(0)}</td>
      <td>${item.status}</td>
      <td>${sug ? escapeHtml(sug.description) : '—'}</td>
    </tr>`;
  }).join('\n');

  return `<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>PatchFlow Triage Report</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 1200px; margin: 0 auto; padding: 20px; background: #0f172a; color: #e2e8f0; }
  h1 { color: #38bdf8; } h2 { color: #94a3b8; }
  .stats { display: flex; gap: 16px; margin: 20px 0; }
  .stat { background: #1e293b; padding: 16px; border-radius: 8px; text-align: center; flex: 1; }
  .stat .num { font-size: 32px; font-weight: bold; color: #38bdf8; }
  .stat .label { font-size: 12px; color: #94a3b8; text-transform: uppercase; }
  table { width: 100%; border-collapse: collapse; margin-top: 20px; }
  th { background: #1e293b; padding: 12px; text-align: left; font-size: 12px; text-transform: uppercase; color: #94a3b8; }
  td { padding: 12px; border-bottom: 1px solid #334155; }
  tr:hover { background: #1e293b; }
  small { color: #64748b; }
</style></head><body>
<h1>🛡️ PatchFlow Triage Report</h1>
<p>Generated: ${new Date().toISOString()}</p>
<div class="stats">
  <div class="stat"><div class="num">${queue.stats.total}</div><div class="label">Total</div></div>
  <div class="stat"><div class="num">${queue.stats.bySeverity.critical || 0}</div><div class="label">Critical</div></div>
  <div class="stat"><div class="num">${queue.stats.bySeverity.high || 0}</div><div class="label">High</div></div>
  <div class="stat"><div class="num">${queue.stats.bySeverity.medium || 0}</div><div class="label">Medium</div></div>
  <div class="stat"><div class="num">${queue.stats.pending}</div><div class="label">Pending</div></div>
</div>
<table>
<thead><tr><th>Severity</th><th>Finding</th><th>Location</th><th>Score</th><th>Status</th><th>Suggestion</th></tr></thead>
<tbody>${rows}</tbody>
</table>
</body></html>`;
}

function generateSARIF(queue: TriageQueue): string {
  const results = queue.items.map((item: TriageItem) => {
    const levelMap: Record<string, string> = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
    return {
      ruleId: item.report.category || item.report.id,
      message: { text: `${item.report.title}: ${item.report.description}` },
      level: levelMap[item.assessment.reclassified] || 'warning',
      locations: item.report.file ? [{
        physicalLocation: {
          artifactLocation: { uri: item.report.file },
          region: {
            startLine: item.report.line || 1,
            ...(item.report.endLine ? { endLine: item.report.endLine } : {}),
          },
        },
      }] : [],
      properties: {
        patchflowScore: item.assessment.score,
        originalSeverity: item.assessment.original,
        reclassifiedSeverity: item.assessment.reclassified,
        status: item.status,
      },
    };
  });

  return JSON.stringify({
    version: '2.1.0',
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    runs: [{
      tool: {
        driver: {
          name: 'PatchFlow',
          version: '1.0.0',
          informationUri: 'https://github.com/phoenix-assistant/patch-flow',
        },
      },
      results,
    }],
  }, null, 2);
}
