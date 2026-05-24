#!/usr/bin/env node
import { Command } from 'commander';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { ingestFile } from './ingestion.js';
import { deduplicateReports } from './dedup.js';
import { reclassifySeverity } from './severity.js';
import { TriageQueueManager } from './triage.js';
import { suggestPatches } from './patch-suggester.js';
import { generateReport } from './reporter.js';
import type { VulnerabilityReport, OutputFormat } from './types.js';

const program = new Command();

program
  .name('patch-flow')
  .description('Vulnerability triage automation for OSS maintainers')
  .version('1.0.0');

program
  .command('init')
  .description('Initialize a PatchFlow project in the current directory')
  .action(() => {
    const dir = '.patchflow';
    if (existsSync(dir)) {
      console.log('PatchFlow already initialized.');
      return;
    }
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'queue.json'), JSON.stringify({ items: [] }, null, 2));
    writeFileSync(join(dir, 'config.json'), JSON.stringify({
      dedupThreshold: 0.75,
      severityWeights: {
        exploitability: 0.3,
        reachability: 0.25,
        impact: 0.25,
        confidence: 0.2,
      },
    }, null, 2));
    console.log('✓ Initialized PatchFlow in .patchflow/');
  });

program
  .command('ingest')
  .description('Ingest vulnerability reports from JSON, SARIF, or CSV files')
  .argument('<files...>', 'Input files to ingest')
  .option('-f, --format <format>', 'Force input format (json|sarif|csv)', '')
  .action((files: string[], opts: { format: string }) => {
    let all: VulnerabilityReport[] = [];
    for (const file of files) {
      try {
        const reports = ingestFile(file, opts.format || undefined);
        all = all.concat(reports);
        console.log(`✓ Ingested ${reports.length} reports from ${file}`);
      } catch (e: any) {
        console.error(`✗ Failed to ingest ${file}: ${e.message}`);
      }
    }
    const outPath = join('.patchflow', 'ingested.json');
    if (existsSync('.patchflow')) {
      writeFileSync(outPath, JSON.stringify(all, null, 2));
      console.log(`\n${all.length} total reports saved to ${outPath}`);
    } else {
      console.log(JSON.stringify(all, null, 2));
    }
  });

program
  .command('dedup')
  .description('Deduplicate ingested vulnerability reports')
  .option('-i, --input <file>', 'Input file', '.patchflow/ingested.json')
  .option('-t, --threshold <n>', 'Similarity threshold (0-1)', '0.75')
  .action((opts: { input: string; threshold: string }) => {
    const reports: VulnerabilityReport[] = JSON.parse(readFileSync(opts.input, 'utf-8'));
    const result = deduplicateReports(reports, parseFloat(opts.threshold));
    console.log(`✓ ${result.unique.length} unique, ${result.duplicates.length} duplicates found`);
    if (existsSync('.patchflow')) {
      writeFileSync(join('.patchflow', 'deduped.json'), JSON.stringify(result, null, 2));
    }
    if (result.duplicates.length > 0) {
      console.log('\nDuplicates:');
      for (const d of result.duplicates) {
        console.log(`  "${d.report.title}" → duplicate of ${d.duplicateOf} (${(d.similarity * 100).toFixed(1)}%)`);
      }
    }
  });

program
  .command('triage')
  .description('Build prioritized triage queue from deduplicated reports')
  .option('-i, --input <file>', 'Input file', '.patchflow/deduped.json')
  .action((opts: { input: string }) => {
    const data = JSON.parse(readFileSync(opts.input, 'utf-8'));
    const reports: VulnerabilityReport[] = data.unique || data;
    const queue = new TriageQueueManager();
    for (const r of reports) {
      const assessment = reclassifySeverity(r);
      queue.add(r, assessment);
    }
    const q = queue.getQueue();
    console.log(`✓ Triage queue built: ${q.stats.total} items`);
    console.log(`  Critical: ${q.stats.bySeverity.critical || 0} | High: ${q.stats.bySeverity.high || 0} | Medium: ${q.stats.bySeverity.medium || 0} | Low: ${q.stats.bySeverity.low || 0}`);
    if (existsSync('.patchflow')) {
      writeFileSync(join('.patchflow', 'queue.json'), JSON.stringify(q, null, 2));
    }
  });

program
  .command('suggest')
  .description('Generate patch suggestions for triaged vulnerabilities')
  .option('-i, --input <file>', 'Input queue file', '.patchflow/queue.json')
  .action((opts: { input: string }) => {
    const queue = JSON.parse(readFileSync(opts.input, 'utf-8'));
    const items = queue.items || [];
    const suggestions = suggestPatches(items.map((i: any) => i.report));
    console.log(`✓ Generated ${suggestions.length} patch suggestions`);
    for (const s of suggestions) {
      console.log(`\n  [${s.vulnType}] ${s.description} (confidence: ${(s.confidence * 100).toFixed(0)}%)`);
    }
    if (existsSync('.patchflow')) {
      writeFileSync(join('.patchflow', 'suggestions.json'), JSON.stringify(suggestions, null, 2));
    }
  });

program
  .command('report')
  .description('Generate triage report in various formats')
  .option('-i, --input <file>', 'Input queue file', '.patchflow/queue.json')
  .option('-f, --format <format>', 'Output format (json|html|sarif)', 'json')
  .option('-o, --output <file>', 'Output file (stdout if omitted)')
  .action((opts: { input: string; format: string; output?: string }) => {
    const queue = JSON.parse(readFileSync(opts.input, 'utf-8'));
    const suggestionsPath = join('.patchflow', 'suggestions.json');
    const suggestions = existsSync(suggestionsPath) ? JSON.parse(readFileSync(suggestionsPath, 'utf-8')) : [];
    const output = generateReport(queue, suggestions, opts.format as OutputFormat);
    if (opts.output) {
      writeFileSync(opts.output, output);
      console.log(`✓ Report written to ${opts.output}`);
    } else {
      console.log(output);
    }
  });

program.parse();
