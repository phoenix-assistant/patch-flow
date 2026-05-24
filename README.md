# PatchFlow

**Vulnerability triage automation for OSS maintainers** — deduplicate, reclassify, and prioritize AI-discovered vulnerability reports.

AI vulnerability scanners now discover thousands of high/critical vulnerabilities per month across open source. The bottleneck has flipped from **discovery** to **triage and patching**. PatchFlow is the throughput multiplier for the human side.

## The Problem

- Anthropic's Glasswing: only 7.6% of 23,019 findings triaged by humans
- Average high-severity bug takes **2 weeks** to patch
- Maintainers asking scanners to **slow down disclosures** — they can't keep up
- Every scanner outputs findings. Nobody helps absorb the firehose.

## Quick Start

```bash
# Install globally
npm install -g @phoenixaihub/patch-flow

# Or use directly with npx
npx @phoenixaihub/patch-flow init

# Ingest vulnerability reports
npx @phoenixaihub/patch-flow ingest reports.json

# Deduplicate
npx @phoenixaihub/patch-flow dedup

# Build triage queue
npx @phoenixaihub/patch-flow triage

# Get patch suggestions
npx @phoenixaihub/patch-flow suggest

# Generate report
npx @phoenixaihub/patch-flow report --format html -o report.html
```

## CLI Reference

| Command | Description |
|---------|-------------|
| `patch-flow init` | Initialize `.patchflow/` directory with config |
| `patch-flow ingest <files...>` | Ingest reports from JSON, SARIF, or CSV files |
| `patch-flow dedup` | Deduplicate ingested reports using TF-IDF similarity |
| `patch-flow triage` | Build priority-ranked triage queue with severity reclassification |
| `patch-flow suggest` | Generate pattern-based patch suggestions |
| `patch-flow report` | Generate triage report (JSON, HTML, or SARIF) |

### Options

```
ingest:
  -f, --format <format>   Force input format (json|sarif|csv)

dedup:
  -i, --input <file>      Input file (default: .patchflow/ingested.json)
  -t, --threshold <n>     Similarity threshold 0-1 (default: 0.75)

triage:
  -i, --input <file>      Input file (default: .patchflow/deduped.json)

suggest:
  -i, --input <file>      Input queue file (default: .patchflow/queue.json)

report:
  -i, --input <file>      Input queue file (default: .patchflow/queue.json)
  -f, --format <format>   Output format: json|html|sarif (default: json)
  -o, --output <file>     Output file (stdout if omitted)
```

## Input Formats

### JSON
```json
[
  {
    "title": "SQL Injection in login",
    "description": "User input concatenated into SQL query",
    "severity": "high",
    "file": "src/auth.ts",
    "line": 42,
    "cwe": "CWE-89",
    "snippet": "db.query(\"SELECT * FROM users WHERE id = \" + userId)"
  }
]
```

### SARIF
Standard SARIF 2.1.0 format — compatible with CodeQL, Semgrep, and AI scanner outputs.

### CSV
```csv
title,severity,file,line,description
SQL Injection,high,src/auth.ts,42,User input in SQL query
```

## Architecture

```
┌─────────────────┐     ┌──────────────────────────────────┐     ┌──────────────┐
│  AI Scanners    │     │         PatchFlow Pipeline       │     │   Output     │
│                 │     │                                  │     │              │
│  • Mythos       │────▶│  Ingest → Dedup → Classify →    │────▶│  • JSON      │
│  • Glasswing    │     │  Triage → Suggest → Report       │     │  • HTML      │
│  • CodeQL       │     │                                  │     │  • SARIF     │
│  • Custom       │     └──────────────────────────────────┘     └──────────────┘
└─────────────────┘
                         ┌──────────┐ ┌──────────┐ ┌──────────┐
                         │  TF-IDF  │ │ Evidence │ │ Pattern  │
                         │  Dedup   │ │ Scoring  │ │ Patches  │
                         └──────────┘ └──────────┘ └──────────┘
```

### Pipeline Stages

1. **Ingestion** — Parse JSON, SARIF, or CSV vulnerability reports into normalized format
2. **Deduplication** — TF-IDF + cosine similarity to identify duplicate/near-duplicate findings
3. **Severity Reclassification** — Evidence-based scoring across 4 factors:
   - Exploitability (pattern matching against known vuln types)
   - Reachability (public API vs test code vs internal)
   - Impact (original severity + CWE analysis)
   - Confidence (scanner confidence or default)
4. **Triage Queue** — Priority-ranked queue sorted by composite score
5. **Patch Suggestion** — Pattern-based suggestions for common vulnerability types
6. **Reporting** — JSON, HTML dashboard, or SARIF output

### Supported Vulnerability Patterns

| Type | Detection | Patch Suggestion |
|------|-----------|-----------------|
| SQL Injection | ✅ | Parameterized queries |
| XSS | ✅ | textContent, escapeHtml |
| Path Traversal | ✅ | path.basename sanitization |
| Buffer Overflow | ✅ | Bounds-checked alternatives |
| Command Injection | ✅ | execFile over exec |
| Hardcoded Credentials | ✅ | Environment variables |
| SSRF | ✅ | — |
| Auth Bypass | ✅ | — |
| Deserialization | ✅ | — |
| DoS/ReDoS | ✅ | — |

## Comparison

| Tool | Finds Vulns | Triages | Deduplicates | Suggests Patches | Zero Cloud |
|------|:-----------:|:-------:|:------------:|:----------------:|:----------:|
| Snyk/Dependabot | Known CVEs | ❌ | ❌ | ❌ | ❌ |
| CodeQL/Semgrep | ✅ | ❌ | ❌ | ❌ | ✅ |
| DefectDojo | ❌ | Manual | Basic | ❌ | ✅ |
| **PatchFlow** | ❌ | **✅ Auto** | **✅ Semantic** | **✅** | **✅** |

PatchFlow doesn't find vulnerabilities — it helps you **process the ones already found**.

## Programmatic API

```typescript
import {
  ingestJSON,
  deduplicateReports,
  reclassifySeverity,
  TriageQueueManager,
  suggestPatches,
  generateReport,
} from '@phoenixaihub/patch-flow';

// Ingest
const reports = ingestJSON(jsonString);

// Deduplicate
const { unique, duplicates } = deduplicateReports(reports, 0.75);

// Build triage queue
const queue = new TriageQueueManager();
for (const report of unique) {
  queue.add(report, reclassifySeverity(report));
}

// Get suggestions and report
const suggestions = suggestPatches(unique);
const html = generateReport(queue.getQueue(), suggestions, 'html');
```

## Zero Cloud Dependency

PatchFlow runs entirely locally. No API keys, no cloud services, no LLM calls. All deduplication uses TF-IDF + cosine similarity computed in-process. All patch suggestions use pattern matching. Your vulnerability data never leaves your machine.

## License

MIT
