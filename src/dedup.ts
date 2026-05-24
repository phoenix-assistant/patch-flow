import type { VulnerabilityReport, DedupResult } from './types.js';

/**
 * TF-IDF + cosine similarity deduplication engine.
 * Zero cloud dependency — all computation is local.
 */

interface TermVector {
  terms: Map<string, number>;
  magnitude: number;
}

function tokenize(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9\s_.-]/g, ' ')
    .split(/\s+/)
    .filter(t => t.length > 1);
}

function buildCorpus(docs: string[]): Map<string, number> {
  const df = new Map<string, number>();
  for (const doc of docs) {
    const seen = new Set(tokenize(doc));
    for (const term of seen) {
      df.set(term, (df.get(term) || 0) + 1);
    }
  }
  return df;
}

function computeTfIdf(text: string, df: Map<string, number>, totalDocs: number): TermVector {
  const tokens = tokenize(text);
  const tf = new Map<string, number>();
  for (const t of tokens) {
    tf.set(t, (tf.get(t) || 0) + 1);
  }

  const terms = new Map<string, number>();
  let magSq = 0;
  for (const [term, count] of tf) {
    const idf = Math.log(1 + totalDocs / (1 + (df.get(term) || 0)));
    const tfidf = (count / tokens.length) * idf;
    terms.set(term, tfidf);
    magSq += tfidf * tfidf;
  }

  return { terms, magnitude: Math.sqrt(magSq) };
}

function cosineSimilarity(a: TermVector, b: TermVector): number {
  if (a.magnitude === 0 || b.magnitude === 0) return 0;

  let dot = 0;
  const smaller = a.terms.size < b.terms.size ? a : b;
  const larger = a.terms.size < b.terms.size ? b : a;

  for (const [term, val] of smaller.terms) {
    const otherVal = larger.terms.get(term);
    if (otherVal !== undefined) {
      dot += val * otherVal;
    }
  }

  return dot / (a.magnitude * b.magnitude);
}

function reportToText(r: VulnerabilityReport): string {
  const parts = [r.title, r.description];
  if (r.cwe) parts.push(`CWE-${r.cwe}`);
  if (r.cve) parts.push(r.cve);
  if (r.file) parts.push(r.file);
  if (r.category) parts.push(r.category);
  if (r.snippet) parts.push(r.snippet);
  return parts.join(' ');
}

export function deduplicateReports(
  reports: VulnerabilityReport[],
  threshold: number = 0.75
): DedupResult {
  if (reports.length === 0) return { unique: [], duplicates: [] };

  const texts = reports.map(reportToText);
  const df = buildCorpus(texts);
  const vectors = texts.map(t => computeTfIdf(t, df, texts.length));

  const unique: VulnerabilityReport[] = [];
  const duplicates: DedupResult['duplicates'] = [];
  const uniqueVectors: TermVector[] = [];
  const uniqueIds: string[] = [];

  for (let i = 0; i < reports.length; i++) {
    let isDuplicate = false;

    for (let j = 0; j < uniqueVectors.length; j++) {
      const sim = cosineSimilarity(vectors[i], uniqueVectors[j]);
      if (sim >= threshold) {
        // Also check if same file+line (exact location match = definite dup)
        const sameLocation = reports[i].file && reports[i].file === unique[j]?.file
          && reports[i].line && reports[i].line === unique[j]?.line;

        if (sim >= threshold || sameLocation) {
          duplicates.push({
            report: reports[i],
            duplicateOf: uniqueIds[j],
            similarity: sim,
          });
          isDuplicate = true;
          break;
        }
      }
    }

    if (!isDuplicate) {
      unique.push(reports[i]);
      uniqueVectors.push(vectors[i]);
      uniqueIds.push(reports[i].id);
    }
  }

  return { unique, duplicates };
}
