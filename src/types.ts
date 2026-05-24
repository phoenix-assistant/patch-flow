// Core types for PatchFlow

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface VulnerabilityReport {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  cwe?: string;
  cve?: string;
  file?: string;
  line?: number;
  endLine?: number;
  column?: number;
  snippet?: string;
  scanner?: string;
  category?: string;
  confidence?: number;
  timestamp?: string;
  metadata?: Record<string, unknown>;
}

export interface DedupResult {
  unique: VulnerabilityReport[];
  duplicates: Array<{
    report: VulnerabilityReport;
    duplicateOf: string;
    similarity: number;
  }>;
}

export interface SeverityAssessment {
  original: Severity;
  reclassified: Severity;
  score: number;
  factors: SeverityFactor[];
}

export interface SeverityFactor {
  name: string;
  weight: number;
  value: number;
  reason: string;
}

export interface TriageItem {
  report: VulnerabilityReport;
  priority: number;
  assessment: SeverityAssessment;
  status: 'pending' | 'confirmed' | 'dismissed' | 'patched';
  addedAt: string;
}

export interface PatchSuggestion {
  reportId: string;
  vulnType: string;
  description: string;
  original: string;
  patched: string;
  confidence: number;
}

export interface TriageQueue {
  items: TriageItem[];
  stats: {
    total: number;
    pending: number;
    confirmed: number;
    dismissed: number;
    patched: number;
    bySeverity: Record<Severity, number>;
  };
}

export interface SarifRun {
  tool: { driver: { name: string; version?: string; rules?: SarifRule[] } };
  results: SarifResult[];
}

export interface SarifRule {
  id: string;
  shortDescription?: { text: string };
  fullDescription?: { text: string };
  defaultConfiguration?: { level?: string };
}

export interface SarifResult {
  ruleId?: string;
  message: { text: string };
  level?: string;
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string };
      region?: { startLine?: number; endLine?: number; startColumn?: number; snippet?: { text?: string } };
    };
  }>;
}

export interface SarifLog {
  version: string;
  $schema?: string;
  runs: SarifRun[];
}

export type OutputFormat = 'json' | 'html' | 'sarif';
