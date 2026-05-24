import { describe, it, expect } from 'vitest';
import { ingestJSON, ingestSARIF, ingestCSV } from '../src/ingestion.js';

describe('Ingestion', () => {
  describe('JSON ingestion', () => {
    it('should parse a single vulnerability object', () => {
      const input = JSON.stringify({ title: 'SQL Injection', description: 'Found SQLi in login', severity: 'high' });
      const result = ingestJSON(input);
      expect(result).toHaveLength(1);
      expect(result[0].title).toBe('SQL Injection');
      expect(result[0].severity).toBe('high');
    });

    it('should parse an array of vulnerabilities', () => {
      const input = JSON.stringify([
        { title: 'XSS', severity: 'medium' },
        { title: 'CSRF', severity: 'low' },
      ]);
      const result = ingestJSON(input);
      expect(result).toHaveLength(2);
    });

    it('should generate IDs when missing', () => {
      const result = ingestJSON(JSON.stringify({ title: 'Test' }));
      expect(result[0].id).toMatch(/^pf-/);
    });

    it('should normalize severity levels', () => {
      const result = ingestJSON(JSON.stringify([
        { title: 'A', severity: 'error' },
        { title: 'B', severity: 'warning' },
        { title: 'C', severity: 'note' },
      ]));
      expect(result[0].severity).toBe('critical');
      expect(result[1].severity).toBe('high');
      expect(result[2].severity).toBe('medium');
    });

    it('should handle nested location fields', () => {
      const result = ingestJSON(JSON.stringify({
        title: 'Bug',
        location: { file: 'src/app.ts', startLine: 42 },
      }));
      expect(result[0].file).toBe('src/app.ts');
      expect(result[0].line).toBe(42);
    });
  });

  describe('SARIF ingestion', () => {
    it('should parse SARIF format', () => {
      const sarif = {
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'TestScanner', rules: [
            { id: 'RULE001', shortDescription: { text: 'SQL Injection' }, defaultConfiguration: { level: 'error' } }
          ] } },
          results: [{
            ruleId: 'RULE001',
            message: { text: 'Found SQL injection' },
            level: 'error',
            locations: [{
              physicalLocation: {
                artifactLocation: { uri: 'src/db.ts' },
                region: { startLine: 15, snippet: { text: 'query("SELECT * FROM " + input)' } },
              },
            }],
          }],
        }],
      };
      const result = ingestSARIF(JSON.stringify(sarif));
      expect(result).toHaveLength(1);
      expect(result[0].title).toBe('SQL Injection');
      expect(result[0].file).toBe('src/db.ts');
      expect(result[0].line).toBe(15);
      expect(result[0].scanner).toBe('TestScanner');
    });

    it('should handle SARIF with no locations', () => {
      const sarif = {
        version: '2.1.0',
        runs: [{ tool: { driver: { name: 'Scanner' } }, results: [{ message: { text: 'Generic finding' } }] }],
      };
      const result = ingestSARIF(JSON.stringify(sarif));
      expect(result).toHaveLength(1);
      expect(result[0].file).toBeUndefined();
    });
  });

  describe('CSV ingestion', () => {
    it('should parse CSV format', () => {
      const csv = `title,severity,file,line
SQL Injection,high,src/db.ts,15
XSS,medium,src/view.ts,42`;
      const result = ingestCSV(csv);
      expect(result).toHaveLength(2);
      expect(result[0].title).toBe('SQL Injection');
      expect(result[0].severity).toBe('high');
      expect(result[1].file).toBe('src/view.ts');
    });

    it('should handle quoted CSV fields', () => {
      const csv = `title,description,severity
"SQL Injection","Found in ""login"" endpoint",high`;
      const result = ingestCSV(csv);
      expect(result).toHaveLength(1);
      expect(result[0].description).toContain('login');
    });
  });
});
