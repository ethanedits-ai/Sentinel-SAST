import { useMemo, useState } from 'react';
import { Check, Copy, Download, Play } from 'lucide-react';
import type { AuditResult } from '../types/sast';

interface ExportReportViewProps {
  auditResult: AuditResult | null;
  projectName: string;
  onRunAudit: () => void;
}

type ReportFormat = 'markdown' | 'sarif' | 'json';

function buildMarkdownReport(result: AuditResult, projectName: string): string {
  const lines: string[] = [
    `# Sentinel S.A.S.T. Security Audit Report — ${projectName}`,
    ``,
    `- **Audit ID**: \`${result.auditId}\``,
    `- **Timestamp**: ${result.timestamp}`,
    `- **Depth**: ${result.depth}`,
    `- **Scope**: ${result.filesScanned} files, ${result.linesScanned} lines`,
    `- **Total Findings**: ${result.findings.length}`,
    ``,
    `## Executive Summary`,
    ``,
    result.executiveSummary,
    ``,
    `## Architectural & Zero-Trust Posture`,
    ``,
    result.architecturalPosture,
    ``,
    `## Findings`,
    ``,
  ];

  for (const f of result.findings) {
    lines.push(
      `### ${f.id}: ${f.title}`,
      ``,
      `- **Severity**: ${f.severity} | **Exploitability**: ${f.exploitability} | **Status**: ${
        f.patched ? 'Patched in Workspace' : 'Open'
      }`,
      `- **CWE / OWASP**: ${f.cweId} · ${f.owaspCategory}`,
      `- **Location**: \`${f.filePath}:${f.lineStart}-${f.lineEnd}\``,
      ``,
      `**Risk**: ${f.riskSummary}`,
      ``,
      `**Contextual Exploitability**: ${f.contextualAnalysis}`,
      ``,
      `**Flawed Snippet**:`,
      '```',
      f.flawedSnippet,
      '```',
      ``,
      `**Production Remediation Patch**:`,
      '```',
      f.remediationPatch,
      '```',
      ``,
      `**Verification**: ${f.verificationGuidance}`,
      ``
    );
  }

  return lines.join('\n');
}

function buildSarifReport(result: AuditResult): string {
  const levelMap: Record<string, string> = {
    Critical: 'error',
    High: 'error',
    Medium: 'warning',
    Low: 'note',
    Info: 'note',
  };

  const sarif = {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'Sentinel S.A.S.T.',
            informationUri: 'https://owasp.org/www-project-top-ten/',
            rules: result.findings.map((f) => ({
              id: f.cweId,
              name: f.title,
              shortDescription: { text: f.title },
              fullDescription: { text: f.riskSummary },
              properties: {
                owasp: f.owaspCategory,
                exploitability: f.exploitability,
              },
            })),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.cweId,
          level: levelMap[f.severity] || 'warning',
          message: {
            text: `${f.title} (${f.exploitability}): ${f.contextualAnalysis}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.filePath },
                region: {
                  startLine: f.lineStart,
                  endLine: f.lineEnd,
                },
              },
            },
          ],
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}

export function ExportReportView({
  auditResult,
  projectName,
  onRunAudit,
}: ExportReportViewProps) {
  const [format, setFormat] = useState<ReportFormat>('markdown');
  const [copied, setCopied] = useState(false);

  const reportContent = useMemo(() => {
    if (!auditResult) return '';
    if (format === 'markdown') return buildMarkdownReport(auditResult, projectName);
    if (format === 'sarif') return buildSarifReport(auditResult);
    return JSON.stringify(auditResult, null, 2);
  }, [auditResult, format, projectName]);

  if (!auditResult) {
    return (
      <div className="flex-1 min-h-0 tab-scroll-container flex items-center justify-center p-6 sm:p-10 bg-transparent max-w-full">
        <div className="max-w-md w-full bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-6 text-center space-y-3">
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
            No Audit Report Ready for Export
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Run a security audit first to generate downloadable Markdown, SARIF 2.1.0, and JSON
            reports.
          </p>
          <button
            type="button"
            onClick={onRunAudit}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 rounded-md"
          >
            <Play className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Run Security Audit</span>
          </button>
        </div>
      </div>
    );
  }

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(reportContent);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  const handleDownload = () => {
    const ext = format === 'markdown' ? 'md' : format === 'sarif' ? 'sarif.json' : 'json';
    const mime = format === 'markdown' ? 'text/markdown' : 'application/json';
    const blob = new Blob([reportContent], { type: mime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `sentinel-sast-${auditResult.auditId.toLowerCase()}.${ext}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="flex-1 min-h-0 tab-scroll-container bg-transparent p-4 sm:p-6 lg:p-8 max-w-full">
      <div className="max-w-5xl mx-auto space-y-5 min-w-0 w-full">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
          <div className="min-w-0">
            <h1 className="font-display text-xl font-bold text-slate-900 dark:text-slate-100">
              Export Security Audit Report
            </h1>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
              Download CI/CD-compatible SARIF 2.1.0, engineering Markdown, or structured JSON.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex flex-wrap items-center gap-1 p-0.5 bg-slate-200/70 dark:bg-slate-800 rounded-md">
              {(
                [
                  { id: 'markdown', label: 'Markdown' },
                  { id: 'sarif', label: 'SARIF 2.1.0' },
                  { id: 'json', label: 'Raw JSON' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFormat(tab.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    format === tab.id
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              {copied ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Copy Output</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={handleDownload}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Download Report</span>
            </button>
          </div>
        </div>

        <pre className="p-4 sm:p-5 bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md font-mono text-xs leading-6 text-slate-800 dark:text-slate-200 overflow-x-auto [touch-action:pan-x_pan-y_pinch-zoom] max-w-full">
          {reportContent}
        </pre>
      </div>
    </div>
  );
}
