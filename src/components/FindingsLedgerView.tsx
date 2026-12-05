import { useMemo, useState } from 'react';
import { ArrowUpRight, Cpu, Play, Search } from 'lucide-react';
import type { AuditResult, Severity, UrlScanReport, VulnerabilityFinding } from '../types/sast';
import { ExploitabilityLabel, SeverityIndicator } from './SeverityIndicator';
import { ThreatModelingPanel } from './ThreatModelingPanel';

interface FindingsLedgerViewProps {
  auditResult: AuditResult | null;
  urlReport?: UrlScanReport | null;
  onInspectFinding: (finding: VulnerabilityFinding) => void;
  onRunAudit: () => void;
}

export function FindingsLedgerView({
  auditResult,
  urlReport,
  onInspectFinding,
  onRunAudit,
}: FindingsLedgerViewProps) {
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'All' | Severity>('All');

  const filtered = useMemo(() => {
    if (!auditResult) return [];
    const q = search.trim().toLowerCase();
    return auditResult.findings.filter((f) => {
      if (severityFilter !== 'All' && f.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.cweId.toLowerCase().includes(q) ||
        f.filePath.toLowerCase().includes(q) ||
        f.id.toLowerCase().includes(q)
      );
    });
  }, [auditResult, search, severityFilter]);

  if (!auditResult) {
    return (
      <div className="flex-1 min-h-0 tab-scroll-container flex items-center justify-center p-6 sm:p-10 bg-transparent">
        <div className="max-w-md w-full bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-6 text-center space-y-3">
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
            No Audit Findings Recorded Yet
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Run a security audit on your active files to populate the vulnerability ledger, CWE
            classifications, and remediation status.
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

  return (
    <div className="flex-1 min-h-0 tab-scroll-container bg-transparent p-4 sm:p-6 lg:p-8 max-w-full">
      <div className="max-w-6xl mx-auto space-y-6 min-w-0 w-full pb-8">
        {/* Header & Metrics Row */}
        <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-5">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="font-display text-xl font-bold text-slate-900 dark:text-slate-100">
                Findings Ledger
              </h1>
              {auditResult.analysisEngine === 'fallback' && (
                <span
                  title={auditResult.fallbackReason}
                  className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium rounded border border-amber-300/80 dark:border-amber-800/80 bg-amber-50/70 dark:bg-amber-950/30 text-amber-800 dark:text-amber-300 whitespace-nowrap"
                >
                  <Cpu className="w-3 h-3 shrink-0" aria-hidden="true" />
                  <span>Simulated Fallback Engine Active</span>
                </span>
              )}
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400 tabular-nums">
              Audit {auditResult.auditId} · {auditResult.filesScanned} files ·{' '}
              {auditResult.linesScanned} lines inspected
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 w-full sm:w-auto">
            <div className="relative w-full sm:w-64">
              <Search
                className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter by CWE, file, or title..."
                className="pl-8 pr-3 py-1.5 text-base bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600 w-full"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1 p-0.5 bg-slate-200/70 dark:bg-slate-800 rounded-md max-w-full">
              {(['All', 'Critical', 'High', 'Medium', 'Low'] as const).map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    severityFilter === sev
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Mobile Stacked Cards (ensures vertical swipe flows smoothly without horizontal table lock) */}
        <div className="md:hidden space-y-3 max-w-full">
          {filtered.length === 0 ? (
            <div className="bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-6 text-center text-xs text-slate-500 dark:text-slate-400">
              No findings match your current filter criteria.
            </div>
          ) : (
            filtered.map((finding) => (
              <button
                key={finding.id}
                type="button"
                onClick={() => onInspectFinding(finding)}
                className="w-full max-w-full text-left bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-4 space-y-2.5 hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityIndicator severity={finding.severity} patched={finding.patched} />
                    <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                      ·
                    </span>
                    <ExploitabilityLabel verdict={finding.exploitability} />
                  </div>
                  <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums shrink-0">
                    {finding.id}
                  </span>
                </div>

                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 leading-snug">
                  {finding.title}
                </div>

                <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 break-all">
                  {finding.cweId} ·{' '}
                  {finding.filePath.startsWith('http')
                    ? finding.filePath
                    : `${finding.filePath}:${finding.lineStart}–${finding.lineEnd}`}
                </div>

                <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                  {finding.remediationNotes || finding.remediationPatch}
                </p>

                <div className="pt-1 flex items-center justify-end text-xs font-medium text-blue-600 dark:text-blue-400">
                  <span className="inline-flex items-center gap-1">
                    <span>Inspect Finding</span>
                    <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                  </span>
                </div>
              </button>
            ))
          )}
        </div>

        {/* Desktop High-Density Data Table */}
        <div className="hidden md:block bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md max-w-full">
          <div className="overflow-x-auto [touch-action:pan-x_pan-y_pinch-zoom] max-w-full">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-semibold text-slate-600 dark:text-slate-400">
                  <th className="py-2.5 px-4 whitespace-nowrap">ID</th>
                  <th className="py-2.5 px-4 whitespace-nowrap">Severity</th>
                  <th className="py-2.5 px-4 whitespace-nowrap">Exploitability</th>
                  <th className="py-2.5 px-4">Vulnerability & CWE</th>
                  <th className="py-2.5 px-4">Remediation Advice</th>
                  <th className="py-2.5 px-4 whitespace-nowrap">Location</th>
                  <th className="py-2.5 px-4 text-right whitespace-nowrap">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {filtered.length === 0 ? (
                  <tr>
                    <td
                      colSpan={7}
                      className="py-8 px-4 text-center text-slate-500 dark:text-slate-400"
                    >
                      No findings match your current filter criteria.
                    </td>
                  </tr>
                ) : (
                  filtered.map((finding) => (
                    <tr
                      key={finding.id}
                      onClick={() => onInspectFinding(finding)}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/50 cursor-pointer transition-colors"
                    >
                      <td className="py-2.5 px-4 font-mono text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap align-top">
                        {finding.id}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap align-top">
                        <SeverityIndicator severity={finding.severity} patched={finding.patched} />
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap align-top">
                        <ExploitabilityLabel verdict={finding.exploitability} />
                      </td>
                      <td className="py-2.5 px-4 align-top">
                        <div className="font-medium text-slate-900 dark:text-slate-100">
                          {finding.title}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono">
                          {finding.cweId} · {finding.owaspCategory}
                        </div>
                      </td>
                      <td className="py-2.5 px-4 text-slate-600 dark:text-slate-300 leading-relaxed max-w-sm align-top">
                        {finding.remediationNotes || finding.remediationPatch}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-600 dark:text-slate-300 tabular-nums align-top break-all max-w-[200px]">
                        {finding.filePath.startsWith('http')
                          ? finding.filePath
                          : `${finding.filePath}:${finding.lineStart}–${finding.lineEnd}`}
                      </td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap align-top">
                        <span className="inline-flex items-center gap-1 font-medium text-blue-600 dark:text-blue-400">
                          <span>Inspect</span>
                          <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                        </span>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Attack Vector Intelligence & Threat Modeling */}
        <ThreatModelingPanel auditResult={auditResult} urlReport={urlReport} />
      </div>
    </div>
  );
}
