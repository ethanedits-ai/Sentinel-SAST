import { useMemo } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Globe,
  Loader2,
  Play,
  ShieldCheck,
  Swords,
} from 'lucide-react';
import type { AuditResult, Severity, UrlScanReport } from '../types/sast';
import { SeverityIndicator } from './SeverityIndicator';
import { ThreatModelingPanel } from './ThreatModelingPanel';

interface ThreatIntelViewProps {
  targetUrl: string;
  onChangeTargetUrl: (url: string) => void;
  onRunUrlScan: (overrideUrl?: string) => void;
  isScanning: boolean;
  elapsedSeconds: number;
  urlError: string | null;
  urlReport: UrlScanReport | null;
  auditResult: AuditResult | null;
  onOpenLedger: () => void;
  onOpenUrlScanner: () => void;
}

const SEVERITY_ORDER: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Info'];

export function ThreatIntelView({
  targetUrl,
  onChangeTargetUrl,
  onRunUrlScan,
  isScanning,
  elapsedSeconds,
  urlError,
  urlReport,
  auditResult,
  onOpenLedger,
  onOpenUrlScanner,
}: ThreatIntelViewProps) {
  const openFindings = useMemo(
    () => (auditResult?.findings || []).filter((f) => !f.patched),
    [auditResult]
  );

  const severityCounts = useMemo(() => {
    const counts: Record<Severity, number> = {
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
      Info: 0,
    };
    for (const f of openFindings) {
      counts[f.severity] = (counts[f.severity] || 0) + 1;
    }
    return counts;
  }, [openFindings]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetUrl.trim() || isScanning) return;
    onRunUrlScan(targetUrl.trim());
  };

  return (
    <div className="flex-1 min-h-0 tab-scroll-container bg-transparent p-4 sm:p-6 lg:p-8 max-w-full">
      <div className="max-w-6xl mx-auto space-y-6 min-w-0 w-full pb-8">
        {/* Target Site Analyzer & Security Boundary Bar */}
        <section className="bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-4 sm:p-5 space-y-4 max-w-full">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1 min-w-0">
              <div className="flex items-center gap-2">
                <Swords
                  className="w-4 h-4 shrink-0 text-emerald-700 dark:text-emerald-400"
                  aria-hidden="true"
                />
                <h1 className="font-display text-lg font-bold text-slate-900 dark:text-slate-100">
                  Vulnerability Overview & Probabilistic Attack Vectors
                </h1>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 max-w-3xl leading-relaxed">
                Read-only defensive assessment summarizing observed vulnerabilities for the inspected
                target alongside probable attack scenarios they could lead to—strictly analytical
                with zero active exploitation and SSRF protections enforced.
              </p>
            </div>

            {urlReport && (
              <button
                type="button"
                onClick={onOpenUrlScanner}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Globe className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Inspect Full Live URL Data</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            )}
          </div>

          <form
            onSubmit={handleSubmit}
            className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5"
          >
            <label htmlFor="threat-intel-url-input" className="sr-only">
              Website or URL to analyze
            </label>
            <input
              id="threat-intel-url-input"
              type="text"
              inputMode="url"
              value={targetUrl}
              onChange={(e) => onChangeTargetUrl(e.target.value)}
              placeholder="Enter any public site (e.g. example.com or https://github.com)"
              className="flex-1 min-w-0 w-full px-3.5 py-2 text-base font-mono bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
            <button
              type="submit"
              disabled={isScanning || !targetUrl.trim()}
              className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-40 dark:bg-blue-600 dark:hover:bg-blue-500 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer touch-manipulation"
            >
              {isScanning ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                  <span>Analyzing ({elapsedSeconds}s)...</span>
                </>
              ) : (
                <>
                  <Play className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Analyze Site & Threat Model</span>
                </>
              )}
            </button>
          </form>

          {urlError && (
            <div className="p-3 border border-red-200 dark:border-red-900/70 bg-red-50/70 dark:bg-red-950/30 rounded text-xs text-red-700 dark:text-red-300">
              {urlError}
            </div>
          )}
        </section>

        {/* Empty Prompt if no scan has run yet */}
        {!auditResult && !urlReport && !isScanning && (
          <section className="bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-8 text-center space-y-2.5 max-w-full">
            <ShieldCheck
              className="w-7 h-7 mx-auto text-emerald-600 dark:text-emerald-400"
              aria-hidden="true"
            />
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              Ready for Passive Site & Threat Vector Analysis
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400 max-w-lg mx-auto leading-relaxed">
              Enter any public website domain or URL above to immediately inspect its live TLS,
              headers, cookies, and endpoints, then review a brief vulnerability overview and
              probabilistic attack scenarios below.
            </p>
          </section>
        )}

        {/* Brief Vulnerability Overview */}
        {(auditResult || urlReport) && (
          <section className="bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-4 sm:p-6 space-y-4 max-w-full min-w-0">
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3.5">
              <div className="space-y-1 min-w-0">
                <div className="flex items-center gap-2">
                  <AlertTriangle
                    className="w-4 h-4 shrink-0 text-amber-600 dark:text-amber-400"
                    aria-hidden="true"
                  />
                  <h2 className="font-display text-base font-bold text-slate-900 dark:text-slate-100">
                    Brief Vulnerability Overview
                  </h2>
                </div>
                {urlReport ? (
                  <p className="font-mono text-xs text-slate-600 dark:text-slate-400 break-all">
                    Target: {urlReport.finalUrl} · HTTP {urlReport.httpStatus} · TLS{' '}
                    {urlReport.tls.protocol}
                    {urlReport.latencyMs !== undefined ? ` · ${urlReport.latencyMs}ms` : ''}
                  </p>
                ) : (
                  <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                    {auditResult?.executiveSummary}
                  </p>
                )}
              </div>

              <button
                type="button"
                onClick={onOpenLedger}
                className="inline-flex items-center gap-1 text-xs font-semibold text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
              >
                <span>Open Full Ledger ({openFindings.length})</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>

            {/* Compact Severity Breakdown Grid */}
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5 max-w-full">
              {SEVERITY_ORDER.map((sev) => (
                <div
                  key={sev}
                  className="bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 rounded-md p-3 flex items-center justify-between gap-2"
                >
                  <SeverityIndicator severity={sev} />
                  <span className="font-mono text-sm font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                    {severityCounts[sev]}
                  </span>
                </div>
              ))}
            </div>

            {/* Brief Bulleted Vulnerability Summary */}
            {openFindings.length === 0 ? (
              <div className="p-3.5 border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/60 dark:bg-emerald-950/20 rounded-md text-xs text-emerald-800 dark:text-emerald-300">
                No open vulnerabilities were flagged in the current passive inspection scope.
              </div>
            ) : (
              <ul className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md bg-slate-50/40 dark:bg-slate-950/40">
                {openFindings.slice(0, 8).map((finding) => (
                  <li
                    key={finding.id}
                    className="p-3 sm:p-3.5 flex flex-col sm:flex-row sm:items-start justify-between gap-2 text-xs"
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityIndicator severity={finding.severity} />
                        <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {finding.cweId}
                        </span>
                        <span className="font-semibold text-slate-900 dark:text-slate-100 break-words">
                          {finding.title}
                        </span>
                      </div>
                      <p className="text-slate-600 dark:text-slate-400 leading-relaxed break-words">
                        {finding.riskSummary}
                      </p>
                    </div>
                    <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 shrink-0">
                      {finding.exploitability}
                    </span>
                  </li>
                ))}
                {openFindings.length > 8 && (
                  <li className="px-3.5 py-2.5 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    + {openFindings.length - 8} additional finding(s) documented in Ledger.
                  </li>
                )}
              </ul>
            )}
          </section>
        )}

        {/* Possible & Probabilistic Attacks Panel */}
        {(auditResult || urlReport) && (
          <ThreatModelingPanel auditResult={auditResult} urlReport={urlReport} />
        )}
      </div>
    </div>
  );
}
