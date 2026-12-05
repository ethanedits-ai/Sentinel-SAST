import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Cookie,
  Globe,
  Loader2,
  Lock,
  Play,
  ShieldAlert,
  Swords,
} from 'lucide-react';
import type { UrlScanReport } from '../types/sast';
import { SeverityIndicator } from './SeverityIndicator';
import { MatrixRainCanvas } from './MatrixRainCanvas';

interface LiveUrlTargetViewProps {
  targetUrl: string;
  onChangeTargetUrl: (url: string) => void;
  onRunUrlScan: (overrideUrl?: string) => void;
  onCancelScan: () => void;
  onDismissError: () => void;
  isScanning: boolean;
  elapsedSeconds: number;
  error: string | null;
  report: UrlScanReport | null;
  findingsCount: number;
  onOpenLedger: () => void;
  onOpenThreatIntel: () => void;
}

const SAMPLE_TARGETS = [
  { label: 'example.com', url: 'https://example.com' },
  { label: 'github.com', url: 'https://github.com' },
  { label: 'api.github.com', url: 'https://api.github.com' },
];

export function LiveUrlTargetView({
  targetUrl,
  onChangeTargetUrl,
  onRunUrlScan,
  onCancelScan,
  onDismissError,
  isScanning,
  elapsedSeconds,
  error,
  report,
  findingsCount,
  onOpenLedger,
  onOpenThreatIntel,
}: LiveUrlTargetViewProps) {
  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetUrl.trim() || isScanning) return;
    onRunUrlScan(targetUrl.trim());
  };

  return (
    <div className="relative flex-1 min-h-0 tab-scroll-container bg-transparent p-4 sm:p-6 lg:p-8 max-w-full">
      <div className="relative z-10 max-w-6xl mx-auto space-y-6 min-w-0 w-full">
        {/* Target Input Bar */}
        <section className="relative overflow-hidden bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-4 sm:p-5 max-w-full">
          <MatrixRainCanvas active={isScanning} variant="card" />
          <div className="relative z-10 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <Globe className="w-4 h-4 text-slate-600 dark:text-slate-400" aria-hidden="true" />
                  <h1 className="font-display text-lg font-bold text-slate-900 dark:text-slate-100">
                    Live URL Target Posture Scanner
                  </h1>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 max-w-2xl leading-relaxed">
                  Non-destructive passive inspection across live HTTP response telemetry, DNS/IP
                  resolution, TLS/X.509 certificates, cookie flags, security headers, and exposure
                  checks. Private/loopback IPs, non-web ports, and internal metadata targets are
                  strictly blocked by SSRF guardrails.
                </p>
              </div>

              {report && (
                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={onOpenThreatIntel}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-300 border border-emerald-300 dark:border-emerald-800 bg-emerald-50/70 dark:bg-emerald-950/40 rounded-md hover:bg-emerald-100/70 dark:hover:bg-emerald-950/70 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Swords className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Vulnerability Brief & Attack Vectors</span>
                    <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                  <button
                    type="button"
                    onClick={onOpenLedger}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-blue-700 dark:text-blue-400 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <span>Ledger ({findingsCount})</span>
                    <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                </div>
              )}
            </div>

            <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5">
              <label htmlFor="live-url-input" className="sr-only">
                Target website or URL
              </label>
              <input
                id="live-url-input"
                type="text"
                inputMode="url"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                value={targetUrl}
                onChange={(e) => onChangeTargetUrl(e.target.value)}
                placeholder="example.com or https://example.com"
                className="flex-1 min-w-0 w-full px-3.5 py-2 text-base font-mono bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
              {isScanning ? (
                <button
                  type="button"
                  onClick={onCancelScan}
                  className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 bg-white dark:bg-slate-800 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                  <span>Cancel ({elapsedSeconds}s / 45s)</span>
                </button>
              ) : (
                <button
                  type="submit"
                  disabled={!targetUrl.trim()}
                  className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-40 dark:bg-blue-600 dark:hover:bg-blue-500 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer touch-manipulation"
                >
                  <Play className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Scan Target URL</span>
                </button>
              )}
            </form>

            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span>Public examples:</span>
              {SAMPLE_TARGETS.map((sample) => (
                <button
                  key={sample.url}
                  type="button"
                  disabled={isScanning}
                  onClick={() => {
                    onChangeTargetUrl(sample.url);
                    onRunUrlScan(sample.url);
                  }}
                  className="font-mono text-blue-600 dark:text-blue-400 hover:underline disabled:opacity-40 cursor-pointer"
                >
                  {sample.label}
                </button>
              ))}
            </div>
          </div>
        </section>

        {/* Error State */}
        {error && (
          <div className="p-4 border border-red-200 dark:border-red-900/70 bg-red-50/60 dark:bg-red-950/30 rounded-md flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-red-700 dark:text-red-300">{error}</div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => onRunUrlScan(targetUrl.trim())}
                className="px-3 py-1.5 text-xs font-semibold text-white bg-red-700 hover:bg-red-600 rounded cursor-pointer"
              >
                Retry Scan
              </button>
              <button
                type="button"
                onClick={onDismissError}
                className="px-3 py-1.5 text-xs font-medium border border-red-300 dark:border-red-800 text-red-800 dark:text-red-200 rounded cursor-pointer"
              >
                Dismiss
              </button>
            </div>
          </div>
        )}

        {/* Scanning Skeleton */}
        {isScanning && (
          <div className="relative overflow-hidden bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-5 max-w-full">
            <MatrixRainCanvas active={isScanning} variant="card" />
            <div className="relative z-10 space-y-3">
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                Inspecting DNS, TLS Certificate, Live HTTP Headers, Cookies & Passive Endpoints ({elapsedSeconds}s / 45s max)...
              </div>
              <div className="space-y-2.5">
                <div className="h-4 w-2/3 bg-slate-200/90 dark:bg-slate-800/90 rounded" />
                <div className="h-4 w-full bg-slate-100/90 dark:bg-slate-800/60 rounded" />
                <div className="h-4 w-5/6 bg-slate-100/90 dark:bg-slate-800/60 rounded" />
              </div>
            </div>
          </div>
        )}

        {/* Populated Live URL Report */}
        {!isScanning && report && (
          <div className="space-y-6 max-w-full min-w-0 pb-6">
            {/* Live Response & Network Telemetry */}
            <section className="bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-4 sm:p-5 space-y-4 max-w-full min-w-0">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
                <div className="flex items-center gap-2 min-w-0">
                  <Activity className="w-4 h-4 shrink-0 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
                  <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Live Endpoint & Network Telemetry
                  </h2>
                </div>
                <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                  {report.latencyMs !== undefined ? `${report.latencyMs}ms · ` : ''}
                  HTTP {report.httpStatus}
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 text-xs min-w-0">
                <div className="min-w-0">
                  <div className="text-slate-500 dark:text-slate-400">Page Title / Metadata</div>
                  <div className="font-mono font-medium text-slate-900 dark:text-slate-100 break-words mt-0.5">
                    {report.pageMetadata?.title || 'No HTML <title>'}
                  </div>
                  {report.pageMetadata?.generator && (
                    <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 break-all">
                      Generator: {report.pageMetadata.generator}
                    </div>
                  )}
                </div>

                <div className="min-w-0">
                  <div className="text-slate-500 dark:text-slate-400">Resolved Public IP(s)</div>
                  <div className="font-mono font-medium text-slate-900 dark:text-slate-100 break-all mt-0.5">
                    {report.resolvedIps && report.resolvedIps.length > 0
                      ? report.resolvedIps.join(', ')
                      : 'Resolved via upstream edge'}
                  </div>
                  {report.redirectChain && report.redirectChain.length > 0 && (
                    <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 break-all">
                      Redirects: {report.redirectChain.length} hop(s) ({report.redirectChain.map((r) => `HTTP ${r.status}`).join(' -> ')})
                    </div>
                  )}
                </div>

                <div className="min-w-0">
                  <div className="text-slate-500 dark:text-slate-400">Server & Content Profile</div>
                  <div className="font-mono font-medium text-slate-900 dark:text-slate-100 break-all mt-0.5">
                    {report.pageMetadata?.serverHeader || 'Server header hidden'}
                    {report.pageMetadata?.poweredBy ? ` · ${report.pageMetadata.poweredBy}` : ''}
                  </div>
                  <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 break-all">
                    {report.pageMetadata?.contentType || 'Unknown Content-Type'}
                    {report.pageMetadata?.contentLength ? ` · ${report.pageMetadata.contentLength} B` : ''}
                  </div>
                </div>
              </div>
            </section>

            {/* TLS & Certificate Card */}
            <section className="bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-4 sm:p-5 space-y-4 max-w-full min-w-0">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
                <div className="flex items-center gap-2 min-w-0">
                  <Lock className="w-4 h-4 shrink-0 text-slate-600 dark:text-slate-400" aria-hidden="true" />
                  <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                    SSL / TLS Certificate & Cipher Inspection
                  </h2>
                </div>
                <div className="flex items-center gap-2 text-xs max-w-full">
                  {report.tls.enabled && report.tls.authorized ? (
                    <span className="inline-flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      <span>Trusted Certificate Chain</span>
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1.5 font-semibold text-red-700 dark:text-red-400 break-words">
                      <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      <span>{report.tls.authorizationError || 'TLS Inactive'}</span>
                    </span>
                  )}
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs min-w-0">
                <div className="min-w-0">
                  <div className="text-slate-500 dark:text-slate-400">Final Endpoint</div>
                  <div className="font-mono font-medium text-slate-900 dark:text-slate-100 break-all mt-0.5">
                    {report.finalUrl} (HTTP {report.httpStatus})
                  </div>
                </div>
                <div className="min-w-0">
                  <div className="text-slate-500 dark:text-slate-400">Protocol & Cipher</div>
                  <div className="font-mono font-medium text-slate-900 dark:text-slate-100 break-all mt-0.5">
                    {report.tls.protocol} · {report.tls.cipherName}
                  </div>
                </div>
                <div className="min-w-0">
                  <div className="text-slate-500 dark:text-slate-400">Certificate Expiration</div>
                  <div className="font-mono font-medium text-slate-900 dark:text-slate-100 tabular-nums break-words mt-0.5">
                    {report.tls.validTo}
                    {report.tls.daysRemaining !== null && (
                      <span className="text-slate-500 dark:text-slate-400">
                        {' '}
                        ({report.tls.daysRemaining}d left)
                      </span>
                    )}
                  </div>
                </div>
                <div className="min-w-0">
                  <div className="text-slate-500 dark:text-slate-400">Subject & Issuer</div>
                  <div className="font-mono font-medium text-slate-900 dark:text-slate-100 break-all mt-0.5">
                    {report.tls.subject} · {report.tls.issuer}
                  </div>
                </div>
              </div>
            </section>

            {/* Cookie Security Flags Audit */}
            {report.cookieChecks && report.cookieChecks.length > 0 && (
              <section className="space-y-2.5 max-w-full min-w-0">
                <div className="flex items-center gap-2">
                  <Cookie className="w-4 h-4 shrink-0 text-slate-600 dark:text-slate-400" aria-hidden="true" />
                  <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Response Cookie Security Flags ({report.cookieChecks.length})
                  </h2>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 max-w-full">
                  {report.cookieChecks.map((ck) => (
                    <div
                      key={ck.name}
                      className="bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-3.5 text-xs space-y-1.5 min-w-0"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 break-all">
                          {ck.name}
                        </span>
                        <SeverityIndicator severity={ck.severity} patched={!ck.issue} />
                      </div>
                      <div className="font-mono text-[11px] text-slate-600 dark:text-slate-300">
                        HttpOnly: {ck.httpOnly ? 'Yes' : 'No'} · Secure: {ck.secure ? 'Yes' : 'No'} · SameSite: {ck.sameSite}
                      </div>
                      {ck.issue && (
                        <div className="text-amber-700 dark:text-amber-400 font-medium">
                          {ck.issue}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* Security Headers Analysis */}
            <section className="space-y-2.5 max-w-full min-w-0">
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                HTTP Security Headers Analysis
              </h2>

              {/* Mobile Stacked Cards */}
              <div className="md:hidden space-y-2.5 max-w-full">
                {report.headers.map((h) => (
                  <div
                    key={h.header}
                    className="w-full max-w-full bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-3.5 space-y-2 text-xs min-w-0"
                  >
                    <div className="flex items-start justify-between gap-2 min-w-0">
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 break-all min-w-0">
                        {h.header}
                      </span>
                      <div className="flex items-center gap-2 shrink-0">
                        <span
                          className={
                            h.status === 'Pass'
                              ? 'font-semibold text-emerald-700 dark:text-emerald-400'
                              : h.status === 'Warning'
                              ? 'font-semibold text-amber-700 dark:text-amber-400'
                              : 'font-semibold text-red-700 dark:text-red-400'
                          }
                        >
                          {h.status}
                        </span>
                        <SeverityIndicator severity={h.severity} patched={h.status === 'Pass'} />
                      </div>
                    </div>
                    <div className="font-mono text-[11px] text-slate-600 dark:text-slate-300 break-all">
                      {h.observedValue}
                    </div>
                    <p className="text-slate-600 dark:text-slate-400 leading-relaxed break-words">
                      {h.recommendation}
                    </p>
                  </div>
                ))}
              </div>

              {/* Desktop Table */}
              <div className="hidden md:block bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md max-w-full">
                <div className="overflow-x-auto [touch-action:pan-x_pan-y_pinch-zoom] max-w-full">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 font-semibold text-slate-600 dark:text-slate-400">
                        <th className="py-2.5 px-4 whitespace-nowrap">Header</th>
                        <th className="py-2.5 px-4 whitespace-nowrap">Status</th>
                        <th className="py-2.5 px-4 whitespace-nowrap">Severity</th>
                        <th className="py-2.5 px-4">Observed Value</th>
                        <th className="py-2.5 px-4">Remediation Advice</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {report.headers.map((h) => (
                        <tr key={h.header}>
                          <td className="py-3 px-4 font-mono font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap align-top">
                            {h.header}
                          </td>
                          <td className="py-3 px-4 whitespace-nowrap align-top font-medium">
                            <span
                              className={
                                h.status === 'Pass'
                                  ? 'text-emerald-700 dark:text-emerald-400'
                                  : h.status === 'Warning'
                                  ? 'text-amber-700 dark:text-amber-400'
                                  : 'text-red-700 dark:text-red-400'
                              }
                            >
                              {h.status}
                            </span>
                          </td>
                          <td className="py-3 px-4 whitespace-nowrap align-top">
                            <SeverityIndicator severity={h.severity} patched={h.status === 'Pass'} />
                          </td>
                          <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-300 break-all align-top max-w-xs">
                            {h.observedValue}
                          </td>
                          <td className="py-3 px-4 text-slate-600 dark:text-slate-300 leading-relaxed align-top">
                            {h.recommendation}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </section>

            {/* All Live Observed HTTP Response Headers */}
            {report.observedHeaders && report.observedHeaders.length > 0 && (
              <section className="space-y-2.5 max-w-full min-w-0">
                <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                  All Observed Live HTTP Response Headers ({report.observedHeaders.length})
                </h2>
                <div className="bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md divide-y divide-slate-200 dark:divide-slate-800 max-w-full">
                  {report.observedHeaders.map((hdr) => (
                    <div
                      key={hdr.name}
                      className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-4 text-xs font-mono min-w-0"
                    >
                      <span className="font-semibold text-emerald-700 dark:text-emerald-400 sm:w-56 shrink-0 break-all">
                        {hdr.name}
                      </span>
                      <span className="text-slate-700 dark:text-slate-300 break-all min-w-0">
                        {hdr.value}
                      </span>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* Passive Misconfiguration Probes */}
            <section className="space-y-2.5 max-w-full min-w-0">
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                Common Misconfiguration & Policy Checks (Non-Destructive GET)
              </h2>

              {/* Mobile Stacked Probe Cards */}
              <div className="md:hidden space-y-2.5 max-w-full">
                {report.probes.map((probe) => (
                  <div
                    key={probe.path}
                    className="w-full max-w-full bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-3.5 space-y-1.5 text-xs min-w-0"
                  >
                    <div className="flex items-start justify-between gap-2 min-w-0">
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 break-all min-w-0">
                        {probe.path}
                      </span>
                      <div className="flex items-center gap-2 shrink-0">
                        <span className="font-mono text-slate-600 dark:text-slate-300 tabular-nums whitespace-nowrap">
                          {probe.httpStatus !== null ? `HTTP ${probe.httpStatus}` : 'Timeout'}
                        </span>
                        <SeverityIndicator
                          severity={probe.severity}
                          patched={!probe.exposed && probe.severity === 'Info'}
                        />
                      </div>
                    </div>
                    <p className="text-slate-600 dark:text-slate-300 leading-relaxed break-words">
                      <span className="font-medium text-slate-800 dark:text-slate-200">
                        {probe.label}:{' '}
                      </span>
                      {probe.summary}
                    </p>
                  </div>
                ))}
              </div>

              {/* Desktop Table */}
              <div className="hidden md:block bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md max-w-full">
                <div className="overflow-x-auto [touch-action:pan-x_pan-y_pinch-zoom] max-w-full">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 font-semibold text-slate-600 dark:text-slate-400">
                        <th className="py-2.5 px-4 whitespace-nowrap">Endpoint Path</th>
                        <th className="py-2.5 px-4 whitespace-nowrap">HTTP Status</th>
                        <th className="py-2.5 px-4 whitespace-nowrap">Severity</th>
                        <th className="py-2.5 px-4">Result & Assessment</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {report.probes.map((probe) => (
                        <tr key={probe.path}>
                          <td className="py-3 px-4 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap align-top">
                            {probe.path}
                          </td>
                          <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-300 tabular-nums whitespace-nowrap align-top">
                            {probe.httpStatus !== null ? `HTTP ${probe.httpStatus}` : 'Timeout'}
                          </td>
                          <td className="py-3 px-4 whitespace-nowrap align-top">
                            <SeverityIndicator severity={probe.severity} patched={!probe.exposed && probe.severity === 'Info'} />
                          </td>
                          <td className="py-3 px-4 text-slate-600 dark:text-slate-300 leading-relaxed align-top">
                            <span className="font-medium text-slate-800 dark:text-slate-200">
                              {probe.label}:{' '}
                            </span>
                            {probe.summary}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </section>
          </div>
        )}
      </div>
    </div>
  );
}
