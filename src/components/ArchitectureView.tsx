import { useMemo, useState } from 'react';
import { CheckCircle2, Cpu, KeyRound, Play, ShieldAlert, ShieldCheck } from 'lucide-react';
import { SECRET_RULES, scanTextForSecrets } from '../security/secretScanner';
import type { AuditResult, ProjectFile, UrlScanReport } from '../types/sast';
import { ThreatModelingPanel } from './ThreatModelingPanel';

interface ArchitectureViewProps {
  auditResult: AuditResult | null;
  urlReport?: UrlScanReport | null;
  files: ProjectFile[];
  onRunAudit: () => void;
}

type ArchitectureTab = 'boundaries' | 'standards';

export function ArchitectureView({
  auditResult,
  urlReport,
  files,
  onRunAudit,
}: ArchitectureViewProps) {
  const [activeTab, setActiveTab] = useState<ArchitectureTab>(
    auditResult ? 'boundaries' : 'standards'
  );

  const secretMatches = useMemo(() => {
    return files.flatMap((file) => scanTextForSecrets(file.path, file.content));
  }, [files]);

  return (
    <div className="flex-1 min-h-0 tab-scroll-container bg-transparent p-4 sm:p-6 lg:p-8 max-w-full">
      <div className="max-w-6xl mx-auto space-y-6 min-w-0 w-full">
        {/* Section Header + Sub-View Segmented Switcher */}
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
          <div className="min-w-0">
            <h1 className="font-display text-xl font-bold text-slate-900 dark:text-slate-100">
              Architecture, CI/CD Secret Gate & Standards
            </h1>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
              Trust boundary mapping, automated secret detection pipeline, and defensive coding
              standards.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-1 p-0.5 bg-slate-200/70 dark:bg-slate-800 rounded-md max-w-full">
            <button
              type="button"
              onClick={() => setActiveTab('boundaries')}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'boundaries'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              Trust Boundaries & Trace
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('standards')}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'standards'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              CI/CD Secret Gate & Standards ({secretMatches.length})
            </button>
          </div>
        </div>

        {activeTab === 'boundaries' && !auditResult && (
          <div className="bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-10 text-center space-y-3 max-w-full">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
              Architecture & Trust Boundary Analysis Unavailable
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400 max-w-md mx-auto">
              Execute a SAST audit to map trust boundaries, zero-trust posture, prioritized
              remediation stages, and verified safe patterns.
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
        )}

        {activeTab === 'boundaries' && auditResult && (
          <div className="space-y-8">
            <section className="bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-6 space-y-4 max-w-full">
              <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
                <div className="flex flex-wrap items-center gap-2.5">
                  <h2 className="font-display text-base font-bold text-slate-900 dark:text-slate-100">
                    Zero-Trust Architectural Assessment
                  </h2>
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
                <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                  {auditResult.auditId} · {new Date(auditResult.timestamp).toLocaleString()}
                </span>
              </div>
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="space-y-1.5">
                  <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    01. Executive Risk Summary
                  </h3>
                  <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                    {auditResult.executiveSummary}
                  </p>
                </div>
                <div className="space-y-1.5">
                  <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    02. Architectural & Defense-in-Depth Posture
                  </h3>
                  <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                    {auditResult.architecturalPosture}
                  </p>
                </div>
              </div>
            </section>

            <ThreatModelingPanel auditResult={auditResult} urlReport={urlReport} />

            <section className="space-y-3">
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Trust Boundaries & Entry Points
              </h2>
              <div className="bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md max-w-full">
                <div className="overflow-x-auto [touch-action:pan-x_pan-y_pinch-zoom] max-w-full">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-xs font-semibold text-slate-600 dark:text-slate-400">
                        <th className="py-2.5 px-4 whitespace-nowrap">Boundary</th>
                        <th className="py-2.5 px-4 whitespace-nowrap">Entry Points</th>
                        <th className="py-2.5 px-4">Observed Controls</th>
                        <th className="py-2.5 px-4 whitespace-nowrap">Exposure</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                      {auditResult.trustBoundaries.map((tb, idx) => (
                        <tr key={idx}>
                          <td className="py-3 px-4 font-semibold text-slate-900 dark:text-slate-100 align-top">
                            {tb.boundary}
                          </td>
                          <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-300 align-top">
                            {tb.entryPoints.join(', ')}
                          </td>
                          <td className="py-3 px-4 text-slate-600 dark:text-slate-300 leading-relaxed align-top">
                            {tb.controlsObserved}
                          </td>
                          <td className="py-3 px-4 whitespace-nowrap align-top">
                            <span
                              className={`inline-flex items-center gap-1.5 font-medium ${
                                tb.exposureLevel === 'Exposed'
                                  ? 'text-red-700 dark:text-red-400'
                                  : tb.exposureLevel === 'Partial'
                                  ? 'text-amber-700 dark:text-amber-400'
                                  : 'text-emerald-700 dark:text-emerald-400'
                              }`}
                            >
                              {tb.exposureLevel === 'Hardened' ? (
                                <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                              ) : (
                                <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                              )}
                              <span>{tb.exposureLevel}</span>
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </section>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 max-w-full">
              <section className="bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-5 space-y-4 max-w-full min-w-0">
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                  Prioritized Remediation Roadmap
                </h2>
                <div className="divide-y divide-slate-200 dark:divide-slate-800">
                  {auditResult.remediationRoadmap.map((item, idx) => (
                    <div key={idx} className="py-3 first:pt-0 last:pb-0 space-y-1">
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                          {item.priority}
                        </span>
                        <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                          {item.targetFiles.join(', ')}
                        </span>
                      </div>
                      <div className="text-xs font-medium text-slate-900 dark:text-slate-100">
                        {item.action}
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                        {item.rationale}
                      </p>
                    </div>
                  ))}
                </div>
              </section>

              <section className="bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-5 space-y-4 max-w-full min-w-0">
                <div>
                  <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                    Verified Mitigated Patterns (False-Positive Suppression)
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Sensitive sinks verified safe in context via data-flow analysis rather than
                    flagged blindly.
                  </p>
                </div>
                {auditResult.suppressedPatterns.length === 0 ? (
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    No mitigated sink patterns observed in the scanned files.
                  </p>
                ) : (
                  <div className="divide-y divide-slate-200 dark:divide-slate-800">
                    {auditResult.suppressedPatterns.map((sp, idx) => (
                      <div key={idx} className="py-3 first:pt-0 last:pb-0 space-y-1">
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <span className="font-mono text-slate-800 dark:text-slate-200">
                            {sp.filePath}:{sp.line}
                          </span>
                          <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400 font-medium">
                            <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>Verified Safe</span>
                          </span>
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {sp.pattern}
                        </div>
                        <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                          {sp.reasonMitigated}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>
          </div>
        )}

        {activeTab === 'standards' && (
          <div className="space-y-8">
            {/* Live Deterministic Workspace Secret Scanner */}
            <section className="bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-6 space-y-4 max-w-full">
              <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
                <div className="flex items-center gap-2.5">
                  <KeyRound className="w-4 h-4 text-slate-700 dark:text-slate-300" aria-hidden="true" />
                  <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                    CI/CD Secret Scan Gate — Live Workspace Check
                  </h2>
                </div>
                <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                  {SECRET_RULES.length} rules active · {files.length} workspace files
                </span>
              </div>

              {secretMatches.length === 0 ? (
                <div className="flex items-center gap-2 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                  <ShieldCheck className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span>
                    Pass: Zero hardcoded API keys, credentials, or private keys detected in current
                    workspace files.
                  </span>
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="flex items-center gap-2 text-xs font-semibold text-red-700 dark:text-red-400">
                    <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span>
                      Pipeline Gate Failure Simulation: {secretMatches.length} hardcoded secret(s)
                      detected in active workspace
                    </span>
                  </div>
                  <div className="border border-slate-200 dark:border-slate-800 rounded-md max-w-full">
                    <div className="overflow-x-auto [touch-action:pan-x_pan-y_pinch-zoom] max-w-full">
                      <table className="w-full text-left border-collapse text-xs">
                        <thead>
                          <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-600 dark:text-slate-400 font-semibold">
                            <th className="py-2 px-3 whitespace-nowrap">Rule</th>
                            <th className="py-2 px-3 whitespace-nowrap">Severity</th>
                            <th className="py-2 px-3 whitespace-nowrap">Location</th>
                            <th className="py-2 px-3 whitespace-nowrap">Redacted Match</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                          {secretMatches.map((m, idx) => (
                            <tr key={idx}>
                              <td className="py-2 px-3 font-medium text-slate-900 dark:text-slate-100">
                                <span className="font-mono text-slate-500 dark:text-slate-400 mr-2">
                                  {m.ruleId}
                                </span>
                                {m.ruleName}
                              </td>
                              <td className="py-2 px-3 font-semibold text-red-700 dark:text-red-400">
                                {m.severity}
                              </td>
                              <td className="py-2 px-3 font-mono text-slate-700 dark:text-slate-300 tabular-nums">
                                {m.filePath}:{m.line}:{m.column}
                              </td>
                              <td className="py-2 px-3 font-mono text-slate-600 dark:text-slate-400">
                                {m.redactedMatch}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              )}

              <div className="pt-2 text-xs text-slate-600 dark:text-slate-400 space-y-2">
                <p>
                  Configured in{' '}
                  <code className="font-mono text-slate-800 dark:text-slate-200">
                    .github/workflows/security-secret-scan.yml
                  </code>{' '}
                  and{' '}
                  <code className="font-mono text-slate-800 dark:text-slate-200">
                    scripts/scan-secrets.ts
                  </code>
                  . Runs{' '}
                  <code className="font-mono text-slate-800 dark:text-slate-200">
                    npm run security:scan-secrets
                  </code>{' '}
                  on every push and pull request, emitting exact file/line annotations and failing
                  with exit code 1 if any secret is matched.
                </p>
              </div>
            </section>

            {/* Secure Coding Standards & Input Validation Matrix */}
            <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md p-5 space-y-3">
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                  Stack Secure Coding Standards
                </h2>
                <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  <div className="py-3 first:pt-0 space-y-1">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      01. Authentication & Constant-Time Verification
                    </div>
                    <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                      Hash credentials with Argon2id or <code className="font-mono">crypto.scrypt</code>{' '}
                      plus 16-byte random salts. Compare tokens and HMACs exclusively via{' '}
                      <code className="font-mono">crypto.timingSafeEqual</code>; issue short-lived
                      <code className="font-mono">HttpOnly; Secure; SameSite=Strict</code> cookies.
                    </p>
                  </div>
                  <div className="py-3 space-y-1">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      02. Authorization & Zero-Trust Enforcement
                    </div>
                    <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                      Enforce deny-by-default <code className="font-mono">requireAuth</code> and RBAC /
                      ownership middleware before every sensitive mutation. Never derive roles or
                      tenant IDs from <code className="font-mono">req.body</code> or{' '}
                      <code className="font-mono">req.query</code>.
                    </p>
                  </div>
                  <div className="py-3 space-y-1">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      03. Detailed, Non-Revealing Error Handling
                    </div>
                    <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                      Attach <code className="font-mono">crypto.randomUUID()</code> correlation IDs (
                      <code className="font-mono">X-Request-Id</code>) to every request. Log full
                      diagnostics server-side while returning sanitized error messages and reference
                      IDs to clients.
                    </p>
                  </div>
                  <div className="py-3 last:pb-0 space-y-1">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      04. Strong Cryptographic Algorithms
                    </div>
                    <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                      Standardize on <code className="font-mono">AES-256-GCM</code>,{' '}
                      <code className="font-mono">SHA-256</code> / <code className="font-mono">HMAC-SHA256</code>,
                      and <code className="font-mono">crypto.randomBytes</code>. Ban MD5, SHA-1,
                      AES-ECB, and <code className="font-mono">Math.random()</code>.
                    </p>
                  </div>
                </div>
              </div>

              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md p-5 space-y-3">
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                  Validated Entry Points & Sanitizers
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Implemented in{' '}
                  <code className="font-mono text-slate-700 dark:text-slate-300">
                    src/security/validation.ts
                  </code>{' '}
                  and enforced across Express routes and UI forms.
                </p>
                <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  <div className="py-2.5 first:pt-0 space-y-1">
                    <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      validateSafeFilePath(rawPath)
                    </div>
                    <p className="text-slate-600 dark:text-slate-400">
                      Normalizes slashes, strips control bytes, and rejects <code className="font-mono">..</code>,{' '}
                      <code className="font-mono">.</code>, and absolute path escapes on file creation
                      and uploads.
                    </p>
                  </div>
                  <div className="py-2.5 space-y-1">
                    <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      sanitizePlainText(raw, maxLength, allowNewlines)
                    </div>
                    <p className="text-slate-600 dark:text-slate-400">
                      Normalizes Unicode NFC, removes null bytes and ASCII control characters, and
                      enforces strict length caps on context and Q&A fields.
                    </p>
                  </div>
                  <div className="py-2.5 space-y-1">
                    <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      validateSafeHttpUrl(rawUrl) & escapeHtml(raw)
                    </div>
                    <p className="text-slate-600 dark:text-slate-400">
                      Blocks <code className="font-mono">javascript:</code>/XSS schemes and internal
                      SSRF targets (<code className="font-mono">127.0.0.1</code>,{' '}
                      <code className="font-mono">169.254.169.254</code>, RFC1918) and encodes HTML
                      entities.
                    </p>
                  </div>
                  <div className="py-2.5 last:pb-0 space-y-1">
                    <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      validateAuditPayload / validateFollowUpPayload
                    </div>
                    <p className="text-slate-600 dark:text-slate-400">
                      Enforces <code className="font-mono">application/json</code>, file count caps
                      (50), 350KB bundle bounds, and enum allowlists on{' '}
                      <code className="font-mono">POST /api/*</code>.
                    </p>
                  </div>
                </div>
              </div>
            </section>
          </div>
        )}
      </div>
    </div>
  );
}
