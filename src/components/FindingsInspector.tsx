import { useState } from 'react';
import {
  ArrowLeft,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  FileDiff,
  Play,
  Send,
  ShieldCheck,
} from 'lucide-react';
import type {
  AuditResult,
  FollowUpMessage,
  Severity,
  VulnerabilityFinding,
} from '../types/sast';
import { ExploitabilityLabel, SeverityIndicator } from './SeverityIndicator';
import { MatrixRainCanvas, type MatrixRainIntensity } from './MatrixRainCanvas';

interface FindingsInspectorProps {
  auditResult: AuditResult | null;
  isScanning: boolean;
  rainMode?: MatrixRainIntensity;
  elapsedSeconds: number;
  error: string | null;
  selectedFinding: VulnerabilityFinding | null;
  onSelectFinding: (finding: VulnerabilityFinding | null) => void;
  onJumpToFileLine: (finding: VulnerabilityFinding, openDiff?: boolean) => void;
  onApplyPatch: (findingId: string) => void;
  onRunAudit: () => void;
  onCancelAudit: () => void;
  onDismissError: () => void;
  onAskFollowUp: (finding: VulnerabilityFinding | undefined, question: string) => Promise<void>;
  followUpHistory: FollowUpMessage[];
  isAskingFollowUp: boolean;
}

type FilterOption = 'All' | Severity | 'Patched';

export function FindingsInspector({
  auditResult,
  isScanning,
  rainMode,
  elapsedSeconds,
  error,
  selectedFinding,
  onSelectFinding,
  onJumpToFileLine,
  onApplyPatch,
  onRunAudit,
  onCancelAudit,
  onDismissError,
  onAskFollowUp,
  followUpHistory,
  isAskingFollowUp,
}: FindingsInspectorProps) {
  const [filter, setFilter] = useState<FilterOption>('All');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [question, setQuestion] = useState('');

  const handleCopyPatch = async (finding: VulnerabilityFinding) => {
    try {
      await navigator.clipboard.writeText(finding.remediationPatch);
      setCopiedId(finding.id);
      setTimeout(() => setCopiedId(null), 1800);
    } catch {
      // Clipboard API fallback ignored cleanly
    }
  };

  const handleFollowUpSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = question.trim();
    if (!trimmed || isAskingFollowUp) return;
    setQuestion('');
    await onAskFollowUp(selectedFinding ?? undefined, trimmed);
  };

  const filteredFindings = auditResult
    ? auditResult.findings.filter((f) => {
        if (filter === 'All') return true;
        if (filter === 'Patched') return Boolean(f.patched);
        return !f.patched && f.severity === filter;
      })
    : [];

  const counts = auditResult
    ? {
        All: auditResult.findings.length,
        Critical: auditResult.findings.filter((f) => !f.patched && f.severity === 'Critical').length,
        High: auditResult.findings.filter((f) => !f.patched && f.severity === 'High').length,
        Medium: auditResult.findings.filter((f) => !f.patched && f.severity === 'Medium').length,
        Patched: auditResult.findings.filter((f) => f.patched).length,
      }
    : { All: 0, Critical: 0, High: 0, Medium: 0, Patched: 0 };

  const renderContent = () => {
    if (isScanning) {
      return (
        <>
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-slate-900/80 flex items-start justify-between gap-3">
            <div>
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                Security Audit Running ({elapsedSeconds}s / 45s max)
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
                Tracing untrusted sources, authorization middleware, and exploitability paths...
              </p>
            </div>
            <button
              type="button"
              onClick={onCancelAudit}
              className="px-2.5 py-1 text-xs font-medium border border-slate-300 dark:border-slate-700 bg-white/90 dark:bg-slate-900/90 rounded text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              Cancel
            </button>
          </div>
          <div className="p-5 space-y-4">
            {[1, 2, 3, 4].map((row) => (
              <div
                key={row}
                className="p-4 border border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-slate-900/80 rounded-md space-y-2.5"
              >
                <div className="h-3 w-32 bg-slate-200 dark:bg-slate-800 rounded" />
                <div className="h-4 w-3/4 bg-slate-200 dark:bg-slate-800 rounded" />
                <div className="h-3 w-full bg-slate-100 dark:bg-slate-800/60 rounded" />
              </div>
            ))}
          </div>
        </>
      );
    }

    if (error) {
      return (
        <div className="p-5">
          <div className="p-4 border border-red-200 dark:border-red-900/70 bg-red-50/60 dark:bg-red-950/30 rounded-md space-y-3">
            <div className="text-xs font-semibold text-red-800 dark:text-red-300">
              Scan Stopped Safely
            </div>
            <p className="text-xs text-red-700 dark:text-red-300 leading-relaxed">{error}</p>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={onRunAudit}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-red-700 hover:bg-red-600 rounded transition-colors"
              >
                <Play className="w-3 h-3" aria-hidden="true" />
                <span>Retry Audit</span>
              </button>
              <button
                type="button"
                onClick={onDismissError}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-red-300 dark:border-red-800 text-red-800 dark:text-red-200 hover:bg-red-100/70 dark:hover:bg-red-950/60 rounded transition-colors"
              >
                <span>Reset Screen</span>
              </button>
            </div>
          </div>
        </div>
      );
    }

    if (!auditResult) {
      return (
        <div className="flex-1 flex flex-col justify-center p-7">
          <div className="max-w-sm space-y-4">
            <div className="w-9 h-9 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 flex items-center justify-center text-slate-700 dark:text-slate-300">
              <ShieldCheck className="w-4 h-4" aria-hidden="true" />
            </div>
            <div className="space-y-1.5">
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Ready for Contextual SAST Audit
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                Load a sample codebase, upload a project folder, or paste any source snippet in the
                editor. Sentinel evaluates real source-to-sink data flows, separates true
                exploitability from mitigated patterns, and produces drop-in patches.
              </p>
            </div>
            <ul className="space-y-1.5 text-xs text-slate-600 dark:text-slate-400 border-t border-slate-200 dark:border-slate-800 pt-3">
              <li>01. Injection, XSS, Deserialization & Unsafe Eval</li>
              <li>02. Missing Auth Middleware, IDOR & Path Traversal</li>
              <li>03. Hardcoded Secrets & Zero-Trust Patch Diffs</li>
            </ul>
            <button
              type="button"
              onClick={onRunAudit}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500 rounded-md transition-colors"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Run Security Audit</span>
            </button>
          </div>
        </div>
      );
    }

    if (selectedFinding) {
      return (
        <>
        {/* Back header */}
        <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
          <button
            type="button"
            onClick={() => onSelectFinding(null)}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100 transition-colors"
          >
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            <span>All Findings ({auditResult.findings.length})</span>
          </button>
          <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {selectedFinding.id} · {selectedFinding.cweId}
          </span>
        </div>

        {/* Finding Detail Body */}
        <div className="flex-1 p-5 space-y-5">
          {/* Title & Metadata */}
          <div className="space-y-2 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <SeverityIndicator
                severity={selectedFinding.severity}
                patched={selectedFinding.patched}
              />
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                ·
              </span>
              <ExploitabilityLabel verdict={selectedFinding.exploitability} />
            </div>
            <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100 leading-snug">
              {selectedFinding.title}
            </h3>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <button
                type="button"
                onClick={() => onJumpToFileLine(selectedFinding, false)}
                className="font-mono text-blue-600 dark:text-blue-400 hover:underline tabular-nums"
              >
                {selectedFinding.filePath}:{selectedFinding.lineStart}–{selectedFinding.lineEnd}
              </button>
              <span aria-hidden="true">·</span>
              <span>{selectedFinding.owaspCategory}</span>
            </div>
          </div>

          {/* Risk Explanation */}
          <div className="space-y-1.5">
            <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Vulnerability Risk
            </h4>
            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              {selectedFinding.riskSummary}
            </p>
          </div>

          {/* Contextual Exploitability */}
          <div className="space-y-1.5">
            <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Contextual Exploitability Assessment
            </h4>
            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              {selectedFinding.contextualAnalysis}
            </p>
          </div>

          {/* Data-Flow Trace */}
          {selectedFinding.dataFlowTrace.length > 0 && (
            <div className="space-y-2">
              <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Source-to-Sink Data Flow Trace
              </h4>
              <ol className="space-y-2 border-t border-slate-200 dark:border-slate-800 pt-2.5">
                {selectedFinding.dataFlowTrace.map((hop, idx) => (
                  <li key={idx} className="text-xs space-y-0.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-slate-800 dark:text-slate-200 tabular-nums">
                        {String(idx + 1).padStart(2, '0')}. {hop.stage}
                      </span>
                      <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                        {hop.location}
                      </span>
                    </div>
                    <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                      {hop.detail}
                    </p>
                  </li>
                ))}
              </ol>
            </div>
          )}

          {/* Production Remediation Patch */}
          <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800">
            <div className="flex items-center justify-between gap-2">
              <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Production Remediation Patch
              </h4>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleCopyPatch(selectedFinding)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                >
                  {copiedId === selectedFinding.id ? (
                    <>
                      <Check className="w-3 h-3 text-emerald-600" aria-hidden="true" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" aria-hidden="true" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => onJumpToFileLine(selectedFinding, true)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
                >
                  <FileDiff className="w-3 h-3" aria-hidden="true" />
                  <span>Open Diff</span>
                </button>
              </div>
            </div>

            <pre className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono text-[11px] leading-5 text-slate-800 dark:text-slate-200 overflow-x-auto [touch-action:pan-x_pan-y_pinch-zoom] max-w-full">
              {selectedFinding.remediationPatch}
            </pre>

            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              {selectedFinding.remediationNotes}
            </p>

            {selectedFinding.patched ? (
              <div className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400 pt-1">
                <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Applied in workspace. Re-run audit to confirm zero residual risk.</span>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => onApplyPatch(selectedFinding.id)}
                className="w-full py-2 px-3 text-xs font-semibold text-white bg-emerald-700 hover:bg-emerald-600 rounded-md transition-colors"
              >
                Apply Patch to {selectedFinding.filePath}
              </button>
            )}
          </div>

          {/* Verification Guidance */}
          <div className="space-y-1 pt-2 border-t border-slate-200 dark:border-slate-800">
            <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Verification Test
            </h4>
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              {selectedFinding.verificationGuidance}
            </p>
          </div>

          {/* Auditor Follow-up Q&A */}
          <div className="space-y-2.5 pt-3 border-t border-slate-200 dark:border-slate-800">
            <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Ask Auditor About This Finding
            </h4>
            {followUpHistory.length > 0 && (
              <div className="space-y-2.5">
                {followUpHistory.map((msg, idx) => (
                  <div
                    key={idx}
                    className={`p-2.5 rounded-md text-xs leading-relaxed ${
                      msg.role === 'user'
                        ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-slate-100'
                        : 'border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-300 whitespace-pre-wrap'
                    }`}
                  >
                    <div className="text-[11px] font-semibold text-slate-500 dark:text-slate-400 mb-1">
                      {msg.role === 'user' ? 'Security Engineer' : 'Auditor Analysis'}
                    </div>
                    {msg.content}
                  </div>
                ))}
              </div>
            )}
            <form onSubmit={handleFollowUpSubmit} className="flex items-center gap-2">
              <input
                type="text"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder="Ask about exploit PoC, bypasses, or test cases..."
                className="flex-1 min-w-0 px-3 py-1.5 text-base bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
              <button
                type="submit"
                disabled={isAskingFollowUp || !question.trim()}
                aria-label="Send security question"
                className="p-2 rounded-md bg-slate-900 text-white hover:bg-slate-800 disabled:opacity-40 dark:bg-blue-600 dark:hover:bg-blue-500 transition-colors"
              >
                <Send className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </form>
          </div>
        </div>
        </>
      );
    }

    return (
      <>
      {/* Audit Summary & Filter Bar */}
      <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="font-display text-xs font-semibold text-slate-900 dark:text-slate-100">
              Audit Findings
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
            {auditResult.filesScanned} files · {auditResult.linesScanned} lines
          </span>
        </div>

        <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
          {auditResult.executiveSummary}
        </p>

        {/* Segmented Severity Filters */}
        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md">
          {(['All', 'Critical', 'High', 'Medium', 'Patched'] as FilterOption[]).map((tab) => {
            const active = filter === tab;
            return (
              <button
                key={tab}
                type="button"
                onClick={() => setFilter(tab)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors tabular-nums whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {tab} ({counts[tab as keyof typeof counts]})
              </button>
            );
          })}
        </div>
      </div>

      {/* Findings List */}
      <div className="flex-1 divide-y divide-slate-200 dark:divide-slate-800">
        {filteredFindings.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500 dark:text-slate-400">
            No findings match the selected severity filter.
          </div>
        ) : (
          filteredFindings.map((finding) => (
            <button
              key={finding.id}
              type="button"
              onClick={() => {
                onSelectFinding(finding);
                onJumpToFileLine(finding, false);
              }}
              className="w-full text-left px-5 py-4 hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2">
                  <SeverityIndicator severity={finding.severity} patched={finding.patched} />
                  <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                    ·
                  </span>
                  <ExploitabilityLabel verdict={finding.exploitability} />
                </div>
                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                  {finding.id} · {finding.cweId}
                </span>
              </div>
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 leading-snug">
                {finding.title}
              </div>
              <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate tabular-nums">
                {finding.filePath}:{finding.lineStart}–{finding.lineEnd}
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 line-clamp-2 leading-relaxed">
                {finding.contextualAnalysis}
              </p>
            </button>
          ))
        )}
        </div>
      </>
    );
  };

  const cardRainMode: MatrixRainIntensity =
    rainMode === 'off'
      ? 'off'
      : isScanning
      ? 'overdrive'
      : rainMode === 'pulse'
      ? 'pulse'
      : 'off';

  return (
    <aside className="relative z-10 w-full max-w-full lg:w-[460px] shrink-0 border-t lg:border-t-0 lg:border-l border-slate-200 dark:border-slate-800 bg-white/88 dark:bg-slate-900/88 flex flex-col min-h-0 lg:h-full lg:overflow-y-auto [-webkit-overflow-scrolling:touch] overflow-x-hidden [touch-action:pan-y_pinch-zoom]">
      <MatrixRainCanvas mode={cardRainMode} variant="card" />
      <div className="relative z-10 flex-1 flex flex-col min-h-0">
        {renderContent()}
      </div>
    </aside>
  );
}
