import { useMemo } from 'react';
import { ArrowDownRight, ArrowRight, ShieldCheck, Swords } from 'lucide-react';
import { synthesizeThreatModel } from '../security/threatModelingEngine';
import type { AuditResult, UrlScanReport } from '../types/sast';
import { SeverityIndicator } from './SeverityIndicator';

interface ThreatModelingPanelProps {
  auditResult: AuditResult | null;
  urlReport?: UrlScanReport | null;
}

export function ThreatModelingPanel({
  auditResult,
  urlReport,
}: ThreatModelingPanelProps) {
  const attackPaths = useMemo(
    () => synthesizeThreatModel(auditResult, urlReport),
    [auditResult, urlReport]
  );

  if (!auditResult && !urlReport) {
    return null;
  }

  return (
    <section
      aria-label="Attack Vector Intelligence and Threat Modeling"
      className="bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-md p-4 sm:p-6 space-y-5 max-w-full min-w-0"
    >
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-4">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-2">
            <Swords className="w-4 h-4 shrink-0 text-slate-700 dark:text-slate-300" aria-hidden="true" />
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-slate-100">
              Attack Vector Intelligence & Threat Modeling
            </h2>
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed max-w-3xl">
            Synthesizes discovered weaknesses into probable adversary kill chains and pairs each
            path with exact defensive countermeasures required to break exploitation.
          </p>
        </div>

        <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums shrink-0">
          {attackPaths.length} modeled {attackPaths.length === 1 ? 'chain' : 'chains'}
        </span>
      </div>

      {/* Clean Hardened State when zero open chains remain */}
      {attackPaths.length === 0 ? (
        <div className="p-4 border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/50 dark:bg-emerald-950/20 rounded-md space-y-1.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-emerald-700 dark:text-emerald-400">
            <ShieldCheck className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>No Active Multi-Step Kill Chains Detected</span>
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            All identified vulnerabilities in the current scope are either remediated or isolated
            without an unmitigated escalation path. Re-run audits after adding routes, secrets, or
            external endpoints to continuously verify zero-trust posture.
          </p>
        </div>
      ) : (
        <div className="space-y-6 max-w-full min-w-0">
          {attackPaths.map((path, pathIdx) => (
            <article
              key={path.id}
              className="border border-slate-200 dark:border-slate-800 rounded-md p-4 sm:p-5 space-y-5 bg-slate-50/60 dark:bg-slate-950/50 max-w-full min-w-0"
            >
              {/* Path Header */}
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3.5">
                <div className="space-y-1.5 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <SeverityIndicator severity={path.overallRisk} />
                    <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                      ·
                    </span>
                    <span
                      className={`font-mono font-semibold tabular-nums ${
                        path.probability === 'High'
                          ? 'text-red-700 dark:text-red-400'
                          : path.probability === 'Moderate'
                          ? 'text-amber-700 dark:text-amber-400'
                          : 'text-slate-600 dark:text-slate-300'
                      }`}
                    >
                      {path.probability} Probability ({path.probabilityScore}%)
                    </span>
                    <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                      ·
                    </span>
                    <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                      {path.id}
                    </span>
                    <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                      ·
                    </span>
                    <span className="font-medium text-slate-600 dark:text-slate-300">
                      {path.chainType}
                    </span>
                  </div>
                  <h3 className="font-display text-sm sm:text-base font-semibold text-slate-900 dark:text-slate-100 leading-snug">
                    {String(pathIdx + 1).padStart(2, '0')}. {path.title}
                  </h3>
                  <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                    {path.narrativeSummary}
                  </p>
                  <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400 leading-relaxed">
                    <span className="font-semibold text-slate-700 dark:text-slate-300">Preconditions:</span>{' '}
                    {path.preconditions}
                  </p>
                </div>

                {path.linkedFindingIds.length > 0 && (
                  <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums break-words max-w-full">
                    Correlated: {path.linkedFindingIds.join(', ')}
                  </div>
                )}
              </div>

              {/* Kill-Chain Flow Overview Bar */}
              <div className="flex flex-wrap items-center gap-1.5 text-xs font-mono text-slate-700 dark:text-slate-300">
                {path.killChain.map((stage, idx) => (
                  <span key={stage.stepNumber} className="inline-flex items-center gap-1.5">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">
                      {stage.phase}
                    </span>
                    {idx < path.killChain.length - 1 && (
                      <ArrowRight
                        className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0"
                        aria-hidden="true"
                      />
                    )}
                  </span>
                ))}
              </div>

              {/* Kill-Chain Steps Grid */}
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 max-w-full min-w-0">
                {path.killChain.map((stage) => (
                  <div
                    key={stage.stepNumber}
                    className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md p-3.5 space-y-2 min-w-0"
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono font-semibold text-slate-500 dark:text-slate-400 tabular-nums">
                        Step {stage.stepNumber}
                      </span>
                      <span className="font-semibold text-slate-900 dark:text-slate-100 text-right">
                        {stage.phase}
                      </span>
                    </div>
                    <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                      {stage.technique}
                    </p>
                    <div className="pt-2 border-t border-slate-100 dark:border-slate-800 font-mono text-[11px] text-slate-500 dark:text-slate-400 break-words">
                      {stage.evidence}
                    </div>
                  </div>
                ))}
              </div>

              {/* Defensive Remediation Countermeasures directly beneath the attack path */}
              <div className="border-t border-slate-200 dark:border-slate-800 pt-4 space-y-3">
                <div className="flex items-center gap-2 text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                  <ShieldCheck className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span>Defensive Countermeasures to Break This Kill Chain</span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 max-w-full min-w-0">
                  {path.countermeasures.map((cm, idx) => (
                    <div
                      key={idx}
                      className="bg-white dark:bg-slate-900 border border-emerald-200/80 dark:border-emerald-900/60 rounded-md p-3.5 space-y-1.5 min-w-0"
                    >
                      <div className="flex items-center gap-1.5 font-mono text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
                        <ArrowDownRight className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        <span>{cm.breaksPhase}</span>
                      </div>
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {cm.control}
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed break-words">
                        {cm.implementation}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            </article>
          ))}
        </div>
      )}
    </section>
  );
}
