import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Info,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { ExploitabilityVerdict, Severity } from '../types/sast';

interface SeverityIndicatorProps {
  severity: Severity;
  patched?: boolean;
}

export function SeverityIndicator({ severity, patched }: SeverityIndicatorProps) {
  if (patched) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap shrink-0">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>Patched</span>
      </span>
    );
  }

  switch (severity) {
    case 'Critical':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-700 dark:text-red-400 whitespace-nowrap shrink-0">
          <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Critical</span>
        </span>
      );
    case 'High':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-orange-700 dark:text-orange-400 whitespace-nowrap shrink-0">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>High</span>
        </span>
      );
    case 'Medium':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-700 dark:text-amber-400 whitespace-nowrap shrink-0">
          <AlertCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Medium</span>
        </span>
      );
    case 'Low':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-700 dark:text-sky-400 whitespace-nowrap shrink-0">
          <Info className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Low</span>
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 whitespace-nowrap shrink-0">
          <Info className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>Info</span>
        </span>
      );
  }
}

export function ExploitabilityLabel({ verdict }: { verdict: ExploitabilityVerdict }) {
  if (verdict === 'Exploitable') {
    return (
      <span className="text-xs font-medium text-red-700 dark:text-red-400 whitespace-nowrap shrink-0">
        Exploitable
      </span>
    );
  }
  if (verdict === 'Conditionally Exploitable') {
    return (
      <span className="text-xs font-medium text-amber-700 dark:text-amber-400 whitespace-nowrap shrink-0">
        Conditionally Exploitable
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap shrink-0">
      <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>Mitigated in Context</span>
    </span>
  );
}
