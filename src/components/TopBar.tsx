import { useState } from 'react';
import { Binary, Loader2, Play } from 'lucide-react';
import type { MatrixMode, WorkspaceView } from '../types/sast';
import { PixelMascot } from './PixelMascot';

interface TopBarProps {
  activeView: WorkspaceView;
  onChangeView: (view: WorkspaceView) => void;
  onRunAudit: () => void;
  isScanning: boolean;
  elapsedSeconds: number;
  scanMode: 'code' | 'url';
  canRunAudit: boolean;
  matrixMode: MatrixMode;
  onCycleMatrixMode: () => void;
}

const NAV_ITEMS: Array<{ id: WorkspaceView; label: string }> = [
  { id: 'workbench', label: 'Workbench' },
  { id: 'ledger', label: 'Ledger' },
  { id: 'architecture', label: 'Architecture' },
  { id: 'threats', label: 'Threat Intel' },
  { id: 'hardware', label: 'Hardware' },
  { id: 'microboard', label: 'Micro-Board' },
  { id: 'export', label: 'Export' },
];

const MATRIX_LABELS: Record<MatrixMode, string> = {
  ambient: 'Ambient',
  overdrive: 'Overdrive',
  off: 'Off',
};

export function TopBar({
  activeView,
  onChangeView,
  onRunAudit,
  isScanning,
  elapsedSeconds,
  scanMode,
  canRunAudit,
  matrixMode,
  onCycleMatrixMode,
}: TopBarProps) {
  const [mascotVariant, setMascotVariant] = useState<'luigi' | 'mario'>('luigi');

  return (
    <header className="relative z-10 min-h-14 py-2 shrink-0 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 px-2.5 sm:px-5 lg:px-5 xl:px-6 flex flex-wrap lg:flex-nowrap items-center justify-between gap-x-2 xl:gap-x-4 gap-y-2 max-w-full">
      {/* Zone 1: 8-bit mascot + Cyberpunk bit-style hacker wordmark & creator sub-line */}
      <div className="inline-flex items-center gap-1.5 sm:gap-2 shrink-0 min-w-0">
        <button
          type="button"
          onClick={() =>
            setMascotVariant((prev) => (prev === 'luigi' ? 'mario' : 'luigi'))
          }
          title="8-bit Sentinel Hero — click to swap Luigi Emerald / Mario Crimson palette"
          aria-label={`8-bit mascot (${mascotVariant === 'luigi' ? 'Emerald' : 'Crimson'} mode). Click to swap palette.`}
          className="inline-flex items-center justify-center p-0.5 rounded hover:-translate-y-0.5 active:-translate-y-1 transition-transform duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 cursor-pointer touch-manipulation select-none shrink-0"
        >
          <PixelMascot variant={mascotVariant} isScanning={isScanning} />
        </button>

        <a
          href="#workbench"
          onClick={(e) => {
            e.preventDefault();
            onChangeView('workbench');
          }}
          className="inline-flex flex-col items-start justify-center shrink-0 min-w-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 rounded py-0.5"
        >
          <span className="font-hacker text-xs sm:text-base font-bold tracking-wider leading-none text-emerald-700 dark:text-emerald-400 dark:drop-shadow-[0_0_8px_rgba(16,185,129,0.45)] whitespace-nowrap">
            Sentinel S.A.S.T.
          </span>
          <span className="font-hacker text-[8px] sm:text-[10px] tracking-wide leading-none mt-1 text-emerald-600/90 dark:text-emerald-300/85 dark:drop-shadow-[0_0_6px_rgba(16,185,129,0.3)] whitespace-nowrap">
            By: EthanEditsEverything
          </span>
        </a>
      </div>

      {/* Zone 2: Clean single-line text navigation links */}
      <nav
        aria-label="Primary sections"
        className="hidden md:flex items-center gap-2 xl:gap-4 min-w-0 order-3 lg:order-2 w-full lg:w-auto justify-start lg:justify-center border-t lg:border-t-0 border-slate-200 dark:border-slate-800 pt-1.5 lg:pt-0"
      >
        {NAV_ITEMS.map((item) => {
          const active = activeView === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onChangeView(item.id)}
              className={`relative py-2 lg:py-4 text-xs xl:text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 ${
                active
                  ? 'text-slate-900 dark:text-slate-100'
                  : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
              }`}
            >
              {item.label}
              {active && (
                <span
                  aria-hidden="true"
                  className="absolute inset-x-0 bottom-0 h-0.5 bg-blue-600 dark:bg-blue-500"
                />
              )}
            </button>
          );
        })}
      </nav>

      {/* Zone 3: Quick Matrix toggle + Primary Audit action */}
      <div className="flex items-center gap-1.5 sm:gap-2 shrink-0 order-2 lg:order-3 ml-auto lg:ml-0">
        <button
          type="button"
          onClick={onCycleMatrixMode}
          aria-label={`Matrix rain mode: ${MATRIX_LABELS[matrixMode]}. Click to switch.`}
          title="Cycle Matrix digital rain intensity (Ambient / Overdrive / Off)"
          className={`inline-flex items-center gap-1 sm:gap-1.5 px-2 sm:px-2.5 py-1.5 text-[10px] sm:text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 ${
            matrixMode === 'overdrive'
              ? 'border-emerald-500/70 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
              : matrixMode === 'ambient'
              ? 'border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
              : 'border-slate-200 dark:border-slate-800 bg-transparent text-slate-500 dark:text-slate-400 hover:text-slate-700 dark:hover:text-slate-200'
          }`}
        >
          <Binary
            className="w-3 h-3 sm:w-3.5 sm:h-3.5 shrink-0 text-emerald-600 dark:text-emerald-400"
            aria-hidden="true"
          />
          <span className="hidden sm:inline">Matrix:</span>
          <span>{MATRIX_LABELS[matrixMode]}</span>
        </button>

        <button
          type="button"
          onClick={onRunAudit}
          disabled={isScanning || !canRunAudit}
          className="inline-flex items-center gap-1 sm:gap-2 px-2.5 sm:px-3.5 py-1.5 sm:py-2 text-[11px] sm:text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-50 disabled:cursor-not-allowed dark:bg-blue-600 dark:hover:bg-blue-500 rounded-md transition-colors whitespace-nowrap shrink-0 tabular-nums focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-offset-2 dark:focus-visible:ring-offset-slate-900"
        >
          {isScanning ? (
            <>
              <Loader2 className="w-3 h-3 sm:w-3.5 sm:h-3.5 animate-spin shrink-0" aria-hidden="true" />
              <span>
                {scanMode === 'url' ? 'Scan' : 'Audit'} ({elapsedSeconds}s)
              </span>
            </>
          ) : (
            <>
              <Play className="w-3 h-3 sm:w-3.5 sm:h-3.5 shrink-0" aria-hidden="true" />
              <span className="sm:hidden">Run Audit</span>
              <span className="hidden sm:inline">Run Security Audit</span>
            </>
          )}
        </button>
      </div>
    </header>
  );
}
