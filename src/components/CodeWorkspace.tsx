import { useMemo } from 'react';
import { Check, CheckCircle2, Code2, FileDiff, ShieldAlert } from 'lucide-react';
import type { EditorMode, ProjectFile, VulnerabilityFinding } from '../types/sast';
import { SeverityIndicator } from './SeverityIndicator';

interface CodeWorkspaceProps {
  file: ProjectFile;
  mode: EditorMode;
  onChangeMode: (mode: EditorMode) => void;
  onUpdateContent: (fileId: string, content: string) => void;
  fileFindings: VulnerabilityFinding[];
  selectedFinding: VulnerabilityFinding | null;
  onSelectFinding: (finding: VulnerabilityFinding) => void;
  onApplyPatch: (findingId: string) => void;
}

export function CodeWorkspace({
  file,
  mode,
  onChangeMode,
  onUpdateContent,
  fileFindings,
  selectedFinding,
  onSelectFinding,
  onApplyPatch,
}: CodeWorkspaceProps) {
  const lines = useMemo(() => file.content.split('\n'), [file.content]);

  const findingForSelectedFile =
    selectedFinding && selectedFinding.filePath === file.path
      ? selectedFinding
      : fileFindings[0] ?? null;

  const getLineFinding = (lineNumber: number): VulnerabilityFinding | undefined => {
    if (
      findingForSelectedFile &&
      lineNumber >= findingForSelectedFile.lineStart &&
      lineNumber <= findingForSelectedFile.lineEnd
    ) {
      return findingForSelectedFile;
    }
    return fileFindings.find(
      (f) => lineNumber >= f.lineStart && lineNumber <= f.lineEnd
    );
  };

  return (
    <section className="relative z-10 flex-1 min-w-0 max-w-full flex flex-col bg-transparent min-h-0 overflow-x-hidden [touch-action:pan-y_pinch-zoom]">
      {/* File Header & Mode Switcher */}
      <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3 bg-slate-50/70 dark:bg-slate-950/40">
        <div className="flex items-center gap-2 min-w-0 text-xs text-slate-600 dark:text-slate-400">
          <span className="font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
            {file.path}
          </span>
          <span aria-hidden="true">·</span>
          <span className="capitalize whitespace-nowrap">{file.language}</span>
          <span aria-hidden="true">·</span>
          <span className="tabular-nums whitespace-nowrap">{lines.length} lines</span>
        </div>

        {/* Segmented Mode Control */}
        <div className="flex flex-wrap items-center gap-1 p-0.5 bg-slate-200/70 dark:bg-slate-800 rounded-md max-w-full">
          <button
            type="button"
            onClick={() => onChangeMode('editor')}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
              mode === 'editor'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <Code2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Source Editor</span>
          </button>
          <button
            type="button"
            onClick={() => onChangeMode('annotated')}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
              mode === 'annotated'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Annotated ({fileFindings.length})</span>
          </button>
          <button
            type="button"
            onClick={() => onChangeMode('diff')}
            disabled={!findingForSelectedFile}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 disabled:opacity-40 disabled:cursor-not-allowed ${
              mode === 'diff'
                ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <FileDiff className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Patch Diff</span>
          </button>
        </div>
      </div>

      {/* Mode Content */}
      {mode === 'editor' && (
        <div className="flex-1 flex min-h-[320px] overflow-x-auto [touch-action:pan-x_pan-y_pinch-zoom] max-w-full">
          <div className="w-12 shrink-0 py-4 pr-3 bg-slate-50/80 dark:bg-slate-950/50 border-r border-slate-200 dark:border-slate-800 text-right select-none">
            {lines.map((_, idx) => (
              <div
                key={idx}
                className="font-mono text-base leading-6 text-slate-400 dark:text-slate-600 tabular-nums"
              >
                {idx + 1}
              </div>
            ))}
          </div>
          <textarea
            value={file.content}
            onChange={(e) => onUpdateContent(file.id, e.target.value)}
            rows={Math.max(14, lines.length)}
            spellCheck={false}
            aria-label={`Source code editor for ${file.path}`}
            className="flex-1 min-w-0 p-4 font-mono text-base leading-6 bg-transparent text-slate-900 dark:text-slate-100 resize-none focus:outline-none overflow-x-auto whitespace-pre"
          />
        </div>
      )}

      {mode === 'annotated' && (
        <div className="flex-1 overflow-x-auto py-3">
          {lines.map((lineText, idx) => {
            const lineNum = idx + 1;
            const finding = getLineFinding(lineNum);
            const isStartLine = finding && finding.lineStart === lineNum;
            const isSelected = finding && selectedFinding?.id === finding.id;

            let rowTint = '';
            if (finding) {
              if (finding.patched) {
                rowTint = 'bg-emerald-50/70 dark:bg-emerald-950/25';
              } else if (finding.severity === 'Critical' || finding.severity === 'High') {
                rowTint = isSelected
                  ? 'bg-red-100/70 dark:bg-red-950/45'
                  : 'bg-red-50/70 dark:bg-red-950/25';
              } else {
                rowTint = isSelected
                  ? 'bg-amber-100/70 dark:bg-amber-950/45'
                  : 'bg-amber-50/70 dark:bg-amber-950/25';
              }
            }

            return (
              <div key={lineNum}>
                {isStartLine && finding && (
                  <div className="mx-4 my-1.5 px-3 py-1.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5 text-xs">
                      <SeverityIndicator severity={finding.severity} patched={finding.patched} />
                      <span className="font-mono text-slate-500 dark:text-slate-400">
                        {finding.id}
                      </span>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                        ·
                      </span>
                      <span className="font-mono text-slate-600 dark:text-slate-300">
                        {finding.cweId}
                      </span>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                        ·
                      </span>
                      <span className="font-medium text-slate-900 dark:text-slate-100">
                        {finding.title}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => onSelectFinding(finding)}
                      className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
                    >
                      Inspect Trace & Patch
                    </button>
                  </div>
                )}
                <div
                  onClick={() => finding && onSelectFinding(finding)}
                  className={`flex items-start px-4 font-mono text-xs leading-6 ${rowTint} ${
                    finding ? 'cursor-pointer' : ''
                  }`}
                >
                  <span className="w-10 shrink-0 pr-4 text-right text-slate-400 dark:text-slate-600 select-none tabular-nums">
                    {lineNum}
                  </span>
                  <pre className="flex-1 whitespace-pre-wrap break-all text-slate-800 dark:text-slate-200">
                    {lineText || ' '}
                  </pre>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {mode === 'diff' && findingForSelectedFile && (
        <div className="flex-1 overflow-x-auto p-5 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <div className="flex items-center gap-2.5 text-xs text-slate-500 dark:text-slate-400 mb-1">
                <SeverityIndicator
                  severity={findingForSelectedFile.severity}
                  patched={findingForSelectedFile.patched}
                />
                <span aria-hidden="true">·</span>
                <span className="font-mono">{findingForSelectedFile.id}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono">{findingForSelectedFile.cweId}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">
                  Lines {findingForSelectedFile.lineStart}–{findingForSelectedFile.lineEnd}
                </span>
              </div>
              <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                {findingForSelectedFile.title}
              </h3>
            </div>

            {findingForSelectedFile.patched ? (
              <span className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-800 rounded-md">
                <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Patch Applied to Workspace</span>
              </span>
            ) : (
              <button
                type="button"
                onClick={() => onApplyPatch(findingForSelectedFile.id)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-emerald-700 hover:bg-emerald-600 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <Check className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Apply Patch to {file.path}</span>
              </button>
            )}
          </div>

          {/* Flawed Snippet */}
          <div>
            <div className="text-xs font-semibold text-red-700 dark:text-red-400 mb-2">
              Vulnerable Implementation (Remove)
            </div>
            <div className="border border-red-200 dark:border-red-900/60 rounded-md overflow-hidden bg-red-50/40 dark:bg-red-950/20">
              {findingForSelectedFile.flawedSnippet.split('\n').map((line, i) => (
                <div
                  key={i}
                  className="flex font-mono text-xs leading-6 px-3 text-red-900 dark:text-red-200"
                >
                  <span className="w-6 shrink-0 select-none text-red-500">-</span>
                  <pre className="whitespace-pre-wrap break-all">{line || ' '}</pre>
                </div>
              ))}
            </div>
          </div>

          {/* Secure Patch */}
          <div>
            <div className="text-xs font-semibold text-emerald-700 dark:text-emerald-400 mb-2">
              Zero-Trust Production Remediation (Insert)
            </div>
            <div className="border border-emerald-200 dark:border-emerald-900/60 rounded-md overflow-hidden bg-emerald-50/40 dark:bg-emerald-950/20">
              {findingForSelectedFile.remediationPatch.split('\n').map((line, i) => (
                <div
                  key={i}
                  className="flex font-mono text-xs leading-6 px-3 text-emerald-950 dark:text-emerald-200"
                >
                  <span className="w-6 shrink-0 select-none text-emerald-600">+</span>
                  <pre className="whitespace-pre-wrap break-all">{line || ' '}</pre>
                </div>
              ))}
            </div>
          </div>

          <div className="pt-2 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            <span className="font-semibold text-slate-800 dark:text-slate-200">
              Remediation Rationale:{' '}
            </span>
            {findingForSelectedFile.remediationNotes}
          </div>
        </div>
      )}
    </section>
  );
}
