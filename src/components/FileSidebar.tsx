import { useRef, useState } from 'react';
import {
  FileCode2,
  FolderUp,
  History,
  Plus,
  Trash2,
  Upload,
} from 'lucide-react';
import type { AuditHistoryEntry, ProjectFile, VulnerabilityFinding } from '../types/sast';
import { validateSafeFilePath } from '../security/validation';

interface FileSidebarProps {
  files: ProjectFile[];
  activeFileId: string;
  onSelectFile: (fileId: string) => void;
  onAddFile: (path: string) => void;
  onDeleteFile: (fileId: string) => void;
  onUploadFiles: (fileList: FileList) => void;
  findings: VulnerabilityFinding[];
  history: AuditHistoryEntry[];
  onLoadHistory: (entry: AuditHistoryEntry) => void;
}

export function FileSidebar({
  files,
  activeFileId,
  onSelectFile,
  onAddFile,
  onDeleteFile,
  onUploadFiles,
  findings,
  history,
  onLoadHistory,
}: FileSidebarProps) {
  const [isAdding, setIsAdding] = useState(false);
  const [newFilePath, setNewFilePath] = useState('');
  const [pathError, setPathError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault();
    const check = validateSafeFilePath(newFilePath);
    if (!check.ok) {
      setPathError(check.error);
      return;
    }
    onAddFile(check.value);
    setNewFilePath('');
    setPathError(null);
    setIsAdding(false);
  };

  const countOpenFindingsForFile = (filePath: string) =>
    findings.filter((f) => f.filePath === filePath && !f.patched).length;

  return (
    <aside className="relative z-10 w-full lg:w-[260px] shrink-0 border-b lg:border-b-0 lg:border-r border-slate-200 dark:border-slate-800 bg-transparent flex flex-col min-h-0">
      {/* Explorer Header */}
      <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
        <h2 className="text-xs font-semibold text-slate-700 dark:text-slate-300">
          Target Source Files
        </h2>
        <div className="flex items-center gap-1">
          <button
            type="button"
            title="New source file"
            onClick={() => setIsAdding((prev) => !prev)}
            className="p-1.5 rounded text-slate-500 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
          <button
            type="button"
            title="Upload source files"
            onClick={() => fileInputRef.current?.click()}
            className="p-1.5 rounded text-slate-500 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            <Upload className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
          <button
            type="button"
            title="Upload folder"
            onClick={() => folderInputRef.current?.click()}
            className="p-1.5 rounded text-slate-500 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            <FolderUp className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Hidden inputs for file/folder upload */}
      <input
        ref={fileInputRef}
        type="file"
        multiple
        className="hidden"
        onChange={(e) => {
          if (e.target.files && e.target.files.length > 0) {
            onUploadFiles(e.target.files);
            e.target.value = '';
          }
        }}
      />
      <input
        ref={folderInputRef}
        type="file"
        multiple
        {...({ webkitdirectory: '' } as Record<string, string>)}
        className="hidden"
        onChange={(e) => {
          if (e.target.files && e.target.files.length > 0) {
            onUploadFiles(e.target.files);
            e.target.value = '';
          }
        }}
      />

      {/* Inline New File Input */}
      {isAdding && (
        <form
          onSubmit={handleCreate}
          className="px-3 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60"
        >
          <input
            type="text"
            value={newFilePath}
            onChange={(e) => {
              setNewFilePath(e.target.value);
              if (pathError) setPathError(null);
            }}
            placeholder="e.g. src/routes/upload.ts"
            autoFocus
            className="w-full px-2.5 py-1.5 text-base font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
          />
          {pathError && (
            <p className="mt-1.5 text-[11px] text-red-600 dark:text-red-400">
              {pathError}
            </p>
          )}
          <div className="flex items-center justify-end gap-2 mt-2">
            <button
              type="button"
              onClick={() => {
                setIsAdding(false);
                setNewFilePath('');
                setPathError(null);
              }}
              className="px-2 py-1 text-xs text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-2.5 py-1 text-xs font-medium bg-slate-900 text-white dark:bg-blue-600 rounded hover:bg-slate-800 dark:hover:bg-blue-500"
            >
              Add
            </button>
          </div>
        </form>
      )}

      {/* File List */}
      <div className="lg:flex-1 py-1.5">
        {files.map((file) => {
          const isActive = file.id === activeFileId;
          const openCount = countOpenFindingsForFile(file.path);
          return (
            <div
              key={file.id}
              className={`group flex items-center justify-between gap-2 px-3 py-2 mx-1.5 rounded-md transition-colors ${
                isActive
                  ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-slate-100'
                  : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/50 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <button
                type="button"
                onClick={() => onSelectFile(file.id)}
                className="flex items-center gap-2 min-w-0 flex-1 text-left"
              >
                <FileCode2 className="w-3.5 h-3.5 shrink-0 text-slate-400" aria-hidden="true" />
                <span className="text-xs font-mono truncate">{file.path}</span>
              </button>
              <div className="flex items-center gap-1.5 shrink-0">
                {openCount > 0 && (
                  <span className="text-xs font-mono font-semibold tabular-nums text-red-600 dark:text-red-400">
                    {openCount}
                  </span>
                )}
                {files.length > 1 && (
                  <button
                    type="button"
                    title={`Remove ${file.path}`}
                    onClick={() => onDeleteFile(file.id)}
                    className="opacity-0 group-hover:opacity-100 p-0.5 text-slate-400 hover:text-red-600 dark:hover:text-red-400 transition-opacity"
                  >
                    <Trash2 className="w-3 h-3" aria-hidden="true" />
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Audit History */}
      <div className="border-t border-slate-200 dark:border-slate-800 px-4 py-3">
        <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
          <History className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
          <span>Recent Audits</span>
        </div>
        {history.length === 0 ? (
          <p className="text-xs text-slate-400 dark:text-slate-500">
            Completed scans appear here for quick comparison.
          </p>
        ) : (
          <div className="space-y-1">
            {history.slice(0, 5).map((entry) => {
              const criticalOrHigh = entry.result.findings.filter(
                (f) => f.severity === 'Critical' || f.severity === 'High'
              ).length;
              return (
                <button
                  key={entry.id}
                  type="button"
                  onClick={() => onLoadHistory(entry)}
                  className="w-full text-left px-2 py-1.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                >
                  <div className="text-xs font-medium text-slate-800 dark:text-slate-200 truncate">
                    {entry.projectName}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                    {entry.result.findings.length} findings · {criticalOrHigh} crit/high
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </div>
    </aside>
  );
}
