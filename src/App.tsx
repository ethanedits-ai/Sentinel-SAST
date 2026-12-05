import { useEffect, useMemo, useRef, useState } from 'react';
import { Moon, Sun } from 'lucide-react';
import { ArchitectureView } from './components/ArchitectureView';
import { CodeWorkspace } from './components/CodeWorkspace';
import { ExportReportView } from './components/ExportReportView';
import { FileSidebar } from './components/FileSidebar';
import { FindingsInspector } from './components/FindingsInspector';
import { FindingsLedgerView } from './components/FindingsLedgerView';
import { HardwareOtgView } from './components/HardwareOtgView';
import { LiveUrlTargetView } from './components/LiveUrlTargetView';
import { MatrixRainCanvas, type MatrixRainIntensity } from './components/MatrixRainCanvas';
import { MicroBoardView } from './components/MicroBoardView';
import { ThreatIntelView } from './components/ThreatIntelView';
import { TopBar } from './components/TopBar';
import {
  createBlankSnippet,
  inferLanguage,
  SAMPLE_REPOSITORIES,
} from './data/sampleRepos';
import {
  normalizeTargetUrlInput,
  sanitizePlainText,
  validateSafeFilePath,
} from './security/validation';
import { runFallbackStaticAnalysis } from './security/fallbackAnalyzer';
import type {
  AuditDepth,
  AuditHistoryEntry,
  AuditResult,
  EditorMode,
  FollowUpMessage,
  HardwareDeviceProfile,
  MatrixMode,
  ProjectFile,
  ScanMode,
  UrlScanReport,
  VulnerabilityFinding,
  WorkspaceView,
} from './types/sast';

const AUDIT_TIMEOUT_MS = 45_000;
const URL_SCAN_TIMEOUT_MS = 45_000;
const FINDINGS_PULSE_MS = 2_600;

const HISTORY_STORAGE_KEY = 'sentinel-sast-history-v1';
const THEME_STORAGE_KEY = 'sentinel-sast-theme';
const MATRIX_STORAGE_KEY = 'sentinel-sast-matrix-mode';

const IGNORED_PATH_SEGMENTS = [
  'node_modules/',
  '.git/',
  'dist/',
  'build/',
  '.next/',
  '__pycache__/',
];

export default function App() {
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    try {
      return localStorage.getItem(THEME_STORAGE_KEY) === 'dark';
    } catch {
      return false;
    }
  });

  const [matrixMode, setMatrixMode] = useState<MatrixMode>(() => {
    try {
      const saved = localStorage.getItem(MATRIX_STORAGE_KEY);
      if (saved === 'ambient' || saved === 'overdrive' || saved === 'off') {
        return saved;
      }
    } catch {
      // Ignore storage error
    }
    return 'ambient';
  });
  const [findingsPulseActive, setFindingsPulseActive] = useState(false);
  const pulseTimeoutRef = useRef<number | null>(null);

  const [activeView, setActiveView] = useState<WorkspaceView>('workbench');
  const [scanMode, setScanMode] = useState<ScanMode>('code');
  const [liveTargetUrl, setLiveTargetUrl] = useState<string>('https://example.com');
  const [urlScanReport, setUrlScanReport] = useState<UrlScanReport | null>(null);
  const [urlScanError, setUrlScanError] = useState<string | null>(null);
  const [selectedPresetId, setSelectedPresetId] = useState<string>(
    SAMPLE_REPOSITORIES[0].id
  );
  const [projectName, setProjectName] = useState<string>(
    SAMPLE_REPOSITORIES[0].name
  );
  const [files, setFiles] = useState<ProjectFile[]>(() =>
    SAMPLE_REPOSITORIES[0].files.map((f) => ({ ...f }))
  );
  const [activeFileId, setActiveFileId] = useState<string>(
    SAMPLE_REPOSITORIES[0].files[0].id
  );
  const [editorMode, setEditorMode] = useState<EditorMode>('editor');
  const [depth, setDepth] = useState<AuditDepth>('deep');
  const [projectContext, setProjectContext] = useState<string>('');

  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [auditElapsedSeconds, setAuditElapsedSeconds] = useState<number>(0);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [auditResult, setAuditResult] = useState<AuditResult | null>(null);
  const [selectedFinding, setSelectedFinding] =
    useState<VulnerabilityFinding | null>(null);

  const auditAbortRef = useRef<AbortController | null>(null);
  const auditTimeoutReasonRef = useRef<'timeout' | 'cancelled' | null>(null);

  const [followUpMap, setFollowUpMap] = useState<Record<string, FollowUpMessage[]>>({});
  const [isAskingFollowUp, setIsAskingFollowUp] = useState<boolean>(false);

  const [history, setHistory] = useState<AuditHistoryEntry[]>(() => {
    try {
      const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
      return raw ? (JSON.parse(raw) as AuditHistoryEntry[]) : [];
    } catch {
      return [];
    }
  });

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    try {
      localStorage.setItem(THEME_STORAGE_KEY, darkMode ? 'dark' : 'light');
    } catch {
      // Ignore storage errors
    }
  }, [darkMode]);

  const activeFile = useMemo(
    () => files.find((f) => f.id === activeFileId) ?? files[0],
    [files, activeFileId]
  );

  const totalLines = useMemo(
    () => files.reduce((sum, f) => sum + f.content.split('\n').length, 0),
    [files]
  );

  const activeFileFindings = useMemo(() => {
    if (!auditResult || !activeFile) return [];
    return auditResult.findings.filter((f) => f.filePath === activeFile.path);
  }, [auditResult, activeFile]);

  const handleSelectPreset = (presetId: string) => {
    setSelectedPresetId(presetId);
    setAuditResult(null);
    setSelectedFinding(null);
    setAuditError(null);
    setEditorMode('editor');

    if (presetId === 'custom-blank') {
      const blank = createBlankSnippet();
      setProjectName('Custom Code Snippet');
      setFiles(blank);
      setActiveFileId(blank[0].id);
      return;
    }

    const repo = SAMPLE_REPOSITORIES.find((r) => r.id === presetId);
    if (repo) {
      setProjectName(repo.name);
      const cloned = repo.files.map((f) => ({ ...f }));
      setFiles(cloned);
      setActiveFileId(cloned[0].id);
    }
  };

  const handleAddFile = (rawPath: string) => {
    const check = validateSafeFilePath(rawPath);
    if (!check.ok) return;
    const normalized = check.value;
    const existing = files.find((f) => f.path === normalized);
    if (existing) {
      setActiveFileId(existing.id);
      return;
    }
    const created: ProjectFile = {
      id: `file-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      path: normalized,
      language: inferLanguage(normalized),
      content: '',
    };
    setFiles((prev) => [...prev, created]);
    setActiveFileId(created.id);
    setEditorMode('editor');
  };

  const handleDeleteFile = (fileId: string) => {
    setFiles((prev) => {
      if (prev.length <= 1) return prev;
      const next = prev.filter((f) => f.id !== fileId);
      if (activeFileId === fileId && next[0]) {
        setActiveFileId(next[0].id);
      }
      return next;
    });
  };

  const handleUpdateContent = (fileId: string, content: string) => {
    setFiles((prev) =>
      prev.map((f) => (f.id === fileId ? { ...f, content } : f))
    );
  };

  const handleUploadFiles = async (fileList: FileList) => {
    const loaded: ProjectFile[] = [];
    const candidates = Array.from(fileList).slice(0, 35);

    for (const file of candidates) {
      const rawRelPath =
        (file as File & { webkitRelativePath?: string }).webkitRelativePath ||
        file.name;
      if (IGNORED_PATH_SEGMENTS.some((seg) => rawRelPath.includes(seg))) continue;
      const pathCheck = validateSafeFilePath(rawRelPath);
      if (!pathCheck.ok) continue;
      if (file.size > 180_000) continue;

      try {
        const text = await file.text();
        if (text.includes('\u0000')) continue; // skip binary blobs
        loaded.push({
          id: `up-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          path: pathCheck.value,
          language: inferLanguage(pathCheck.value),
          content: text,
        });
      } catch {
        // skip unreadable files
      }
    }

    if (loaded.length > 0) {
      setSelectedPresetId('uploaded');
      setProjectName(
        loaded.length === 1
          ? loaded[0].path
          : `${loaded[0].path.split('/')[0] || 'Uploaded Project'} (${loaded.length} files)`
      );
      setFiles(loaded);
      setActiveFileId(loaded[0].id);
      setAuditResult(null);
      setSelectedFinding(null);
      setAuditError(null);
      setEditorMode('editor');
    }
  };

  useEffect(() => {
    if (!isScanning) {
      setAuditElapsedSeconds(0);
      return;
    }
    const start = Date.now();
    const interval = setInterval(() => {
      const elapsed = Math.floor((Date.now() - start) / 1000);
      setAuditElapsedSeconds(elapsed);

      // Watchdog failsafe: guarantees loading spinner can never freeze past 45s
      if (elapsed >= Math.ceil(AUDIT_TIMEOUT_MS / 1000) + 1) {
        if (auditAbortRef.current) {
          auditTimeoutReasonRef.current = 'timeout';
          auditAbortRef.current.abort();
        }
        setIsScanning(false);
        if (scanMode === 'url') {
          setUrlScanError(
            'Scan safety timer (45 seconds) reached. The loading state was reset automatically—please check target reachability and retry.'
          );
        }
      }
    }, 500);
    return () => clearInterval(interval);
  }, [isScanning]);

  useEffect(() => {
    return () => {
      if (auditAbortRef.current) {
        auditTimeoutReasonRef.current = 'cancelled';
        auditAbortRef.current.abort();
      }
      if (pulseTimeoutRef.current) {
        window.clearTimeout(pulseTimeoutRef.current);
      }
    };
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem(MATRIX_STORAGE_KEY, matrixMode);
    } catch {
      // Ignore storage error
    }
  }, [matrixMode]);

  const handleCycleMatrixMode = () => {
    setMatrixMode((prev) => {
      if (prev === 'ambient') return 'overdrive';
      if (prev === 'overdrive') return 'off';
      return 'ambient';
    });
  };

  const triggerFindingsPulseIfCriticalOrHigh = (result: AuditResult) => {
    const hasHighRisk = result.findings.some(
      (f) => !f.patched && (f.severity === 'Critical' || f.severity === 'High')
    );
    if (!hasHighRisk) return;
    if (pulseTimeoutRef.current) {
      window.clearTimeout(pulseTimeoutRef.current);
    }
    setFindingsPulseActive(true);
    pulseTimeoutRef.current = window.setTimeout(() => {
      setFindingsPulseActive(false);
      pulseTimeoutRef.current = null;
    }, FINDINGS_PULSE_MS);
  };

  const handleCancelAudit = () => {
    if (auditAbortRef.current) {
      auditTimeoutReasonRef.current = 'cancelled';
      auditAbortRef.current.abort();
    }
    setIsScanning(false);
  };

  const executeAuditRequest = async (
    targetFiles: ProjectFile[],
    targetProjectName: string,
    targetContext: string
  ) => {
    if (isScanning) return;

    const controller = new AbortController();
    auditAbortRef.current = controller;
    auditTimeoutReasonRef.current = null;

    const timeoutId = window.setTimeout(() => {
      auditTimeoutReasonRef.current = 'timeout';
      controller.abort();
    }, AUDIT_TIMEOUT_MS);

    setIsScanning(true);
    setAuditElapsedSeconds(0);
    setAuditError(null);
    setSelectedFinding(null);
    setActiveView('workbench');

    const applyAuditResult = (result: AuditResult) => {
      setAuditResult(result);
      setFollowUpMap({});
      triggerFindingsPulseIfCriticalOrHigh(result);

      if (result.findings.length > 0) {
        setEditorMode('annotated');
        const firstInActive = result.findings.find(
          (f) => f.filePath === targetFiles[0]?.path
        );
        if (!firstInActive) {
          const targetFile = targetFiles.find(
            (f) => f.path === result.findings[0].filePath
          );
          if (targetFile) setActiveFileId(targetFile.id);
        }
      }

      const historyItem: AuditHistoryEntry = {
        id: result.auditId,
        projectName: targetProjectName,
        timestamp: result.timestamp,
        depth,
        files: targetFiles.map((f) => ({ ...f })),
        result,
      };
      setHistory((prev) => {
        const next = [historyItem, ...prev.filter((h) => h.id !== historyItem.id)].slice(
          0,
          10
        );
        try {
          localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(next));
        } catch {
          // Ignore quota errors
        }
        return next;
      });
    };

    try {
      const res = await fetch('/api/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          files: targetFiles,
          depth,
          projectContext: sanitizePlainText(targetContext, 500, false),
        }),
      });

      const rawBody = await res.text();
      let payload: Record<string, unknown> = {};
      try {
        payload = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : {};
      } catch {
        throw Object.assign(
          new Error(
            `Audit endpoint returned an unexpected non-JSON response (HTTP ${res.status}).`
          ),
          { recoverable: true }
        );
      }

      if (!res.ok) {
        const errMsg =
          typeof payload.error === 'string' && payload.error
            ? payload.error
            : `Audit failed with HTTP ${res.status}`;
        // 400 / 415 are strict input-validation rejections (e.g. empty/oversized/path traversal)
        const isValidationFault = res.status === 400 || res.status === 415;
        throw Object.assign(new Error(errMsg), { recoverable: !isValidationFault });
      }

      applyAuditResult(payload as unknown as AuditResult);
    } catch (err) {
      if (controller.signal.aborted && auditTimeoutReasonRef.current === 'cancelled') {
        setAuditError('Security audit cancelled by user.');
        return;
      }

      const isRecoverable =
        controller.signal.aborted ||
        !(err instanceof Error && (err as Error & { recoverable?: boolean }).recoverable === false);

      const nonEmptyFiles = targetFiles.filter((f) => f.content.trim().length > 0);
      if (isRecoverable && nonEmptyFiles.length > 0) {
        const reason = controller.signal.aborted
          ? 'Primary network audit timed out at 45 seconds; completed using local heuristic parser.'
          : err instanceof Error
          ? err.message
          : 'Primary network call failed; completed using local heuristic parser.';
        const fallbackResult = runFallbackStaticAnalysis(
          nonEmptyFiles,
          depth,
          sanitizePlainText(targetContext, 500, false),
          reason
        );
        setAuditError(null);
        applyAuditResult(fallbackResult);
      } else {
        const message =
          err instanceof Error
            ? err.message
            : 'Unable to complete security audit due to an unrecoverable input error.';
        setAuditError(message);
      }
    } finally {
      window.clearTimeout(timeoutId);
      auditAbortRef.current = null;
      auditTimeoutReasonRef.current = null;
      setIsScanning(false);
    }
  };

  const handleRunUrlScan = async (overrideUrl?: string, stayOnCurrentTab = false) => {
    if (isScanning) return;
    const rawTarget = (overrideUrl ?? liveTargetUrl).trim();
    if (!rawTarget) return;
    const normalizedTarget = normalizeTargetUrlInput(rawTarget);
    if (!normalizedTarget) return;
    setLiveTargetUrl(normalizedTarget);

    const controller = new AbortController();
    auditAbortRef.current = controller;
    auditTimeoutReasonRef.current = null;

    const timeoutId = window.setTimeout(() => {
      auditTimeoutReasonRef.current = 'timeout';
      controller.abort();
    }, URL_SCAN_TIMEOUT_MS);

    setScanMode('url');
    if (!stayOnCurrentTab) {
      setActiveView('workbench');
    }
    setIsScanning(true);
    setAuditElapsedSeconds(0);
    setUrlScanError(null);
    setAuditError(null);
    setSelectedFinding(null);

    try {
      const res = await fetch('/api/scan-url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({ targetUrl: normalizedTarget }),
      });

      const rawBody = await res.text();
      let payload: Record<string, unknown> = {};
      try {
        payload = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : {};
      } catch {
        throw new Error(`URL scan endpoint returned non-JSON response (HTTP ${res.status}).`);
      }

      if (!res.ok) {
        throw new Error(
          typeof payload.error === 'string' && payload.error
            ? payload.error
            : `URL posture scan failed with HTTP ${res.status}`
        );
      }

      const data = payload as unknown as {
        urlScan: UrlScanReport;
        auditResult: AuditResult;
      };
      setUrlScanReport(data.urlScan);
      setAuditResult(data.auditResult);
      setProjectName(data.urlScan.finalUrl);
      triggerFindingsPulseIfCriticalOrHigh(data.auditResult);
    } catch (err) {
      if (controller.signal.aborted) {
        setUrlScanError(
          auditTimeoutReasonRef.current === 'cancelled'
            ? 'Live URL scan cancelled by user.'
            : 'Live URL posture scan timed out after 45 seconds. Check target reachability and retry.'
        );
      } else {
        setUrlScanError(
          err instanceof Error ? err.message : 'Unable to complete live URL security scan.'
        );
      }
    } finally {
      window.clearTimeout(timeoutId);
      auditAbortRef.current = null;
      auditTimeoutReasonRef.current = null;
      setIsScanning(false);
    }
  };

  const handleRunAudit = async () => {
    if (scanMode === 'url') {
      await handleRunUrlScan();
      return;
    }
    await executeAuditRequest(files, projectName, projectContext);
  };

  const handleSendDescriptorToAudit = async (profile: HardwareDeviceProfile) => {
    setScanMode('code');
    const hardwareFile: ProjectFile = {
      id: `hw-${Date.now()}`,
      path: 'hardware/usb-otg-descriptor.json',
      language: 'json',
      content: JSON.stringify(
        {
          deviceName: profile.deviceName,
          transport: profile.transport,
          vendorId: profile.vendorId,
          productId: profile.productId,
          serialNumber: profile.serialNumber,
          manufacturer: profile.manufacturer,
          usbClasses: profile.usbClasses,
          serialInterfaces: profile.serialInterfaces,
          storageFormat: profile.storageFormat,
          debugBridgeStatus: profile.debugBridgeStatus,
          dmaProtection: profile.dmaProtection,
          rawDescriptorLog: profile.rawDescriptorLog,
        },
        null,
        2
      ),
    };

    const nextFiles = [hardwareFile];
    const hwName = `Hardware OTG: ${profile.deviceName}`;
    setSelectedPresetId('uploaded');
    setProjectName(hwName);
    setFiles(nextFiles);
    setActiveFileId(hardwareFile.id);
    await executeAuditRequest(
      nextFiles,
      hwName,
      `External USB/Lightning/OTG peripheral hardware security & host OS hardening audit (${profile.transport})`
    );
  };

  const handleJumpToFileLine = (
    finding: VulnerabilityFinding,
    openDiff = false
  ) => {
    if (finding.filePath.startsWith('http')) {
      setScanMode('url');
      setActiveView('workbench');
      return;
    }
    setScanMode('code');
    const targetFile = files.find((f) => f.path === finding.filePath);
    if (targetFile) {
      setActiveFileId(targetFile.id);
    }
    setSelectedFinding(finding);
    setEditorMode(openDiff ? 'diff' : 'annotated');
    setActiveView('workbench');
  };

  const handleApplyPatch = (findingId: string) => {
    if (!auditResult) return;
    const targetFinding = auditResult.findings.find((f) => f.id === findingId);
    if (!targetFinding || targetFinding.patched) return;

    setFiles((prev) =>
      prev.map((file) => {
        if (file.path !== targetFinding.filePath) return file;

        let updatedContent = file.content;
        if (
          targetFinding.flawedSnippet &&
          updatedContent.includes(targetFinding.flawedSnippet)
        ) {
          updatedContent = updatedContent.replace(
            targetFinding.flawedSnippet,
            targetFinding.remediationPatch
          );
        } else {
          const lines = updatedContent.split('\n');
          const startIdx = Math.max(0, targetFinding.lineStart - 1);
          const deleteCount = Math.max(
            1,
            targetFinding.lineEnd - targetFinding.lineStart + 1
          );
          const patchLines = targetFinding.remediationPatch.split('\n');
          lines.splice(startIdx, deleteCount, ...patchLines);
          updatedContent = lines.join('\n');
        }

        return { ...file, content: updatedContent };
      })
    );

    const updatedFindings = auditResult.findings.map((f) =>
      f.id === findingId ? { ...f, patched: true } : f
    );
    setAuditResult({ ...auditResult, findings: updatedFindings });
    if (selectedFinding?.id === findingId) {
      setSelectedFinding({ ...selectedFinding, patched: true });
    }
  };

  const handleLoadHistory = (entry: AuditHistoryEntry) => {
    setProjectName(entry.projectName);
    setFiles(entry.files.map((f) => ({ ...f })));
    if (entry.files[0]) setActiveFileId(entry.files[0].id);
    setDepth(entry.depth);
    setAuditResult(entry.result);
    setSelectedFinding(null);
    setAuditError(null);
    setEditorMode('annotated');
    setActiveView('workbench');
  };

  const handleAskFollowUp = async (
    finding: VulnerabilityFinding | undefined,
    question: string
  ) => {
    const key = finding?.id || 'global';
    const userMsg: FollowUpMessage = {
      role: 'user',
      content: question,
      timestamp: new Date().toISOString(),
    };
    const prior = followUpMap[key] || [];
    setFollowUpMap((prev) => ({
      ...prev,
      [key]: [...prior, userMsg],
    }));
    setIsAskingFollowUp(true);

    const controller = new AbortController();
    const timeoutId = window.setTimeout(() => controller.abort(), AUDIT_TIMEOUT_MS);

    try {
      const res = await fetch('/api/audit/followup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          files,
          finding,
          question,
          history: prior,
        }),
      });
      const rawBody = await res.text();
      let payload: Record<string, unknown> = {};
      try {
        payload = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : {};
      } catch {
        throw new Error(`Follow-up endpoint returned non-JSON response (HTTP ${res.status}).`);
      }
      if (!res.ok) {
        throw new Error(
          typeof payload.error === 'string' && payload.error
            ? payload.error
            : 'Follow-up request failed.'
        );
      }

      const auditorMsg: FollowUpMessage = {
        role: 'auditor',
        content: String(payload.answer || 'No technical analysis returned.'),
        timestamp: String(payload.timestamp || new Date().toISOString()),
      };
      setFollowUpMap((prev) => ({
        ...prev,
        [key]: [...(prev[key] || []), auditorMsg],
      }));
    } catch (err) {
      const errorMsg: FollowUpMessage = {
        role: 'auditor',
        content: controller.signal.aborted
          ? 'Error: Follow-up analysis timed out after 45 seconds. Please retry.'
          : err instanceof Error
          ? `Error: ${err.message}`
          : 'Unable to retrieve auditor response.',
        timestamp: new Date().toISOString(),
      };
      setFollowUpMap((prev) => ({
        ...prev,
        [key]: [...(prev[key] || []), errorMsg],
      }));
    } finally {
      window.clearTimeout(timeoutId);
      setIsAskingFollowUp(false);
    }
  };

  const canRunAudit =
    scanMode === 'url'
      ? liveTargetUrl.trim().length > 0
      : files.some((f) => f.content.trim().length > 0);
  const currentFollowUpKey = selectedFinding?.id || 'global';

  const effectiveRainMode: MatrixRainIntensity =
    matrixMode === 'off'
      ? 'off'
      : isScanning || matrixMode === 'overdrive'
      ? 'overdrive'
      : findingsPulseActive
      ? 'pulse'
      : 'ambient';

  return (
    <div className="relative min-h-screen w-full max-w-full flex flex-col bg-transparent text-slate-900 dark:text-slate-100 overflow-x-hidden [touch-action:pan-y_pinch-zoom]">
      <MatrixRainCanvas mode={effectiveRainMode} variant="fullscreen" />

      <div className="relative z-10 flex-1 flex flex-col min-h-0 max-w-full">
        <TopBar
          activeView={activeView}
          onChangeView={setActiveView}
          onRunAudit={handleRunAudit}
          isScanning={isScanning}
          elapsedSeconds={auditElapsedSeconds}
          scanMode={scanMode}
          canRunAudit={canRunAudit}
          matrixMode={matrixMode}
          onCycleMatrixMode={handleCycleMatrixMode}
        />

        {/* Mobile View Switcher (wrapped cleanly so no sideways drift occurs) */}
        <div className="md:hidden flex flex-wrap items-center gap-1 px-4 py-2 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95">
        {(
          [
            { id: 'workbench', label: 'Workbench' },
            { id: 'ledger', label: 'Ledger' },
            { id: 'architecture', label: 'Architecture' },
            { id: 'threats', label: 'Threat Intel' },
            { id: 'hardware', label: 'Hardware' },
            { id: 'microboard', label: 'Micro-Board' },
            { id: 'export', label: 'Export' },
          ] as const
        ).map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => setActiveView(item.id)}
            className={`px-2.5 py-2 text-xs font-medium rounded whitespace-nowrap shrink-0 ${
              activeView === item.id
                ? 'bg-slate-900 text-white dark:bg-blue-600'
                : 'text-slate-600 dark:text-slate-400'
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>

      {/* Workspace Control Bar (Below Header) */}
      <div className="shrink-0 px-4 lg:px-6 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3 min-w-0 w-full sm:w-auto">
          {/* Scan Mode Switch: Source Code vs Live URL Target */}
          <div className="flex items-center gap-1 p-0.5 bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md shrink-0">
            <button
              type="button"
              onClick={() => {
                setScanMode('code');
                setActiveView('workbench');
              }}
              className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                scanMode === 'code'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              Source Code
            </button>
            <button
              type="button"
              onClick={() => {
                setScanMode('url');
                setActiveView('workbench');
              }}
              className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                scanMode === 'url'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              Live URL Target
            </button>
          </div>

          {scanMode === 'code' && (
            <>
              <label htmlFor="target-preset" className="sr-only">
                Select target repository or snippet
              </label>
              <select
                id="target-preset"
                value={selectedPresetId}
                onChange={(e) => handleSelectPreset(e.target.value)}
                className="w-full sm:w-auto max-w-full px-3 py-1.5 text-base font-medium bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
              >
                {SAMPLE_REPOSITORIES.map((repo) => (
                  <option key={repo.id} value={repo.id}>
                    {repo.name} ({repo.stack})
                  </option>
                ))}
                <option value="custom-blank">Custom Blank Snippet</option>
                {selectedPresetId === 'uploaded' && (
                  <option value="uploaded">Uploaded: {projectName}</option>
                )}
              </select>

              <input
                type="text"
                value={projectContext}
                onChange={(e) => setProjectContext(e.target.value)}
                placeholder="Optional threat context (e.g. Internet-facing unauthenticated API)"
                className="hidden xl:block w-72 px-3 py-1.5 text-base bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </>
          )}
        </div>

        <div className="flex items-center gap-4 shrink-0">
          <span className="hidden sm:inline font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {scanMode === 'url'
              ? liveTargetUrl || 'No URL target'
              : `${files.length} files · ${totalLines} lines`}
          </span>

          {scanMode === 'code' && (
            <div className="flex items-center gap-1 p-0.5 bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
              <button
                type="button"
                onClick={() => setDepth('standard')}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  depth === 'standard'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                Standard
              </button>
              <button
                type="button"
                onClick={() => setDepth('deep')}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  depth === 'deep'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                Deep Data-Flow
              </button>
            </div>
          )}

          <button
            type="button"
            onClick={() => setDarkMode((prev) => !prev)}
            aria-label={darkMode ? 'Switch to light theme' : 'Switch to dark theme'}
            title={darkMode ? 'Switch to light theme' : 'Switch to dark theme'}
            className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            {darkMode ? (
              <Sun className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <Moon className="w-3.5 h-3.5" aria-hidden="true" />
            )}
          </button>
        </div>
      </div>

      {/* Main Content Viewport */}
      {activeView === 'workbench' && scanMode === 'url' && (
        <LiveUrlTargetView
          targetUrl={liveTargetUrl}
          onChangeTargetUrl={setLiveTargetUrl}
          onRunUrlScan={(url) => handleRunUrlScan(url, false)}
          onCancelScan={handleCancelAudit}
          onDismissError={() => setUrlScanError(null)}
          isScanning={isScanning}
          elapsedSeconds={auditElapsedSeconds}
          error={urlScanError}
          report={urlScanReport}
          findingsCount={auditResult?.findings.length ?? 0}
          onOpenLedger={() => setActiveView('ledger')}
          onOpenThreatIntel={() => setActiveView('threats')}
        />
      )}

      {activeView === 'workbench' && scanMode === 'code' && (
        <main className="relative bg-white/75 dark:bg-slate-900/75 flex-1 flex flex-col lg:flex-row tab-scroll-container min-w-0 min-h-0 max-w-full">
          <FileSidebar
            files={files}
            activeFileId={activeFile?.id || ''}
            onSelectFile={(id) => {
              setActiveFileId(id);
              setSelectedFinding(null);
            }}
            onAddFile={handleAddFile}
            onDeleteFile={handleDeleteFile}
            onUploadFiles={handleUploadFiles}
            findings={auditResult?.findings || []}
            history={history}
            onLoadHistory={handleLoadHistory}
          />

          {activeFile && (
            <CodeWorkspace
              file={activeFile}
              mode={editorMode}
              onChangeMode={setEditorMode}
              onUpdateContent={handleUpdateContent}
              fileFindings={activeFileFindings}
              selectedFinding={selectedFinding}
              onSelectFinding={(finding) => {
                setSelectedFinding(finding);
              }}
              onApplyPatch={handleApplyPatch}
            />
          )}

          <FindingsInspector
            auditResult={auditResult}
            isScanning={isScanning}
            rainMode={effectiveRainMode}
            elapsedSeconds={auditElapsedSeconds}
            error={auditError}
            selectedFinding={selectedFinding}
            onSelectFinding={setSelectedFinding}
            onJumpToFileLine={handleJumpToFileLine}
            onApplyPatch={handleApplyPatch}
            onRunAudit={handleRunAudit}
            onCancelAudit={handleCancelAudit}
            onDismissError={() => setAuditError(null)}
            onAskFollowUp={handleAskFollowUp}
            followUpHistory={followUpMap[currentFollowUpKey] || []}
            isAskingFollowUp={isAskingFollowUp}
          />
        </main>
      )}

      {activeView === 'ledger' && (
        <FindingsLedgerView
          auditResult={auditResult}
          urlReport={urlScanReport}
          onInspectFinding={(f) => handleJumpToFileLine(f, false)}
          onRunAudit={handleRunAudit}
        />
      )}

      {activeView === 'architecture' && (
        <ArchitectureView
          auditResult={auditResult}
          urlReport={urlScanReport}
          files={files}
          onRunAudit={handleRunAudit}
        />
      )}

      {activeView === 'threats' && (
        <ThreatIntelView
          targetUrl={liveTargetUrl}
          onChangeTargetUrl={setLiveTargetUrl}
          onRunUrlScan={(url) => handleRunUrlScan(url, true)}
          isScanning={isScanning}
          elapsedSeconds={auditElapsedSeconds}
          urlError={urlScanError}
          urlReport={urlScanReport}
          auditResult={auditResult}
          onOpenLedger={() => setActiveView('ledger')}
          onOpenUrlScanner={() => {
            setScanMode('url');
            setActiveView('workbench');
          }}
        />
      )}

      {activeView === 'hardware' && (
        <HardwareOtgView
          onSendDescriptorToAudit={handleSendDescriptorToAudit}
          isScanning={isScanning}
        />
      )}

      {activeView === 'microboard' && <MicroBoardView />}

      {activeView === 'export' && (
        <ExportReportView
          auditResult={auditResult}
          projectName={projectName}
          onRunAudit={handleRunAudit}
        />
      )}
      </div>
    </div>
  );
}
