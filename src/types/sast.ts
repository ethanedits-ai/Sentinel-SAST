export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';

export type ExploitabilityVerdict =
  | 'Exploitable'
  | 'Conditionally Exploitable'
  | 'Mitigated in Context';

export type AuditDepth = 'standard' | 'deep';

export type WorkspaceView =
  | 'workbench'
  | 'ledger'
  | 'architecture'
  | 'threats'
  | 'hardware'
  | 'microboard'
  | 'export';

export type ScanMode = 'code' | 'url';

export type EditorMode = 'editor' | 'annotated' | 'diff';

export type MatrixMode = 'ambient' | 'overdrive' | 'off';

export type MicroBoardCategory = '[Payload]' | '[Recon]' | '[Defend]' | '[General]';

export interface MicroBoardPost {
  id: string;
  postNumber: number;
  handle: string;
  category: MicroBoardCategory;
  intelTag: '[ANON]' | '[TIPS]' | '[TARGET-INTEL]';
  message: string;
  timestamp: string;
  bumps: number;
  authorId?: string;
  upvotedByMe?: boolean;
  editedAt?: string;
}

export interface UrlHeaderCheck {
  header: string;
  status: 'Pass' | 'Warning' | 'Missing';
  severity: Severity;
  observedValue: string;
  recommendation: string;
}

export interface UrlTlsReport {
  enabled: boolean;
  authorized: boolean;
  authorizationError?: string;
  protocol: string;
  cipherName: string;
  subject: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  daysRemaining: number | null;
  fingerprint256: string;
}

export interface UrlProbeResult {
  path: string;
  label: string;
  httpStatus: number | null;
  contentType: string;
  exposed: boolean;
  severity: Severity;
  summary: string;
}

export interface UrlObservedHeader {
  name: string;
  value: string;
}

export interface UrlCookieCheck {
  name: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite: string;
  severity: Severity;
  issue?: string;
}

export interface UrlPageMetadata {
  title?: string;
  generator?: string;
  serverHeader?: string;
  poweredBy?: string;
  contentType?: string;
  contentLength?: string;
}

export interface UrlScanReport {
  targetUrl: string;
  finalUrl: string;
  scannedAt: string;
  httpStatus: number;
  latencyMs?: number;
  resolvedIps?: string[];
  redirectChain?: Array<{ url: string; status: number }>;
  pageMetadata?: UrlPageMetadata;
  observedHeaders?: UrlObservedHeader[];
  cookieChecks?: UrlCookieCheck[];
  tls: UrlTlsReport;
  headers: UrlHeaderCheck[];
  probes: UrlProbeResult[];
}

export interface HardwareDeviceProfile {
  id: string;
  deviceName: string;
  transport: 'USB-C / OTG' | 'USB-A' | 'Lightning' | 'Thunderbolt / USB4';
  vendorId: string;
  productId: string;
  serialNumber: string;
  manufacturer: string;
  serialInterfaces: string[];
  usbClasses: string[];
  storageFormat: string;
  debugBridgeStatus:
    | 'Disabled'
    | 'ADB Active (Unauthorized RSA)'
    | 'ADB Active (Authorized)'
    | 'JTAG / SWD Exposed'
    | 'UART Boot Console Active';
  dmaProtection: 'IOMMU Enforced' | 'Disabled / Unverified' | 'Not Applicable';
  rawDescriptorLog: string;
}

export interface HardwareFinding {
  id: string;
  severity: Severity;
  title: string;
  vector: string;
  detail: string;
  mitigation: string;
}

export interface ProjectFile {
  id: string;
  path: string;
  language: string;
  content: string;
}

export interface DataFlowStep {
  stage: 'Source' | 'Propagation' | 'Sanitization Check' | 'Sink' | 'Exploit Condition';
  location: string;
  detail: string;
}

export interface VulnerabilityFinding {
  id: string;
  title: string;
  severity: Severity;
  exploitability: ExploitabilityVerdict;
  cweId: string;
  owaspCategory: string;
  filePath: string;
  lineStart: number;
  lineEnd: number;
  riskSummary: string;
  contextualAnalysis: string;
  dataFlowTrace: DataFlowStep[];
  flawedSnippet: string;
  remediationPatch: string;
  remediationNotes: string;
  verificationGuidance: string;
  patched?: boolean;
}

export interface TrustBoundary {
  boundary: string;
  entryPoints: string[];
  controlsObserved: string;
  exposureLevel: 'Exposed' | 'Partial' | 'Hardened';
}

export interface SuppressedPattern {
  filePath: string;
  line: number;
  pattern: string;
  reasonMitigated: string;
}

export interface RemediationRoadmapItem {
  priority: 'P0' | 'P1' | 'P2';
  action: string;
  targetFiles: string[];
  rationale: string;
}

export interface AuditResult {
  auditId: string;
  timestamp: string;
  depth: AuditDepth;
  analysisEngine?: 'gemini' | 'fallback';
  fallbackReason?: string;
  executiveSummary: string;
  architecturalPosture: string;
  findings: VulnerabilityFinding[];
  trustBoundaries: TrustBoundary[];
  suppressedPatterns: SuppressedPattern[];
  remediationRoadmap: RemediationRoadmapItem[];
  filesScanned: number;
  linesScanned: number;
}

export interface FollowUpMessage {
  role: 'user' | 'auditor';
  content: string;
  timestamp: string;
}

export interface AuditHistoryEntry {
  id: string;
  projectName: string;
  timestamp: string;
  depth: AuditDepth;
  files: ProjectFile[];
  result: AuditResult;
}

export interface SampleRepository {
  id: string;
  name: string;
  stack: string;
  description: string;
  files: ProjectFile[];
}
