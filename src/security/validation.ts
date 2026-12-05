export interface ValidationResult<T> {
  ok: true;
  value: T;
}

export interface ValidationFailure {
  ok: false;
  error: string;
}

export type ValidationOutcome<T> = ValidationResult<T> | ValidationFailure;

export interface ValidatedProjectFile {
  id: string;
  path: string;
  language: string;
  content: string;
}

export interface ValidatedAuditPayload {
  files: ValidatedProjectFile[];
  depth: 'standard' | 'deep';
  projectContext: string;
}

export interface ValidatedFollowUpPayload {
  files: ValidatedProjectFile[];
  finding?: Record<string, unknown>;
  question: string;
  history: Array<{ role: 'user' | 'auditor'; content: string }>;
}

const CONTROL_CHARS_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;
const SAFE_LANGUAGE_RE = /^[a-z0-9_-]{1,32}$/i;
const SAFE_ID_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const EMAIL_RE = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/;

const PRIVATE_OR_LOOPBACK_HOSTS = [
  'localhost',
  '127.0.0.1',
  '0.0.0.0',
  '::1',
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
];

const ALLOWED_WEB_PORTS = new Set(['', '80', '443', '8080', '8443']);

/**
 * Strips null bytes and non-printable ASCII control characters while preserving
 * standard whitespace (newlines and tabs when allowed).
 */
export function sanitizePlainText(
  raw: unknown,
  maxLength = 2000,
  allowNewlines = false
): string {
  if (typeof raw !== 'string') return '';
  let cleaned = raw.normalize('NFC').replace(CONTROL_CHARS_RE, '');
  if (!allowNewlines) {
    cleaned = cleaned.replace(/[\r\n\t]+/g, ' ');
  }
  return cleaned.trim().slice(0, maxLength);
}

/**
 * Neutralizes HTML special characters before rendering untrusted strings in HTML contexts.
 */
export function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Validates and normalizes a workspace file path, rejecting traversal sequences,
 * absolute root paths, and control characters.
 */
export function validateSafeFilePath(rawPath: unknown): ValidationOutcome<string> {
  if (typeof rawPath !== 'string') {
    return { ok: false, error: 'File path must be a string.' };
  }
  const normalized = sanitizePlainText(rawPath, 240, false)
    .replace(/\\/g, '/')
    .replace(/^\/+/, '');

  if (!normalized) {
    return { ok: false, error: 'File path cannot be empty.' };
  }
  const segments = normalized.split('/');
  if (segments.some((seg) => seg === '' || seg === '.' || seg === '..')) {
    return {
      ok: false,
      error: 'File path contains invalid or traversal path segments.',
    };
  }
  if (!/^[a-zA-Z0-9._/@-]+$/.test(normalized)) {
    return {
      ok: false,
      error: 'File path contains disallowed characters.',
    };
  }
  return { ok: true, value: normalized };
}

/**
 * Normalizes a user-typed website string by adding https:// when no scheme is provided,
 * while leaving explicit schemes intact so disallowed protocols are still rejected cleanly.
 */
export function normalizeTargetUrlInput(rawUrl: string): string {
  const trimmed = sanitizePlainText(rawUrl, 2048, false);
  if (!trimmed) return '';
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    return trimmed;
  }
  if (trimmed.startsWith('//')) {
    return `https:${trimmed}`;
  }
  return `https://${trimmed}`;
}

/**
 * Validates an external HTTP/HTTPS URL and rejects dangerous schemes, embedded
 * credentials, non-web ports, and local/metadata SSRF targets.
 */
export function validateSafeHttpUrl(rawUrl: unknown): ValidationOutcome<string> {
  if (typeof rawUrl !== 'string') {
    return { ok: false, error: 'URL must be a string.' };
  }
  const normalized = normalizeTargetUrlInput(rawUrl);
  if (!normalized) {
    return { ok: false, error: 'Enter a website hostname or URL (e.g. example.com).' };
  }
  let parsed: URL;
  try {
    parsed = new URL(normalized);
  } catch {
    return { ok: false, error: 'Malformed URL. Enter a valid domain or https:// URL.' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, error: 'Only HTTP and HTTPS protocols are permitted.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Embedded URL credentials are not permitted.' };
  }
  if (!ALLOWED_WEB_PORTS.has(parsed.port)) {
    return {
      ok: false,
      error: `Port ${parsed.port} is restricted. Only standard web ports (80, 443, 8080, 8443) are permitted.`,
    };
  }
  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname || (!hostname.includes('.') && !/^\d+\.\d+\.\d+\.\d+$/.test(hostname) && !hostname.includes(':'))) {
    return { ok: false, error: 'Enter a valid public domain name (e.g. example.com).' };
  }
  if (
    PRIVATE_OR_LOOPBACK_HOSTS.includes(hostname) ||
    hostname.startsWith('10.') ||
    hostname.startsWith('192.168.') ||
    hostname.startsWith('127.') ||
    hostname.startsWith('169.254.') ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(hostname) ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.localhost')
  ) {
    return { ok: false, error: 'Private or internal network URLs are blocked.' };
  }
  return { ok: true, value: parsed.toString() };
}

/**
 * Validates and canonicalizes an email address.
 */
export function validateEmail(rawEmail: unknown): ValidationOutcome<string> {
  const cleaned = sanitizePlainText(rawEmail, 254, false).toLowerCase();
  if (!cleaned || !EMAIL_RE.test(cleaned)) {
    return { ok: false, error: 'Invalid email address format.' };
  }
  return { ok: true, value: cleaned };
}

/**
 * Validates alphanumeric resource identifiers (IDs, slugs).
 */
export function validateIdentifier(rawId: unknown, label = 'Identifier'): ValidationOutcome<string> {
  if (typeof rawId !== 'string') {
    return { ok: false, error: `${label} must be a string.` };
  }
  const cleaned = sanitizePlainText(rawId, 64, false);
  if (!SAFE_ID_RE.test(cleaned)) {
    return { ok: false, error: `${label} contains invalid characters.` };
  }
  return { ok: true, value: cleaned };
}

function validateFileList(rawFiles: unknown): ValidationOutcome<ValidatedProjectFile[]> {
  if (!Array.isArray(rawFiles) || rawFiles.length === 0) {
    return { ok: false, error: 'Provide at least one source file to audit.' };
  }
  if (rawFiles.length > 50) {
    return { ok: false, error: 'A maximum of 50 files may be audited per request.' };
  }

  const validated: ValidatedProjectFile[] = [];
  let totalChars = 0;

  for (let i = 0; i < rawFiles.length; i++) {
    const item = rawFiles[i] as Record<string, unknown>;
    if (!item || typeof item !== 'object') {
      return { ok: false, error: `File entry at index ${i} is malformed.` };
    }

    const pathResult = validateSafeFilePath(item.path);
    if (!pathResult.ok) {
      return { ok: false, error: `Invalid file path at index ${i}: ${pathResult.error}` };
    }

    if (typeof item.content !== 'string') {
      return { ok: false, error: `File ${pathResult.value} content must be a string.` };
    }

    const content = item.content.replace(/\u0000/g, '');
    if (content.length > 180_000) {
      return {
        ok: false,
        error: `File ${pathResult.value} exceeds the 180KB per-file limit.`,
      };
    }

    totalChars += content.length;
    if (totalChars > 350_000) {
      return {
        ok: false,
        error: 'Total source bundle exceeds 350KB analysis limit.',
      };
    }

    const idCheck = validateIdentifier(item.id || `file-${i}`, 'File ID');
    const id = idCheck.ok ? idCheck.value : `file-${i}`;

    const rawLang = typeof item.language === 'string' ? item.language.trim() : 'plaintext';
    const language = SAFE_LANGUAGE_RE.test(rawLang) ? rawLang.toLowerCase() : 'plaintext';

    validated.push({
      id,
      path: pathResult.value,
      language,
      content,
    });
  }

  const nonEmpty = validated.filter((f) => f.content.trim().length > 0);
  if (nonEmpty.length === 0) {
    return { ok: false, error: 'All provided source files are empty.' };
  }

  return { ok: true, value: nonEmpty };
}

export function validateAuditPayload(body: unknown): ValidationOutcome<ValidatedAuditPayload> {
  if (!body || typeof body !== 'object') {
    return { ok: false, error: 'Request body must be a JSON object.' };
  }
  const payload = body as Record<string, unknown>;

  const filesResult = validateFileList(payload.files);
  if (!filesResult.ok) return filesResult;

  const rawDepth = payload.depth;
  if (rawDepth !== undefined && rawDepth !== 'standard' && rawDepth !== 'deep') {
    return { ok: false, error: 'Audit depth must be "standard" or "deep".' };
  }
  const depth: 'standard' | 'deep' = rawDepth === 'standard' ? 'standard' : 'deep';

  const projectContext = sanitizePlainText(payload.projectContext, 500, false);

  return {
    ok: true,
    value: {
      files: filesResult.value,
      depth,
      projectContext,
    },
  };
}

export function validateFollowUpPayload(body: unknown): ValidationOutcome<ValidatedFollowUpPayload> {
  if (!body || typeof body !== 'object') {
    return { ok: false, error: 'Request body must be a JSON object.' };
  }
  const payload = body as Record<string, unknown>;

  const question = sanitizePlainText(payload.question, 1200, true);
  if (!question) {
    return { ok: false, error: 'Question cannot be empty.' };
  }

  const filesResult = validateFileList(payload.files);
  if (!filesResult.ok) return filesResult;

  const rawHistory = Array.isArray(payload.history) ? payload.history.slice(-10) : [];
  const history: Array<{ role: 'user' | 'auditor'; content: string }> = [];
  for (const entry of rawHistory) {
    if (!entry || typeof entry !== 'object') continue;
    const item = entry as Record<string, unknown>;
    const role = item.role === 'auditor' ? 'auditor' : item.role === 'user' ? 'user' : null;
    const content = sanitizePlainText(item.content, 4000, true);
    if (role && content) {
      history.push({ role, content });
    }
  }

  let finding: Record<string, unknown> | undefined;
  if (payload.finding && typeof payload.finding === 'object') {
    const rawFinding = payload.finding as Record<string, unknown>;
    finding = {
      id: sanitizePlainText(rawFinding.id, 32),
      title: sanitizePlainText(rawFinding.title, 200),
      severity: sanitizePlainText(rawFinding.severity, 24),
      exploitability: sanitizePlainText(rawFinding.exploitability, 40),
      filePath: sanitizePlainText(rawFinding.filePath, 240),
      lineStart: Number(rawFinding.lineStart) || 1,
      lineEnd: Number(rawFinding.lineEnd) || 1,
      contextualAnalysis: sanitizePlainText(rawFinding.contextualAnalysis, 2000, true),
      remediationPatch: sanitizePlainText(rawFinding.remediationPatch, 4000, true),
    };
  }

  return {
    ok: true,
    value: {
      files: filesResult.value,
      finding,
      question,
      history,
    },
  };
}
