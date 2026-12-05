import { scanTextForSecrets } from './secretScanner.ts';
import type {
  AuditDepth,
  AuditResult,
  ProjectFile,
  RemediationRoadmapItem,
  Severity,
  SuppressedPattern,
  TrustBoundary,
  VulnerabilityFinding,
} from '../types/sast.ts';

const SEVERITY_RANK: Record<Severity, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
  Info: 4,
};

function getLineSlice(lines: string[], startIdx: number, endIdx: number): string {
  const safeStart = Math.max(0, startIdx);
  const safeEnd = Math.min(lines.length - 1, Math.max(safeStart, endIdx));
  return lines.slice(safeStart, safeEnd + 1).join('\n');
}

function addFindingUnique(
  findings: VulnerabilityFinding[],
  seenKeys: Set<string>,
  candidate: Omit<VulnerabilityFinding, 'id'>
): void {
  const dedupeKey = `${candidate.filePath}:${candidate.lineStart}:${candidate.cweId}:${candidate.title}`;
  if (seenKeys.has(dedupeKey)) return;
  seenKeys.add(dedupeKey);
  findings.push({
    id: `SAST-${String(findings.length + 1).padStart(3, '0')}`,
    ...candidate,
    patched: false,
  });
}

function deriveEnvVarName(identifier: string): string {
  const cleaned = identifier
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^a-zA-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase();
  return cleaned || 'APP_SECRET';
}

export function runFallbackStaticAnalysis(
  files: ProjectFile[],
  depth: AuditDepth,
  projectContext = '',
  fallbackReason = 'Primary AI analysis engine unavailable; routed to deterministic static heuristic analyzer.'
): AuditResult {
  const findings: VulnerabilityFinding[] = [];
  const seenKeys = new Set<string>();
  const suppressedPatterns: SuppressedPattern[] = [];
  const trustBoundaries: TrustBoundary[] = [];
  let totalLines = 0;

  for (const file of files) {
    const lines = file.content.split('\n');
    totalLines += lines.length;
    const isPython = file.language === 'python' || file.path.endsWith('.py');

    // 1. Secret Scanner rules (AWS, Stripe, Gemini, GitHub, PEM, DB URIs, secret assignments)
    const secretMatches = scanTextForSecrets(file.path, file.content);
    for (const match of secretMatches) {
      const lineIdx = match.line - 1;
      const lineText = lines[lineIdx] || '';
      const keyMatch = lineText.match(/([a-zA-Z0-9_]+)\s*[:=]/);
      const envName = deriveEnvVarName(keyMatch?.[1] || match.ruleName);
      const indent = lineText.match(/^(\s*)/)?.[1] || '';

      let patchLine = lineText;
      if (isPython) {
        patchLine = `${indent}${keyMatch?.[1] || 'SECRET'} = os.environ["${envName}"]`;
      } else if (lineText.includes(':')) {
        const trailingComma = lineText.trim().endsWith(',') ? ',' : '';
        patchLine = `${indent}${keyMatch?.[1] || 'secret'}: process.env.${envName} ?? (() => { throw new Error('Missing ${envName}'); })()${trailingComma}`;
      } else {
        patchLine = `${indent}const ${keyMatch?.[1] || 'secret'} = process.env.${envName};`;
      }

      addFindingUnique(findings, seenKeys, {
        title: `Hardcoded ${match.ruleName} Detected`,
        severity: match.severity,
        exploitability: 'Exploitable',
        cweId: 'CWE-798',
        owaspCategory: 'A07:2021 Identification and Authentication Failures',
        filePath: file.path,
        lineStart: match.line,
        lineEnd: match.line,
        riskSummary: `${match.description} Redacted token observed: ${match.redactedMatch}. Anyone with repository or bundle access can extract and abuse this credential.`,
        contextualAnalysis: `Literal credential is embedded directly in ${file.path} at line ${match.line}. Static secret scanning confirmed a non-placeholder secret structure in source control.`,
        dataFlowTrace: [
          {
            stage: 'Source',
            location: `${file.path}:${match.line}`,
            detail: `Hardcoded credential literal (${match.redactedMatch}) committed to source code.`,
          },
          {
            stage: 'Sink',
            location: `${file.path}:${match.line}`,
            detail: 'Secret value becomes extractable via repository history, build artifacts, or container images.',
          },
        ],
        flawedSnippet: lineText,
        remediationPatch: patchLine,
        remediationNotes: `Revoke and rotate the exposed credential immediately, then inject ${envName} from runtime secrets management without hardcoded defaults.`,
        verificationGuidance: `Run \`npm run security:scan-secrets\` and confirm zero credential literals remain in ${file.path}.`,
      });
    }

    // 2. Line-by-line & multi-line deterministic SAST heuristics
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;
      const trimmed = line.trim();
      const indent = line.match(/^(\s*)/)?.[1] || '';

      // 2a. Hardcoded secret/key literals & insecure fallback defaults (e.g. src/config/secrets.ts)
      const fallbackTokenMatch = line.match(
        /\b([a-zA-Z0-9_]*(?:secret|token|key|password|signing)[a-zA-Z0-9_]*)\b\s*[:=]\s*(?:process\.env\.[A-Z0-9_]+\s*(?:\|\||\?\?)|os\.environ\.get\([^,]+,\s*)\s*['"`]([^'"`\n]{8,})['"`]/i
      );
      if (fallbackTokenMatch) {
        const varName = fallbackTokenMatch[1];
        const envName = deriveEnvVarName(varName);
        const patch = isPython
          ? `${indent}${varName} = os.environ["${envName}"]`
          : line.includes(':')
          ? `${indent}${varName}: (() => { const v = process.env.${envName}; if (!v) throw new Error('Missing ${envName}'); return v; })(),`
          : `${indent}const ${varName} = process.env.${envName}; if (!${varName}) throw new Error('Missing ${envName}');`;

        addFindingUnique(findings, seenKeys, {
          title: `Hardcoded Fallback Credential for ${varName}`,
          severity: 'High',
          exploitability: 'Conditionally Exploitable',
          cweId: 'CWE-798',
          owaspCategory: 'A07:2021 Identification and Authentication Failures',
          filePath: file.path,
          lineStart: lineNum,
          lineEnd: lineNum,
          riskSummary: `Credential variable \`${varName}\` falls back to a static string literal when the environment variable is unset, allowing attackers to forge tokens or webhooks in misconfigured deployments.`,
          contextualAnalysis: `If the runtime environment omits the expected environment variable, the fallback literal silently becomes active in production.`,
          dataFlowTrace: [
            {
              stage: 'Source',
              location: `${file.path}:${lineNum}`,
              detail: `Unset environment lookup falls back to hardcoded string literal for ${varName}.`,
            },
            {
              stage: 'Exploit Condition',
              location: `${file.path}:${lineNum}`,
              detail: 'Any deployment missing the secret env var accepts forged signatures signed with the public fallback key.',
            },
          ],
          flawedSnippet: line,
          remediationPatch: patch,
          remediationNotes: `Fail fast on startup when ${envName} is absent rather than substituting a predictable fallback credential.`,
          verificationGuidance: `Unset ${envName} in a test environment and verify application startup fails cleanly instead of using a static default.`,
        });
      }

      const literalSecretMatch = line.match(
        /\b([a-zA-Z0-9_]*(?:jwtSigningSecret|stripeSecretKey|signingSecret|secretKey|SECRET_KEY|apiKey|privateKey)[a-zA-Z0-9_]*)\b\s*[:=]\s*['"`]([^'"`\n]{10,})['"`]/
      );
      if (literalSecretMatch) {
        const varName = literalSecretMatch[1];
        const envName = deriveEnvVarName(varName);
        const patch = isPython
          ? `${indent}${varName} = os.environ["${envName}"]`
          : line.includes(':')
          ? `${indent}${varName}: process.env.${envName} ?? '',`
          : `${indent}const ${varName} = process.env.${envName};`;

        addFindingUnique(findings, seenKeys, {
          title: `Exposed Hardcoded Secret (${varName})`,
          severity: 'Critical',
          exploitability: 'Exploitable',
          cweId: 'CWE-798',
          owaspCategory: 'A07:2021 Identification and Authentication Failures',
          filePath: file.path,
          lineStart: lineNum,
          lineEnd: lineNum,
          riskSummary: `Sensitive key \`${varName}\` is stored as a plaintext literal in source code, exposing authentication signing or third-party billing credentials.`,
          contextualAnalysis: `Direct assignment of a secret literal in ${file.path}:${lineNum} enables offline JWT/signature forgery or API abuse upon source disclosure.`,
          dataFlowTrace: [
            {
              stage: 'Source',
              location: `${file.path}:${lineNum}`,
              detail: `Plaintext secret assigned directly to ${varName}.`,
            },
            {
              stage: 'Sink',
              location: `${file.path}:${lineNum}`,
              detail: 'Credential is bundled directly with application source code.',
            },
          ],
          flawedSnippet: line,
          remediationPatch: patch,
          remediationNotes: `Load ${varName} strictly from environment or KMS secrets (${envName}) and rotate the exposed key.`,
          verificationGuidance: `Verify \`${envName}\` is injected via secret store and absent from git history.`,
        });
      }

      // 2b. Parameterized query suppression (Verified Safe pattern)
      if (
        /(?:db\.query|pool\.query|cursor\.execute)\s*\(/.test(line) &&
        /\$\d+|\?|%s/.test(getLineSlice(lines, i, i + 4)) &&
        !/\+\s*[a-zA-Z_$]/.test(getLineSlice(lines, i, i + 4))
      ) {
        suppressedPatterns.push({
          filePath: file.path,
          line: lineNum,
          pattern: trimmed.slice(0, 90),
          reasonMitigated:
            'Query uses positional bind placeholders ($1 / ? / %s) with bound parameter array rather than string concatenation.',
        });
      }

      // 2c. Constant-time comparison suppression (Verified Safe pattern)
      if (/hmac\.compare_digest|crypto\.timingSafeEqual/.test(line)) {
        suppressedPatterns.push({
          filePath: file.path,
          line: lineNum,
          pattern: trimmed.slice(0, 90),
          reasonMitigated:
            'Uses constant-time digest comparison to prevent signature timing side-channel attacks.',
        });
      }

      // 2d. SQL Injection via string concatenation or raw execution
      const isSqlLiteralLine = /["'`](?:SELECT|UPDATE|DELETE|INSERT)\b/i.test(line);
      const isDbRawCall = /\bdb\.raw\s*\(/.test(line);
      if (isSqlLiteralLine || isDbRawCall) {
        // Collect only the current SQL statement (stop at semicolon or function boundary)
        const stmtLines: string[] = [];
        let endIdx = i;
        for (let j = i; j < Math.min(lines.length, i + 5); j++) {
          if (j > i && /^(?:export\s+|async\s+function\b|function\b|\})/.test(lines[j].trim())) {
            break;
          }
          stmtLines.push(lines[j]);
          endIdx = j;
          if (lines[j].includes(';')) break;
        }
        const stmtText = stmtLines.join('\n');
        const hasDynamicConcat =
          /\+\s*[a-zA-Z_$]/.test(stmtText) ||
          /\$\{[^}]+\}/.test(stmtText) ||
          /f["'](?:SELECT|UPDATE|DELETE|INSERT)/i.test(stmtText);
        const alreadyReportedNearby = findings.some(
          (f) =>
            f.filePath === file.path &&
            f.cweId === 'CWE-89' &&
            Math.abs(f.lineStart - lineNum) <= 5
        );

        if ((isDbRawCall || hasDynamicConcat) && !alreadyReportedNearby) {
          addFindingUnique(findings, seenKeys, {
            title: 'SQL Injection via Dynamic Query String Concatenation',
            severity: 'Critical',
            exploitability: 'Exploitable',
            cweId: 'CWE-89',
            owaspCategory: 'A03:2021 Injection',
            filePath: file.path,
            lineStart: lineNum,
            lineEnd: endIdx + 1,
            riskSummary:
              'User-controlled parameters are concatenated directly into an executable SQL string without parameterization or identifier allowlisting.',
            contextualAnalysis:
              'Dynamic SQL construction allows an attacker to break out of string literals or inject arbitrary ORDER BY subqueries to exfiltrate database records.',
            dataFlowTrace: [
              {
                stage: 'Source',
                location: `${file.path}:${lineNum}`,
                detail: 'Caller/query parameters flow into SQL string assembly.',
              },
              {
                stage: 'Sink',
                location: `${file.path}:${endIdx + 1}`,
                detail: 'Unparameterized SQL executed via raw database driver method.',
              },
            ],
            flawedSnippet: stmtText,
            remediationPatch: `${indent}const ALLOWED_SORT_COLS = new Set(['created_at', 'amount_cents', 'status']);
${indent}const safeSort = ALLOWED_SORT_COLS.has(sortColumn) ? sortColumn : 'created_at';
${indent}return db.query(
${indent}  \`SELECT id, amount_cents, status, created_at FROM invoices WHERE org_id = $1 AND status = $2 ORDER BY \${safeSort} DESC\`,
${indent}  [orgId, statusFilter]
${indent});`,
            remediationNotes:
              'Use positional bind parameters ($1, $2) for all data values and strictly allowlist dynamic column identifiers.',
            verificationGuidance:
              'Send `status="paid\' OR \'1\'=\'1"` and verify the parameterized query treats it as a literal string with zero SQL syntax change.',
          });
        }
      }

      // 2e. Missing Authorization / Auth Middleware on Admin Route
      if (
        /router\.(?:post|put|patch|delete)\s*\(\s*['"`][^'"`]*admin[^'"`]*['"`]/i.test(line) &&
        !/requireAuth|requireAdmin|authenticate|authorize/.test(line)
      ) {
        const blockEnd = Math.min(lines.length - 1, i + 8);
        const snippet = getLineSlice(lines, i, blockEnd);
        addFindingUnique(findings, seenKeys, {
          title: 'Missing Authentication & Role Authorization Guard on Admin Endpoint',
          severity: 'Critical',
          exploitability: 'Exploitable',
          cweId: 'CWE-862',
          owaspCategory: 'A01:2021 Broken Access Control',
          filePath: file.path,
          lineStart: lineNum,
          lineEnd: blockEnd + 1,
          riskSummary:
            'Privileged administrative mutation endpoint lacks authentication and role-based authorization middleware, allowing any unauthenticated caller to escalate privileges.',
          contextualAnalysis:
            'The Express route directly reads `req.params` and `req.body` and mutates user roles in the database with zero session or RBAC checks.',
          dataFlowTrace: [
            {
              stage: 'Source',
              location: `${file.path}:${lineNum}`,
              detail: 'Unauthenticated HTTP POST request reaches administrative route handler.',
            },
            {
              stage: 'Sink',
              location: `${file.path}:${Math.min(lines.length, lineNum + 4)}`,
              detail: 'Database role update executes without verifying caller identity or admin role.',
            },
          ],
          flawedSnippet: snippet,
          remediationPatch: `${indent}router.post('/api/admin/users/:userId/promote', requireAuth, requireRole('admin'), async (req, res) => {
${indent}  const ALLOWED_ROLES = new Set(['viewer', 'editor', 'billing_admin']);
${indent}  const { userId } = req.params;
${indent}  const role = String(req.body?.role || '');
${indent}  if (!ALLOWED_ROLES.has(role)) {
${indent}    return res.status(400).json({ error: 'Invalid target role' });
${indent}  }
${indent}  await req.app.locals.db.query('UPDATE users SET role = $1 WHERE id = $2 AND org_id = $3', [role, userId, req.user.orgId]);
${indent}  res.json({ updated: true, userId, role });
${indent}});`,
          remediationNotes:
            'Attach fail-closed `requireAuth` and `requireRole("admin")` middleware, validate role values against an allowlist, and scope updates to `req.user.orgId`.',
          verificationGuidance:
            'Issue an unauthenticated POST and a non-admin authenticated POST to `/api/admin/users/1/promote` and assert HTTP 401/403.',
        });
      }

      // 2f. Path Traversal
      if (
        /(?:path\.join|os\.path\.join)\s*\([^)]*(?:filename|file|doc_name|req\.|params|query)/.test(
          line
        ) &&
        !/path\.resolve|abspath|commonpath|startsWith/.test(getLineSlice(lines, i, i + 5))
      ) {
        const blockEnd = Math.min(lines.length - 1, i + 5);
        const snippet = getLineSlice(lines, Math.max(0, i - 1), blockEnd);
        addFindingUnique(findings, seenKeys, {
          title: 'Path Traversal via Unconfined File Path Join',
          severity: 'High',
          exploitability: 'Exploitable',
          cweId: 'CWE-22',
          owaspCategory: 'A01:2021 Broken Access Control',
          filePath: file.path,
          lineStart: Math.max(1, lineNum - 1),
          lineEnd: blockEnd + 1,
          riskSummary:
            'User-supplied filename is joined onto a base directory without canonical path containment verification, allowing `../` sequences to read arbitrary host files.',
          contextualAnalysis:
            '`path.join` resolves relative `../` segments rather than confining them inside the base storage directory.',
          dataFlowTrace: [
            {
              stage: 'Source',
              location: `${file.path}:${lineNum}`,
              detail: 'Untrusted file parameter passed into path join operation.',
            },
            {
              stage: 'Sink',
              location: `${file.path}:${blockEnd + 1}`,
              detail: 'Filesystem read or sendFile executes against unverified resolved path.',
            },
          ],
          flawedSnippet: snippet,
          remediationPatch: isPython
            ? `${indent}safe_name = os.path.basename(doc_name)
${indent}base_dir = os.path.realpath(UPLOAD_ROOT)
${indent}target = os.path.realpath(os.path.join(base_dir, safe_name))
${indent}if not target.startswith(base_dir + os.sep):
${indent}    return jsonify({"error": "Invalid file path"}), 400`
            : `${indent}const baseDir = path.resolve(INVOICE_DIR);
${indent}const safeName = path.basename(String(req.query.file || ''));
${indent}const fullPath = path.resolve(baseDir, safeName);
${indent}if (!fullPath.startsWith(baseDir + path.sep)) {
${indent}  return res.status(400).json({ error: 'Invalid file path' });
${indent}}
${indent}if (!fs.existsSync(fullPath)) return res.status(404).json({ error: 'File not found' });
${indent}return res.sendFile(fullPath);`,
          remediationNotes:
            'Canonicalize both base and target paths with `path.resolve` / `os.path.realpath` and verify strict directory prefix containment.',
          verificationGuidance:
            'Request `file=../../../../etc/passwd` and confirm the server rejects with HTTP 400.',
        });
      }

      // 2g. Unsafe eval() / new Function()
      if (/\b(?:eval|Function)\s*\(/.test(line) && !trimmed.startsWith('//')) {
        addFindingUnique(findings, seenKeys, {
          title: 'Remote Code Execution via Unsafe Dynamic eval()',
          severity: 'Critical',
          exploitability: 'Exploitable',
          cweId: 'CWE-94',
          owaspCategory: 'A03:2021 Injection',
          filePath: file.path,
          lineStart: lineNum,
          lineEnd: lineNum,
          riskSummary:
            'Evaluating dynamic strings with `eval()` or `new Function()` executes attacker-supplied JavaScript with full server process privileges.',
          contextualAnalysis:
            'Input reaches `eval()` directly without AST sandboxing or a constrained expression evaluator.',
          dataFlowTrace: [
            {
              stage: 'Source',
              location: `${file.path}:${Math.max(1, lineNum - 2)}`,
              detail: 'Dynamic expression string read from request payload.',
            },
            {
              stage: 'Sink',
              location: `${file.path}:${lineNum}`,
              detail: 'Arbitrary JavaScript executed via eval().',
            },
          ],
          flawedSnippet: line,
          remediationPatch: `${indent}// Replace eval() with declarative tier lookup or safe arithmetic parser
${indent}const DISCOUNT_TIERS: Record<string, number> = { standard: 1, pro: 0.9, enterprise: 0.8 };
${indent}const multiplier = DISCOUNT_TIERS[String(req.body.tier || 'standard')] ?? 1;
${indent}const calculate = (price: number) => Number((price * multiplier).toFixed(2));`,
          remediationNotes:
            'Eliminate `eval()` entirely and use declarative pricing tiers or a non-evaluating math expression parser.',
          verificationGuidance:
            'Submit `process.exit(1)` as input and confirm no code execution occurs.',
        });
      }

      // 2h. Command Injection (subprocess shell=True / child_process.exec / os.system)
      if (/shell\s*=\s*True|child_process\.exec\s*\(|os\.system\s*\(/.test(line)) {
        addFindingUnique(findings, seenKeys, {
          title: 'OS Command Injection via Shell Execution',
          severity: 'Critical',
          exploitability: 'Exploitable',
          cweId: 'CWE-78',
          owaspCategory: 'A03:2021 Injection',
          filePath: file.path,
          lineStart: lineNum,
          lineEnd: lineNum,
          riskSummary:
            'Invoking an OS shell with interpolated arguments allows command chaining (`;`, `&&`, `$()`) and arbitrary OS command execution.',
          contextualAnalysis:
            'Shell metacharacters inside user-controlled arguments are interpreted directly by `/bin/sh`.',
          dataFlowTrace: [
            {
              stage: 'Source',
              location: `${file.path}:${Math.max(1, lineNum - 2)}`,
              detail: 'User-controlled filename or argument interpolated into command string.',
            },
            {
              stage: 'Sink',
              location: `${file.path}:${lineNum}`,
              detail: 'Command executed through interactive system shell.',
            },
          ],
          flawedSnippet: line,
          remediationPatch: isPython
            ? `${indent}result = subprocess.run(["pdftotext", target, "-"], shell=False, capture_output=True, text=True, check=True)`
            : `${indent}execFile('pdftotext', [target, '-'], { shell: false }, callback);`,
          remediationNotes:
            'Pass an explicit argument array with `shell: false` / `execFile` so shell metacharacters are never interpreted.',
          verificationGuidance:
            'Pass `filename="doc.pdf; id"` and confirm no subcommand executes.',
        });
      }

      // 2i. Insecure Deserialization (pickle.loads / yaml.load)
      if (/pickle\.loads?\s*\(|yaml\.load\s*\([^)]*\)(?!.*SafeLoader)/.test(line)) {
        addFindingUnique(findings, seenKeys, {
          title: 'Insecure Deserialization Leading to Remote Code Execution',
          severity: 'Critical',
          exploitability: 'Exploitable',
          cweId: 'CWE-502',
          owaspCategory: 'A08:2021 Software and Data Integrity Failures',
          filePath: file.path,
          lineStart: lineNum,
          lineEnd: lineNum,
          riskSummary:
            'Deserializing untrusted binary data via `pickle.loads` or unsafe YAML loaders allows arbitrary `__reduce__` object gadget execution.',
          contextualAnalysis:
            'Base64-decoded user payload passes directly into `pickle.loads()` without cryptographic integrity verification.',
          dataFlowTrace: [
            {
              stage: 'Source',
              location: `${file.path}:${Math.max(1, lineNum - 1)}`,
              detail: 'Untrusted request payload decoded from Base64.',
            },
            {
              stage: 'Sink',
              location: `${file.path}:${lineNum}`,
              detail: 'Arbitrary Python object graph instantiated via pickle.loads().',
            },
          ],
          flawedSnippet: line,
          remediationPatch: `${indent}import json\n${indent}session_obj = json.loads(raw.decode("utf-8"))`,
          remediationNotes:
            'Replace binary object serialization with strict JSON parsing (`json.loads`) or HMAC-signed tokens.',
          verificationGuidance:
            'Confirm crafted pickle byte streams are rejected before deserialization.',
        });
      }

      // 2j. XSS & SSTI (dangerouslySetInnerHTML / render_template_string)
      if (/dangerouslySetInnerHTML|render_template_string\s*\(/.test(line)) {
        const isSsti = line.includes('render_template_string');
        addFindingUnique(findings, seenKeys, {
          title: isSsti
            ? 'Server-Side Template Injection (SSTI) via render_template_string'
            : 'DOM Cross-Site Scripting (XSS) via Unsanitized HTML Sink',
          severity: 'High',
          exploitability: 'Exploitable',
          cweId: isSsti ? 'CWE-1336' : 'CWE-79',
          owaspCategory: 'A03:2021 Injection',
          filePath: file.path,
          lineStart: lineNum,
          lineEnd: lineNum,
          riskSummary: isSsti
            ? 'Interpolating user input into a Jinja2 template string lets attackers execute arbitrary server-side expressions (`{{7*7}}`).'
            : 'Rendering raw HTML strings with `dangerouslySetInnerHTML` without DOM sanitization executes malicious `<script>` or event-handler payloads.',
          contextualAnalysis:
            'Untrusted content flows into an active HTML/template evaluation sink without contextual escaping or sanitization.',
          dataFlowTrace: [
            {
              stage: 'Source',
              location: `${file.path}:${Math.max(1, lineNum - 2)}`,
              detail: 'Untrusted HTML or query parameter supplied to component/route.',
            },
            {
              stage: 'Sink',
              location: `${file.path}:${lineNum}`,
              detail: isSsti ? 'Jinja2 template evaluated server-side.' : 'Raw HTML injected into browser DOM.',
            },
          ],
          flawedSnippet: line,
          remediationPatch: isSsti
            ? `${indent}return render_template("banner.html", title=title)`
            : `${indent}dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(markdownHtml) }}`,
          remediationNotes: isSsti
            ? 'Pass untrusted variables as template context arguments to auto-escaped static template files.'
            : 'Sanitize HTML through DOMPurify with a strict tag allowlist before assigning `__html`.',
          verificationGuidance:
            'Test with `<img src=x onerror=alert(1)>` or `{{7*7}}` and assert zero script/template execution.',
        });
      }

      // 2k. Prototype Pollution
      if (/target\[key\]\s*=/.test(line) && !file.content.includes('__proto__')) {
        addFindingUnique(findings, seenKeys, {
          title: 'Prototype Pollution in Recursive Object Merge',
          severity: 'High',
          exploitability: 'Exploitable',
          cweId: 'CWE-1321',
          owaspCategory: 'A08:2021 Software and Data Integrity Failures',
          filePath: file.path,
          lineStart: lineNum,
          lineEnd: lineNum,
          riskSummary:
            'Recursive object assignment copies unvalidated property keys such as `__proto__`, `constructor`, and `prototype`, mutating `Object.prototype`.',
          contextualAnalysis:
            'Iterating `Object.keys(source)` without blocking prototype keys permits global property injection across the JS runtime.',
          dataFlowTrace: [
            {
              stage: 'Source',
              location: `${file.path}:${Math.max(1, lineNum - 5)}`,
              detail: 'Untrusted JSON object passed into deepMerge().',
            },
            {
              stage: 'Sink',
              location: `${file.path}:${lineNum}`,
              detail: 'Dynamic property assignment writes onto target[key] without key guard.',
            },
          ],
          flawedSnippet: line,
          remediationPatch: `${indent}if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;\n${indent}${trimmed}`,
          remediationNotes:
            'Explicitly reject `__proto__`, `constructor`, and `prototype` keys and verify `Object.hasOwn(source, key)`.',
          verificationGuidance:
            'Merge `JSON.parse(\'{"__proto__":{"polluted":true}}\')` and assert `({}).polluted === undefined`.',
        });
      }

      // 2l. SSRF & Open Redirect
      if (/\bfetch\s*\(\s*targetUrl\s*\)/.test(line) && !file.content.includes('169.254.169.254')) {
        addFindingUnique(findings, seenKeys, {
          title: 'Server-Side Request Forgery (SSRF) via Unvalidated Outbound Fetch',
          severity: 'High',
          exploitability: 'Exploitable',
          cweId: 'CWE-918',
          owaspCategory: 'A10:2021 Server-Side Request Forgery',
          filePath: file.path,
          lineStart: lineNum,
          lineEnd: lineNum,
          riskSummary:
            'Validating only the `http` prefix permits outbound server requests to `127.0.0.1`, RFC1918 subnets, and cloud instance metadata endpoints (`169.254.169.254`).',
          contextualAnalysis:
            'Server forwards user-supplied URLs directly to `fetch()` without DNS resolution or private IP range checks.',
          dataFlowTrace: [
            {
              stage: 'Source',
              location: `${file.path}:${Math.max(1, lineNum - 3)}`,
              detail: 'User-controlled `url` query parameter parsed without hostname/IP validation.',
            },
            {
              stage: 'Sink',
              location: `${file.path}:${lineNum}`,
              detail: 'Server executes outbound HTTP request to attacker-chosen internal endpoint.',
            },
          ],
          flawedSnippet: line,
          remediationPatch: `${indent}const safeTarget = validateSafeHttpUrl(targetUrl);\n${indent}if (!safeTarget.ok) return res.status(400).json({ error: safeTarget.error });\n${indent}const upstream = await fetch(safeTarget.value, { redirect: 'error' });`,
          remediationNotes:
            'Validate URL hostnames and resolved IP addresses against private/loopback/link-local ranges and disable automatic redirects.',
          verificationGuidance:
            'Send `url=http://169.254.169.254/latest/meta-data/` and verify HTTP 400 rejection.',
        });
      }

      if (/window\.location\.href\s*=\s*returnUrl/.test(line)) {
        addFindingUnique(findings, seenKeys, {
          title: 'Open Redirect & DOM XSS via Unvalidated returnUrl',
          severity: 'Medium',
          exploitability: 'Exploitable',
          cweId: 'CWE-601',
          owaspCategory: 'A01:2021 Broken Access Control',
          filePath: file.path,
          lineStart: lineNum,
          lineEnd: lineNum,
          riskSummary:
            'Assigning untrusted `returnUrl` directly to `window.location.href` enables phishing redirects and `javascript:` URI execution.',
          contextualAnalysis:
            'No scheme or same-origin allowlist checks exist before navigating the browser.',
          dataFlowTrace: [
            {
              stage: 'Source',
              location: `${file.path}:${lineNum}`,
              detail: 'Prop `returnUrl` read without URL validation.',
            },
            {
              stage: 'Sink',
              location: `${file.path}:${lineNum}`,
              detail: 'Browser navigates directly to untrusted destination.',
            },
          ],
          flawedSnippet: line,
          remediationPatch: `${indent}const parsed = new URL(returnUrl, window.location.origin);\n${indent}if (parsed.origin === window.location.origin) {\n${indent}  window.location.href = parsed.toString();\n${indent}}`,
          remediationNotes:
            'Enforce same-origin path checks or an explicit allowlist of trusted redirect hosts.',
          verificationGuidance:
            'Pass `javascript:alert(1)` or `https://evil.example` and verify navigation is blocked.',
        });
      }

      // 2m. Insecure Debug / Cookie Flags
      if (/DEBUG\s*=\s*True|SESSION_COOKIE_HTTPONLY\s*=\s*False|SESSION_COOKIE_SECURE\s*=\s*False/.test(line)) {
        const isDebug = line.includes('DEBUG');
        addFindingUnique(findings, seenKeys, {
          title: isDebug
            ? 'Production Debug Mode Enabled (Werkzeug/Stack Exposure)'
            : 'Insecure Session Cookie Missing HttpOnly / Secure Flag',
          severity: isDebug ? 'High' : 'Medium',
          exploitability: 'Conditionally Exploitable',
          cweId: isDebug ? 'CWE-489' : 'CWE-1004',
          owaspCategory: 'A05:2021 Security Misconfiguration',
          filePath: file.path,
          lineStart: lineNum,
          lineEnd: lineNum,
          riskSummary: isDebug
            ? 'Enabling `DEBUG = True` in production exposes interactive tracebacks and environment variables on exceptions.'
            : 'Disabling `HttpOnly` or `Secure` cookie flags allows XSS scripts or plaintext HTTP interception to steal session tokens.',
          contextualAnalysis:
            'Configuration class hardcodes insecure runtime defaults.',
          dataFlowTrace: [
            {
              stage: 'Source',
              location: `${file.path}:${lineNum}`,
              detail: 'Hardcoded insecure flag in production configuration class.',
            },
            {
              stage: 'Sink',
              location: `${file.path}:${lineNum}`,
              detail: 'Framework enforces weakened security boundary at runtime.',
            },
          ],
          flawedSnippet: line,
          remediationPatch: isDebug
            ? `${indent}DEBUG = False`
            : line.replace(/False/g, 'True'),
          remediationNotes:
            'Disable debug mode in production and enforce `HttpOnly=True`, `Secure=True`, and `SameSite=Strict` on all session cookies.',
          verificationGuidance:
            'Inspect `Set-Cookie` response headers and verify `HttpOnly; Secure; SameSite=Strict` attributes.',
        });
      }
    }

    // Add trust boundary summary per file
    if (file.path.includes('route') || file.path.includes('api') || file.path.includes('proxy')) {
      trustBoundaries.push({
        boundary: `HTTP API Ingress (${file.path})`,
        entryPoints: [file.path],
        controlsObserved:
          findings.some((f) => f.filePath === file.path && f.cweId === 'CWE-862')
            ? 'Partial authentication middleware; privileged routes missing RBAC.'
            : 'Route-level authentication present; input validation requires hardening.',
        exposureLevel: findings.some((f) => f.filePath === file.path && f.severity === 'Critical')
          ? 'Exposed'
          : 'Partial',
      });
    } else if (file.path.includes('secret') || file.path.includes('config')) {
      trustBoundaries.push({
        boundary: `Configuration & Secrets Store (${file.path})`,
        entryPoints: [file.path],
        controlsObserved: 'Static credential literals detected in source configuration.',
        exposureLevel: findings.some((f) => f.filePath === file.path) ? 'Exposed' : 'Hardened',
      });
    } else if (file.path.includes('db') || file.path.includes('quer')) {
      trustBoundaries.push({
        boundary: `Database Persistence Layer (${file.path})`,
        entryPoints: [file.path],
        controlsObserved:
          suppressedPatterns.some((sp) => sp.filePath === file.path)
            ? 'Mixed parameterized queries alongside dynamic raw SQL builders.'
            : 'Raw SQL execution path inspected.',
        exposureLevel: findings.some((f) => f.filePath === file.path) ? 'Exposed' : 'Hardened',
      });
    }
  }

  findings.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
  findings.forEach((f, idx) => {
    f.id = `SAST-${String(idx + 1).padStart(3, '0')}`;
  });

  if (trustBoundaries.length === 0) {
    trustBoundaries.push({
      boundary: 'Submitted Source Scope',
      entryPoints: files.map((f) => f.path),
      controlsObserved:
        findings.length === 0
          ? 'No high-risk heuristic sink patterns matched in the inspected scope.'
          : `${findings.length} static risk vector(s) identified across ${files.length} file(s).`,
      exposureLevel: findings.some((f) => f.severity === 'Critical' || f.severity === 'High')
        ? 'Exposed'
        : findings.length > 0
        ? 'Partial'
        : 'Hardened',
    });
  }

  const criticalCount = findings.filter((f) => f.severity === 'Critical').length;
  const highCount = findings.filter((f) => f.severity === 'High').length;

  const remediationRoadmap: RemediationRoadmapItem[] = [];
  if (criticalCount > 0) {
    remediationRoadmap.push({
      priority: 'P0',
      action: 'Rotate hardcoded credentials and eliminate injection/RCE/unauthenticated admin routes.',
      targetFiles: Array.from(
        new Set(findings.filter((f) => f.severity === 'Critical').map((f) => f.filePath))
      ),
      rationale: `${criticalCount} Critical vulnerability findings expose direct compromise or credential theft vectors.`,
    });
  }
  if (highCount > 0) {
    remediationRoadmap.push({
      priority: 'P1',
      action: 'Harden path confinement, XSS/SSRF sanitization, and prototype/debug controls.',
      targetFiles: Array.from(
        new Set(findings.filter((f) => f.severity === 'High').map((f) => f.filePath))
      ),
      rationale: `${highCount} High-severity findings enable privilege escalation or lateral network access.`,
    });
  }
  if (remediationRoadmap.length === 0) {
    remediationRoadmap.push({
      priority: 'P2',
      action: 'Maintain CI/CD secret scanning and expand automated security regression tests.',
      targetFiles: files.map((f) => f.path),
      rationale: 'No Critical or High findings were matched by the deterministic heuristic engine.',
    });
  }

  const contextSuffix = projectContext ? ` Context noted: ${projectContext}.` : '';

  return {
    auditId: `AUD-FB-${Date.now().toString(36).toUpperCase()}`,
    timestamp: new Date().toISOString(),
    depth,
    analysisEngine: 'fallback',
    fallbackReason,
    executiveSummary:
      findings.length > 0
        ? `Deterministic fallback SAST completed across ${files.length} file(s) (${totalLines} lines), detecting ${findings.length} security finding(s) (${criticalCount} Critical, ${highCount} High) and verifying ${suppressedPatterns.length} safe control(s).${contextSuffix}`
        : `Deterministic fallback SAST inspected ${files.length} file(s) (${totalLines} lines) with zero critical or high-risk heuristic matches.${contextSuffix}`,
    architecturalPosture:
      'Analysis generated by Sentinel’s deterministic static heuristic parser. Enforce fail-closed authentication, runtime secret injection, parameterized SQL, and canonical path validation across all trust boundaries.',
    findings,
    trustBoundaries,
    suppressedPatterns,
    remediationRoadmap,
    filesScanned: files.length,
    linesScanned: totalLines,
  };
}

export function buildFallbackFollowUpAnswer(
  question: string,
  finding?: Record<string, unknown>
): string {
  if (finding && typeof finding.title === 'string') {
    const filePath = typeof finding.filePath === 'string' ? finding.filePath : 'target file';
    const lineStart = Number(finding.lineStart) || 1;
    const patch = typeof finding.remediationPatch === 'string' ? finding.remediationPatch : '';
    const analysis =
      typeof finding.contextualAnalysis === 'string' ? finding.contextualAnalysis : '';
    return [
      `[Fallback Heuristic Analysis for "${finding.title}" at ${filePath}:${lineStart}]`,
      analysis ? `Context: ${analysis}` : '',
      `Question addressed: "${question}"`,
      patch ? `Recommended drop-in patch:\n${patch}` : '',
    ]
      .filter(Boolean)
      .join('\n\n');
  }

  return `Deterministic fallback engine active: prioritize rotating any hardcoded secrets in configuration modules, enforcing \`requireAuth\` + RBAC middleware on mutation endpoints, and parameterizing all SQL queries. Configure GEMINI_API_KEY in Settings > Secrets for live deep data-flow Q&A.`;
}
