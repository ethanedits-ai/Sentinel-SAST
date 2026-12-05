import 'dotenv/config';
import crypto from 'crypto';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import type { NextFunction, Request, Response } from 'express';
import {
  sanitizePlainText,
  validateAuditPayload,
  validateFollowUpPayload,
  type ValidatedProjectFile,
} from './src/security/validation.ts';
import { scanLiveUrlTarget } from './src/security/urlScanner.ts';
import {
  buildFallbackFollowUpAnswer,
  runFallbackStaticAnalysis,
} from './src/security/fallbackAnalyzer.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function readCliArg(flag: string): string | undefined {
  const idx = process.argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < process.argv.length) {
    return process.argv[idx + 1];
  }
  const eqPrefix = `${flag}=`;
  const eqArg = process.argv.find((arg) => arg.startsWith(eqPrefix));
  return eqArg ? eqArg.slice(eqPrefix.length) : undefined;
}

const PORT = Number(readCliArg('--port') || process.env.PORT || 3000);
const HOST = readCliArg('--host') || process.env.HOST || '0.0.0.0';
const MODEL_NAME = 'gemini-4-hydrogen';

function getGenAIClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw Object.assign(
      new Error(
        'GEMINI_API_KEY is not configured. Open Settings > Secrets in AI Studio to attach a valid Gemini API key.'
      ),
      { statusCode: 400 }
    );
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

function buildNumberedCodeBundle(files: ValidatedProjectFile[]): {
  bundleText: string;
  totalLines: number;
} {
  let totalLines = 0;
  const sections = files.map((file) => {
    const lines = file.content.split('\n');
    totalLines += lines.length;
    const numbered = lines
      .map((line, idx) => `${String(idx + 1).padStart(4, ' ')} | ${line}`)
      .join('\n');
    return `=== FILE: ${file.path} (language: ${file.language}, lines: ${lines.length}) ===\n${numbered}`;
  });
  return {
    bundleText: sections.join('\n\n'),
    totalLines,
  };
}

const SAST_SYSTEM_INSTRUCTION = `You are an elite Application Security Engineer and Senior SAST (Static Application Security Testing) Auditor.

Your mandate:
1. Identify Critical & High-Risk Vulnerabilities (plus relevant Medium/Low architectural flaws):
   - SQL Injection (CWE-89), Cross-Site Scripting / XSS (CWE-79), Insecure Deserialization (CWE-502), Hardcoded API Keys / Credentials / Secrets (CWE-798), Path Traversal (CWE-22), Missing Authentication / Authorization Middleware / Broken Access Control / IDOR (CWE-306 / CWE-862 / CWE-639), Unsafe Evaluation or Command Execution (eval(), new Function(), shell=True, child_process.exec) (CWE-94 / CWE-78), SSRF (CWE-918), Prototype Pollution (CWE-1321), Open Redirect (CWE-601), Insecure Config / Cookie Flags.
2. Analyze Contextual Exploitability:
   - Never rely on blind regex matching. Trace data flow from untrusted sources through propagation, validation, middleware, and sinks.
   - Determine whether a vulnerability is genuinely "Exploitable", "Conditionally Exploitable" (state the exact preconditions), or "Mitigated in Context".
   - Explicitly record safe/mitigated patterns you inspected (e.g., parameterized SQL queries, hmac.compare_digest, validated allowlists) in suppressedPatterns so engineers see verified controls vs. real risks.
3. Provide Precision Remediation:
   - Every finding must include the exact flawedSnippet copied verbatim from the source file (without line numbers), accurate lineStart and lineEnd matching the numbered lines provided, a clear technical riskSummary, contextualAnalysis, a step-by-step dataFlowTrace, and a complete, production-ready drop-in remediationPatch enforcing defensive coding and zero-trust architecture.
4. Maintain a Rigorous Tone:
   - Direct, technical, and precise. Zero fluff or filler. Keep executiveSummary under 120 words and architecturalPosture under 140 words.`;

const AUDIT_RESPONSE_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    executiveSummary: {
      type: Type.STRING,
      description: 'Concise, rigorous technical summary of the codebase security posture and highest-priority risks.',
    },
    architecturalPosture: {
      type: Type.STRING,
      description: 'Zero-trust architecture assessment covering trust boundaries, auth enforcement, input validation, and secret management.',
    },
    findings: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          id: { type: Type.STRING, description: 'Sequential identifier like SAST-001' },
          title: { type: Type.STRING, description: 'Precise technical vulnerability title' },
          severity: {
            type: Type.STRING,
            description: 'One of: Critical, High, Medium, Low, Info',
          },
          exploitability: {
            type: Type.STRING,
            description: 'One of: Exploitable, Conditionally Exploitable, Mitigated in Context',
          },
          cweId: { type: Type.STRING, description: 'CWE identifier, e.g. CWE-89' },
          owaspCategory: { type: Type.STRING, description: 'OWASP Top 10 mapping, e.g. A03:2021 Injection' },
          filePath: { type: Type.STRING, description: 'Exact file path from the input bundle' },
          lineStart: { type: Type.INTEGER, description: '1-indexed start line number' },
          lineEnd: { type: Type.INTEGER, description: '1-indexed end line number' },
          riskSummary: { type: Type.STRING, description: 'Technical explanation of the vulnerability and security impact' },
          contextualAnalysis: {
            type: Type.STRING,
            description: 'Data-flow exploitability evaluation: attacker control, middleware/sanitization bypass, and preconditions',
          },
          dataFlowTrace: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                stage: {
                  type: Type.STRING,
                  description: 'One of: Source, Propagation, Sanitization Check, Sink, Exploit Condition',
                },
                location: { type: Type.STRING, description: 'File and line reference, e.g. src/routes/admin.ts:10' },
                detail: { type: Type.STRING, description: 'Technical trace description for this hop' },
              },
              required: ['stage', 'location', 'detail'],
            },
          },
          flawedSnippet: {
            type: Type.STRING,
            description: 'Exact verbatim flawed lines from the file (no line number prefixes) so it can be matched and replaced cleanly',
          },
          remediationPatch: {
            type: Type.STRING,
            description: 'Production-ready secure replacement code for the flawedSnippet',
          },
          remediationNotes: {
            type: Type.STRING,
            description: 'Implementation notes explaining why the patch eliminates the attack vector',
          },
          verificationGuidance: {
            type: Type.STRING,
            description: 'Concrete test or verification command/assertion to confirm the fix',
          },
        },
        required: [
          'id',
          'title',
          'severity',
          'exploitability',
          'cweId',
          'owaspCategory',
          'filePath',
          'lineStart',
          'lineEnd',
          'riskSummary',
          'contextualAnalysis',
          'dataFlowTrace',
          'flawedSnippet',
          'remediationPatch',
          'remediationNotes',
          'verificationGuidance',
        ],
      },
    },
    trustBoundaries: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          boundary: { type: Type.STRING },
          entryPoints: { type: Type.ARRAY, items: { type: Type.STRING } },
          controlsObserved: { type: Type.STRING },
          exposureLevel: { type: Type.STRING, description: 'One of: Exposed, Partial, Hardened' },
        },
        required: ['boundary', 'entryPoints', 'controlsObserved', 'exposureLevel'],
      },
    },
    suppressedPatterns: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          filePath: { type: Type.STRING },
          line: { type: Type.INTEGER },
          pattern: { type: Type.STRING },
          reasonMitigated: { type: Type.STRING },
        },
        required: ['filePath', 'line', 'pattern', 'reasonMitigated'],
      },
    },
    remediationRoadmap: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          priority: { type: Type.STRING, description: 'One of: P0, P1, P2' },
          action: { type: Type.STRING },
          targetFiles: { type: Type.ARRAY, items: { type: Type.STRING } },
          rationale: { type: Type.STRING },
        },
        required: ['priority', 'action', 'targetFiles', 'rationale'],
      },
    },
  },
  required: [
    'executiveSummary',
    'architecturalPosture',
    'findings',
    'trustBoundaries',
    'suppressedPatterns',
    'remediationRoadmap',
  ],
};

function extractApiError(
  err: unknown,
  requestId: string
): { status: number; message: string } {
  console.error(`[${requestId}] SAST API error:`, err);

  if (err && typeof err === 'object') {
    const anyErr = err as { status?: number; statusCode?: number; message?: string };
    const status = anyErr.statusCode || anyErr.status || 500;
    const rawMsg = anyErr.message || '';

    if (rawMsg.includes('GEMINI_API_KEY is not configured')) {
      return { status: 400, message: rawMsg };
    }
    if (rawMsg.includes('API_KEY_INVALID') || status === 400) {
      return {
        status: 400,
        message: `Invalid audit request or API key configuration. Check GEMINI_API_KEY in Settings > Secrets (ref: ${requestId}).`,
      };
    }
    if (status === 403 || rawMsg.includes('PERMISSION_DENIED')) {
      return {
        status: 403,
        message: `Upstream API permission denied. Verify your API key in Settings > Secrets (ref: ${requestId}).`,
      };
    }
    if (status === 429 || rawMsg.includes('RESOURCE_EXHAUSTED')) {
      return {
        status: 429,
        message: `Upstream rate limit or quota reached. Retry shortly or update your key in Settings > Secrets (ref: ${requestId}).`,
      };
    }
    if (status >= 400 && status < 500) {
      return {
        status,
        message: `Request could not be processed (ref: ${requestId}).`,
      };
    }
  }
  return {
    status: 500,
    message: `Unexpected server error during security audit (ref: ${requestId}).`,
  };
}

const GEMINI_TIMEOUT_MS = 42_000;

async function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(
            Object.assign(
              new Error(`${label} timed out after ${Math.round(ms / 1000)}s. Retry with Standard depth or fewer files.`),
              { statusCode: 504 }
            )
          );
        }, ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function createServer() {
  const app = express();
  app.disable('x-powered-by');

  app.use((req: Request, res: Response, next: NextFunction) => {
    const requestId = crypto.randomUUID();
    res.locals.requestId = requestId;
    res.setHeader('X-Request-Id', requestId);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  app.use(express.json({ limit: '4mb' }));

  app.use('/api', (req: Request, res: Response, next: NextFunction) => {
    if (req.method === 'POST' && !req.is('application/json')) {
      return res.status(415).json({
        error: 'Content-Type must be application/json.',
        requestId: res.locals.requestId,
      });
    }
    next();
  });

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ ok: true });
  });

  app.post('/api/audit', async (req: Request, res: Response) => {
    const requestId = String(res.locals.requestId || crypto.randomUUID());
    try {
      const validation = validateAuditPayload(req.body);
      if (!validation.ok) {
        return res.status(400).json({ error: validation.error, requestId });
      }
      const nonEmptyFiles = validation.value.files;
      const { depth, projectContext } = validation.value;

      try {
        const ai = getGenAIClient();
        const { bundleText, totalLines } = buildNumberedCodeBundle(nonEmptyFiles);

        const userPrompt = [
          `Perform a rigorous Static Application Security Testing (SAST) audit across the following ${nonEmptyFiles.length} source file(s).`,
          projectContext ? `Additional Threat Context: ${projectContext}` : '',
          `Analysis Depth: ${depth === 'deep' ? 'Deep cross-file data-flow & contextual exploitability trace' : 'Standard contextual SAST'}`,
          '',
          bundleText,
        ]
          .filter(Boolean)
          .join('\n');

        const thinkingLevel = depth === 'deep' ? ThinkingLevel.XHIGH : ThinkingLevel.HIGH;

        const response = await withTimeout(
          ai.models.generateContent({
            model: MODEL_NAME,
            contents: userPrompt,
            config: {
              systemInstruction: SAST_SYSTEM_INSTRUCTION,
              responseMimeType: 'application/json',
              responseSchema: AUDIT_RESPONSE_SCHEMA,
              thinkingConfig: {
                thinkingLevel,
              },
            },
          }),
          GEMINI_TIMEOUT_MS,
          'SAST audit generation'
        );

        const rawText = (response.text ?? '{}').trim();
        let parsed: Record<string, unknown>;
        try {
          parsed = JSON.parse(rawText) as Record<string, unknown>;
        } catch {
          throw new Error(`Audit model returned an incomplete JSON payload (ref: ${requestId}).`);
        }

        const findings = Array.isArray(parsed.findings) ? parsed.findings : [];
        const normalizedFindings = findings.map((f: Record<string, unknown>, idx: number) => ({
          id: typeof f.id === 'string' && f.id ? f.id : `SAST-${String(idx + 1).padStart(3, '0')}`,
          title: String(f.title || 'Unspecified Vulnerability'),
          severity: ['Critical', 'High', 'Medium', 'Low', 'Info'].includes(String(f.severity))
            ? String(f.severity)
            : 'Medium',
          exploitability: ['Exploitable', 'Conditionally Exploitable', 'Mitigated in Context'].includes(
            String(f.exploitability)
          )
            ? String(f.exploitability)
            : 'Exploitable',
          cweId: String(f.cweId || 'CWE-Other'),
          owaspCategory: String(f.owaspCategory || 'OWASP Top 10'),
          filePath: String(f.filePath || nonEmptyFiles[0].path),
          lineStart: Math.max(1, Number(f.lineStart) || 1),
          lineEnd: Math.max(Math.max(1, Number(f.lineStart) || 1), Number(f.lineEnd) || 1),
          riskSummary: String(f.riskSummary || ''),
          contextualAnalysis: String(f.contextualAnalysis || ''),
          dataFlowTrace: Array.isArray(f.dataFlowTrace) ? f.dataFlowTrace : [],
          flawedSnippet: String(f.flawedSnippet || ''),
          remediationPatch: String(f.remediationPatch || ''),
          remediationNotes: String(f.remediationNotes || ''),
          verificationGuidance: String(f.verificationGuidance || ''),
          patched: false,
        }));

        return res.json({
          auditId: `AUD-${Date.now().toString(36).toUpperCase()}`,
          timestamp: new Date().toISOString(),
          depth,
          analysisEngine: 'gemini',
          executiveSummary: String(parsed.executiveSummary || ''),
          architecturalPosture: String(parsed.architecturalPosture || ''),
          findings: normalizedFindings,
          trustBoundaries: Array.isArray(parsed.trustBoundaries) ? parsed.trustBoundaries : [],
          suppressedPatterns: Array.isArray(parsed.suppressedPatterns) ? parsed.suppressedPatterns : [],
          remediationRoadmap: Array.isArray(parsed.remediationRoadmap) ? parsed.remediationRoadmap : [],
          filesScanned: nonEmptyFiles.length,
          linesScanned: totalLines,
        });
      } catch (upstreamErr) {
        const reason =
          upstreamErr instanceof Error
            ? upstreamErr.message
            : 'Upstream AI analysis service unavailable.';
        console.warn(`[${requestId}] Routing SAST audit to fallback analyzer: ${reason}`);
        const fallbackResult = runFallbackStaticAnalysis(
          nonEmptyFiles,
          depth,
          projectContext,
          reason
        );
        return res.json(fallbackResult);
      }
    } catch (err) {
      if (res.headersSent) return;
      const { status, message } = extractApiError(err, requestId);
      return res.status(status).json({ error: message, requestId });
    }
  });

  app.post('/api/audit/followup', async (req: Request, res: Response) => {
    const requestId = String(res.locals.requestId || crypto.randomUUID());
    try {
      const validation = validateFollowUpPayload(req.body);
      if (!validation.ok) {
        return res.status(400).json({ error: validation.error, requestId });
      }
      const { files, finding, question, history } = validation.value;

      try {
        const ai = getGenAIClient();
        const { bundleText } = buildNumberedCodeBundle(files);

        const contextBlocks = [
          finding
            ? `Focused Finding (${finding.id}): ${finding.title} [${finding.severity} / ${finding.exploitability}] at ${finding.filePath}:${finding.lineStart}-${finding.lineEnd}\nContextual Analysis: ${finding.contextualAnalysis}\nCurrent Patch:\n${finding.remediationPatch}`
            : 'Scope: Full repository security review.',
          history.length > 0
            ? `Prior Follow-up Exchange:\n${history
                .slice(-6)
                .map((h) => `${h.role === 'user' ? 'Engineer' : 'Auditor'}: ${h.content}`)
                .join('\n')}`
            : '',
          `Source Files:\n${bundleText}`,
          `Engineer Question: ${question}`,
        ]
          .filter(Boolean)
          .join('\n\n');

        const response = await withTimeout(
          ai.models.generateContent({
            model: MODEL_NAME,
            contents: contextBlocks,
            config: {
              systemInstruction:
                'You are an elite Application Security Engineer answering a technical follow-up question on an active SAST audit. Be direct, rigorous, and precise. Reference exact file paths, line numbers, exploit mechanics, or defensive code snippets. Do not include conversational filler.',
              thinkingConfig: {
                thinkingLevel: ThinkingLevel.HIGH,
              },
            },
          }),
          GEMINI_TIMEOUT_MS,
          'Auditor follow-up'
        );

        return res.json({
          answer: (response.text ?? 'No technical analysis returned.').trim(),
          timestamp: new Date().toISOString(),
          analysisEngine: 'gemini',
        });
      } catch (upstreamErr) {
        const reason =
          upstreamErr instanceof Error ? upstreamErr.message : 'Upstream AI service unavailable.';
        console.warn(`[${requestId}] Routing follow-up to fallback response: ${reason}`);
        return res.json({
          answer: buildFallbackFollowUpAnswer(question, finding),
          timestamp: new Date().toISOString(),
          analysisEngine: 'fallback',
        });
      }
    } catch (err) {
      if (res.headersSent) return;
      const { status, message } = extractApiError(err, requestId);
      return res.status(status).json({ error: message, requestId });
    }
  });

  app.post('/api/scan-url', async (req: Request, res: Response) => {
    const requestId = String(res.locals.requestId || crypto.randomUUID());
    try {
      const body = req.body as { targetUrl?: unknown } | undefined;
      const cleanedUrl = sanitizePlainText(body?.targetUrl, 2048, false);
      if (!cleanedUrl) {
        return res.status(400).json({
          error: 'Provide a valid http:// or https:// target URL.',
          requestId,
        });
      }

      const result = await withTimeout(
        scanLiveUrlTarget(cleanedUrl),
        25_000,
        'Live URL security posture scan'
      );

      return res.json(result);
    } catch (err) {
      if (res.headersSent) return;
      if (err && typeof err === 'object') {
        const anyErr = err as { statusCode?: number; message?: string };
        if (
          anyErr.statusCode &&
          anyErr.statusCode >= 400 &&
          anyErr.statusCode < 500 &&
          anyErr.message
        ) {
          return res.status(anyErr.statusCode).json({
            error: anyErr.message,
            requestId,
          });
        }
      }
      const { status, message } = extractApiError(err, requestId);
      return res.status(status).json({ error: message, requestId });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const viteMiddlewarePromise = import('vite').then(async ({ createServer: createViteServer }) => {
      const vite = await createViteServer({
        server: { middlewareMode: true },
        appType: 'spa',
      });
      return vite.middlewares;
    });

    // Attach Vite dev middleware in-place without delaying HTTP port binding
    app.use(async (req: Request, res: Response, next: NextFunction) => {
      try {
        const middlewares = await viteMiddlewarePromise;
        middlewares(req, res, next);
      } catch (err) {
        next(err);
      }
    });

    // Trigger eager background warmup and surface fatal Vite errors cleanly
    viteMiddlewarePromise.catch((err) => {
      console.error('Failed to initialize Vite dev middleware:', err);
    });
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  // Terminal non-revealing error handler for malformed JSON or unhandled middleware errors
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const requestId = String(res.locals.requestId || crypto.randomUUID());
    if (err instanceof SyntaxError && 'body' in err) {
      return res.status(400).json({
        error: 'Malformed JSON payload.',
        requestId,
      });
    }
    console.error(`[${requestId}] Unhandled Express error:`, err);
    return res.status(500).json({
      error: `Internal server error (ref: ${requestId}).`,
      requestId,
    });
  });

  app.listen(PORT, HOST, () => {
    console.log(`Sentinel SAST server listening on http://${HOST}:${PORT}`);
  });
}

createServer().catch((err) => {
  console.error('Failed to start Sentinel SAST server:', err);
  process.exit(1);
});
