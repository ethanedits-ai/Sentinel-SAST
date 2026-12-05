import type {
  AuditResult,
  Severity,
  UrlScanReport,
  VulnerabilityFinding,
} from '../types/sast.ts';

export interface KillChainStage {
  stepNumber: string;
  phase: string;
  technique: string;
  evidence: string;
  findingIds: string[];
}

export interface CountermeasureStep {
  breaksPhase: string;
  control: string;
  implementation: string;
}

export interface ThreatAttackPath {
  id: string;
  title: string;
  overallRisk: Severity;
  probability: 'High' | 'Moderate' | 'Conditional';
  probabilityScore: number;
  preconditions: string;
  chainType: 'Source-to-Cloud Pivot' | 'Web Posture Chaining' | 'Execution & Exfiltration' | 'Transport & Session Abuse' | 'Compound Exposure';
  narrativeSummary: string;
  linkedFindingIds: string[];
  killChain: KillChainStage[];
  countermeasures: CountermeasureStep[];
}

const SEVERITY_RANK: Record<Severity, number> = {
  Critical: 5,
  High: 4,
  Medium: 3,
  Low: 2,
  Info: 1,
};

function highestSeverity(findings: VulnerabilityFinding[], fallback: Severity = 'Medium'): Severity {
  if (findings.length === 0) return fallback;
  return findings.reduce<Severity>((best, item) => {
    return SEVERITY_RANK[item.severity] > SEVERITY_RANK[best] ? item.severity : best;
  }, findings[0].severity);
}

function computeProbability(
  findings: VulnerabilityFinding[],
  baseScore = 48
): { probability: 'High' | 'Moderate' | 'Conditional'; probabilityScore: number } {
  const rank = highestSeverity(findings, 'Medium');
  const exploitableCount = findings.filter((f) => f.exploitability === 'Exploitable').length;
  const maxBump =
    rank === 'Critical' ? 32 : rank === 'High' ? 24 : rank === 'Medium' ? 12 : 4;
  const densityBump = Math.min(16, exploitableCount * 7 + Math.max(0, findings.length - 1) * 4);
  const score = Math.min(94, Math.max(22, baseScore + maxBump + densityBump));
  const probability: 'High' | 'Moderate' | 'Conditional' =
    score >= 70 ? 'High' : score >= 48 ? 'Moderate' : 'Conditional';
  return { probability, probabilityScore: score };
}

function formatEvidenceList(findings: VulnerabilityFinding[], limit = 3): string {
  return findings
    .slice(0, limit)
    .map((f) =>
      f.filePath.startsWith('http')
        ? `${f.id} (${f.cweId})`
        : `${f.filePath}:${f.lineStart} (${f.cweId})`
    )
    .join(' · ');
}

function matchesCwe(f: VulnerabilityFinding, prefixes: string[]): boolean {
  const cwe = f.cweId.toUpperCase();
  const title = f.title.toLowerCase();
  return prefixes.some((p) => cwe.includes(p)) || prefixes.some((p) => title.includes(p.toLowerCase()));
}

export function synthesizeThreatModel(
  auditResult: AuditResult | null,
  urlReport?: UrlScanReport | null
): ThreatAttackPath[] {
  if (!auditResult && !urlReport) return [];

  const openFindings = (auditResult?.findings || []).filter((f) => !f.patched);
  const paths: ThreatAttackPath[] = [];
  const coveredFindingIds = new Set<string>();

  // Classify findings across tactical categories
  const secretFindings = openFindings.filter(
    (f) =>
      matchesCwe(f, ['CWE-798', 'CWE-259', 'CWE-321']) ||
      /secret|token|credential|password|api key|private key|jwt/i.test(f.title)
  );
  const authFindings = openFindings.filter(
    (f) =>
      matchesCwe(f, ['CWE-306', 'CWE-862', 'CWE-639', 'CWE-287']) ||
      /auth|authorization|idor|privilege|access control|bypass/i.test(f.title)
  );
  const injectionFindings = openFindings.filter(
    (f) =>
      matchesCwe(f, ['CWE-89', 'CWE-78', 'CWE-94', 'CWE-502', 'CWE-1336', 'CWE-22']) ||
      /sql|command|eval|deserializ|pickle|yaml|traversal|template/i.test(f.title)
  );
  const xssOrClientFindings = openFindings.filter(
    (f) =>
      matchesCwe(f, ['CWE-79', 'CWE-601', 'CWE-1321']) ||
      /xss|cross-site scripting|innerhtml|redirect|prototype/i.test(f.title)
  );
  const headerOrTransportFindings = openFindings.filter(
    (f) =>
      matchesCwe(f, ['CWE-693', 'CWE-319', 'CWE-942', 'CWE-295', 'CWE-1021', 'CWE-614']) ||
      /csp|hsts|x-frame|cors|tls|certificate|cleartext|cookie|header/i.test(f.title)
  );
  const exposedRouteFindings = openFindings.filter(
    (f) =>
      matchesCwe(f, ['CWE-200', 'CWE-538', 'CWE-215', 'CWE-489']) ||
      /\.env|\.git|debug|swagger|actuator|exposed|fingerprint|verbose/i.test(f.title)
  );

  // URL report signals when scanning a Live URL Target
  const missingHeaders = urlReport
    ? urlReport.headers.filter((h) => h.status !== 'Pass')
    : [];
  const exposedProbes = urlReport
    ? urlReport.probes.filter((p) => p.exposed)
    : [];
  const tlsIssues = urlReport
    ? !urlReport.tls.enabled || !urlReport.tls.authorized || (urlReport.tls.daysRemaining !== null && urlReport.tls.daysRemaining < 14)
    : false;

  // 1. Live URL / Web Posture Chaining (Reconnaissance -> Header Exploitation -> Credential Access -> Lateral Movement)
  if (
    urlReport &&
    (missingHeaders.length > 0 || exposedProbes.length > 0 || tlsIssues)
  ) {
    const related = [...headerOrTransportFindings, ...exposedRouteFindings, ...secretFindings, ...xssOrClientFindings];
    related.forEach((f) => coveredFindingIds.add(f.id));

    const headerNames = missingHeaders.map((h) => h.header).join(', ') || 'Strict security headers absent';
    const probePaths = exposedProbes.map((p) => `${p.path} (HTTP ${p.httpStatus ?? 'N/A'})`).join(', ');
    const hasCspGap = missingHeaders.some((h) => h.header.toLowerCase().includes('content-security-policy'));
    const hasHstsOrTlsGap =
      tlsIssues || missingHeaders.some((h) => h.header.toLowerCase().includes('strict-transport-security'));
    const hasCorsGap = missingHeaders.some((h) => h.header.toLowerCase().includes('access-control-allow-origin'));

    const urlProb = computeProbability(
      related,
      exposedProbes.length > 0 || tlsIssues ? 58 : 42
    );

    paths.push({
      id: 'CHAIN-URL-01',
      title: 'Web Posture & Configuration Chaining Against Exposed Edge Services',
      overallRisk: highestSeverity(related, exposedProbes.length > 0 || tlsIssues ? 'High' : 'Medium'),
      probability: urlProb.probability,
      probabilityScore: urlProb.probabilityScore,
      preconditions:
        exposedProbes.length > 0
          ? 'Public network reachability to exposed endpoints without authentication or edge blocking.'
          : 'User visits target endpoint where browser security headers or HSTS enforcement are absent.',
      chainType: 'Web Posture Chaining',
      narrativeSummary:
        'An adversary combines passive edge reconnaissance with missing browser security headers to inject scripts, downgrade transport, or harvest sensitive operational artifacts for downstream account and infrastructure access.',
      linkedFindingIds: related.map((f) => f.id),
      killChain: [
        {
          stepNumber: '01',
          phase: 'Reconnaissance',
          technique:
            'Enumerate HTTP response headers, TLS cipher parameters, and common diagnostic/configuration routes to map defensive blind spots.',
          evidence:
            exposedProbes.length > 0
              ? `Exposed endpoint probes: ${probePaths}`
              : `Target: ${urlReport.finalUrl} (${missingHeaders.length} header posture gaps observed)`,
          findingIds: exposedRouteFindings.map((f) => f.id),
        },
        {
          stepNumber: '02',
          phase: 'Header Exploitation',
          technique: hasCspGap || hasCorsGap
            ? 'Exploit absent Content-Security-Policy, framing guards, or permissive CORS policies to execute injected client-side scripts or cross-origin requests.'
            : 'Leverage missing transport hardening or framing protections to intercept or spoof user interactions.',
          evidence: `Missing or weak policies: ${headerNames}`,
          findingIds: headerOrTransportFindings.map((f) => f.id),
        },
        {
          stepNumber: '03',
          phase: 'Credential Access',
          technique:
            exposedProbes.length > 0
              ? 'Retrieve configuration files, debug telemetry, or environment tokens from exposed endpoints, or exfiltrate session cookies/bearer tokens via script execution.'
              : 'Capture bearer tokens, CSRF state, or session cookies during unencrypted downgrade or unguarded DOM script execution.',
          evidence:
            secretFindings.length > 0
              ? formatEvidenceList(secretFindings)
              : exposedProbes.length > 0
              ? `Unauthenticated retrieval risk via ${probePaths}`
              : hasHstsOrTlsGap
              ? `Transport exposure (${urlReport.tls.protocol} · HSTS absent)`
              : 'Browser token exfiltration surface without CSP script restrictions',
          findingIds: secretFindings.map((f) => f.id),
        },
        {
          stepNumber: '04',
          phase: 'Lateral Movement',
          technique:
            'Replay harvested session tokens or API keys against authenticated backend APIs, administrative consoles, or third-party cloud integrations.',
          evidence:
            related.length > 0
              ? `${related.length} correlated posture/code weaknesses feeding authenticated pivot`
              : `Pivot target: ${urlReport.finalUrl} upstream APIs`,
          findingIds: related.map((f) => f.id),
        },
      ],
      countermeasures: [
        {
          breaksPhase: 'Breaks Step 01 · Reconnaissance',
          control: 'Eliminate Sensitive Route & Config Exposure',
          implementation:
            'Block public HTTP access to .env, .git, debug consoles, and API schema docs at the reverse proxy (return HTTP 403/404) and remove debug artifacts from production containers.',
        },
        {
          breaksPhase: 'Breaks Step 02 · Header Exploitation',
          control: 'Enforce Strict CSP, Framing & Origin Policies',
          implementation:
            "Set a strict Content-Security-Policy (default-src 'self'; script-src 'self' 'nonce-...'; object-src 'none'; frame-ancestors 'none'), X-Frame-Options: DENY, and an explicit CORS allowlist.",
        },
        {
          breaksPhase: 'Breaks Step 03–04 · Credential Access & Lateral Movement',
          control: 'Enforce HTTPS Redirects, HSTS & Token Rotation',
          implementation:
            'Redirect all HTTP traffic via 301 to HTTPS, publish Strict-Transport-Security: max-age=31536000; includeSubDomains, enable HttpOnly/Secure/SameSite=Strict cookies, and rotate any exposed secrets.',
        },
      ],
    });
  }

  // 2. Credential Compromise & Auth Bypass Chain (Source Code / Combined)
  if (secretFindings.length > 0 || authFindings.length > 0) {
    const chainFindings = [...secretFindings, ...authFindings];
    chainFindings.forEach((f) => coveredFindingIds.add(f.id));

    const hasBoth = secretFindings.length > 0 && authFindings.length > 0;

    const authProb = computeProbability(chainFindings, hasBoth ? 60 : 52);

    paths.push({
      id: `CHAIN-AUTH-${String(paths.length + 1).padStart(2, '0')}`,
      title: hasBoth
        ? 'Hardcoded Secret Extraction Chained With Unguarded Administrative Endpoints'
        : secretFindings.length > 0
        ? 'Hardcoded Secret Compromise Leading to Token Forgery & Service Pivot'
        : 'Broken Access Control Enabling Unauthenticated Privilege Escalation',
      overallRisk: highestSeverity(chainFindings, 'Critical'),
      probability: authProb.probability,
      probabilityScore: authProb.probabilityScore,
      preconditions: hasBoth
        ? 'Exposed repository/bundle access plus direct HTTP reachability to unguarded admin routes.'
        : secretFindings.length > 0
        ? 'Adversary obtains hardcoded key from source, logs, or client artifacts before rotation.'
        : 'Target route accepts unauthenticated or cross-tenant identifiers without RBAC verification.',
      chainType: 'Source-to-Cloud Pivot',
      narrativeSummary: hasBoth
        ? 'Static credentials or fallback signing secrets discovered in source files allow attackers to forge trusted tokens and immediately pivot into routes lacking authentication or role-based authorization.'
        : secretFindings.length > 0
        ? 'Embedded cryptographic keys, webhook secrets, or provider API tokens enable impersonation of trusted backend services once extracted from source history, build bundles, or error logs.'
        : 'Routes performing privileged mutations or cross-tenant lookups without fail-closed authentication and ownership checks allow direct privilege escalation.',
      linkedFindingIds: chainFindings.map((f) => f.id),
      killChain: [
        {
          stepNumber: '01',
          phase: 'Reconnaissance',
          technique:
            'Scan client bundles, repository history, or unauthenticated API surfaces to locate embedded secrets and undocumented administrative routes.',
          evidence:
            secretFindings.length > 0
              ? `Secret artifacts: ${formatEvidenceList(secretFindings)}`
              : `Entry routes: ${formatEvidenceList(authFindings)}`,
          findingIds: secretFindings.map((f) => f.id),
        },
        {
          stepNumber: '02',
          phase: 'Credential Access',
          technique:
            secretFindings.length > 0
              ? 'Extract hardcoded signing keys, API tokens, or fallback secrets to mint valid JWTs or spoof signed internal webhook payloads.'
              : 'Replay low-privilege or unauthenticated requests with modified tenant or role identifiers.',
          evidence:
            secretFindings.length > 0
              ? formatEvidenceList(secretFindings)
              : 'No secret guard verified; relying directly on missing route authorization checks',
          findingIds: secretFindings.map((f) => f.id),
        },
        {
          stepNumber: '03',
          phase: 'Authorization Bypass',
          technique:
            authFindings.length > 0
              ? 'Invoke administrative or object-level endpoints directly where authentication middleware or RBAC/ownership assertions are absent.'
              : 'Present forged or leaked credentials to privileged service endpoints that trust signature validity.',
          evidence:
            authFindings.length > 0
              ? `Unguarded handlers: ${formatEvidenceList(authFindings)}`
              : 'Forged tokens satisfy downstream signature verification without rotation',
          findingIds: authFindings.map((f) => f.id),
        },
        {
          stepNumber: '04',
          phase: 'Lateral Movement',
          technique:
            'Pivot into payment processors, webhook consumers, or administrative data stores using elevated claims or leaked third-party keys.',
          evidence: `Compromised trust boundary spanning ${chainFindings.length} open finding(s)`,
          findingIds: chainFindings.map((f) => f.id),
        },
      ],
      countermeasures: [
        {
          breaksPhase: 'Breaks Step 01–02 · Reconnaissance & Credential Access',
          control: 'Rotate Exposed Secrets & Eliminate Fallback Keys',
          implementation:
            'Immediately revoke and rotate all exposed keys/tokens, fail startup if process.env secrets are absent (zero hardcoded fallbacks), and load runtime credentials from a secrets manager or KMS.',
        },
        {
          breaksPhase: 'Breaks Step 03 · Authorization Bypass',
          control: 'Enforce Fail-Closed Auth & Object Ownership Middleware',
          implementation:
            'Require verified session/JWT middleware before route execution, enforce strict role checks (RBAC), verify record ownership scoped to req.user.tenantId, and validate webhook HMACs using constant-time comparison.',
        },
        {
          breaksPhase: 'Breaks Step 04 · Lateral Movement',
          control: 'Apply Least-Privilege Scopes & CI/CD Secret Gates',
          implementation:
            'Scope service API keys to minimal permissions, enforce short token TTLs, and block commits containing high-entropy or signature-matched credentials in CI/CD.',
        },
      ],
    });
  }

  // 3. Injection / RCE / Traversal Exfiltration Chain
  if (injectionFindings.length > 0) {
    injectionFindings.forEach((f) => coveredFindingIds.add(f.id));

    const hasSqli = injectionFindings.some((f) => matchesCwe(f, ['CWE-89']));
    const hasTraversal = injectionFindings.some((f) => matchesCwe(f, ['CWE-22']));
    const hasExec = injectionFindings.some((f) => matchesCwe(f, ['CWE-78', 'CWE-94', 'CWE-502']));

    const execProb = computeProbability(injectionFindings, hasExec ? 60 : 54);

    paths.push({
      id: `CHAIN-EXEC-${String(paths.length + 1).padStart(2, '0')}`,
      title: hasExec
        ? 'Input Injection to Arbitrary Code Execution & Host Compromise'
        : hasSqli && hasTraversal
        ? 'SQL Injection Chained With Filesystem Traversal for Full Data Exfiltration'
        : hasSqli
        ? 'Unsanitized Query Concatenation Enabling Database Extraction'
        : 'Path Traversal or Parser Abuse Exposing Host Filesystem & Configuration',
      overallRisk: highestSeverity(injectionFindings, 'Critical'),
      probability: execProb.probability,
      probabilityScore: execProb.probabilityScore,
      preconditions:
        'Attacker-controlled request inputs reach the vulnerable sink without strict schema allowlisting or parameterization.',
      chainType: 'Execution & Exfiltration',
      narrativeSummary:
        'User-controlled request parameters propagate without type validation or parameterization into database, filesystem, or execution sinks, giving an attacker a direct path from HTTP input to data theft or host control.',
      linkedFindingIds: injectionFindings.map((f) => f.id),
      killChain: [
        {
          stepNumber: '01',
          phase: 'Entry-Point Mapping',
          technique:
            'Identify request parameters, query strings, upload filenames, or serialized payloads flowing into backend handlers.',
          evidence: formatEvidenceList(injectionFindings),
          findingIds: injectionFindings.map((f) => f.id),
        },
        {
          stepNumber: '02',
          phase: 'Boundary Escape',
          technique: hasSqli
            ? 'Inject SQL syntax or traversal sequences (../) to break out of intended string literals or base directory roots.'
            : 'Submit crafted payload syntax or serialized gadgets that alter AST/shell/deserializer interpretation.',
          evidence: injectionFindings[0]
            ? `${injectionFindings[0].filePath}:${injectionFindings[0].lineStart} — ${injectionFindings[0].title}`
            : 'Unvalidated input sink',
          findingIds: injectionFindings.slice(0, 2).map((f) => f.id),
        },
        {
          stepNumber: '03',
          phase: 'Data Exfiltration / Execution',
          technique: hasExec
            ? 'Execute arbitrary OS commands or runtime expressions inside the application process context.'
            : 'Extract database tables, environment secrets, or sensitive configuration files across trust boundaries.',
          evidence: `${injectionFindings.length} exploitable sink(s) without sanitization barrier`,
          findingIds: injectionFindings.map((f) => f.id),
        },
        {
          stepNumber: '04',
          phase: 'Persistence & Pivot',
          technique:
            'Harvest runtime environment credentials from the compromised host or database to pivot across connected internal services.',
          evidence: `Attack scope: ${injectionFindings.map((f) => f.cweId).join(', ')}`,
          findingIds: injectionFindings.map((f) => f.id),
        },
      ],
      countermeasures: [
        {
          breaksPhase: 'Breaks Step 01–02 · Boundary Escape',
          control: 'Strict Schema Validation & Parameterized Sinks',
          implementation:
            'Validate all inputs via strict allowlist schemas (type, length, regex), use parameterized prepared queries ($1 / ?) exclusively, and enforce path.resolve() prefix verification against realpath roots.',
        },
        {
          breaksPhase: 'Breaks Step 03 · Execution Elimination',
          control: 'Remove Dynamic Evaluators & Unsafe Deserializers',
          implementation:
            'Replace eval()/new Function()/shell=True/pickle/yaml.load with safe JSON.parse(), structured expression evaluators, execFile() with argument arrays, and yaml.safe_load().',
        },
        {
          breaksPhase: 'Breaks Step 04 · Blast-Radius Containment',
          control: 'Least-Privilege DB Roles & Read-Only Runtime Roots',
          implementation:
            'Run database connections without DDL/superuser rights, restrict container filesystems to read-only mounts, and segment outbound network egress.',
        },
      ],
    });
  }

  // 4. Client-Side Execution / Remaining Uncovered Findings Chain
  const remainingFindings = openFindings.filter((f) => !coveredFindingIds.has(f.id));
  if (remainingFindings.length > 0 && (xssOrClientFindings.length > 0 || remainingFindings.length > 0)) {
    const targetGroup = remainingFindings;
    targetGroup.forEach((f) => coveredFindingIds.add(f.id));

    const edgeProb = computeProbability(targetGroup, 40);

    paths.push({
      id: `CHAIN-EDGE-${String(paths.length + 1).padStart(2, '0')}`,
      title:
        xssOrClientFindings.length > 0
          ? 'Client-Side Injection, Redirect, or Logic Abuse Leading to Session Hijacking'
          : 'Secondary Vulnerability Chain Enabling Trust-Boundary Erosion',
      overallRisk: highestSeverity(targetGroup, 'Medium'),
      probability: edgeProb.probability,
      probabilityScore: edgeProb.probabilityScore,
      preconditions:
        'Victim interacts with a crafted link or browser state when client sanitization or cookie hardening is incomplete.',
      chainType: 'Compound Exposure',
      narrativeSummary:
        'Client-facing rendering sinks, unvalidated redirects, prototype/state mutations, or permissive defaults weaken client trust boundaries and create stepping stones for session hijacking or internal request forgery.',
      linkedFindingIds: targetGroup.map((f) => f.id),
      killChain: [
        {
          stepNumber: '01',
          phase: 'Target Identification',
          technique: 'Probe client-rendered templates, redirect query parameters, or object-merge endpoints for unsafe handling.',
          evidence: formatEvidenceList(targetGroup),
          findingIds: targetGroup.map((f) => f.id),
        },
        {
          stepNumber: '02',
          phase: 'Trust Exploitation',
          technique: 'Deliver crafted URLs, HTML/script payloads, or unexpected object keys (__proto__) to alter client or server behavior.',
          evidence: targetGroup[0]
            ? `${targetGroup[0].filePath}:${targetGroup[0].lineStart} (${targetGroup[0].cweId})`
            : 'Active logic flaw',
          findingIds: targetGroup.slice(0, 2).map((f) => f.id),
        },
        {
          stepNumber: '03',
          phase: 'Session / State Compromise',
          technique: 'Capture user credentials, forge state-changing requests, or reach internal metadata services via confused-deputy behavior.',
          evidence: `${targetGroup.length} open weakness(es) in execution flow`,
          findingIds: targetGroup.map((f) => f.id),
        },
      ],
      countermeasures: [
        {
          breaksPhase: 'Breaks Step 01–02 · Trust Exploitation',
          control: 'Contextual Output Encoding & Allowlisted Destinations',
          implementation:
            'Use framework auto-escaping (avoid dangerouslySetInnerHTML/innerHTML), enforce strict CSP, validate redirect hosts and SSRF URLs against explicit public allowlists, and block __proto__/constructor keys.',
        },
        {
          breaksPhase: 'Breaks Step 03 · Session Protection',
          control: 'Harden Session Cookies & Outbound Network Rules',
          implementation:
            'Set HttpOnly, Secure, and SameSite=Strict on session cookies and block private/metadata IP ranges (169.254.169.254, RFC1918) at network egress.',
        },
      ],
    });
  }

  // 5. Granular Live URL Probabilistic Attack Scenarios (when urlReport flags specific gaps)
  if (urlReport) {
    const missingXfo = urlReport.headers.find(
      (h) => h.header === 'X-Frame-Options' && h.status !== 'Pass'
    );
    const weakCsp = urlReport.headers.find(
      (h) => h.header === 'Content-Security-Policy' && h.status !== 'Pass'
    );
    const missingHsts = urlReport.headers.find(
      (h) => h.header === 'Strict-Transport-Security' && h.status !== 'Pass'
    );
    const weakCookies = (urlReport.cookieChecks || []).filter((c) => Boolean(c.issue));

    if (missingXfo) {
      paths.push({
        id: 'URL-PROB-CLICKJACK',
        title: 'UI Redressing & Clickjacking Against Unframed Authentication or Actions',
        overallRisk: 'Medium',
        probability: 'Moderate',
        probabilityScore: 56,
        preconditions:
          'Requires enticing an authenticated user to interact with an attacker-controlled page embedding the target in a transparent iframe.',
        chainType: 'Transport & Session Abuse',
        narrativeSummary:
          'Without X-Frame-Options or CSP frame-ancestors restrictions, external origins can embed pages of this site inside invisible overlays to trick users into unintended clicks or state changes.',
        linkedFindingIds: openFindings
          .filter((f) => f.flawedSnippet.includes('X-Frame-Options'))
          .map((f) => f.id),
        killChain: [
          {
            stepNumber: '01',
            phase: 'Framing Verification',
            technique: 'Confirm absence of X-Frame-Options and CSP frame-ancestors directives.',
            evidence: `${missingXfo.header}: ${missingXfo.observedValue}`,
            findingIds: [],
          },
          {
            stepNumber: '02',
            phase: 'UI Overlay Positioning',
            technique: 'Embed sensitive account or settings route in an opaque/transparent iframe behind decoy UI.',
            evidence: `Target origin: ${urlReport.finalUrl}`,
            findingIds: [],
          },
          {
            stepNumber: '03',
            phase: 'Unintended Action Trigger',
            technique: 'Capture victim click events to submit authorized state mutations under their active session.',
            evidence: weakCookies.length > 0 ? `${weakCookies.length} cookie(s) also lack strict flags` : 'Session cookie transmitted in embedded context unless SameSite=Strict/Lax applies',
            findingIds: [],
          },
        ],
        countermeasures: [
          {
            breaksPhase: 'Breaks Step 01–02 · Framing Verification',
            control: 'Enforce Frame-Ancestors & X-Frame-Options',
            implementation:
              "Publish Content-Security-Policy: frame-ancestors 'none' (or 'self') alongside X-Frame-Options: DENY on all HTML responses.",
          },
        ],
      });
    }

    if (weakCookies.length > 0 || missingHsts || !urlReport.tls.enabled) {
      const score = !urlReport.tls.enabled ? 82 : weakCookies.some((c) => !c.secure) ? 68 : 52;
      paths.push({
        id: 'URL-PROB-SESSION',
        title: 'Transport Downgrade & Cookie Session Hijacking Risk',
        overallRisk: !urlReport.tls.enabled ? 'High' : 'Medium',
        probability: score >= 70 ? 'High' : 'Moderate',
        probabilityScore: score,
        preconditions:
          'User connects over untrusted Wi-Fi/on-path network or hits an XSS/CSRF surface where cookies lack HttpOnly/Secure/SameSite.',
        chainType: 'Transport & Session Abuse',
        narrativeSummary:
          'Missing HSTS enforcement or unhardened Set-Cookie flags increase the probability that session identifiers can be intercepted during initial HTTP connections or accessed via cross-site requests and DOM scripts.',
        linkedFindingIds: openFindings
          .filter((f) => f.cweId === 'CWE-319' || f.cweId === 'CWE-614' || f.cweId === 'CWE-1004' || f.flawedSnippet.includes('Strict-Transport-Security'))
          .map((f) => f.id),
        killChain: [
          {
            stepNumber: '01',
            phase: 'Transport / Cookie Audit',
            technique: 'Identify missing HSTS max-age preload directives and cookies lacking Secure, HttpOnly, or SameSite attributes.',
            evidence: weakCookies.length > 0
              ? `Cookies with gaps: ${weakCookies.map((c) => `${c.name} (${c.issue})`).join(', ')}`
              : `HSTS status: ${missingHsts?.observedValue || 'Missing'}`,
            findingIds: [],
          },
          {
            stepNumber: '02',
            phase: 'Interception or Script Access',
            technique: !urlReport.tls.enabled
              ? 'Intercept cleartext HTTP requests on local/transit networks before TLS is negotiated.'
              : 'Trigger plain-HTTP downgrade or read non-HttpOnly cookies if a DOM XSS bug exists.',
            evidence: weakCsp ? 'No strict CSP barrier observed against injected script execution' : `Protocol: ${urlReport.tls.protocol}`,
            findingIds: [],
          },
          {
            stepNumber: '03',
            phase: 'Session Replay',
            technique: 'Replay captured session tokens from an independent client to impersonate the user.',
            evidence: `Endpoint: ${urlReport.finalUrl}`,
            findingIds: [],
          },
        ],
        countermeasures: [
          {
            breaksPhase: 'Breaks Step 01–03 · Transport & Session Hijacking',
            control: 'Mandate HSTS Preload & Hardened Cookie Flags',
            implementation:
              'Serve Strict-Transport-Security: max-age=31536000; includeSubDomains; preload and enforce HttpOnly; Secure; SameSite=Strict on all session cookies.',
          },
        ],
      });
    }
  }

  return paths.sort((a, b) => b.probabilityScore - a.probabilityScore);
}
