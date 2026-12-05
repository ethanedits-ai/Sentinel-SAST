import dns from 'dns/promises';
import net from 'net';
import tls from 'tls';
import { sanitizePlainText, validateSafeHttpUrl } from './validation.ts';
import type {
  AuditResult,
  UrlCookieCheck,
  UrlHeaderCheck,
  UrlObservedHeader,
  UrlPageMetadata,
  UrlProbeResult,
  UrlScanReport,
  UrlTlsReport,
  VulnerabilityFinding,
} from '../types/sast.ts';

function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    const [a, b, c] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::' || lower === '::1') return true;
    if (lower.startsWith('::ffff:')) {
      return isPrivateOrReservedIp(lower.slice(7));
    }
    if (
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('fe80') ||
      lower.startsWith('ff')
    ) {
      return true;
    }
    return false;
  }
  return true;
}

async function assertPublicTarget(rawUrl: string): Promise<{
  url: URL;
  resolvedIps: string[];
}> {
  const urlCheck = validateSafeHttpUrl(rawUrl);
  if (!urlCheck.ok) {
    throw Object.assign(new Error(urlCheck.error), { statusCode: 400 });
  }
  const parsed = new URL(urlCheck.value);
  const host = parsed.hostname;

  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      throw Object.assign(
        new Error('Target IP belongs to a private, loopback, or reserved range.'),
        { statusCode: 400 }
      );
    }
    return { url: parsed, resolvedIps: [host] };
  }

  let addresses: Array<{ address: string; family: number }>;
  try {
    addresses = await dns.lookup(host, { all: true });
  } catch {
    throw Object.assign(
      new Error(`Unable to resolve DNS for target host "${host}". Check spelling and reachability.`),
      { statusCode: 400 }
    );
  }

  if (!addresses || addresses.length === 0) {
    throw Object.assign(
      new Error(`No DNS records found for "${host}".`),
      { statusCode: 400 }
    );
  }

  for (const record of addresses) {
    if (isPrivateOrReservedIp(record.address)) {
      throw Object.assign(
        new Error('Target host resolves to a restricted private, loopback, or internal IP address.'),
        { statusCode: 400 }
      );
    }
  }

  const resolvedIps = Array.from(new Set(addresses.map((a) => a.address))).slice(0, 6);
  return { url: parsed, resolvedIps };
}

async function readBoundedText(res: globalThis.Response, maxBytes = 65536): Promise<string> {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: false });
  let received = 0;
  const chunks: string[] = [];

  try {
    while (received < maxBytes) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const remaining = maxBytes - received;
      const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
      received += slice.byteLength;
      chunks.push(decoder.decode(slice, { stream: true }));
      if (received >= maxBytes) break;
    }
    chunks.push(decoder.decode());
  } catch {
    // Return partial captured chunk cleanly
  } finally {
    try {
      await reader.cancel();
    } catch {
      // Ignore stream cancellation error
    }
  }

  return chunks.join('');
}

async function inspectTls(targetUrl: URL): Promise<UrlTlsReport> {
  if (targetUrl.protocol !== 'https:') {
    return {
      enabled: false,
      authorized: false,
      authorizationError: 'Plaintext HTTP target — TLS encryption is not active.',
      protocol: 'None (Cleartext HTTP)',
      cipherName: 'None',
      subject: 'N/A',
      issuer: 'N/A',
      validFrom: 'N/A',
      validTo: 'N/A',
      daysRemaining: null,
      fingerprint256: 'N/A',
    };
  }

  const port = Number(targetUrl.port || 443);
  const hostname = targetUrl.hostname;

  return new Promise<UrlTlsReport>((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: 6500,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const cipher = socket.getCipher();
          const protocol = socket.getProtocol() || 'Unknown';
          const authorized = socket.authorized;
          const authError = socket.authorizationError
            ? String(socket.authorizationError)
            : undefined;

          const validToStr = cert?.valid_to || 'Unknown';
          const validFromStr = cert?.valid_from || 'Unknown';
          const parsedTo = cert?.valid_to ? Date.parse(cert.valid_to) : NaN;
          const daysRemaining = Number.isFinite(parsedTo)
            ? Math.floor((parsedTo - Date.now()) / (1000 * 60 * 60 * 24))
            : null;

          const subjectCn =
            (cert?.subject && (cert.subject.CN || cert.subject.O)) || hostname;
          const issuerCn =
            (cert?.issuer && (cert.issuer.CN || cert.issuer.O)) || 'Unknown Issuer';

          socket.end();
          resolve({
            enabled: true,
            authorized,
            authorizationError: authError,
            protocol,
            cipherName: cipher ? `${cipher.name} (${cipher.version})` : 'Unknown',
            subject: String(subjectCn),
            issuer: String(issuerCn),
            validFrom: validFromStr,
            validTo: validToStr,
            daysRemaining,
            fingerprint256: cert?.fingerprint256 || 'Unavailable',
          });
        } catch {
          socket.destroy();
          resolve({
            enabled: true,
            authorized: false,
            authorizationError: 'Unable to parse peer X.509 certificate metadata.',
            protocol: 'Unknown',
            cipherName: 'Unknown',
            subject: hostname,
            issuer: 'Unknown',
            validFrom: 'Unknown',
            validTo: 'Unknown',
            daysRemaining: null,
            fingerprint256: 'Unavailable',
          });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      resolve({
        enabled: true,
        authorized: false,
        authorizationError: 'TLS handshake timed out after 6.5 seconds.',
        protocol: 'Timeout',
        cipherName: 'Unknown',
        subject: hostname,
        issuer: 'Unknown',
        validFrom: 'Unknown',
        validTo: 'Unknown',
        daysRemaining: null,
        fingerprint256: 'Unavailable',
      });
    });

    socket.on('error', (err) => {
      socket.destroy();
      resolve({
        enabled: true,
        authorized: false,
        authorizationError: err.message || 'TLS connection failed.',
        protocol: 'Error',
        cipherName: 'Unknown',
        subject: hostname,
        issuer: 'Unknown',
        validFrom: 'Unknown',
        validTo: 'Unknown',
        daysRemaining: null,
        fingerprint256: 'Unavailable',
      });
    });
  });
}

async function fetchWithPublicRedirectCheck(
  initialTarget: { url: URL; resolvedIps: string[] },
  timeoutMs = 9500
): Promise<{
  response: globalThis.Response;
  finalUrl: string;
  resolvedIps: string[];
  redirectChain: Array<{ url: string; status: number }>;
  latencyMs: number;
  bodySample: string;
}> {
  let currentUrl = initialTarget.url;
  let currentIps = initialTarget.resolvedIps;
  const redirectChain: Array<{ url: string; status: number }> = [];
  const startedAt = Date.now();

  for (let hop = 0; hop < 6; hop++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(currentUrl.toString(), {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'Mozilla/5.0 (compatible; SentinelPostureAudit/1.0)',
          Accept: 'text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.9',
        },
      });

      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location');
        try {
          await res.body?.cancel();
        } catch {
          // Ignore body cancel failure on redirects
        }
        if (!location) {
          return {
            response: res,
            finalUrl: currentUrl.toString(),
            resolvedIps: currentIps,
            redirectChain,
            latencyMs: Date.now() - startedAt,
            bodySample: '',
          };
        }
        redirectChain.push({ url: currentUrl.toString(), status: res.status });
        const nextResolved = new URL(location, currentUrl);
        const checked = await assertPublicTarget(nextResolved.toString());
        currentUrl = checked.url;
        currentIps = checked.resolvedIps;
        continue;
      }

      const bodySample = await readBoundedText(res, 65536);
      return {
        response: res,
        finalUrl: currentUrl.toString(),
        resolvedIps: currentIps,
        redirectChain,
        latencyMs: Date.now() - startedAt,
        bodySample,
      };
    } catch (err) {
      if (err && typeof err === 'object' && 'statusCode' in err) {
        throw err;
      }
      const msg =
        err instanceof Error && err.name === 'AbortError'
          ? `Connection to ${currentUrl.hostname} timed out.`
          : err instanceof Error
          ? `Network request to ${currentUrl.hostname} failed: ${err.message}`
          : `Unable to reach ${currentUrl.hostname}.`;
      throw Object.assign(new Error(msg), { statusCode: 400 });
    } finally {
      clearTimeout(timer);
    }
  }

  throw Object.assign(new Error('Target exceeded maximum safe redirect limit (5 hops).'), {
    statusCode: 400,
  });
}

function decodeBasicHtmlEntities(raw: string): string {
  return raw
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&#x27;/gi, "'");
}

function extractPageMetadata(headers: Headers, bodySample: string): UrlPageMetadata {
  const ct = sanitizePlainText(headers.get('content-type') || '', 120, false) || undefined;
  const cl = sanitizePlainText(headers.get('content-length') || '', 40, false) || undefined;
  const serverHeader = sanitizePlainText(headers.get('server') || '', 120, false) || undefined;
  const poweredBy = sanitizePlainText(headers.get('x-powered-by') || '', 120, false) || undefined;

  let title: string | undefined;
  let generator: string | undefined;

  if (bodySample && (!ct || ct.toLowerCase().includes('html') || ct.toLowerCase().includes('xml'))) {
    const titleMatch = /<title[^>]*>([\s\S]{1,220}?)<\/title>/i.exec(bodySample);
    if (titleMatch?.[1]) {
      const cleaned = sanitizePlainText(decodeBasicHtmlEntities(titleMatch[1]), 160, false);
      if (cleaned) title = cleaned;
    }

    const genMatch =
      /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{1,120})["'][^>]*>/i.exec(
        bodySample
      ) ||
      /<meta[^>]+content=["']([^"']{1,120})["'][^>]+name=["']generator["'][^>]*>/i.exec(
        bodySample
      );
    if (genMatch?.[1]) {
      const cleaned = sanitizePlainText(decodeBasicHtmlEntities(genMatch[1]), 120, false);
      if (cleaned) generator = cleaned;
    }
  }

  return {
    title,
    generator,
    serverHeader,
    poweredBy,
    contentType: ct,
    contentLength: cl,
  };
}

function auditResponseCookies(headers: Headers, isHttps: boolean): UrlCookieCheck[] {
  const hdrWithSetCookie = headers as Headers & { getSetCookie?: () => string[] };
  let rawCookies: string[] = [];

  if (typeof hdrWithSetCookie.getSetCookie === 'function') {
    rawCookies = hdrWithSetCookie.getSetCookie();
  } else {
    const single = headers.get('set-cookie');
    if (single) {
      rawCookies = single.split(/,(?=\s*[^;=,\s]+=[^;,]+)/g);
    }
  }

  return rawCookies.slice(0, 15).map((cookieStr, idx) => {
    const parts = cookieStr.split(';').map((p) => p.trim());
    const namePart = parts[0] || `cookie_${idx + 1}`;
    const eqIdx = namePart.indexOf('=');
    const cookieName = sanitizePlainText(
      eqIdx > 0 ? namePart.slice(0, eqIdx) : namePart,
      80,
      false
    ) || `cookie_${idx + 1}`;

    const attrs = parts.slice(1).map((p) => p.toLowerCase());
    const httpOnly = attrs.includes('httponly');
    const secure = attrs.includes('secure');
    const sameSiteAttr = attrs.find((a) => a.startsWith('samesite='));
    const sameSite = sameSiteAttr ? sameSiteAttr.split('=')[1] || 'unspecified' : 'Unspecified';

    const issues: string[] = [];
    if (!httpOnly) issues.push('Missing HttpOnly');
    if (isHttps && !secure) issues.push('Missing Secure');
    if (sameSite === 'Unspecified') issues.push('SameSite unset');
    if (sameSite === 'none' && !secure) issues.push('SameSite=None without Secure');

    let severity: UrlCookieCheck['severity'] = 'Info';
    if (!secure && (isHttps || sameSite === 'none')) {
      severity = 'Medium';
    } else if (!httpOnly) {
      severity = 'Low';
    } else if (sameSite === 'Unspecified') {
      severity = 'Low';
    }

    return {
      name: cookieName,
      httpOnly,
      secure,
      sameSite: sameSite.charAt(0).toUpperCase() + sameSite.slice(1),
      severity,
      issue: issues.length > 0 ? issues.join(' · ') : undefined,
    };
  });
}

function collectObservedHeaders(headers: Headers, cookieCount: number): UrlObservedHeader[] {
  const observed: UrlObservedHeader[] = [];
  headers.forEach((value, name) => {
    const cleanName = sanitizePlainText(name, 80, false);
    if (!cleanName) return;
    if (cleanName.toLowerCase() === 'set-cookie') {
      observed.push({
        name: cleanName,
        value: `[Values redacted for security — ${Math.max(1, cookieCount)} cookie(s) audited in Cookie Flags section]`,
      });
      return;
    }
    observed.push({
      name: cleanName,
      value: sanitizePlainText(value, 360, false),
    });
  });
  return observed.sort((a, b) => a.name.localeCompare(b.name));
}

function evaluateSecurityHeaders(
  headers: Headers,
  isHttps: boolean
): UrlHeaderCheck[] {
  const results: UrlHeaderCheck[] = [];

  const csp = headers.get('content-security-policy');
  if (!csp) {
    results.push({
      header: 'Content-Security-Policy',
      status: 'Missing',
      severity: 'Medium',
      observedValue: 'Not set',
      recommendation:
        "Define a strict CSP (e.g. default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'self') to mitigate XSS and clickjacking.",
    });
  } else {
    const lowerCsp = csp.toLowerCase();
    const hasWeakDirective =
      lowerCsp.includes("'unsafe-inline'") ||
      lowerCsp.includes("'unsafe-eval'") ||
      /\s\*(?:;|$)/.test(lowerCsp);
    results.push({
      header: 'Content-Security-Policy',
      status: hasWeakDirective ? 'Warning' : 'Pass',
      severity: hasWeakDirective ? 'Medium' : 'Info',
      observedValue: sanitizePlainText(csp, 180, false),
      recommendation: hasWeakDirective
        ? "Remove 'unsafe-inline', 'unsafe-eval', and wildcard '*' sources; adopt nonce- or hash-based script policies."
        : 'CSP is present without unsafe-inline, unsafe-eval, or wildcard script directives.',
    });
  }

  const hsts = headers.get('strict-transport-security');
  if (!isHttps) {
    results.push({
      header: 'Strict-Transport-Security',
      status: 'Missing',
      severity: 'High',
      observedValue: 'Inactive (HTTP target)',
      recommendation:
        'Serve all traffic over HTTPS and enforce Strict-Transport-Security: max-age=31536000; includeSubDomains.',
    });
  } else if (!hsts) {
    results.push({
      header: 'Strict-Transport-Security',
      status: 'Missing',
      severity: 'Medium',
      observedValue: 'Not set',
      recommendation:
        'Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload to prevent protocol downgrade attacks.',
    });
  } else {
    const match = /max-age=(\d+)/i.exec(hsts);
    const maxAge = match ? Number(match[1]) : 0;
    const weakAge = maxAge < 15_552_000;
    results.push({
      header: 'Strict-Transport-Security',
      status: weakAge ? 'Warning' : 'Pass',
      severity: weakAge ? 'Low' : 'Info',
      observedValue: sanitizePlainText(hsts, 180, false),
      recommendation: weakAge
        ? 'Increase HSTS max-age to at least 31536000 (1 year) with includeSubDomains.'
        : 'HSTS max-age meets defensive transport hardening baseline.',
    });
  }

  const xfo = headers.get('x-frame-options');
  const hasFrameAncestors = csp ? /frame-ancestors/i.test(csp) : false;
  if (!xfo && !hasFrameAncestors) {
    results.push({
      header: 'X-Frame-Options',
      status: 'Missing',
      severity: 'Medium',
      observedValue: 'Not set (and no CSP frame-ancestors)',
      recommendation:
        "Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'self' to block clickjacking.",
    });
  } else {
    results.push({
      header: 'X-Frame-Options',
      status: 'Pass',
      severity: 'Info',
      observedValue: sanitizePlainText(xfo || 'Covered by CSP frame-ancestors', 120, false),
      recommendation: 'Clickjacking framing controls are configured.',
    });
  }

  const xcto = headers.get('x-content-type-options');
  if (!xcto || xcto.toLowerCase() !== 'nosniff') {
    results.push({
      header: 'X-Content-Type-Options',
      status: xcto ? 'Warning' : 'Missing',
      severity: 'Low',
      observedValue: sanitizePlainText(xcto || 'Not set', 80, false),
      recommendation: 'Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing.',
    });
  } else {
    results.push({
      header: 'X-Content-Type-Options',
      status: 'Pass',
      severity: 'Info',
      observedValue: sanitizePlainText(xcto, 80, false),
      recommendation: 'MIME-sniffing protection is active.',
    });
  }

  const acao = headers.get('access-control-allow-origin');
  const acac = headers.get('access-control-allow-credentials');
  if (acao === '*') {
    const credsEnabled = acac?.toLowerCase() === 'true';
    results.push({
      header: 'Access-Control-Allow-Origin',
      status: 'Warning',
      severity: credsEnabled ? 'High' : 'Medium',
      observedValue: credsEnabled ? '* (with Allow-Credentials: true)' : '*',
      recommendation:
        'Replace wildcard CORS with an explicit origin allowlist validated server-side; never pair wildcard origins with credentials.',
    });
  } else if (acao) {
    results.push({
      header: 'Access-Control-Allow-Origin',
      status: 'Pass',
      severity: 'Info',
      observedValue: sanitizePlainText(acao, 180, false),
      recommendation: 'Verify CORS origin allowlist reflects only trusted domains.',
    });
  }

  const referrer = headers.get('referrer-policy');
  if (!referrer) {
    results.push({
      header: 'Referrer-Policy',
      status: 'Missing',
      severity: 'Low',
      observedValue: 'Not set',
      recommendation:
        'Set Referrer-Policy: strict-origin-when-cross-origin to prevent URL token/path leakage.',
    });
  } else {
    results.push({
      header: 'Referrer-Policy',
      status: 'Pass',
      severity: 'Info',
      observedValue: sanitizePlainText(referrer, 120, false),
      recommendation: 'Referrer policy is configured.',
    });
  }

  const permPolicy = headers.get('permissions-policy');
  if (!permPolicy) {
    results.push({
      header: 'Permissions-Policy',
      status: 'Missing',
      severity: 'Low',
      observedValue: 'Not set',
      recommendation:
        'Publish Permissions-Policy (e.g. camera=(), microphone=(), geolocation=()) to restrict sensitive browser APIs.',
    });
  } else {
    results.push({
      header: 'Permissions-Policy',
      status: 'Pass',
      severity: 'Info',
      observedValue: sanitizePlainText(permPolicy, 180, false),
      recommendation: 'Browser feature Permissions-Policy is active.',
    });
  }

  const poweredBy = headers.get('x-powered-by');
  if (poweredBy) {
    results.push({
      header: 'X-Powered-By',
      status: 'Warning',
      severity: 'Low',
      observedValue: sanitizePlainText(poweredBy, 120, false),
      recommendation:
        'Disable X-Powered-By (e.g., app.disable("x-powered-by")) to avoid disclosing framework versions.',
    });
  }

  return results;
}

interface PassiveProbeSpec {
  path: string;
  label: string;
  severity: 'High' | 'Medium' | 'Low' | 'Info';
  informationalOnly?: boolean;
  matchExposure: (status: number, contentType: string, bodySample: string) => boolean;
  exposedSummary: string;
}

const PASSIVE_PROBES: PassiveProbeSpec[] = [
  {
    path: '/.env',
    label: 'Environment Variables File (.env)',
    severity: 'High',
    matchExposure: (status, ct, body) =>
      status === 200 &&
      !ct.includes('text/html') &&
      /^[A-Z0-9_]{2,}=.+$/m.test(body),
    exposedSummary:
      'Publicly readable .env configuration file containing key=value environment pairs.',
  },
  {
    path: '/.git/HEAD',
    label: 'Git Repository Metadata (/.git/HEAD)',
    severity: 'High',
    matchExposure: (status, ct, body) =>
      status === 200 &&
      !ct.includes('text/html') &&
      (body.trim().startsWith('ref: ') || /^[0-9a-f]{40}$/i.test(body.trim())),
    exposedSummary:
      'Exposed .git/HEAD metadata allows source code and commit history reconstruction.',
  },
  {
    path: '/actuator/env',
    label: 'Spring Actuator / Environment Endpoint',
    severity: 'High',
    matchExposure: (status, ct, body) =>
      status === 200 &&
      ct.includes('json') &&
      (body.includes('propertySources') || body.includes('activeProfiles')),
    exposedSummary:
      'Unauthenticated Spring Boot Actuator /env endpoint exposes runtime configuration properties.',
  },
  {
    path: '/debug/vars',
    label: 'Go Expvar Debug Diagnostics',
    severity: 'Medium',
    matchExposure: (status, ct, body) =>
      status === 200 &&
      ct.includes('json') &&
      (body.includes('cmdline') || body.includes('memstats')),
    exposedSummary:
      'Unauthenticated /debug/vars endpoint exposes process command-line flags and runtime internals.',
  },
  {
    path: '/.well-known/security.txt',
    label: 'Vulnerability Disclosure Policy (security.txt)',
    severity: 'Low',
    matchExposure: () => false,
    exposedSummary: 'Verified security.txt disclosure contact.',
  },
  {
    path: '/robots.txt',
    label: 'Crawler Directives (/robots.txt)',
    severity: 'Info',
    informationalOnly: true,
    matchExposure: () => false,
    exposedSummary: 'Public robots.txt metadata inspected.',
  },
  {
    path: '/sitemap.xml',
    label: 'XML Sitemap Index (/sitemap.xml)',
    severity: 'Info',
    informationalOnly: true,
    matchExposure: () => false,
    exposedSummary: 'Public sitemap.xml metadata inspected.',
  },
];

async function runPassiveProbe(
  origin: string,
  spec: PassiveProbeSpec
): Promise<UrlProbeResult> {
  const probeUrl = `${origin}${spec.path}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4000);

  try {
    const res = await fetch(probeUrl, {
      method: 'GET',
      redirect: 'manual',
      signal: controller.signal,
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; SentinelPostureAudit/1.0)',
        Accept: 'text/plain,application/json,application/xml,text/xml,*/*;q=0.8',
      },
    });

    const ct = sanitizePlainText((res.headers.get('content-type') || '').toLowerCase(), 120, false);
    const sample = await readBoundedText(res, 8192);
    const exposed = spec.matchExposure(res.status, ct, sample);

    if (spec.path === '/.well-known/security.txt') {
      const present = res.status === 200 && !ct.includes('text/html') && sample.includes('Contact:');
      return {
        path: spec.path,
        label: spec.label,
        httpStatus: res.status,
        contentType: ct || 'unknown',
        exposed: false,
        severity: present ? 'Info' : 'Low',
        summary: present
          ? 'security.txt disclosure policy is published.'
          : 'No /.well-known/security.txt policy detected (recommended RFC 9116 practice).',
      };
    }

    if (spec.path === '/robots.txt') {
      const present = res.status === 200 && !ct.includes('text/html');
      const disallowMatches = present ? (sample.match(/^Disallow:/gim) || []).length : 0;
      return {
        path: spec.path,
        label: spec.label,
        httpStatus: res.status,
        contentType: ct || 'unknown',
        exposed: false,
        severity: 'Info',
        summary: present
          ? `robots.txt present (${disallowMatches} Disallow rule(s) advertised).`
          : `No robots.txt file published (HTTP ${res.status}).`,
      };
    }

    if (spec.path === '/sitemap.xml') {
      const present = res.status === 200 && (ct.includes('xml') || sample.includes('<urlset') || sample.includes('<sitemapindex'));
      return {
        path: spec.path,
        label: spec.label,
        httpStatus: res.status,
        contentType: ct || 'unknown',
        exposed: false,
        severity: 'Info',
        summary: present
          ? 'XML sitemap index is published and reachable.'
          : `No sitemap.xml detected at root (HTTP ${res.status}).`,
      };
    }

    return {
      path: spec.path,
      label: spec.label,
      httpStatus: res.status,
      contentType: ct || 'unknown',
      exposed,
      severity: exposed ? spec.severity : 'Info',
      summary: exposed
        ? spec.exposedSummary
        : `Protected / not exposed (HTTP ${res.status}).`,
    };
  } catch {
    return {
      path: spec.path,
      label: spec.label,
      httpStatus: null,
      contentType: 'unreachable',
      exposed: false,
      severity: 'Info',
      summary: 'Probe timed out or connection closed by target.',
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function scanLiveUrlTarget(rawUrl: string): Promise<{
  urlScan: UrlScanReport;
  auditResult: AuditResult;
}> {
  const initialTarget = await assertPublicTarget(rawUrl);
  const httpFetch = await fetchWithPublicRedirectCheck(initialTarget);
  const finalParsed = new URL(httpFetch.finalUrl);
  const isHttps = finalParsed.protocol === 'https:';

  const [tlsReport, probes] = await Promise.all([
    inspectTls(finalParsed),
    Promise.all(PASSIVE_PROBES.map((spec) => runPassiveProbe(finalParsed.origin, spec))),
  ]);

  const headerChecks = evaluateSecurityHeaders(httpFetch.response.headers, isHttps);
  const cookieChecks = auditResponseCookies(httpFetch.response.headers, isHttps);
  const observedHeaders = collectObservedHeaders(
    httpFetch.response.headers,
    cookieChecks.length
  );
  const pageMetadata = extractPageMetadata(httpFetch.response.headers, httpFetch.bodySample);

  const urlScan: UrlScanReport = {
    targetUrl: initialTarget.url.toString(),
    finalUrl: httpFetch.finalUrl,
    scannedAt: new Date().toISOString(),
    httpStatus: httpFetch.response.status,
    latencyMs: httpFetch.latencyMs,
    resolvedIps: httpFetch.resolvedIps,
    redirectChain: httpFetch.redirectChain,
    pageMetadata,
    observedHeaders,
    cookieChecks,
    tls: tlsReport,
    headers: headerChecks,
    probes,
  };

  const findings: VulnerabilityFinding[] = [];
  let seq = 1;
  const nextId = () => `URL-${String(seq++).padStart(3, '0')}`;

  // Map TLS Issues into Findings Ledger
  if (!tlsReport.enabled) {
    findings.push({
      id: nextId(),
      title: 'Cleartext HTTP Transport (TLS Missing)',
      severity: 'High',
      exploitability: 'Exploitable',
      cweId: 'CWE-319',
      owaspCategory: 'A02:2021 Cryptographic Failures',
      filePath: urlScan.finalUrl,
      lineStart: 1,
      lineEnd: 1,
      riskSummary:
        'Endpoint serves traffic over unencrypted HTTP, exposing session tokens, headers, and payloads to on-path interception.',
      contextualAnalysis:
        'Target scheme is plaintext HTTP without active TLS transport encryption.',
      dataFlowTrace: [
        {
          stage: 'Source',
          location: urlScan.finalUrl,
          detail: 'Client HTTP connection initiated without TLS wrapper.',
        },
        {
          stage: 'Sink',
          location: 'Transport Layer',
          detail: 'Credentials and responses traverse network in cleartext.',
        },
      ],
      flawedSnippet: `GET ${urlScan.finalUrl} (HTTP/1.1 Cleartext)`,
      remediationPatch: `Redirect all HTTP traffic (301) to HTTPS and enable TLS 1.3 + HSTS.`,
      remediationNotes: 'Enforce HTTPS at the reverse proxy or load balancer and enable HSTS.',
      verificationGuidance: 'Verify HTTP requests redirect with 301 to https:// and return HSTS.',
      patched: false,
    });
  } else {
    if (!tlsReport.authorized) {
      findings.push({
        id: nextId(),
        title: `Untrusted or Invalid TLS Certificate (${tlsReport.authorizationError || 'Validation Failed'})`,
        severity: 'High',
        exploitability: 'Exploitable',
        cweId: 'CWE-295',
        owaspCategory: 'A02:2021 Cryptographic Failures',
        filePath: urlScan.finalUrl,
        lineStart: 1,
        lineEnd: 1,
        riskSummary:
          'TLS certificate failed chain validation (self-signed, expired, or hostname mismatch), enabling active MitM attacks.',
        contextualAnalysis: `TLS handshake to ${finalParsed.hostname} reported: ${tlsReport.authorizationError || 'Untrusted certificate chain'}.`,
        dataFlowTrace: [
          {
            stage: 'Source',
            location: `${finalParsed.hostname}:${finalParsed.port || 443}`,
            detail: `Certificate subject "${tlsReport.subject}" issued by "${tlsReport.issuer}".`,
          },
          {
            stage: 'Sink',
            location: 'TLS Handshake',
            detail: tlsReport.authorizationError || 'Certificate trust verification failed.',
          },
        ],
        flawedSnippet: `Issuer: ${tlsReport.issuer} | Valid To: ${tlsReport.validTo} | Error: ${tlsReport.authorizationError}`,
        remediationPatch:
          'Provision a valid CA-signed X.509 certificate covering the exact SAN hostname and serve full intermediate chain.',
        remediationNotes: 'Automate certificate renewal via ACME/Let’s Encrypt or managed TLS.',
        verificationGuidance: `openssl s_client -connect ${finalParsed.hostname}:443 -servername ${finalParsed.hostname}`,
        patched: false,
      });
    } else if (tlsReport.daysRemaining !== null && tlsReport.daysRemaining <= 30) {
      findings.push({
        id: nextId(),
        title: `TLS Certificate Expiring Soon (${tlsReport.daysRemaining} days remaining)`,
        severity: tlsReport.daysRemaining <= 7 ? 'High' : 'Medium',
        exploitability: 'Conditionally Exploitable',
        cweId: 'CWE-298',
        owaspCategory: 'A02:2021 Cryptographic Failures',
        filePath: urlScan.finalUrl,
        lineStart: 1,
        lineEnd: 1,
        riskSummary:
          'X.509 certificate approaches expiration, risking service outage and security warning bypass behavior.',
        contextualAnalysis: `Certificate expires on ${tlsReport.validTo} (${tlsReport.daysRemaining} days remaining).`,
        dataFlowTrace: [],
        flawedSnippet: `validTo: ${tlsReport.validTo}`,
        remediationPatch: 'Renew certificate immediately and enable automated ACME rotation.',
        remediationNotes: 'Configure renewal threshold >= 30 days prior to expiry.',
        verificationGuidance: 'Confirm renewed certificate validTo is > 60 days out.',
        patched: false,
      });
    }

    if (tlsReport.protocol === 'TLSv1' || tlsReport.protocol === 'TLSv1.1') {
      findings.push({
        id: nextId(),
        title: `Deprecated TLS Protocol Negotiated (${tlsReport.protocol})`,
        severity: 'High',
        exploitability: 'Exploitable',
        cweId: 'CWE-326',
        owaspCategory: 'A02:2021 Cryptographic Failures',
        filePath: urlScan.finalUrl,
        lineStart: 1,
        lineEnd: 1,
        riskSummary: `${tlsReport.protocol} is deprecated (RFC 8996) and vulnerable to padding/BEAST downgrade attacks.`,
        contextualAnalysis: `Server negotiated ${tlsReport.protocol} with cipher ${tlsReport.cipherName}.`,
        dataFlowTrace: [],
        flawedSnippet: `Negotiated Protocol: ${tlsReport.protocol} (${tlsReport.cipherName})`,
        remediationPatch: 'Disable TLS 1.0 and TLS 1.1; enforce minimum TLS 1.2 (prefer TLS 1.3).',
        remediationNotes: 'Update ssl_protocols to TLSv1.2 TLSv1.3 on edge proxy.',
        verificationGuidance: 'Verify TLS 1.0/1.1 handshakes are rejected.',
        patched: false,
      });
    }
  }

  // Map Cookie Flag Gaps
  for (const ck of cookieChecks) {
    if (!ck.issue) continue;
    findings.push({
      id: nextId(),
      title: `Cookie Hardening Gap on "${ck.name}" (${ck.issue})`,
      severity: ck.severity,
      exploitability: 'Conditionally Exploitable',
      cweId: !ck.secure ? 'CWE-614' : !ck.httpOnly ? 'CWE-1004' : 'CWE-1275',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      filePath: urlScan.finalUrl,
      lineStart: 1,
      lineEnd: 1,
      riskSummary: `Set-Cookie "${ck.name}" lacks defensive browser cookie attributes (${ck.issue}).`,
      contextualAnalysis:
        'Cookies missing Secure, HttpOnly, or SameSite attributes expand session hijacking and cross-site request forgery exposure.',
      dataFlowTrace: [],
      flawedSnippet: `Set-Cookie: ${ck.name}=... (${ck.issue})`,
      remediationPatch: `Set-Cookie: ${ck.name}=...; HttpOnly; Secure; SameSite=Strict`,
      remediationNotes:
        'Apply HttpOnly, Secure, and SameSite=Lax/Strict attributes on all authentication and preference cookies.',
      verificationGuidance: `curl -I ${urlScan.finalUrl} | grep -i set-cookie`,
      patched: false,
    });
  }

  // Map Security Header Findings
  for (const h of headerChecks) {
    if (h.status === 'Pass') continue;
    findings.push({
      id: nextId(),
      title: `${h.status} Security Header: ${h.header}`,
      severity: h.severity,
      exploitability: h.severity === 'High' ? 'Exploitable' : 'Conditionally Exploitable',
      cweId: h.header === 'Access-Control-Allow-Origin' ? 'CWE-942' : 'CWE-693',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      filePath: urlScan.finalUrl,
      lineStart: 1,
      lineEnd: 1,
      riskSummary: `${h.header} is ${h.status.toLowerCase()} (observed: ${h.observedValue}).`,
      contextualAnalysis: h.recommendation,
      dataFlowTrace: [],
      flawedSnippet: `${h.header}: ${h.observedValue}`,
      remediationPatch: h.recommendation,
      remediationNotes: h.recommendation,
      verificationGuidance: `curl -I ${urlScan.finalUrl}`,
      patched: false,
    });
  }

  // Map Passive Misconfiguration Probe Findings
  for (const p of probes) {
    if (!p.exposed && p.severity === 'Info') continue;
    findings.push({
      id: nextId(),
      title: p.exposed ? `Exposed Sensitive Endpoint: ${p.path}` : `Missing Security Policy: ${p.path}`,
      severity: p.severity,
      exploitability: p.exposed ? 'Exploitable' : 'Conditionally Exploitable',
      cweId: p.exposed ? 'CWE-200' : 'CWE-1059',
      owaspCategory: 'A05:2021 Security Misconfiguration',
      filePath: `${finalParsed.origin}${p.path}`,
      lineStart: 1,
      lineEnd: 1,
      riskSummary: p.summary,
      contextualAnalysis: p.exposed
        ? `Non-destructive GET ${finalParsed.origin}${p.path} returned HTTP ${p.httpStatus} (${p.contentType}) matching sensitive exposure signature.`
        : p.summary,
      dataFlowTrace: [],
      flawedSnippet: `GET ${finalParsed.origin}${p.path} -> HTTP ${p.httpStatus ?? 'N/A'} (${p.contentType})`,
      remediationPatch: p.exposed
        ? `Block public access to ${p.path} at web server/CDN edge, rotate any exposed credentials immediately, and strip sensitive artifacts from web root.`
        : `Publish ${p.path} with security contact and PGP key per RFC 9116.`,
      remediationNotes: p.summary,
      verificationGuidance: `curl -i ${finalParsed.origin}${p.path}`,
      patched: false,
    });
  }

  const auditResult: AuditResult = {
    auditId: `URL-${Date.now().toString(36).toUpperCase()}`,
    timestamp: urlScan.scannedAt,
    depth: 'standard',
    executiveSummary: `Live URL posture scan completed against ${urlScan.finalUrl} (HTTP ${urlScan.httpStatus} in ${urlScan.latencyMs}ms). Identified ${findings.length} defensive posture finding(s) across TLS, headers, cookies, and passive endpoint checks.`,
    architecturalPosture: `TLS ${tlsReport.protocol} (${tlsReport.authorized ? 'trusted chain' : 'untrusted/inactive'}), ${headerChecks.filter((h) => h.status === 'Pass').length}/${headerChecks.length} security headers passing, ${cookieChecks.length} cookie(s) audited, ${probes.filter((p) => p.exposed).length} sensitive endpoints exposed.`,
    findings,
    trustBoundaries: [
      {
        boundary: 'Public Edge HTTPS Endpoint',
        entryPoints: [urlScan.finalUrl],
        controlsObserved: `TLS ${tlsReport.protocol} · ${headerChecks.filter((h) => h.status === 'Pass').length} headers enforced`,
        exposureLevel:
          findings.some((f) => f.severity === 'High' || f.severity === 'Critical')
            ? 'Exposed'
            : findings.some((f) => f.severity === 'Medium')
            ? 'Partial'
            : 'Hardened',
      },
    ],
    suppressedPatterns: headerChecks
      .filter((h) => h.status === 'Pass')
      .map((h, idx) => ({
        filePath: urlScan.finalUrl,
        line: idx + 1,
        pattern: `${h.header}: ${h.observedValue}`,
        reasonMitigated: h.recommendation,
      })),
    remediationRoadmap: findings.slice(0, 5).map((f) => ({
      priority: f.severity === 'High' || f.severity === 'Critical' ? 'P0' : 'P1',
      action: f.title,
      targetFiles: [f.filePath],
      rationale: f.remediationNotes,
    })),
    filesScanned: 1,
    linesScanned: headerChecks.length + probes.length + observedHeaders.length,
  };

  return { urlScan, auditResult };
}
