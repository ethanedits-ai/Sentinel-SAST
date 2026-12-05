# Secure Coding Standards & Defensive Engineering Guide

This document defines the mandatory security standards for **Sentinel SAST** (`Node.js 22`, `Express 4`, `TypeScript`, `React 19`, `Vite`, and `@google/genai`).

---

## 1. Secret Management & CI/CD Gatekeeping

- **Environment-Only Credentials**: Secrets (`GEMINI_API_KEY`, session signing keys, database URIs) MUST only be injected at runtime via environment variables (`process.env.*`) managed through Secrets panels or secret managers. Never commit `.env` files or fallback literal tokens (`process.env.KEY || "dev-secret"`).
- **Automated Pipeline Gate**: Every commit and pull request triggers `.github/workflows/security-secret-scan.yml`, executing `npm run security:scan-secrets` (`scripts/scan-secrets.ts`). Any detected API key, private key, or credential string halts the pipeline (`exit 1`) and emits file/line annotations.
- **Client Boundary**: `@google/genai` and `process.env.GEMINI_API_KEY` MUST remain strictly on the Express server (`server.ts`). Never expose secrets via `VITE_*` variables or `vite.config.ts` `define` blocks.

---

## 2. Authentication Mechanisms

- **Password & Credential Hashing**: Use **Argon2id** or Node.js built-in **`crypto.scrypt`** with a unique 16-byte random salt (`crypto.randomBytes(16)`) per credential. Never use MD5, SHA-1, or unsalted SHA-256 for password storage.
- **Constant-Time Verification**: Always compare HMAC signatures, API tokens, and derived password hashes using `crypto.timingSafeEqual` to eliminate timing side-channel leaks.
- **Session & Token Hygiene**:
  - Issue short-lived access tokens (`<= 15m`) or opaque session IDs (`crypto.randomBytes(32).toString('hex')`) stored in `HttpOnly`, `Secure`, `SameSite=Strict` cookies.
  - For external OAuth2/OIDC flows, enforce PKCE (`S256`) and validate the `state` parameter against a server-bound nonce.

```ts
import crypto from 'crypto';

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const [salt, expectedHex] = stored.split(':');
  if (!salt || !expectedHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}
```

---

## 3. Authorization & Zero-Trust Access Control

- **Deny-by-Default Middleware**: Every sensitive Express route MUST enforce authentication middleware (`requireAuth`) followed by explicit role or resource-ownership verification (`requireRole` / `assertOrgOwnership`) before touching storage or upstream APIs.
- **No Trust in Client Claims**: Derive `userId`, `orgId`, and `role` strictly from verified server session context—never from `req.body`, `req.query`, or unverified headers.
- **IDOR Prevention**: Scope every database query and file lookup to the authenticated principal (`WHERE id = $1 AND org_id = $2`).

```ts
// Enforced middleware chain on sensitive mutations
router.post(
  '/api/admin/users/:userId/promote',
  requireAuth,
  requireRole('admin'),
  async (req, res) => {
    // Handler executes only after verified identity and RBAC check
  }
);
```

---

## 4. Detailed Yet Non-Revealing Error Handling

- **Dual-Audience Error Model**:
  - **Server Logs**: Log full diagnostic context (`requestId`, route, HTTP status, structured error message) internally.
  - **Client Responses**: Return a clean, actionable error message and `requestId` correlation token. NEVER return raw stack traces (`err.stack`), internal filesystem paths, SQL syntax fragments, environment variable values, or upstream SDK headers.
- **Global Fallback Handler**: Mount a terminal Express error middleware that catches unhandled rejections and returns `500` with `{ error: "Internal server error.", requestId }`.

```ts
app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
  const requestId = res.locals.requestId || crypto.randomUUID();
  console.error(`[${requestId}] Unhandled error on ${req.method} ${req.path}:`, err);
  res.status(500).json({
    error: 'An unexpected server error occurred. Reference the request ID when contacting support.',
    requestId,
  });
});
```

---

## 5. Strong Cryptographic Algorithms

| Purpose | Approved Standard | Prohibited |
| :--- | :--- | :--- |
| Authenticated Encryption | `AES-256-GCM` (`crypto.createCipheriv`) with unique 96-bit IV | `AES-ECB`, `DES`, `3DES`, `RC4` |
| Hashing & Integrity | `SHA-256`, `SHA-384`, `SHA-512` | `MD5`, `SHA-1` |
| Message Authentication | `HMAC-SHA256` + `crypto.timingSafeEqual` | Raw string `===` comparison |
| Password Hashing | `Argon2id`, `crypto.scrypt` | `MD5`, `SHA-256` without KDF |
| Randomness / Tokens | `crypto.randomBytes`, `crypto.randomUUID` | `Math.random()` |

---

## 6. Strict Input Validation & Sanitization

All untrusted entry points (`req.body`, `req.query`, `req.params`, `req.headers`, uploaded filenames, and UI form fields) MUST pass schema/type validation and context-specific sanitization in `src/security/validation.ts`:

- **File Paths**: `validateSafeFilePath()` normalizes slashes, strips control chars, and rejects `..`, `.`, and absolute path escapes.
- **Plain Text**: `sanitizePlainText()` normalizes Unicode (`NFC`), strips null bytes and ASCII control characters, and enforces strict length bounds.
- **HTML Contexts**: `escapeHtml()` encodes `& < > " '` before any non-React HTML rendering; never use `dangerouslySetInnerHTML` with unsanitized strings.
- **URLs & Fetch Targets**: `validateSafeHttpUrl()` enforces `http:` / `https:` schemes and blocks loopback/private/cloud-metadata IP ranges (`127.0.0.1`, `169.254.169.254`, `10.x`, `192.168.x`, `172.16-31.x`) to prevent XSS and SSRF.
- **Structured Payloads**: `validateAuditPayload()` and `validateFollowUpPayload()` enforce array caps, payload size bounds, and enum allowlists at the Express boundary (`server.ts`).
