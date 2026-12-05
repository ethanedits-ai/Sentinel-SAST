import type { ProjectFile, SampleRepository } from '../types/sast';

export function inferLanguage(filePath: string): string {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.tsx')) return 'tsx';
  if (lower.endsWith('.ts')) return 'typescript';
  if (lower.endsWith('.jsx')) return 'jsx';
  if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.cjs')) return 'javascript';
  if (lower.endsWith('.py')) return 'python';
  if (lower.endsWith('.go')) return 'go';
  if (lower.endsWith('.java')) return 'java';
  if (lower.endsWith('.rb')) return 'ruby';
  if (lower.endsWith('.php')) return 'php';
  if (lower.endsWith('.sql')) return 'sql';
  if (lower.endsWith('.json')) return 'json';
  if (lower.endsWith('.yaml') || lower.endsWith('.yml')) return 'yaml';
  if (lower.includes('.env')) return 'dotenv';
  if (lower.endsWith('.sh')) return 'bash';
  return 'plaintext';
}

export const SAMPLE_REPOSITORIES: SampleRepository[] = [
  {
    id: 'node-billing-api',
    name: 'Node/Express Auth & Billing Service',
    stack: 'TypeScript · Express · SQLite/Postgres',
    description:
      'Multi-file backend service containing SQL injection, missing admin auth middleware, unsafe eval, path traversal, hardcoded keys, and one parameterized query for contextual triage.',
    files: [
      {
        id: 'f-secrets',
        path: 'src/config/secrets.ts',
        language: 'typescript',
        content: `export const APP_CONFIG = {
  jwtSigningSecret: "sk_live_prod_98a7f6c54e3210b98a7f6c54e3210b98",
  stripeSecretKey: "sk_live_51N9xYzFakeExampleSecretKey0011223344",
  internalWebhookToken: process.env.WEBHOOK_TOKEN || "dev-fallback-token-2026",
  tokenTtlSeconds: 86400,
};`,
      },
      {
        id: 'f-queries',
        path: 'src/db/queries.ts',
        language: 'typescript',
        content: `import type { Database } from './driver';

export async function findUserByEmail(db: Database, email: string) {
  // Properly parameterized query - contextually safe
  return db.query(
    'SELECT id, email, role, org_id FROM users WHERE email = $1 LIMIT 1',
    [email.trim().toLowerCase()]
  );
}

export async function searchOrgInvoices(
  db: Database,
  orgId: string,
  sortColumn: string,
  statusFilter: string
) {
  const sql =
    "SELECT id, amount_cents, status, created_at FROM invoices " +
    "WHERE org_id = '" + orgId + "' AND status = '" + statusFilter + "' " +
    "ORDER BY " + sortColumn + " DESC";
  return db.raw(sql);
}`,
      },
      {
        id: 'f-auth-routes',
        path: 'src/routes/admin.ts',
        language: 'typescript',
        content: `import express from 'express';
import { requireAuth } from '../middleware/auth';
import { searchOrgInvoices } from '../db/queries';

const router = express.Router();

// User-accessible invoice search endpoint
router.get('/api/invoices/search', requireAuth, async (req, res) => {
  const orgId = String(req.query.orgId || req.user.orgId);
  const sort = String(req.query.sort || 'created_at');
  const status = String(req.query.status || 'paid');

  const rows = await searchOrgInvoices(req.app.locals.db, orgId, sort, status);
  res.json({ invoices: rows });
});

// Administrative role promotion route missing authorization guard
router.post('/api/admin/users/:userId/promote', async (req, res) => {
  const { userId } = req.params;
  const { role } = req.body;
  await req.app.locals.db.query(
    'UPDATE users SET role = $1 WHERE id = $2',
    [role, userId]
  );
  res.json({ updated: true, userId, role });
});

export default router;`,
      },
      {
        id: 'f-files-eval',
        path: 'src/routes/pricingAndFiles.ts',
        language: 'typescript',
        content: `import express from 'express';
import fs from 'fs';
import path from 'path';
import { requireAuth } from '../middleware/auth';

const router = express.Router();
const INVOICE_DIR = '/var/app/storage/invoices';

router.get('/api/invoices/download', requireAuth, (req, res) => {
  const filename = String(req.query.file || '');
  const fullPath = path.join(INVOICE_DIR, filename);

  if (!fs.existsSync(fullPath)) {
    return res.status(404).json({ error: 'File not found' });
  }
  return res.sendFile(fullPath);
});

router.post('/api/pricing/preview', requireAuth, (req, res) => {
  const { basePrice, discountFormula } = req.body;
  // Evaluates custom tier discount rule supplied by client
  const calculate = eval(\`(price) => \${discountFormula}\`);
  const finalPrice = calculate(Number(basePrice));
  res.json({ finalPrice });
});

export default router;`,
      },
    ],
  },
  {
    id: 'python-flask-worker',
    name: 'Python Flask Document & Webhook API',
    stack: 'Python · Flask · Jinja2 · Pickle',
    description:
      'Document processing service exhibiting insecure pickle deserialization, shell command injection, Jinja2 SSTI, path traversal, and constant-time HMAC verification.',
    files: [
      {
        id: 'py-routes',
        path: 'app/routes.py',
        language: 'python',
        content: `import hmac
import hashlib
import os
import pickle
import base64
import subprocess
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "whsec_hardcoded_fallback_991")
UPLOAD_ROOT = "/srv/data/documents"

@app.route("/webhook/verify", methods=["POST"])
def verify_webhook():
    sig = request.headers.get("X-Signature", "")
    expected = hmac.new(WEBHOOK_SECRET.encode(), request.data, hashlib.sha256).hexdigest()
    # Constant-time comparison mitigates timing side-channel
    if not hmac.compare_digest(sig, expected):
        return jsonify({"error": "Invalid signature"}), 401
    return jsonify({"status": "verified"})

@app.route("/session/restore", methods=["POST"])
def restore_session():
    payload = request.json.get("state_b64", "")
    raw = base64.b64decode(payload)
    session_obj = pickle.loads(raw)
    return jsonify({"user": session_obj.get("username")})

@app.route("/documents/convert", methods=["POST"])
def convert_document():
    doc_name = request.json.get("filename", "")
    target = os.path.join(UPLOAD_ROOT, doc_name)
    cmd = f"pdftotext {target} -"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return jsonify({"text": result.stdout})

@app.route("/preview/banner", methods=["GET"])
def preview_banner():
    title = request.args.get("title", "Document Portal")
    template = f"<html><body><h1>{title}</h1></body></html>"
    return render_template_string(template)`,
      },
      {
        id: 'py-config',
        path: 'app/config.py',
        language: 'python',
        content: `class ProductionConfig:
    DEBUG = True
    SECRET_KEY = "flask-insecure-static-signing-key-prod"
    AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
    AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    SESSION_COOKIE_HTTPONLY = False
    SESSION_COOKIE_SECURE = False`,
      },
    ],
  },
  {
    id: 'react-ssr-portal',
    name: 'React + Server Edge Portal',
    stack: 'React · TypeScript · Fetch Proxy',
    description:
      'Frontend + API proxy module featuring DOM XSS via dangerouslySetInnerHTML, prototype pollution in deepMerge, SSRF in metadata fetcher, and open redirect.',
    files: [
      {
        id: 'rx-preview',
        path: 'src/components/RichPreview.tsx',
        language: 'tsx',
        content: `import React from 'react';

interface RichPreviewProps {
  markdownHtml: string;
  returnUrl?: string;
}

export function RichPreview({ markdownHtml, returnUrl }: RichPreviewProps) {
  const handleContinue = () => {
    if (returnUrl) {
      window.location.href = returnUrl;
    }
  };

  return (
    <section className="p-6">
      <div
        className="prose"
        dangerouslySetInnerHTML={{ __html: markdownHtml }}
      />
      <button onClick={handleContinue}>Continue to Destination</button>
    </section>
  );
}`,
      },
      {
        id: 'rx-merge',
        path: 'src/utils/deepMerge.ts',
        language: 'typescript',
        content: `export function deepMerge(
  target: Record<string, any>,
  source: Record<string, any>
): Record<string, any> {
  for (const key of Object.keys(source)) {
    if (
      source[key] &&
      typeof source[key] === 'object' &&
      !Array.isArray(source[key])
    ) {
      if (!target[key]) {
        target[key] = {};
      }
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}`,
      },
      {
        id: 'rx-proxy',
        path: 'src/api/proxy.ts',
        language: 'typescript',
        content: `import express from 'express';

const router = express.Router();

router.get('/api/link-preview', async (req, res) => {
  const targetUrl = String(req.query.url || '');
  if (!targetUrl.startsWith('http')) {
    return res.status(400).json({ error: 'Invalid URL scheme' });
  }
  const upstream = await fetch(targetUrl);
  const html = await upstream.text();
  return res.status(200).send(html.slice(0, 4096));
});

export default router;`,
      },
    ],
  },
];

export function createBlankSnippet(): ProjectFile[] {
  return [
    {
      id: `file-${Date.now()}`,
      path: 'snippet.ts',
      language: 'typescript',
      content: `// Paste any source file, API handler, or script here for contextual SAST analysis.\n`,
    },
  ];
}
