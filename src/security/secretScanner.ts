export interface SecretRule {
  id: string;
  name: string;
  severity: 'Critical' | 'High';
  description: string;
  regex: RegExp;
}

export interface SecretMatch {
  ruleId: string;
  ruleName: string;
  severity: 'Critical' | 'High';
  filePath: string;
  line: number;
  column: number;
  redactedMatch: string;
  description: string;
}

export const SECRET_RULES: SecretRule[] = [
  {
    id: 'SEC-001',
    name: 'Google / Gemini API Key',
    severity: 'Critical',
    description: 'Hardcoded Google Cloud or Gemini API key literal.',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    id: 'SEC-002',
    name: 'AWS Access Key ID',
    severity: 'Critical',
    description: 'Hardcoded AWS IAM Access Key identifier.',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    id: 'SEC-003',
    name: 'Stripe Secret Key',
    severity: 'Critical',
    description: 'Hardcoded Stripe live or restricted secret API key.',
    regex: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b/g,
  },
  {
    id: 'SEC-004',
    name: 'GitHub Personal Access Token',
    severity: 'Critical',
    description: 'Hardcoded GitHub PAT or fine-grained access token.',
    regex: /\bgh[pousr]_[A-Za-z0-9_]{36,}\b/g,
  },
  {
    id: 'SEC-005',
    name: 'Private Key Block',
    severity: 'Critical',
    description: 'Embedded PEM-encoded cryptographic private key.',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g,
  },
  {
    id: 'SEC-006',
    name: 'Database Connection String with Credentials',
    severity: 'High',
    description: 'Database URI containing embedded username and password.',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s'"`]+:[^@\s'"`]{4,}@[^\s'"`]+/gi,
  },
  {
    id: 'SEC-007',
    name: 'Hardcoded Secret or Password Assignment',
    severity: 'High',
    description: 'Literal password, JWT secret, or webhook token assigned in source.',
    regex: /\b(?:jwt[_-]?secret|signing[_-]?secret|api[_-]?secret|client[_-]?secret|db[_-]?password|admin[_-]?password|webhook[_-]?secret)\b\s*[:=]\s*['"`]([^'"`\n]{12,})['"`]/gi,
  },
];

const PLACEHOLDER_INDICATORS = [
  'my_gemini_api_key',
  'example',
  'placeholder',
  'changeme',
  'your_',
  'dummy',
  '<your',
  'process.env',
];

function isLikelyPlaceholder(value: string): boolean {
  const lower = value.toLowerCase();
  return PLACEHOLDER_INDICATORS.some((marker) => lower.includes(marker));
}

export function redactSecret(raw: string): string {
  if (raw.length <= 10) return '****';
  return `${raw.slice(0, 6)}...${raw.slice(-4)}`;
}

export function scanTextForSecrets(filePath: string, content: string): SecretMatch[] {
  const matches: SecretMatch[] = [];
  const lines = content.split('\n');

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const lineText = lines[lineIdx];
    // Allow explicit security scanner rule definitions or explicit nosecret marker
    if (lineText.includes('secret-scan:ignore')) continue;

    for (const rule of SECRET_RULES) {
      const pattern = new RegExp(rule.regex.source, rule.regex.flags);
      let match: RegExpExecArray | null;
      while ((match = pattern.exec(lineText)) !== null) {
        const candidate = match[1] || match[0];
        if (isLikelyPlaceholder(candidate)) {
          continue;
        }
        matches.push({
          ruleId: rule.id,
          ruleName: rule.name,
          severity: rule.severity,
          filePath,
          line: lineIdx + 1,
          column: match.index + 1,
          redactedMatch: redactSecret(candidate),
          description: rule.description,
        });
      }
    }
  }

  return matches;
}
