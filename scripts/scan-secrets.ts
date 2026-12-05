import fs from 'fs';
import path from 'path';
import { scanTextForSecrets, type SecretMatch } from '../src/security/secretScanner.ts';

const ROOT_DIR = process.cwd();

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.aistudio',
]);

// Intentional vulnerable training fixtures & regex pattern definitions excluded from failing CI
const EXCLUDED_FILES = new Set([
  '.env.example',
  'src/data/sampleRepos.ts',
  'src/security/secretScanner.ts',
]);

const TEXT_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.json',
  '.yml',
  '.yaml',
  '.html',
  '.css',
  '.md',
  '.env',
  '.sh',
  '.py',
  '.sql',
]);

function walkFiles(dirPath: string, collected: string[] = []): string[] {
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      walkFiles(fullPath, collected);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (TEXT_EXTENSIONS.has(ext) || entry.name.startsWith('.env')) {
        collected.push(fullPath);
      }
    }
  }
  return collected;
}

function main() {
  const targetFiles = walkFiles(ROOT_DIR);
  const allMatches: SecretMatch[] = [];
  let scannedCount = 0;

  for (const fullPath of targetFiles) {
    const relPath = path.relative(ROOT_DIR, fullPath).replace(/\\/g, '/');
    if (EXCLUDED_FILES.has(relPath)) continue;

    const stat = fs.statSync(fullPath);
    if (stat.size > 1_000_000) continue;

    const content = fs.readFileSync(fullPath, 'utf8');
    scannedCount += 1;
    const findings = scanTextForSecrets(relPath, content);
    allMatches.push(...findings);
  }

  console.log(`[secret-scan] Scanned ${scannedCount} repository files.`);

  if (allMatches.length > 0) {
    console.error(
      `[secret-scan] FAILURE: Detected ${allMatches.length} hardcoded secret(s).`
    );
    for (const m of allMatches) {
      // Emit GitHub Actions annotation when running in CI, plus human-readable output
      if (process.env.GITHUB_ACTIONS === 'true') {
        console.error(
          `::error file=${m.filePath},line=${m.line},col=${m.column},title=${m.ruleId} ${m.ruleName}::${m.description} (match: ${m.redactedMatch})`
        );
      }
      console.error(
        `  - [${m.severity}] ${m.ruleId} ${m.ruleName} at ${m.filePath}:${m.line}:${m.column} (${m.redactedMatch})`
      );
    }
    process.exit(1);
  }

  console.log('[secret-scan] PASS: Zero hardcoded secrets detected.');
}

main();
